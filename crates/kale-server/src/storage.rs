//! The data directory: keys, ledger, state snapshot and encrypted clips.

use crate::config::VaultConfig;
use anyhow::Context;
use kale_core::{
    ledger::{FileStore, Ledger, LedgerSigner, verify_reader},
    time::{Clock, SystemClock},
};
use kale_engine::{EngineState, SharedVault};
use kale_physical::vault::{MasterKey, Vault};
use parking_lot::Mutex;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug)]
pub struct DataDir(PathBuf);

impl DataDir {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        fs::create_dir_all(root).with_context(|| format!("cannot create {}", root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Keys, floor plan and habits of the household live here. A folder that is private
            // already is left alone: a container without that privilege could not change it.
            let mode = fs::metadata(root)?.permissions().mode();
            if mode & 0o077 != 0 {
                fs::set_permissions(root, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("cannot restrict access to {}", root.display()))?;
            }
        }
        Ok(Self(root.to_owned()))
    }

    /// A subdirectory that starts empty on every run. Used by the demo for its synthetic data.
    pub fn scratch(&self, name: &str) -> anyhow::Result<Self> {
        let path = self.0.join(name);
        if path.exists() {
            fs::remove_dir_all(&path).with_context(|| format!("cannot clear {}", path.display()))?;
        }
        Self::open(&path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    pub fn ledger_path(&self) -> PathBuf {
        self.path("ledger/ledger.jsonl")
    }

    pub fn signer(&self) -> anyhow::Result<LedgerSigner> {
        LedgerSigner::load_or_create(&self.path("keys/ledger.ed25519")).context("ledger key")
    }

    /// Opens the ledger after checking its whole history. A damaged ledger is set aside for
    /// forensics and a new one begins; the returned text says what happened.
    pub fn ledger(&self) -> anyhow::Result<(Ledger, Option<String>)> {
        let path = self.ledger_path();
        let signer = self.signer()?;
        let store = FileStore::open(&path)?;
        let report = verify_reader(&store, &signer.public_key(), None)?;
        let Some(fault) = report.fault else {
            let note = store
                .recovered_torn_tail()
                .then(|| "an unfinished entry was dropped after a crash".to_owned());
            return Ok((Ledger::open(Box::new(store), signer)?, note));
        };
        drop(store);
        let aside = path.with_file_name(format!("ledger.tampered-{}.jsonl", SystemClock.now().0));
        fs::rename(&path, &aside)?;
        let head = path.with_extension("head.json");
        if head.exists() {
            fs::rename(&head, aside.with_extension("head.json"))?;
        }
        let name = aside.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let note =
            format!("tampering detected at entry {} ({:?}); history moved to {name}", fault.seq, fault.kind);
        Ok((Ledger::open(Box::new(FileStore::open(&path)?), signer)?, Some(note)))
    }

    pub fn vault(&self, cfg: &VaultConfig) -> anyhow::Result<SharedVault> {
        let key = match &cfg.passphrase {
            Some(passphrase) => MasterKey::from_passphrase(passphrase, &self.path("keys/vault.salt")),
            None => MasterKey::load_or_create(&self.path("keys/vault.key")),
        }
        .context("vault key")?;
        let limit = (cfg.max_gb.max(0.1) * 1e9) as u64;
        Ok(Arc::new(Mutex::new(Vault::open(&self.path("clips"), key, limit)?)))
    }

    pub fn load_state(&self) -> anyhow::Result<Option<EngineState>> {
        match fs::read(self.path("state.json")) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).context("state.json is damaged")?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save_state(&self, state: &EngineState) -> anyhow::Result<()> {
        write_private(&self.path("state.json"), &serde_json::to_vec(state)?)
    }

    /// Reads a token, creating a random one on first use. The boolean says whether it is new.
    pub fn token(&self, name: &str) -> anyhow::Result<(String, bool)> {
        let path = self.path(&format!("keys/{name}.token"));
        match fs::read_to_string(&path) {
            Ok(text) if text.trim().len() >= 32 => Ok((text.trim().to_owned(), false)),
            Ok(_) => anyhow::bail!("{} is too short to be a token", path.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((self.new_token(name)?, true)),
            Err(e) => Err(e.into()),
        }
    }

    pub fn new_token(&self, name: &str) -> anyhow::Result<String> {
        let mut bytes = [0u8; 24];
        getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
        let token = hex::encode(bytes);
        write_private(&self.path(&format!("keys/{name}.token")), token.as_bytes())?;
        Ok(token)
    }
}

/// Replaces a file atomically, readable by the owner only.
pub fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kale_core::{Timestamp, ledger::RecordKind};

    #[cfg(unix)]
    #[test]
    fn the_data_directory_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        for (before, after) in [(0o755, 0o700), (0o777, 0o700), (0o700, 0o700), (0o500, 0o500)] {
            let root = dir.path().join(format!("{before:o}"));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(before)).unwrap();
            DataDir::open(&root).unwrap();
            assert_eq!(mode(&root), after, "{before:o}");
        }
    }

    #[test]
    fn a_tampered_ledger_is_kept_as_evidence_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let data = DataDir::open(dir.path()).unwrap();
        let (mut ledger, note) = data.ledger().unwrap();
        assert!(note.is_none());
        for i in 0..10 {
            ledger.append(RecordKind::System, Timestamp(i), Timestamp(i), &i).unwrap();
        }
        ledger.sync().unwrap();
        drop(ledger);
        assert!(data.ledger().unwrap().1.is_none(), "reopening an honest ledger is quiet");

        let text = fs::read_to_string(data.ledger_path()).unwrap();
        fs::write(data.ledger_path(), text.replacen("\"payload\":\"4\"", "\"payload\":\"7\"", 1)).unwrap();
        let (ledger, note) = data.ledger().unwrap();
        assert!(note.unwrap().contains("entry 4"));
        assert_eq!(ledger.len(), 0);
        let kept = fs::read_dir(dir.path().join("ledger"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains("tampered"))
            .count();
        assert_eq!(kept, 2, "entries and head are preserved");
    }

    #[test]
    fn tokens_are_stable_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let data = DataDir::open(dir.path()).unwrap();
        let (token, new) = data.token("admin").unwrap();
        assert!(new && token.len() == 48);
        assert_eq!(data.token("admin").unwrap(), (token.clone(), false));
        assert_ne!(data.new_token("admin").unwrap(), token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(data.path("keys/admin.token")), 0o600);
            assert_eq!(mode(dir.path().to_owned()), 0o700);
        }
    }
}
