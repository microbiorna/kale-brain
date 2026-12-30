//! Encrypted clip vault.
//!
//! Each clip is one file. A random salt and the master key derive a key used for that clip only,
//! so chunk counters can serve as ChaCha20-Poly1305 nonces without ever repeating. Every chunk is
//! bound to the file header and to its position, and the last one is marked: swapping, dropping or
//! truncating chunks fails authentication, just like editing them. Even the clip's metadata is
//! encrypted; a stolen disk shows file sizes and nothing else.

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use kale_core::{DeviceId, IncidentId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"KALECLP1";
const HEADER: usize = 8 + 32;
/// A single JPEG frame is far smaller; anything larger means the file is damaged.
const MAX_CHUNK: usize = 16 << 20;
const KEY_CONTEXT: &str = "KALE-BRAIN 2026-12-28 clip vault content key v1";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("clip is damaged or was encrypted with a different key")]
    Authentication,
    #[error("not a clip file")]
    Format,
    #[error("clip {0} does not exist")]
    NotFound(String),
    #[error("the vault passphrase is wrong")]
    Passphrase,
    #[error("key derivation: {0}")]
    Derivation(String),
}

/// The master key. Wiped from memory when dropped.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let key = Self(Zeroizing::new(bytes));
        bytes.zeroize();
        key
    }

    /// Reads a random key from `path`, creating it with owner-only access on first use.
    pub fn load_or_create(path: &Path) -> Result<Self, VaultError> {
        match fs::read(path) {
            Ok(bytes) => Ok(Self::from_bytes(bytes.try_into().map_err(|_| VaultError::Format)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = Self::from_bytes(random()?);
                write_private(path, key.0.as_slice())?;
                Ok(key)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Derives the key from a passphrase with Argon2id. Nothing on disk is enough to decrypt; the
    /// file at `path` only holds the salt and a check value that reveals a mistyped passphrase.
    pub fn from_passphrase(passphrase: &str, path: &Path) -> Result<Self, VaultError> {
        let derive = |salt: &[u8]| -> Result<Self, VaultError> {
            let mut out = Zeroizing::new([0u8; 32]);
            argon2::Argon2::default()
                .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
                .map_err(|e| VaultError::Derivation(e.to_string()))?;
            Ok(Self(out))
        };
        let check = |key: &Self| *blake3::keyed_hash(&key.0, b"kale vault passphrase check").as_bytes();
        match fs::read(path) {
            Ok(saved) if saved.len() == 64 => {
                let key = derive(&saved[..32])?;
                // blake3::Hash compares in constant time.
                let expected = blake3::Hash::from_slice(&saved[32..]).map_err(|_| VaultError::Format)?;
                if blake3::Hash::from_bytes(check(&key)) == expected {
                    Ok(key)
                } else {
                    Err(VaultError::Passphrase)
                }
            }
            Ok(_) => Err(VaultError::Format),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let salt: [u8; 32] = random()?;
                let key = derive(&salt)?;
                write_private(path, &[salt, check(&key)].concat())?;
                Ok(key)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn clip_cipher(&self, salt: &[u8]) -> ChaCha20Poly1305 {
        let mut material = Zeroizing::new(Vec::with_capacity(64));
        material.extend_from_slice(self.0.as_slice());
        material.extend_from_slice(salt);
        let key = Zeroizing::new(blake3::derive_key(KEY_CONTEXT, &material));
        ChaCha20Poly1305::new((&*key).into())
    }
}

fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| VaultError::Io(io::Error::other(e.to_string())))?;
    Ok(out)
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClipInfo {
    pub id: String,
    pub camera: DeviceId,
    pub created_at: Timestamp,
    #[serde(default)]
    pub incident: Option<IncidentId>,
    /// Timestamp of every frame.
    pub frames: Vec<Timestamp>,
    /// True when people were masked before encryption.
    pub masked: bool,
}

#[derive(Clone, Debug)]
pub struct Clip {
    pub info: ClipInfo,
    /// JPEG images.
    pub frames: Vec<Vec<u8>>,
}

fn nonce(index: u32, last: bool) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&index.to_le_bytes());
    out[4] = u8::from(last);
    out
}

pub struct Vault {
    dir: PathBuf,
    key: MasterKey,
    max_bytes: u64,
    index: Vec<(ClipInfo, u64)>,
}

impl Vault {
    /// Opens the vault and reads the metadata of every clip that belongs to this key.
    pub fn open(dir: &Path, key: MasterKey, max_bytes: u64) -> Result<Self, VaultError> {
        fs::create_dir_all(dir)?;
        let mut vault = Self { dir: dir.to_owned(), key, max_bytes, index: Vec::new() };
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "tmp") {
                // Left behind by a crash; it was never complete.
                fs::remove_file(&path)?;
            } else if path.extension().is_some_and(|e| e == "clip") {
                let size = fs::metadata(&path)?.len();
                match vault.reader(&path).and_then(|mut r| r.info()) {
                    Ok(info) => vault.index.push((info, size)),
                    Err(e) => tracing::warn!(file = %path.display(), error = %e, "unreadable clip skipped"),
                }
            }
        }
        vault.index.sort_by(|a, b| a.0.created_at.cmp(&b.0.created_at).then_with(|| a.0.id.cmp(&b.0.id)));
        Ok(vault)
    }

    pub fn list(&self) -> impl DoubleEndedIterator<Item = &ClipInfo> {
        self.index.iter().map(|(info, _)| info)
    }
    pub fn used_bytes(&self) -> u64 {
        self.index.iter().map(|(_, size)| size).sum()
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.clip"))
    }

    /// Encrypts and stores a clip, then removes the oldest ones if the vault is over its limit.
    pub fn store(
        &mut self,
        camera: DeviceId,
        created_at: Timestamp,
        incident: Option<IncidentId>,
        masked: bool,
        frames: &[(Timestamp, Vec<u8>)],
    ) -> Result<ClipInfo, VaultError> {
        let id = hex::encode(random::<8>()?);
        let info = ClipInfo {
            id: id.clone(),
            camera,
            created_at,
            incident,
            frames: frames.iter().map(|(t, _)| *t).collect(),
            masked,
        };
        let salt: [u8; 32] = random()?;
        let header = [MAGIC.as_slice(), &salt].concat();
        let cipher = self.key.clip_cipher(&salt);

        let meta = serde_json::to_vec(&info).map_err(io::Error::other)?;
        let chunks = std::iter::once(meta.as_slice()).chain(frames.iter().map(|(_, f)| f.as_slice()));
        let mut out = header.clone();
        for (i, chunk) in chunks.enumerate() {
            let payload = Payload { msg: chunk, aad: &header };
            let index = u32::try_from(i).map_err(|_| VaultError::Format)?;
            let sealed = cipher
                .encrypt(&nonce(index, i == frames.len()).into(), payload)
                .map_err(|_| VaultError::Authentication)?;
            out.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
            out.extend_from_slice(&sealed);
        }
        let tmp = self.dir.join(format!("{id}.tmp"));
        write_private(&tmp, &out)?;
        fs::rename(&tmp, self.path(&id))?;
        self.index.push((info.clone(), out.len() as u64));
        self.prune()?;
        Ok(info)
    }

    fn prune(&mut self) -> Result<(), VaultError> {
        while self.used_bytes() > self.max_bytes && self.index.len() > 1 {
            let (oldest, _) = self.index.remove(0);
            fs::remove_file(self.path(&oldest.id))?;
        }
        Ok(())
    }

    fn known(&self, id: &str) -> Result<PathBuf, VaultError> {
        // Only identifiers from the index reach the file system.
        if self.index.iter().any(|(i, _)| i.id == id) {
            Ok(self.path(id))
        } else {
            Err(VaultError::NotFound(id.to_owned()))
        }
    }

    pub fn load(&self, id: &str) -> Result<Clip, VaultError> {
        self.reader(&self.known(id)?)?.all()
    }

    pub fn delete(&mut self, id: &str) -> Result<(), VaultError> {
        fs::remove_file(self.known(id)?)?;
        self.index.retain(|(i, _)| i.id != id);
        Ok(())
    }

    fn reader(&self, path: &Path) -> Result<ClipReader, VaultError> {
        let mut file = BufReader::new(File::open(path)?);
        let mut header = vec![0u8; HEADER];
        file.read_exact(&mut header).map_err(|_| VaultError::Format)?;
        if &header[..8] != MAGIC {
            return Err(VaultError::Format);
        }
        let cipher = self.key.clip_cipher(&header[8..]);
        Ok(ClipReader { file, header, cipher, index: 0 })
    }
}

struct ClipReader {
    file: BufReader<File>,
    header: Vec<u8>,
    cipher: ChaCha20Poly1305,
    index: u32,
}

impl ClipReader {
    /// Decrypts the next chunk. The caller says whether it must be the last one.
    fn chunk(&mut self, last: bool) -> Result<Vec<u8>, VaultError> {
        let mut len = [0u8; 4];
        self.file.read_exact(&mut len).map_err(|_| VaultError::Authentication)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_CHUNK {
            return Err(VaultError::Format);
        }
        let mut sealed = vec![0u8; len];
        self.file.read_exact(&mut sealed).map_err(|_| VaultError::Authentication)?;
        let payload = Payload { msg: &sealed, aad: &self.header };
        let plain = self
            .cipher
            .decrypt(&nonce(self.index, last).into(), payload)
            .map_err(|_| VaultError::Authentication)?;
        self.index += 1;
        Ok(plain)
    }

    fn info(&mut self) -> Result<ClipInfo, VaultError> {
        // A clip without frames has only the metadata chunk, which is then also the last.
        let start = self.index;
        let plain = match self.chunk(false) {
            Err(VaultError::Authentication) => {
                let back = i64::try_from(self.consumed()?).map_err(|_| VaultError::Format)?;
                self.file.seek_relative(-back)?;
                self.index = start;
                self.chunk(true)?
            }
            other => other?,
        };
        serde_json::from_slice(&plain).map_err(|_| VaultError::Format)
    }

    fn consumed(&mut self) -> Result<u64, VaultError> {
        use std::io::Seek;
        Ok(self.file.stream_position()?.saturating_sub(HEADER as u64))
    }

    fn all(mut self) -> Result<Clip, VaultError> {
        let info = self.info()?;
        let count = info.frames.len();
        let frames = (0..count).map(|i| self.chunk(i + 1 == count)).collect::<Result<_, _>>()?;
        let mut rest = [0u8; 1];
        if self.file.read(&mut rest)? != 0 {
            return Err(VaultError::Format);
        }
        Ok(Clip { info, frames })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const T: Timestamp = Timestamp(1_798_416_000_000);

    fn frames(n: usize) -> Vec<(Timestamp, Vec<u8>)> {
        (0..n).map(|i| (T.plus_millis(i as i64 * 200), vec![i as u8; 300 + i])).collect()
    }

    fn vault(dir: &Path, key: u8) -> Vault {
        Vault::open(dir, MasterKey::from_bytes([key; 32]), 1 << 30).unwrap()
    }

    #[test]
    fn clips_round_trip_and_survive_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = vault(dir.path(), 1);
        let info = v.store("cam".into(), T, Some(IncidentId::new("KB-000001")), true, &frames(5)).unwrap();
        let empty = v.store("cam".into(), T.plus_secs(1), None, false, &[]).unwrap();
        let v = vault(dir.path(), 1);
        assert_eq!(v.list().cloned().collect::<Vec<_>>(), [info.clone(), empty.clone()]);
        let clip = v.load(&info.id).unwrap();
        assert_eq!(clip.info, info);
        assert_eq!(clip.frames, frames(5).into_iter().map(|(_, f)| f).collect::<Vec<_>>());
        assert!(v.load(&empty.id).unwrap().frames.is_empty());
        assert!(matches!(v.load("../../etc/passwd"), Err(VaultError::NotFound(_))));
    }

    #[test]
    fn nothing_readable_is_left_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = vault(dir.path(), 1);
        let secret = b"JFIF front door camera".repeat(20);
        let info = v.store("cam-nursery".into(), T, None, false, &[(T, secret)]).unwrap();
        let raw = fs::read(dir.path().join(format!("{}.clip", info.id))).unwrap();
        for needle in [b"JFIF".as_slice(), b"front door", b"cam-nursery", b"camera"] {
            assert!(!raw.windows(needle.len()).any(|w| w == needle));
        }
        assert_eq!(vault(dir.path(), 2).list().count(), 0, "another key sees nothing");
    }

    #[test]
    fn oldest_clips_make_room() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(dir.path(), MasterKey::from_bytes([1; 32]), 5_000).unwrap();
        let ids: Vec<_> = (0..10)
            .map(|i| v.store("cam".into(), T.plus_secs(i), None, false, &frames(3)).unwrap().id)
            .collect();
        assert!(v.used_bytes() <= 5_000);
        assert!(v.load(&ids[0]).is_err() && v.load(&ids[9]).is_ok());
        v.delete(&ids[9]).unwrap();
        assert!(v.load(&ids[9]).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), v.list().count());
    }

    #[test]
    fn passphrase_keys_are_reproducible_and_typos_are_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.salt");
        let a = MasterKey::from_passphrase("doğru at pil zımba", &path).unwrap();
        let b = MasterKey::from_passphrase("doğru at pil zımba", &path).unwrap();
        assert_eq!(*a.0, *b.0);
        assert!(matches!(MasterKey::from_passphrase("yanlış", &path), Err(VaultError::Passphrase)));
    }

    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(96) })]

        #[test]
        fn any_change_to_a_clip_is_detected(n in 1usize..5, at in any::<prop::sample::Index>(), mask in 1u8..=255, cut in any::<bool>()) {
            let dir = tempfile::tempdir().unwrap();
            let mut v = vault(dir.path(), 1);
            let info = v.store("cam".into(), T, None, false, &frames(n)).unwrap();
            let path = dir.path().join(format!("{}.clip", info.id));
            let mut raw = fs::read(&path).unwrap();
            if cut { raw.truncate(at.index(raw.len())); } else { let i = at.index(raw.len()); raw[i] ^= mask; }
            fs::write(&path, raw).unwrap();
            prop_assert!(v.load(&info.id).is_err());
        }
    }
}
