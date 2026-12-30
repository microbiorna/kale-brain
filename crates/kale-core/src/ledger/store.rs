use super::{LedgerEntry, SignedHead};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

/// Read access that does not disturb the writer.
pub trait LedgerReader: Send {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Entries starting at position `from`. An undecodable line is reported as `InvalidData`.
    fn read(&self, from: u64, limit: usize) -> io::Result<Vec<LedgerEntry>>;
    fn load_head(&self) -> io::Result<Option<SignedHead>>;
}

pub trait LedgerStore: LedgerReader {
    fn append(&mut self, entry: &LedgerEntry) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
    fn save_head(&mut self, head: &SignedHead) -> io::Result<()>;
    fn reader(&self) -> io::Result<Box<dyn LedgerReader>>;
}

#[derive(Clone, Default)]
pub struct MemoryStore {
    entries: Arc<RwLock<Vec<LedgerEntry>>>,
    head: Arc<RwLock<Option<SignedHead>>>,
}

fn poisoned<T>(_: T) -> io::Error {
    io::Error::other("ledger lock poisoned")
}

impl LedgerReader for MemoryStore {
    fn len(&self) -> u64 {
        self.entries.read().map_or(0, |e| e.len() as u64)
    }
    fn read(&self, from: u64, limit: usize) -> io::Result<Vec<LedgerEntry>> {
        let entries = self.entries.read().map_err(poisoned)?;
        Ok(entries.iter().skip(usize::try_from(from).unwrap_or(usize::MAX)).take(limit).cloned().collect())
    }
    fn load_head(&self) -> io::Result<Option<SignedHead>> {
        Ok(*self.head.read().map_err(poisoned)?)
    }
}

impl LedgerStore for MemoryStore {
    fn append(&mut self, entry: &LedgerEntry) -> io::Result<()> {
        self.entries.write().map_err(poisoned)?.push(entry.clone());
        Ok(())
    }
    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn save_head(&mut self, head: &SignedHead) -> io::Result<()> {
        *self.head.write().map_err(poisoned)? = Some(*head);
        Ok(())
    }
    fn reader(&self) -> io::Result<Box<dyn LedgerReader>> {
        Ok(Box::new(self.clone()))
    }
}

/// Append-only JSON lines file with an in-memory index of line offsets.
pub struct FileStore {
    path: PathBuf,
    writer: BufWriter<File>,
    offsets: Vec<u64>,
    end: u64,
    torn_tail: bool,
}

impl FileStore {
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).read(true).append(true).open(path)?;
        let (offsets, end, total) = index_lines(&file)?;
        // A crash can leave half a line behind. It was never acknowledged, so it is dropped.
        let torn_tail = end < total;
        if torn_tail {
            file.set_len(end)?;
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self { path: path.to_owned(), writer: BufWriter::new(file), offsets, end, torn_tail })
    }

    /// True when opening removed an incomplete last line.
    pub fn recovered_torn_tail(&self) -> bool {
        self.torn_tail
    }

    fn head_path(path: &Path) -> PathBuf {
        path.with_extension("head.json")
    }
}

fn index_lines(file: &File) -> io::Result<(Vec<u64>, u64, u64)> {
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut offsets = Vec::new();
    let (mut position, mut end) = (0u64, 0u64);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line)? as u64;
        if read == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            offsets.push(position);
            end = position + read;
        }
        position += read;
    }
    Ok((offsets, end, position))
}

fn read_lines(path: &Path, start: u64, count: usize) -> io::Result<Vec<LedgerEntry>> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    BufReader::with_capacity(1 << 18, file).lines().take(count).map(|line| parse_line(&line?)).collect()
}

/// Accepts a line only in the exact form the writer produces. A cosmetic edit, such as changing
/// the case of a hex digit, keeps the same value but is still an edit.
fn parse_line(line: &str) -> io::Result<LedgerEntry> {
    let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
    let entry: LedgerEntry = serde_json::from_str(line).map_err(|e| invalid(e.to_string()))?;
    if serde_json::to_string(&entry)? != line {
        return Err(invalid("entry is not in canonical form".into()));
    }
    Ok(entry)
}

fn read_head(path: &Path) -> io::Result<Option<SignedHead>> {
    let mut text = String::new();
    match File::open(FileStore::head_path(path)) {
        Ok(mut file) => file.read_to_string(&mut text)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    serde_json::from_str(&text).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

impl LedgerReader for FileStore {
    fn len(&self) -> u64 {
        self.offsets.len() as u64
    }
    fn read(&self, from: u64, limit: usize) -> io::Result<Vec<LedgerEntry>> {
        // Unflushed entries are still in the buffer; reads go through the file.
        let available = self.offsets.len().saturating_sub(usize::try_from(from).unwrap_or(usize::MAX));
        match self.offsets.get(usize::try_from(from).unwrap_or(usize::MAX)) {
            Some(start) if limit > 0 => read_lines(&self.path, *start, limit.min(available)),
            _ => Ok(Vec::new()),
        }
    }
    fn load_head(&self) -> io::Result<Option<SignedHead>> {
        read_head(&self.path)
    }
}

impl LedgerStore for FileStore {
    fn append(&mut self, entry: &LedgerEntry) -> io::Result<()> {
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');
        self.writer.write_all(&line)?;
        self.writer.flush()?;
        self.offsets.push(self.end);
        self.end += line.len() as u64;
        Ok(())
    }
    fn sync(&mut self) -> io::Result<()> {
        self.writer.flush()?;
        self.writer.get_ref().sync_data()
    }
    fn save_head(&mut self, head: &SignedHead) -> io::Result<()> {
        write_atomic(&FileStore::head_path(&self.path), &serde_json::to_vec(head)?)
    }
    fn reader(&self) -> io::Result<Box<dyn LedgerReader>> {
        Ok(Box::new(FileReader { path: self.path.clone(), offsets: self.offsets.clone() }))
    }
}

struct FileReader {
    path: PathBuf,
    offsets: Vec<u64>,
}

impl LedgerReader for FileReader {
    fn len(&self) -> u64 {
        self.offsets.len() as u64
    }
    fn read(&self, from: u64, limit: usize) -> io::Result<Vec<LedgerEntry>> {
        let from = usize::try_from(from).unwrap_or(usize::MAX);
        match self.offsets.get(from) {
            Some(start) if limit > 0 => read_lines(&self.path, *start, limit.min(self.offsets.len() - from)),
            _ => Ok(Vec::new()),
        }
    }
    fn load_head(&self) -> io::Result<Option<SignedHead>> {
        read_head(&self.path)
    }
}

/// Replaces a file in one step so readers never see a partial write.
pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

/// Writes a secret readable by the owner only. Fails if the file already exists.
pub(super) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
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
