//! Traffic totals that survive crashes.
//!
//! Every report becomes one line at the end of a log, with a checksum, and is forced to disk. A line cut off
//! by a crash fails its checksum and is ignored; the engine would not have been told that it was booked.
//! When the log gets long, the totals are written to a file of their own, together with the number of the
//! last line they contain. If a crash comes before the log is emptied, those lines are skipped by number, so
//! nothing counts twice.
//!
//! During an upgrade, two processes run for a while. Each writes its own log, and only the new one writes the
//! totals. Both know what the other has used, about a second later.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rocks5_core::Usage;
use sha2::{Digest, Sha256};

/// What an account has used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Total {
    /// Bytes from the client.
    pub up: u64,
    /// Bytes to the client.
    pub down: u64,
    /// Taken off the balance, in thousandths of a byte.
    pub cost: u64,
}

const TOTALS: &str = "usage.totals";
const OWNER: &str = "owner.lock";
const VERSION: &str = "rocks5-usage 1";
/// How long the log may get before it is folded into the totals.
const LONG: u64 = 4 << 20;

type Map = HashMap<String, Total>;

/// What every account has used. Clones show the same numbers.
///
/// Reading never waits for the disk: a [`Journal`] writes first, and changes the numbers afterwards.
#[derive(Debug, Clone, Default)]
pub struct Totals(Arc<RwLock<Map>>);

impl Totals {
    /// What an account has used.
    #[must_use]
    pub fn get(&self, name: &str) -> Total {
        self.0.read().unwrap_or_else(PoisonError::into_inner).get(name).copied().unwrap_or_default()
    }

    fn change<R>(&self, change: impl FnOnce(&mut Map) -> R) -> R {
        change(&mut self.0.write().unwrap_or_else(PoisonError::into_inner))
    }
}

/// The totals, and the log behind them.
#[derive(Debug)]
pub struct Journal {
    dir: PathBuf,
    totals: Totals,
    /// This process's log.
    log: Log,
    /// Logs of other processes, and those of earlier ones until they are folded in.
    others: Vec<Log>,
    /// Held by the one process that may write the totals.
    owner: Option<File>,
    /// For a process that does not: the version of the totals it has read.
    read: Option<Version>,
}

/// Marks the state of a file: when it was changed, and how long it is. It is replaced each time, so on Unix its
/// number changes as well.
pub(crate) type Stamp = (SystemTime, u64, u64);

pub(crate) fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = fs::metadata(path).ok()?;
    #[cfg(unix)]
    let number = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let number = 0;
    Some((meta.modified().ok()?, meta.len(), number))
}

/// Which totals a file holds. Every fold writes a new file, but the new one can get the number of the one before
/// the last, and within the same tick of the clock its time and length too. The file's last line, a checksum,
/// changes with every fold, so it has the last word.
type Version = (Stamp, [u8; 16]);

fn version_of(path: &Path) -> Option<Version> {
    let mut file = private(OpenOptions::new().read(true)).open(path).ok()?;
    let meta = file.metadata().ok()?;
    #[cfg(unix)]
    let number = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let number = 0;
    let mut tail = [0; 16];
    let end = meta.len().min(16);
    file.seek(SeekFrom::End(-(end as i64))).ok()?;
    file.read_exact(&mut tail[..end as usize]).ok()?;
    Some(((meta.modified().ok()?, meta.len(), number), tail))
}

#[derive(Debug)]
struct Log {
    run: u64,
    path: PathBuf,
    file: File,
    /// For the log this process writes: its lock file. Only held, never read: locked for as long as it is open.
    _alive: Option<File>,
    /// Up to where it has been read or written.
    end: u64,
    /// The last line that is in the totals.
    line: u64,
    /// A line broke off and could not be taken back yet. It begins here.
    broken: Option<u64>,
    /// The process that wrote it is gone.
    finished: bool,
}

fn check_of(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest[..6].iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Names can hold anything; lines must not.
fn escape(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.@+".contains(&byte) {
            out.push(byte.into());
        } else {
            let _ = write!(out, "%{byte:02x}");
        }
    }
    out
}

fn unescape(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            out.push((digit()? * 16 + digit()?) as u8);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).ok()
}

/// One line of a log, without its checksum.
enum Entry {
    Used(Vec<(String, Total)>),
    Reset(String),
}

impl Entry {
    fn text(&self, line: u64) -> String {
        let mut out = line.to_string();
        match self {
            Self::Used(list) => {
                out.push_str(" used");
                for (name, Total { up, down, cost }) in list {
                    let _ = write!(out, " {} {up} {down} {cost}", escape(name));
                }
            }
            Self::Reset(name) => {
                let _ = write!(out, " reset {}", escape(name));
            }
        }
        let check = check_of(&out);
        out + " " + &check + "\n"
    }

    /// The line's number and what it says. `None` if it is damaged.
    fn read(line: &str) -> Option<(u64, Self)> {
        let (text, check) = line.rsplit_once(' ')?;
        if check_of(text) != check {
            return None;
        }
        let mut words = text.split(' ');
        let number = words.next()?.parse().ok()?;
        let entry = match words.next()? {
            "used" => {
                let mut list = Vec::new();
                while let Some(name) = words.next() {
                    let mut next = || words.next()?.parse().ok();
                    list.push((unescape(name)?, Total { up: next()?, down: next()?, cost: next()? }));
                }
                Self::Used(list)
            }
            "reset" => Self::Reset(unescape(words.next()?)?),
            _ => return None,
        };
        Some((number, entry))
    }

    fn apply(&self, totals: &mut Map) {
        match self {
            Self::Used(list) => {
                for (name, more) in list {
                    let total = totals.entry(name.clone()).or_default();
                    total.up += more.up;
                    total.down += more.down;
                    total.cost += more.cost;
                }
            }
            Self::Reset(name) => {
                totals.remove(name);
            }
        }
    }
}

impl Log {
    fn name(run: u64) -> String {
        format!("usage-{run}.log")
    }

    /// Opens a log to read, or with `new` starts one to write.
    fn open(dir: &Path, run: u64, new: bool) -> io::Result<Self> {
        let path = dir.join(Self::name(run));
        // Not to append: Windows cannot shorten a file that is open only for appending.
        let file = private(OpenOptions::new().read(true).write(new).create_new(new)).open(&path)?;
        let mut _alive = None;
        if new {
            belong_to(&file, dir);
            // Others can tell by this lock that the log still grows. It has a file of its own, because on Windows
            // a lock keeps others from reading as well.
            let lock = private(OpenOptions::new().write(true).create_new(true)).open(Self::lock_of(&path))?;
            belong_to(&lock, dir);
            lock.lock()?;
            _alive = Some(lock);
        }
        Ok(Self { run, path, file, _alive, end: 0, line: 0, broken: None, finished: false })
    }

    /// The lock file that belongs to a log.
    fn lock_of(path: &Path) -> PathBuf {
        path.with_extension("lock")
    }

    /// All logs in a folder, in the order they were begun.
    fn all(dir: &Path) -> io::Result<Vec<u64>> {
        let mut runs: Vec<u64> = Vec::new();
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name();
            let run = |name: &str| name.strip_prefix("usage-")?.strip_suffix(".log")?.parse::<u64>().ok();
            runs.extend(name.to_str().and_then(run));
        }
        runs.sort_unstable();
        Ok(runs)
    }

    /// Reads the lines that came since the last time.
    fn news(&mut self) -> io::Result<Vec<Entry>> {
        self.file.seek(SeekFrom::Start(self.end))?;
        let mut new = Vec::new();
        self.file.read_to_end(&mut new)?;
        // The last line may still be in the making.
        let whole = new.iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
        let mut entries = Vec::new();
        for line in new[..whole].split(|byte| *byte == b'\n') {
            let read = std::str::from_utf8(line).ok().and_then(Entry::read);
            if let Some((number, entry)) = read.filter(|(number, _)| *number > self.line) {
                entries.push(entry);
                self.line = number;
            }
        }
        self.end += whole as u64;
        Ok(entries)
    }

    /// Whether the process that wrote it is gone. From then on, no line is added any more.
    fn is_finished(&mut self) -> bool {
        self.finished = self.finished
            || match private(OpenOptions::new().read(true)).open(Self::lock_of(&self.path)) {
                Ok(lock) => lock.try_lock().is_ok(),
                // Without a lock file, the log itself is locked, as builds before the first release did.
                Err(e) if e.kind() == io::ErrorKind::NotFound => self.file.try_lock().is_ok(),
                Err(_) => false,
            };
        self.finished
    }

    fn append(&mut self, entry: &Entry) -> io::Result<()> {
        if let Some(end) = self.broken {
            // Until this works, nothing can be written: nobody could tell which of the lines counts.
            self.file.set_len(end)?;
            self.broken = None;
        }
        let text = entry.text(self.line + 1);
        self.end = self.file.metadata()?.len();
        self.file.seek(SeekFrom::Start(self.end))?;
        let written = self.file.write_all(text.as_bytes()).and_then(|()| self.file.sync_data());
        if let Err(e) = written {
            // The same report will come again, so nothing of this one may stay.
            self.broken = self.file.set_len(self.end).is_err().then_some(self.end);
            return Err(e);
        }
        self.end += text.len() as u64;
        self.line += 1;
        Ok(())
    }
}

/// Only the server's own user may read these files. And they are files: if someone else can write to the folder,
/// a link there could make root write to any place.
pub(crate) fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    options
}

/// Gives a file the owner that another file or folder has.
///
/// Root often runs the commands while the server runs as a user of its own, who then has to be able to read
/// what root has written. Without root's rights this changes nothing, and does not need to.
pub(crate) fn belong_to(file: &File, other: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, fchown};
        if let (Ok(now), Ok(wanted)) = (file.metadata(), fs::metadata(other))
            && (now.uid(), now.gid()) != (wanted.uid(), wanted.gid())
        {
            let _ = fchown(file, Some(wanted.uid()), Some(wanted.gid()));
        }
    }
    #[cfg(not(unix))]
    let _ = (file, other);
}

/// Lets a group read a new file, if root keeps the folder for just this group: the server's user is in it.
fn open_to_group(file: &File, folder: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::metadata(folder)?;
        if meta.uid() == 0 && meta.gid() != 0 && meta.mode() & 0o077 == 0o050 {
            file.set_permissions(fs::Permissions::from_mode(0o640))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (file, folder);
    Ok(())
}

/// The folder a file is in.
pub(crate) fn folder_of(path: &Path) -> &Path {
    path.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// Replaces a file in one step: afterwards there is either the old or the new one, never half of it. Owner
/// and rights stay as they were.
pub(crate) fn replace(path: &Path, content: &str) -> io::Result<()> {
    let new = path.with_extension("new");
    // One that a crash has left behind.
    let _ = fs::remove_file(&new);
    let mut file = private(OpenOptions::new().write(true).create_new(true)).open(&new)?;
    match fs::metadata(path) {
        Ok(old) => {
            belong_to(&file, path);
            file.set_permissions(old.permissions())?;
        }
        Err(_) => {
            belong_to(&file, folder_of(path));
            open_to_group(&file, folder_of(path))?;
        }
    }
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    #[cfg(unix)]
    File::open(folder_of(path))?.sync_all()?;
    Ok(())
}

fn damaged(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{TOTALS} is damaged: {what}"))
}

impl Journal {
    /// Opens the journal in a folder, or starts a new one.
    ///
    /// # Errors
    /// If the files cannot be read or written, or another server uses the folder.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_with(dir.into(), Totals::default())
    }

    /// Opens the journal and puts the numbers into `shown`, where others may be looking at them.
    fn open_with(dir: PathBuf, shown: Totals) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let owner =
            private(OpenOptions::new().write(true).create(true).truncate(false)).open(dir.join(OWNER))?;
        belong_to(&owner, &dir);
        let mut tries = 0;
        loop {
            match owner.try_lock() {
                Ok(()) => break,
                // Another server keeps it. A command like `rocks5 user reset` has it only for a moment.
                Err(TryLockError::WouldBlock) if tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::WouldBlock) => {
                    let why = format!("{} is in use by another server", dir.display());
                    return Err(io::Error::new(io::ErrorKind::AddrInUse, why));
                }
                Err(TryLockError::Error(e)) => return Err(e),
            }
        }
        let (mut totals, seen) = Self::read_totals(&Self::totals_text(&dir)?)?;
        let mut others = Vec::new();
        for run in Log::all(&dir)? {
            let mut log = Log::open(&dir, run, false)?;
            log.line = seen.get(&run).copied().unwrap_or(0);
            log.news()?.iter().for_each(|entry| entry.apply(&mut totals));
            others.push(log);
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros() as u64;
        // Newer than every other, even if the clock went back.
        let run = others.iter().map(|log| log.run + 1).fold(now, u64::max);
        let log = Log::open(&dir, run, true)?;
        shown.change(|shown| *shown = totals);
        let mut journal = Self { dir, totals: shown, log, others, owner: Some(owner), read: None };
        // If this fails, for example because the disk is full, the old logs stay and count as before. That is
        // no reason not to serve.
        let _ = journal.fold();
        Ok(journal)
    }

    fn totals_text(dir: &Path) -> io::Result<String> {
        match fs::read_to_string(dir.join(TOTALS)) {
            // None yet.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            other => other,
        }
    }

    /// The totals, and which lines of which logs are in them.
    fn read_totals(text: &str) -> io::Result<(Map, HashMap<u64, u64>)> {
        if text.is_empty() {
            return Ok(Default::default());
        }
        let (body, check) = text.trim_end().rsplit_once('\n').ok_or_else(|| damaged("too short"))?;
        if check != check_of(body) {
            return Err(damaged("wrong checksum"));
        }
        let (mut totals, mut seen) = (HashMap::new(), HashMap::new());
        let mut lines = body.lines();
        if lines.next() != Some(VERSION) {
            return Err(damaged("unknown version"));
        }
        for line in lines {
            let words: Vec<_> = line.split(' ').collect();
            let number = |i: usize| words.get(i).and_then(|w| w.parse().ok()).ok_or_else(|| damaged(line));
            if words[0] == "seen" {
                seen.insert(number(1)?, number(2)?);
            } else {
                let name = words.get(1).and_then(|name| unescape(name)).ok_or_else(|| damaged(line))?;
                totals.insert(name, Total { up: number(2)?, down: number(3)?, cost: number(4)? });
            }
        }
        Ok((totals, seen))
    }

    /// What an account has used.
    #[must_use]
    pub fn total(&self, name: &str) -> Total {
        self.totals.get(name)
    }

    /// The numbers, for those who must not wait for the disk.
    #[must_use]
    pub fn totals(&self) -> Totals {
        self.totals.clone()
    }

    /// Books traffic.
    ///
    /// # Errors
    /// If it cannot be written. Then it is not counted either.
    pub fn add(&mut self, usage: &[Usage]) -> io::Result<()> {
        let total = |usage: &Usage| Total { up: usage.up, down: usage.down, cost: usage.cost };
        self.write(&Entry::Used(
            usage.iter().map(|usage| (usage.account.to_string(), total(usage))).collect(),
        ))
    }

    /// Starts counting an account from zero.
    ///
    /// # Errors
    /// If it cannot be written. Then nothing changes.
    pub fn reset(&mut self, name: &str) -> io::Result<()> {
        // What another process has written until now is older than the reset.
        let _ = self.follow();
        self.write(&Entry::Reset(name.to_owned()))?;
        // Lines have no time on them, so put this in order for good.
        let _ = self.fold();
        Ok(())
    }

    fn write(&mut self, entry: &Entry) -> io::Result<()> {
        self.log.append(entry)?;
        self.totals.change(|totals| entry.apply(totals));
        if self.log.end >= LONG {
            // The line is safe already. If folding fails, the log just stays longer.
            let _ = self.fold();
        }
        Ok(())
    }

    /// Takes in what other processes have written since the last time.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn follow(&mut self) -> io::Result<()> {
        if self.owner.is_none() {
            return self.read_again();
        }
        let mut finished = false;
        for log in &mut self.others {
            finished |= log.is_finished();
            let news = log.news()?;
            self.totals.change(|totals| news.iter().for_each(|entry| entry.apply(totals)));
        }
        if finished { self.fold() } else { Ok(()) }
    }

    /// Works the numbers out from the files. The process that keeps the totals now may empty logs at any time.
    fn read_again(&mut self) -> io::Result<()> {
        let path = self.dir.join(TOTALS);
        let others = |dir: &Path| -> io::Result<Vec<u64>> {
            Ok(Log::all(dir)?.into_iter().filter(|run| *run != self.log.run).collect())
        };
        if self.read.is_some()
            && self.read == version_of(&path)
            && others(&self.dir)?.iter().eq(self.others.iter().map(|log| &log.run))
        {
            // Only new lines. The totals are written before a log is emptied: if they are still the same
            // afterwards, no line has gone from a log into them meanwhile, and none was missed.
            let news: io::Result<Vec<_>> = self.others.iter_mut().map(Log::news).collect();
            match news {
                Ok(news) if version_of(&path) == self.read => {
                    self.totals.change(|totals| news.iter().flatten().for_each(|entry| entry.apply(totals)));
                    return Ok(());
                }
                // A fold came in between, so where the logs were read up to means nothing any more.
                Ok(_) => {}
                Err(e) => {
                    self.read = None;
                    return Err(e);
                }
            }
        }
        for _ in 0..10 {
            let version = version_of(&path);
            let (mut totals, seen) = Self::read_totals(&Self::totals_text(&self.dir)?)?;
            let mut logs = Vec::new();
            for run in Log::all(&self.dir)? {
                let mut log = match Log::open(&self.dir, run, false) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    other => other?,
                };
                log.line = seen.get(&run).copied().unwrap_or(0);
                log.news()?.iter().for_each(|entry| entry.apply(&mut totals));
                if run != self.log.run {
                    logs.push(log);
                }
            }
            // The totals are written before a log is emptied. So if they are still the same, nothing was missed.
            if version_of(&path) == version {
                self.totals.change(|shown| *shown = totals);
                (self.others, self.read) = (logs, version);
                return Ok(());
            }
        }
        Err(io::ErrorKind::ResourceBusy.into())
    }

    /// Hands the totals over to another process. This one goes on writing its own log.
    pub fn retire(&mut self) {
        self.owner = None;
    }

    /// Takes the totals back if the other process did not make it.
    ///
    /// # Errors
    /// [`io::ErrorKind::AddrInUse`] as long as the other process has them.
    pub fn reclaim(&mut self) -> io::Result<()> {
        // Reading everything again finds what the other process has written. Our own log so far counts as
        // one more of those, and is folded in once this old journal is dropped.
        *self = Self::open_with(self.dir.clone(), self.totals.clone())?;
        Ok(())
    }

    /// Writes the totals and empties the logs that are in them.
    fn fold(&mut self) -> io::Result<()> {
        if self.owner.is_none() {
            return Ok(());
        }
        for log in &mut self.others {
            if log.is_finished() {
                // Now it is certain that this is everything.
                let last = log.news()?;
                self.totals.change(|totals| last.iter().for_each(|entry| entry.apply(totals)));
            }
        }
        let mut text = VERSION.to_owned();
        for log in self.others.iter().chain([&self.log]) {
            let _ = write!(text, "\nseen {} {}", log.run, log.line);
        }
        let totals = self.totals.0.read().unwrap_or_else(PoisonError::into_inner).clone();
        let mut names: Vec<_> = totals.iter().collect();
        names.sort_unstable_by_key(|(name, _)| *name);
        for (name, Total { up, down, cost }) in names {
            let _ = write!(text, "\ntotal {} {up} {down} {cost}", escape(name));
        }
        let check = check_of(&text);
        replace(&self.dir.join(TOTALS), &(text + "\n" + &check + "\n"))?;
        self.log.file.set_len(0)?;
        self.log.end = 0;
        self.others.retain(|log| {
            let gone = log.finished && fs::remove_file(&log.path).is_ok();
            if gone {
                let _ = fs::remove_file(Log::lock_of(&log.path));
            }
            !gone
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("rocks5-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }

        fn logs(&self) -> Vec<PathBuf> {
            let all = fs::read_dir(&self.0).unwrap().map(|entry| entry.unwrap().path());
            all.filter(|path| path.extension().is_some_and(|e| e == "log")).collect()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn usage(name: &str, up: u64, down: u64) -> Usage {
        Usage { account: name.into(), up, down, cost: (up + down) * 1000 }
    }

    const fn total(up: u64, down: u64) -> Total {
        Total { up, down, cost: (up + down) * 1000 }
    }

    #[test]
    fn totals_survive_restarts() {
        let folder = Folder::new("restart");
        let strange = "ü b\n%";
        for round in 1..=4 {
            let mut journal = Journal::open(&folder.0).unwrap();
            journal.add(&[usage("alice", 1, 10), usage(strange, 5, 0)]).unwrap();
            journal.add(&[usage("alice", 2, 20)]).unwrap();
            assert_eq!(journal.total("alice"), total(3 * round, 30 * round));
            assert_eq!(journal.total(strange), total(5 * round, 0));
            assert_eq!(journal.total("bob"), Total::default());
        }
        let mut journal = Journal::open(&folder.0).unwrap();
        journal.reset("alice").unwrap();
        journal.add(&[usage("alice", 7, 0)]).unwrap();
        drop(journal);
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(7, 0));
        // Old logs do not pile up.
        assert_eq!(folder.logs().len(), 1);
    }

    #[test]
    fn a_crash_at_any_byte_loses_at_most_the_last_line() {
        let folder = Folder::new("crash");
        let mut journal = Journal::open(&folder.0).unwrap();
        for i in 1..=5 {
            journal.add(&[usage("alice", i, 0), usage("bob", 0, i)]).unwrap();
        }
        let path = journal.log.path.clone();
        drop(journal);
        let log = fs::read(&path).unwrap();
        let lines: Vec<usize> =
            log.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(i, _)| i + 1).collect();
        let totals = fs::read(folder.0.join(TOTALS)).unwrap();
        for cut in 0..=log.len() {
            fs::write(&path, &log[..cut]).unwrap();
            fs::write(folder.0.join(TOTALS), &totals).unwrap();
            let journal = Journal::open(&folder.0).unwrap();
            let whole = lines.iter().filter(|end| **end <= cut).count() as u64;
            let sum = whole * (whole + 1) / 2;
            assert_eq!(
                (journal.total("alice"), journal.total("bob")),
                (total(sum, 0), total(0, sum)),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn a_crash_between_totals_and_log_counts_nothing_twice() {
        let folder = Folder::new("between");
        let mut journal = Journal::open(&folder.0).unwrap();
        journal.add(&[usage("alice", 100, 0)]).unwrap();
        let (path, before) = (journal.log.path.clone(), fs::read(&journal.log.path).unwrap());
        journal.fold().unwrap();
        assert!(fs::read(&path).unwrap().is_empty());
        drop(journal);
        // As if the log had not been emptied any more.
        fs::write(&path, &before).unwrap();
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(100, 0));
    }

    #[test]
    fn a_damaged_line_costs_only_itself() {
        let folder = Folder::new("damage");
        let mut journal = Journal::open(&folder.0).unwrap();
        for _ in 0..3 {
            journal.add(&[usage("alice", 1, 0)]).unwrap();
        }
        let path = journal.log.path.clone();
        drop(journal);
        let mut log = fs::read(&path).unwrap();
        let second = log.iter().position(|b| *b == b'\n').unwrap() + 3;
        log[second] ^= 1;
        fs::write(&path, log).unwrap();
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(2, 0));

        fs::write(folder.0.join(TOTALS), "rocks5-usage 1\ntotal alice 5 5 5\n000000000000\n").unwrap();
        // Wrong money is worse than a server that does not start.
        assert_eq!(Journal::open(&folder.0).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_command_at_the_same_moment_does_not_keep_the_server_from_starting() {
        let folder = Folder::new("moment");
        let journal = Journal::open(&folder.0).unwrap();
        let command = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(journal);
        });
        Journal::open(&folder.0).unwrap();
        command.join().unwrap();
    }

    #[test]
    fn a_reset_during_an_upgrade_is_not_undone_by_a_crash() {
        let folder = Folder::new("reset");
        let mut old = Journal::open(&folder.0).unwrap();
        old.retire();
        let mut new = Journal::open(&folder.0).unwrap();
        old.add(&[usage("alice", 100, 0)]).unwrap();
        new.reset("alice").unwrap();
        new.add(&[usage("alice", 5, 0)]).unwrap();
        // Both die without another word.
        let (one, two) = (old.log.path.clone(), new.log.path.clone());
        drop((old, new));
        assert!(one < two);
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(5, 0));
    }

    #[test]
    fn faults_of_the_disk_never_cost_an_older_line() {
        let folder = Folder::new("faults");
        let mut journal = Journal::open(&folder.0).unwrap();
        journal.add(&[usage("alice", 1, 0)]).unwrap();
        // Half a line that could not be taken back, and a line after it.
        journal.log.file.write_all(b"2 used ali\n").unwrap();
        journal.add(&[usage("alice", 2, 0)]).unwrap();
        // The next one fails as well, and this time the rest is cut off again.
        let end = journal.log.file.metadata().unwrap().len();
        journal.log.file.write_all(b"3 used").unwrap();
        journal.log.file.set_len(end).unwrap();
        assert_eq!(journal.log.end, end);
        drop(journal);
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(3, 0));
    }

    /// What root writes has to belong to the server's user. A test is not root, but may give files to any
    /// group it is in, which goes the same way.
    #[cfg(unix)]
    #[test]
    fn new_files_belong_to_the_owner_of_the_folder() {
        use std::os::unix::fs::{MetadataExt, chown};
        let groups = std::process::Command::new("id").arg("-G").output().unwrap().stdout;
        let groups = String::from_utf8(groups).unwrap();
        let folder = Folder::new("owner");
        fs::create_dir_all(&folder.0).unwrap();
        let own = fs::metadata(&folder.0).unwrap().gid();
        let Some(other) = groups.split_whitespace().filter_map(|id| id.parse().ok()).find(|id| *id != own)
        else {
            return;
        };
        chown(&folder.0, None, Some(other)).unwrap();
        let mut journal = Journal::open(&folder.0).unwrap();
        journal.add(&[usage("alice", 1, 0)]).unwrap();
        journal.fold().unwrap();
        replace(&folder.0.join("users.toml"), "new").unwrap();
        for entry in fs::read_dir(&folder.0).unwrap() {
            let entry = entry.unwrap();
            assert_eq!(entry.metadata().unwrap().gid(), other, "{:?}", entry.file_name());
        }
        // An existing file keeps its own owner, whatever the folder's is.
        chown(folder.0.join("users.toml"), None, Some(own)).unwrap();
        replace(&folder.0.join("users.toml"), "newer").unwrap();
        assert_eq!(fs::metadata(folder.0.join("users.toml")).unwrap().gid(), own);
    }

    /// The folder belongs to the server's user, and root runs a command in it. If someone has got hold of the
    /// server, this must not give them the rest of the machine.
    #[cfg(unix)]
    #[test]
    fn links_lead_nowhere() {
        use std::os::unix::fs::symlink;
        let outside = Folder::new("outside");
        fs::create_dir_all(&outside.0).unwrap();
        let precious = outside.0.join("precious");
        for (name, opens) in [("usage.new", true), (TOTALS, true), (OWNER, false), ("usage-5.log", false)] {
            fs::write(&precious, "").unwrap();
            let folder = Folder::new("links");
            fs::create_dir_all(&folder.0).unwrap();
            symlink(&precious, folder.0.join(name)).unwrap();
            let journal = Journal::open(&folder.0);
            assert_eq!(journal.is_ok(), opens, "{name}");
            if let Ok(mut journal) = journal {
                journal.add(&[usage("alice", 1, 0)]).unwrap();
                journal.fold().unwrap();
                assert!(!fs::symlink_metadata(folder.0.join(TOTALS)).unwrap().is_symlink());
            }
            assert_eq!(fs::read_to_string(&precious).unwrap(), "", "{name}");
        }
    }

    #[test]
    fn the_last_words_of_a_process_are_not_lost() {
        let folder = Folder::new("last");
        let mut old = Journal::open(&folder.0).unwrap();
        old.retire();
        let mut new = Journal::open(&folder.0).unwrap();
        new.follow().unwrap();
        // It writes once more and ends. Then, before the new one has looked again, its own log gets long.
        old.add(&[usage("alice", 100, 0)]).unwrap();
        drop(old);
        new.fold().unwrap();
        assert_eq!((new.total("alice"), folder.logs().len()), (total(100, 0), 1));
    }

    #[test]
    fn a_line_that_could_not_be_taken_back_blocks_the_next_ones() {
        let folder = Folder::new("blocked");
        let mut journal = Journal::open(&folder.0).unwrap();
        journal.add(&[usage("alice", 1, 0)]).unwrap();
        // As after a fault of the disk: a whole line is there, but it was reported as not written.
        let end = journal.log.end;
        let path = journal.log.path.clone();
        let line = Entry::Used(vec![("alice".into(), total(10, 0))]).text(2);
        journal.log.file.write_all(line.as_bytes()).unwrap();
        journal.log.broken = Some(end);
        let writable = std::mem::replace(&mut journal.log.file, File::open(&path).unwrap());
        assert!(journal.add(&[usage("alice", 10, 0)]).is_err());
        journal.log.file = writable;
        // Something else comes first this time, with the same number as the line that should not be there.
        journal.write(&Entry::Reset("alice".into())).unwrap();
        journal.add(&[usage("alice", 10, 0)]).unwrap();
        assert_eq!(journal.total("alice"), total(10, 0));
        drop(journal);
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(10, 0));
    }

    #[test]
    fn a_full_disk_does_not_keep_the_server_down() {
        let folder = Folder::new("full");
        let mut journal = Journal::open(&folder.0).unwrap();
        journal.add(&[usage("alice", 7, 0)]).unwrap();
        drop(journal);
        // The totals cannot be written: something is in the way, as good as a full disk.
        let obstacle = folder.0.join("usage.new");
        fs::create_dir(&obstacle).unwrap();
        for round in 1..=3 {
            let mut journal = Journal::open(&folder.0).expect("does not start");
            assert_eq!(journal.total("alice"), total(7 * round, 0));
            journal.add(&[usage("alice", 7, 0)]).unwrap();
        }
        fs::remove_dir(&obstacle).unwrap();
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(28, 0));
        assert_eq!(folder.logs().len(), 1);
    }

    #[test]
    fn long_logs_are_folded() {
        let folder = Folder::new("long");
        let mut journal = Journal::open(&folder.0).unwrap();
        let many: Vec<_> = (0..20_000).map(|i| usage(&format!("user{i}"), 1, 1)).collect();
        for _ in 0..20 {
            journal.add(&many).unwrap();
            assert!(fs::metadata(&journal.log.path).unwrap().len() < LONG);
        }
        assert_eq!(journal.total("user19999"), total(20, 20));
        drop(journal);
        assert_eq!(Journal::open(&folder.0).unwrap().total("user7"), total(20, 20));
    }

    #[test]
    fn totals_with_the_old_number_time_and_length_are_still_new() {
        let folder = Folder::new("version");
        fs::create_dir_all(&folder.0).unwrap();
        let path = folder.0.join(TOTALS);
        fs::write(&path, "rocks5-usage 1\ntotal alice 1 0 0\naaaaaaaaaaaa\n").unwrap();
        let before = version_of(&path).unwrap();
        let time = fs::metadata(&path).unwrap().modified().unwrap();
        // The same file, length and time, as a fast disk and a coarse clock can give: other totals all the same.
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        (&file).write_all(b"rocks5-usage 1\ntotal alice 2 0 0\nbbbbbbbbbbbb\n").unwrap();
        file.set_modified(time).unwrap();
        drop(file);
        let after = version_of(&path).unwrap();
        assert_eq!(before.0, after.0);
        assert_ne!(before, after);
    }

    #[test]
    fn reading_while_the_other_process_folds_misses_nothing() {
        let folder = Folder::new("race");
        let mut old = Journal::open(&folder.0).unwrap();
        old.add(&[usage("alice", 5, 0)]).unwrap();
        old.retire();
        let mut new = Journal::open(&folder.0).unwrap();
        // With these, reading takes so long that folding often comes in between.
        for run in 1..=400 {
            fs::write(folder.0.join(Log::name(run)), "").unwrap();
        }
        let begin = std::time::Instant::now();
        let written = AtomicU64::new(5);
        std::thread::scope(|scope| {
            let writing = scope.spawn(|| {
                while begin.elapsed() < Duration::from_millis(700) {
                    new.add(&[usage("alice", 1, 0)]).unwrap();
                    written.fetch_add(1, SeqCst);
                    new.fold().unwrap();
                }
            });
            while !writing.is_finished() {
                let least = written.load(SeqCst);
                if old.follow().is_ok() {
                    let found = old.total("alice").up;
                    assert!(found >= least, "{found} of {least}");
                }
            }
            writing.join().unwrap();
            old.follow().unwrap();
            assert_eq!(old.total("alice"), total(written.load(SeqCst), 0));
        });
    }

    #[test]
    fn two_processes_during_an_upgrade() {
        let folder = Folder::new("upgrade");
        let mut old = Journal::open(&folder.0).unwrap();
        old.add(&[usage("alice", 1, 0)]).unwrap();
        assert_eq!(Journal::open(&folder.0).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        old.retire();
        let mut new = Journal::open(&folder.0).unwrap();
        assert_eq!(new.total("alice"), total(1, 0));
        for _ in 0..3 {
            old.add(&[usage("alice", 10, 0)]).unwrap();
            new.add(&[usage("alice", 100, 0)]).unwrap();
            new.follow().unwrap();
        }
        assert_eq!(new.total("alice"), total(331, 0));
        // The old one knows as much, whether the new one has folded its log or not.
        old.follow().unwrap();
        assert_eq!(old.total("alice"), total(331, 0));
        new.fold().unwrap();
        new.add(&[usage("alice", 7, 0)]).unwrap();
        old.follow().unwrap();
        assert_eq!(old.total("alice"), total(338, 0));
        new.add(&[Usage { cost: 0, ..usage("bob", 1, 0) }]).unwrap();
        // The old one writes its last line after the new one has looked.
        old.add(&[usage("alice", 1000, 0)]).unwrap();
        drop(old);
        new.follow().unwrap();
        assert_eq!((new.total("alice"), folder.logs().len()), (total(1338, 0), 1));
        // A new version comes, writes something, and dies: the old one carries on.
        new.retire();
        let mut broken = Journal::open(&folder.0).unwrap();
        broken.add(&[usage("alice", 5, 0)]).unwrap();
        assert_eq!(new.reclaim().unwrap_err().kind(), io::ErrorKind::AddrInUse);
        new.add(&[usage("alice", 20, 0)]).unwrap();
        drop(broken);
        new.reclaim().unwrap();
        new.follow().unwrap();
        new.add(&[usage("alice", 300, 0)]).unwrap();
        assert_eq!((new.total("alice"), folder.logs().len()), (total(1663, 0), 1));
        drop(new);
        assert_eq!(Journal::open(&folder.0).unwrap().total("alice"), total(1663, 0));
    }
}
