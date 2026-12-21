//! The file with the accounts.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rocks5_core::Policy;
use serde::{Deserialize, Deserializer, de};
use sha2::{Digest, Sha256};

use crate::journal::{belong_to, folder_of, private, replace};
use crate::password::Secret;
use crate::units::{Size, Speed};

/// What is wrong with a file of accounts.
#[derive(Debug)]
pub enum UsersError {
    /// It cannot be read or written.
    Io(io::Error),
    /// It can be read, but not understood. The text says where and why.
    Content(String),
}

impl fmt::Display for UsersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Content(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for UsersError {}

impl From<io::Error> for UsersError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// One account.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    /// The name. All sessions, limits and totals go by it.
    pub name: String,
    /// The password for logins with the name.
    #[serde(default, deserialize_with = "secret")]
    pub password: Option<Secret>,
    /// A secret to use in place of the name, with any password. For clients that can keep only one of them.
    #[serde(default, deserialize_with = "secret")]
    pub token: Option<Secret>,
    /// Groups, for rules.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Sessions at the same time.
    pub sessions: Option<u32>,
    /// The most the client may send.
    pub speed_up: Option<Speed>,
    /// The most the client may receive.
    pub speed_down: Option<Speed>,
    /// Traffic until it is used up, both ways together.
    pub quota: Option<Size>,
    /// The last moment it works.
    #[serde(default, deserialize_with = "moment")]
    pub expires: Option<SystemTime>,
    /// Switched off.
    #[serde(default)]
    pub disabled: bool,
}

fn secret<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Secret>, D::Error> {
    // Never repeat the text: someone may have put a plain password there.
    let why = "not a stored secret; plain passwords do not belong here, use `rocks5 user`";
    let text = String::deserialize(deserializer).map_err(|_| de::Error::custom(why))?;
    Secret::from_stored(&text).map(Some).ok_or_else(|| de::Error::custom(why))
}

const DAY: i64 = 86_400;
/// The last second with a year of four digits. The file cannot hold a later one.
const LAST: i64 = days(10_000, 1, 1) * DAY - 1;

/// Days since 1970 of a date, and back (Howard Hinnant's algorithms).
const fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let (era, of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

fn date(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, doy - (153 * mp + 2) / 5 + 1)
}

/// Reads `2027-01-31`, which means the end of that day in UTC, or `2027-01-31T18:00:00Z`, which means
/// exactly that.
#[must_use]
pub fn read_date(text: &str) -> Option<SystemTime> {
    moment_of(text.parse().ok()?)
}

fn moment<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<SystemTime>, D::Error> {
    let why = "expected a date like 2027-01-31, or a time like 2027-01-31T18:00:00Z";
    let value = toml::value::Datetime::deserialize(deserializer)?;
    moment_of(value).map(Some).ok_or_else(|| de::Error::custom(why))
}

fn moment_of(value: toml::value::Datetime) -> Option<SystemTime> {
    let day = value.date?;
    let mut seconds = days(day.year.into(), day.month.into(), day.day.into()) * DAY;
    match (value.time, value.offset) {
        (None, None) => seconds += DAY,
        (Some(time), Some(offset)) => {
            let part = |value: Option<u8>| value.map_or(0, i64::from);
            seconds += i64::from(time.hour) * 3600 + i64::from(time.minute) * 60 + part(Some(time.second));
            if let toml::value::Offset::Custom { minutes } = offset {
                seconds -= i64::from(minutes) * 60;
            }
        }
        _ => return None,
    }
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).ok()?))
}

impl User {
    /// An account with a name and nothing else.
    #[must_use]
    pub const fn new(name: String) -> Self {
        Self {
            name,
            password: None,
            token: None,
            groups: Vec::new(),
            sessions: None,
            speed_up: None,
            speed_down: None,
            quota: None,
            expires: None,
            disabled: false,
        }
    }

    /// Its limits. The balance is left out, because it depends on what was used already.
    pub(crate) fn policy(&self) -> Policy {
        Policy {
            groups: self.groups.iter().map(|group| Arc::from(group.as_str())).collect(),
            sessions: self.sessions,
            speed_up: self.speed_up.map(|speed| speed.0),
            speed_down: self.speed_down.map(|speed| speed.0),
            expires: self.expires,
            login: self.login_mark(),
            ..Policy::unlimited()
        }
    }

    /// Changes when the password or the token does.
    fn login_mark(&self) -> u64 {
        let stored =
            [&self.password, &self.token].map(|secret| secret.as_ref().map_or("", Secret::as_stored));
        let hash = Sha256::digest(stored.join(" "));
        hash.iter().take(8).fold(0, |mark, byte| mark << 8 | u64::from(*byte))
    }

    fn check(&self) -> Result<(), String> {
        if self.name.is_empty() || self.name.len() > 255 || self.name.chars().any(char::is_control) {
            return Err(format!("{:?} is not a valid name", self.name));
        }
        if self.name.contains(':') {
            return Err(format!(
                "{:?} is not a valid name: in HTTP logins, a name ends at the colon",
                self.name
            ));
        }
        if self.name == rocks5_core::ANYONE {
            return Err(format!("the name {:?} stands for clients without a login", self.name));
        }
        if self.password.is_none() && self.token.is_none() {
            return Err(format!("{} has neither a password nor a token", self.name));
        }
        if self.token.as_ref().is_some_and(Secret::is_slow) {
            return Err(format!(
                "{0}: a token has to be a random one; `rocks5 user set {0} --token` makes one",
                self.name
            ));
        }
        Ok(())
    }

    fn write(&self, out: &mut String) {
        let quote = |text: &str| toml::Value::from(text).to_string();
        let _ = write!(out, "\n[[user]]\nname = {}\n", quote(&self.name));
        for (key, secret) in [("password", &self.password), ("token", &self.token)] {
            if let Some(secret) = secret {
                let _ = writeln!(out, "{key} = {}", quote(secret.as_stored()));
            }
        }
        if !self.groups.is_empty() {
            let groups: Vec<_> = self.groups.iter().map(|group| quote(group)).collect();
            let _ = writeln!(out, "groups = [{}]", groups.join(", "));
        }
        if let Some(sessions) = self.sessions {
            let _ = writeln!(out, "sessions = {sessions}");
        }
        for (key, speed) in [("speed_up", self.speed_up), ("speed_down", self.speed_down)] {
            if let Some(Speed(bytes)) = speed {
                let _ = writeln!(out, "{key} = \"{bytes} B/s\"");
            }
        }
        if let Some(Size(bytes)) = self.quota {
            let _ = writeln!(out, "quota = \"{bytes} B\"");
        }
        if let Some(expires) = self.expires {
            let seconds = expires.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
            let seconds = i64::try_from(seconds).unwrap_or(LAST).min(LAST);
            let ((year, month, day), time) = (date(seconds.div_euclid(DAY)), seconds.rem_euclid(DAY));
            let (hour, minute, second) = (time / 3600, time / 60 % 60, time % 60);
            let _ =
                writeln!(out, "expires = {year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
        }
        if self.disabled {
            out.push_str("disabled = true\n");
        }
    }
}

/// All accounts.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Users {
    /// The accounts, in the order of the file.
    #[serde(default, rename = "user")]
    pub list: Vec<User>,
}

impl Users {
    /// Reads and checks the text of a file.
    ///
    /// # Errors
    /// [`UsersError::Content`] with the place and the reason. Secrets are never repeated in it.
    pub fn from_text(text: &str) -> Result<Self, UsersError> {
        let users: Self = toml::from_str(text).map_err(|e| {
            // The error's own text would show the line, and with it the secret.
            let line = e.span().map_or(0, |span| text[..span.start].matches('\n').count() + 1);
            UsersError::Content(format!("line {line}: {}", e.message()))
        })?;
        users.check().map_err(UsersError::Content)?;
        Ok(users)
    }

    /// Reads a file.
    ///
    /// # Errors
    /// If it cannot be read or understood.
    pub fn read(path: &Path) -> Result<Self, UsersError> {
        Self::from_text(&std::fs::read_to_string(path)?)
    }

    /// Reads a file that may not be there yet. Then it has no accounts in it.
    ///
    /// # Errors
    /// If there is one, and it cannot be read or understood.
    pub fn read_if_any(path: &Path) -> Result<Self, UsersError> {
        match Self::read(path) {
            Err(UsersError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            other => other,
        }
    }

    /// Changes a file, or begins one. Whoever else wants to change it at the same time waits, so no change is
    /// lost. If the path is a link, see [`Users::write`].
    ///
    /// # Errors
    /// If the file cannot be read or written, or if `change` gives one. Then nothing is written.
    pub fn edit<R>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> Result<R, String>,
    ) -> Result<R, UsersError> {
        // The file itself is replaced each time, so the lock has to be on another one.
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let lock = folder_of(path).join(format!(".{name}.lock"));
        let lock =
            private(std::fs::OpenOptions::new().write(true).create(true).truncate(false)).open(lock)?;
        belong_to(&lock, if path.exists() { path } else { folder_of(path) });
        lock.lock()?;
        let mut users = Self::read_if_any(path)?;
        let result = change(&mut users).map_err(UsersError::Content)?;
        users.write(path)?;
        Ok(result)
    }

    fn check(&self) -> Result<(), String> {
        let (mut names, mut tokens) = (HashSet::new(), HashSet::new());
        for user in &self.list {
            user.check()?;
            if !names.insert(&user.name) {
                return Err(format!("{} is there twice", user.name));
            }
            if user.token.as_ref().is_some_and(|token| !tokens.insert(token)) {
                return Err(format!("{} has the same token as another account", user.name));
            }
        }
        Ok(())
    }

    fn text(&self) -> String {
        let mut text = "# Accounts of rocks5. Change them with `rocks5 user`, or here by hand.\n".to_owned();
        for user in &self.list {
            user.write(&mut text);
        }
        text
    }

    /// Writes the file in one step. Other programs see the old one or the new one, never half of it.
    ///
    /// A link is replaced, and the file it leads to stays as it is. To change that one, find it out first
    /// ([`std::fs::canonicalize`]), and think about who could have made the link.
    ///
    /// # Errors
    /// If an account is invalid or the file cannot be written.
    pub fn write(&self, path: &Path) -> Result<(), UsersError> {
        self.check().map_err(UsersError::Content)?;
        let text = self.text();
        // A file that cannot be read back would lock everybody out, and only at the next start.
        if Self::from_text(&text)?.text() != text {
            return Err(UsersError::Content("the accounts would come back changed".into()));
        }
        Ok(replace(path, &text)?)
    }

    /// Finds an account by name.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut User> {
        self.list.iter_mut().find(|user| user.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!((days(1970, 1, 1), days(2000, 3, 1), days(2027, 1, 31)), (0, 11_017, 20_849));
        for day in (-800_000..800_000).step_by(37) {
            let (y, m, d) = date(day);
            assert_eq!(days(y, m, d), day);
        }
    }

    #[test]
    fn a_file_comes_back_as_it_was() {
        let (_, token) = Secret::random().unwrap();
        let mut full = User::new("al\"ice\\ ü".into());
        full.token = Some(token);
        full.password = Some(Secret::from_password("x").unwrap());
        full.groups = vec!["staff".into(), "a,b".into()];
        full.sessions = Some(5);
        (full.speed_up, full.speed_down) = (Speed::from_text("1 Mbit/s"), Speed::from_text("7 B/s"));
        full.quota = Size::from_text("100 GB");
        full.expires = Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_801_439_999));
        full.disabled = true;
        let plain = User { token: Some(Secret::random().unwrap().1), ..User::new("bob".into()) };
        let users = Users { list: vec![full, plain] };
        let path = std::env::temp_dir().join(format!("rocks5-users-{}.toml", std::process::id()));
        users.write(&path).unwrap();
        let read = Users::read(&path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read.unwrap(), users);
        assert!(matches!(Users::read(&path), Err(UsersError::Io(e)) if e.kind() == io::ErrorKind::NotFound));
        assert_eq!(Users::read_if_any(&path).unwrap(), Users::default());
    }

    #[test]
    fn whatever_is_written_can_be_read() {
        let path = std::env::temp_dir().join(format!("rocks5-extreme-{}.toml", std::process::id()));
        let (_, token) = Secret::random().unwrap();
        for (expires, quota) in [
            (read_date("9999-12-31"), Size::from_text("99999 TB")),
            (read_date("9999-12-31T23:59:59-12:00"), Some(Size(u64::MAX))),
            (read_date("1970-01-01"), Some(Size(0))),
            // Past the year 10000, yet within what Windows can hold: about the year 19400.
            (Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1 << 39)), None),
            (Some(SystemTime::now()), None),
        ] {
            assert!(expires.is_some());
            let speed_up = Some(Speed(u64::MAX));
            let user = User { token: Some(token.clone()), expires, quota, speed_up, ..User::new("a".into()) };
            Users { list: vec![user] }.write(&path).unwrap();
            let read = Users::read(&path).unwrap().list.remove(0);
            assert_eq!((read.quota, read.speed_up), (quota, speed_up));
            let seconds = |time: SystemTime| time.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
            assert_eq!(seconds(read.expires.unwrap()), seconds(expires.unwrap()).min(LAST as u64));
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_keeps_its_rights_and_a_link_is_not_followed() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let folder = std::env::temp_dir().join(format!("rocks5-rights-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("other")).unwrap();
        let (other, path) = (folder.join("other/users.toml"), folder.join("users.toml"));
        let users =
            Users { list: vec![User { token: Some(Secret::random().unwrap().1), ..User::new("a".into()) }] };
        std::fs::write(&other, "").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o640)).unwrap();
        users.write(&other).unwrap();
        assert_eq!(std::fs::metadata(&other).unwrap().permissions().mode() & 0o777, 0o640);
        std::fs::write(&other, "").unwrap();
        symlink(&other, &path).unwrap();
        users.write(&path).unwrap();
        assert!(!std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!((Users::read(&path).unwrap(), Users::read(&other).unwrap()), (users, Users::default()));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_date_means_the_end_of_the_day() {
        let (_, token) = Secret::random().unwrap();
        let expires = |value: &str| {
            let text =
                format!("[[user]]\nname = \"a\"\ntoken = \"{}\"\nexpires = {value}", token.as_stored());
            let users = Users::from_text(&text).ok()?;
            Some(users.list[0].expires?.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs())
        };
        assert_eq!(expires("2027-01-31"), Some(20_850 * 86_400));
        assert_eq!(expires("2027-01-31T18:00:00Z"), Some(20_849 * 86_400 + 18 * 3600));
        assert_eq!(expires("2027-01-31T18:00:00+03:30"), Some(20_849 * 86_400 + 14 * 3600 + 1800));
        for bad in ["2027-01-31T18:00:00", "18:00:00", "\"soon\"", "5"] {
            assert_eq!(expires(bad), None, "{bad}");
        }
    }

    #[test]
    fn mistakes_are_explained_without_secrets() {
        let slow = Secret::from_password("x").unwrap();
        let slow = slow.as_stored();
        let token = Secret::random().unwrap().1;
        let token = |name| format!("[[user]]\nname = \"{name}\"\ntoken = \"{}\"\n", token.as_stored());
        for (text, wanted) in [
            ("[[user]]\nname = \"a\"\npassword = \"S3cretPw\"", "line 3"),
            ("[[user]]\nname = \"a\"\npasword = \"S3cretPw\"", "line 3"),
            ("[[user]]\nname = \"a\"", "neither"),
            ("[[user]]\npassword = \"S3cretPw\"", "line 2"),
            ("[[user]]\nname = \"a\"\npassword = S3cretPw", "line 3"),
            ("[[user]]\nname = \"a\"\npassword = 12345678", "line 3"),
            ("[[user]]\nname = \"a\"\nquota = \"much\"", "much"),
            (&(token("a") + &token("b")), "b has the same token"),
            (&format!("[[user]]\nname = \"a\"\ntoken = \"{slow}\""), "random"),
            (&format!("[[user]]\nname = \"-\"\npassword = \"{slow}\""), "without a login"),
            (&format!("[[user]]\nname = \"a:b\"\npassword = \"{slow}\""), "colon"),
            (&format!("[[user]]\nname = \"a\"\npassword = \"{slow}\"\n").repeat(2), "twice"),
        ] {
            let why = Users::from_text(text).unwrap_err().to_string();
            assert!(why.contains(wanted) && !why.contains("S3cret") && !why.contains("1234"), "{why}");
        }
    }
}
