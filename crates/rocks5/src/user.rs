//! `rocks5 user`: changes the file with the accounts and tells the running server.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lexopt::Arg;
use rocks5_store::{Journal, Secret, Size, Speed, Total, User, Users, UsersError, read_date};

use crate::config::Config;
use crate::{Unanswered, ask, no_more, print, text, wrong};

/// Changes to one account, as the command line has them. `Some(None)` removes a limit.
#[derive(Default)]
struct Changes {
    password: Option<Secret>,
    token: bool,
    quota: Option<Option<Size>>,
    sessions: Option<Option<u32>>,
    expires: Option<Option<SystemTime>>,
    speed_up: Option<Option<Speed>>,
    speed_down: Option<Option<Speed>>,
    groups: Option<Vec<String>>,
    disabled: Option<bool>,
}

/// An empty text removes a limit.
fn limit<T>(
    args: &mut lexopt::Parser,
    what: &str,
    read: impl Fn(&str) -> Option<T>,
) -> Result<Option<Option<T>>, String> {
    let text = text(args)?;
    if text.is_empty() {
        return Ok(Some(None));
    }
    read(&text).map(|value| Some(Some(value))).ok_or_else(|| format!("{text:?} is not {what}"))
}

impl Changes {
    fn read(mut args: lexopt::Parser) -> Result<Self, String> {
        let (mut changes, mut password) = (Self::default(), false);
        while let Some(arg) = args.next().map_err(wrong)? {
            match arg {
                Arg::Long("password") => password = true,
                Arg::Long("token") => changes.token = true,
                Arg::Long("quota") => changes.quota = limit(&mut args, "a size like 100GB", Size::from_text)?,
                Arg::Long("sessions") => {
                    changes.sessions = limit(&mut args, "a number", |t| t.parse().ok().filter(|n| *n > 0))?;
                }
                Arg::Long("expires") => {
                    changes.expires = limit(&mut args, "a date like 2027-01-31", read_date)?
                }
                Arg::Long("speed-up") => {
                    changes.speed_up = limit(&mut args, "a speed like 50Mbit/s", Speed::from_text)?;
                }
                Arg::Long("speed-down") => {
                    changes.speed_down = limit(&mut args, "a speed like 50Mbit/s", Speed::from_text)?;
                }
                Arg::Long("groups") => {
                    let text = text(&mut args)?;
                    changes.groups = Some(
                        text.split(',').map(str::trim).filter(|g| !g.is_empty()).map(String::from).collect(),
                    );
                }
                Arg::Long("disable") => changes.disabled = Some(true),
                Arg::Long("enable") => changes.disabled = Some(false),
                other => return Err(wrong(other.unexpected())),
            }
        }
        if password {
            changes.password = Some(Secret::from_password(&ask_password()?)?);
        }
        Ok(changes)
    }

    fn apply(self, user: &mut User) -> Result<Vec<(&'static str, String)>, String> {
        let mut shown = Vec::new();
        if let Some(password) = self.password {
            user.password = Some(password);
        }
        if self.token {
            let (token, stored) = Secret::random()?;
            user.token = Some(stored);
            shown.push(("token", token));
        }
        user.quota = self.quota.unwrap_or(user.quota);
        user.sessions = self.sessions.unwrap_or(user.sessions);
        user.expires = self.expires.unwrap_or(user.expires);
        user.speed_up = self.speed_up.unwrap_or(user.speed_up);
        user.speed_down = self.speed_down.unwrap_or(user.speed_down);
        user.disabled = self.disabled.unwrap_or(user.disabled);
        if let Some(groups) = self.groups {
            user.groups = groups;
        }
        if user.password.is_none() && user.token.is_none() {
            let (password, stored) = Secret::random()?;
            user.password = Some(stored);
            shown.push(("password", password));
        }
        Ok(shown)
    }
}

/// Asks for a password. It comes from the keyboard or a pipe, never from the command line, where other
/// users of the machine could see it.
fn ask_password() -> Result<String, String> {
    let input = std::io::stdin();
    let hidden = input.is_terminal().then(|| {
        let _ = write!(std::io::stderr(), "Password: ");
        Hidden::start()
    });
    let mut password = String::new();
    let read = input.lock().read_line(&mut password);
    if hidden.is_some() {
        let _ = writeln!(std::io::stderr());
    }
    drop(hidden);
    read.map_err(|e| e.to_string())?;
    let password = password.trim_end_matches(['\r', '\n']);
    if password.is_empty() || password.len() > 255 {
        return Err("a password has 1 to 255 bytes".into());
    }
    Ok(password.to_owned())
}

/// While this lives, the terminal does not show what is typed.
struct Hidden {
    #[cfg(unix)]
    before: Option<rustix::termios::Termios>,
}

impl Hidden {
    fn start() -> Self {
        #[cfg(unix)]
        {
            use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
            let before = tcgetattr(std::io::stdin()).ok();
            if let Some(mut quiet) = before.clone() {
                quiet.local_modes.remove(LocalModes::ECHO);
                let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, &quiet);
            }
            Self { before }
        }
        #[cfg(not(unix))]
        Self {}
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(before) = &self.before {
            let _ =
                rustix::termios::tcsetattr(std::io::stdin(), rustix::termios::OptionalActions::Now, before);
        }
    }
}

fn show(name: &str, secrets: &[(&str, String)]) {
    for (kind, secret) in secrets {
        print(&format!("{kind} of {name}: {secret}\nIt is not stored in readable form, so write it down.\n"));
    }
}

/// Writes a new file with one account and returns its password.
pub(crate) fn add_first(path: &Path, name: &str) -> Result<String, String> {
    let mut user = User::new(name.to_owned());
    let secrets = Changes::default().apply(&mut user)?;
    Users { list: vec![user] }.write(path).map_err(|e| e.to_string())?;
    secrets.into_iter().next().map(|(_, secret)| secret).ok_or_else(|| "no password".into())
}

pub(crate) fn run(path: &Path, mut args: lexopt::Parser) -> Result<(), String> {
    let config = Config::read(path)?;
    let file = &find_accounts(path, &config.users)?;
    let why = |e: UsersError| format!("{}: {e}", file.display());
    let command = text(&mut args)?;
    if command == "list" {
        return list(&Users::read_if_any(file).map_err(why)?);
    }
    let name = text(&mut args)?;
    if command == "add" && name.starts_with('-') {
        return Err(format!("the name is missing in front of {name}"));
    }
    let missing = || format!("there is no account {name}");
    let secrets = match command.as_str() {
        "add" => {
            let changes = Changes::read(args)?;
            let secrets = Users::edit(file, |users| {
                if users.get_mut(&name).is_some() {
                    return Err(format!("{name} exists already; change it with `rocks5 user set`"));
                }
                let mut user = User::new(name.clone());
                let secrets = changes.apply(&mut user)?;
                users.list.push(user);
                Ok(secrets)
            });
            let secrets = secrets.map_err(why)?;
            // Before anything else can go wrong: nobody can find them out later.
            show(&name, &secrets);
            let told = tell(&config);
            // There may have been another one with this name, whose traffic must not count here. Its sessions have
            // ended by now, because this is another login.
            reset(&config, &name)?;
            return told;
        }
        "set" => {
            let changes = Changes::read(args)?;
            let set = |users: &mut Users| changes.apply(users.get_mut(&name).ok_or_else(missing)?);
            Users::edit(file, set).map_err(why)?
        }
        "remove" => {
            no_more(args)?;
            Users::edit(file, |users| {
                users.get_mut(&name).ok_or_else(missing)?;
                users.list.retain(|user| user.name != name);
                Ok(Vec::new())
            })
            .map_err(why)?
        }
        "reset" => {
            no_more(args)?;
            Users::read_if_any(file).map_err(why)?.get_mut(&name).ok_or_else(missing)?;
            reset(&config, &name)?;
            print(&format!("{name} counts from zero.\n"));
            return Ok(());
        }
        other => return Err(format!("there is no `user {other}`. `rocks5 help` shows what there is")),
    };
    show(&name, &secrets);
    tell(&config)
}

/// Tells the running server to read the accounts again.
fn tell(config: &Config) -> Result<(), String> {
    match ask(&config.control, "accounts") {
        Ok(_) => print("The running server knows.\n"),
        Err(Unanswered::NoServer(why)) => print(&format!("Saved. Nobody was told: {why}.\n")),
        Err(Unanswered::Refused(why)) => {
            return Err(format!("the change is saved, but not in force: {why}"));
        }
    }
    Ok(())
}

/// Where the accounts really are, if the path to them is a link.
///
/// Root can write everywhere, so root must not be led by someone else. If others can change the settings, the
/// accounts have to be in the same folder.
fn find_accounts(settings: &Path, users: &Path) -> Result<PathBuf, String> {
    let folder = |path: &Path| match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder.to_owned(),
        _ => PathBuf::from("."),
    };
    let real = |path: &Path| std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()));
    let found = match std::fs::canonicalize(users) {
        Ok(found) => found,
        // Not there yet.
        Err(_) => real(&folder(users))?.join(users.file_name().unwrap_or_default()),
    };
    if is_led_by_others(&[settings, &folder(settings)]) && folder(&found) != real(&folder(settings))? {
        return Err(format!(
            "{} leads to {}, and others than root could have written that. Run this command as the owner of the \
             settings, or let the settings and their folder belong to root",
            settings.display(),
            found.display()
        ));
    }
    Ok(found)
}

/// Whether this is root, and someone else can change one of these files or folders.
#[cfg(unix)]
fn is_led_by_others(paths: &[&Path]) -> bool {
    use std::os::unix::fs::MetadataExt;
    let by_others = |path: &&Path| {
        std::fs::metadata(path).is_ok_and(|meta| {
            let group = meta.gid() != 0 && meta.mode() & 0o020 != 0;
            meta.uid() != 0 || group || meta.mode() & 0o002 != 0
        })
    };
    rustix::process::geteuid().is_root() && paths.iter().any(by_others)
}

#[cfg(not(unix))]
const fn is_led_by_others(_: &[&Path]) -> bool {
    false
}

/// Sets the traffic of an account to zero, through the running server or without one.
fn reset(config: &Config, name: &str) -> Result<(), String> {
    match ask(&config.control, &format!("reset {name}")) {
        Ok(_) => return Ok(()),
        Err(Unanswered::Refused(why)) => return Err(why),
        Err(Unanswered::NoServer(_)) => {}
    }
    if config.state.exists() {
        let why = |e| format!("{}: {e}", config.state.display());
        let mut journal = Journal::open(&config.state).map_err(why)?;
        if journal.total(name) != Total::default() {
            journal.reset(name).map_err(why)?;
        }
    }
    Ok(())
}

fn list(users: &Users) -> Result<(), String> {
    let mut out = format!("{:24} {:>12} {:>9}  limits\n", "name", "quota", "sessions");
    for user in &users.list {
        let quota = user.quota.map_or("-".into(), |quota| quota.to_string());
        let sessions = user.sessions.map_or("-".into(), |sessions| sessions.to_string());
        let mut notes = Vec::new();
        if user.disabled {
            notes.push("disabled".to_owned());
        }
        if let Some(end) = user.expires {
            notes.push(match end.duration_since(SystemTime::now()) {
                Ok(left) => format!("{} days left", left.as_secs() / 86_400),
                Err(_) => "expired".into(),
            });
        }
        for (way, speed) in [("up", user.speed_up), ("down", user.speed_down)] {
            if let Some(Speed(bytes)) = speed {
                notes.push(format!("{way} {} Mbit/s", bytes as f64 / 125_000.0));
            }
        }
        if !user.groups.is_empty() {
            notes.push(format!("in {}", user.groups.join(", ")));
        }
        out += &format!("{:24} {quota:>12} {sessions:>9}  {}\n", user.name, notes.join(", "));
    }
    print(&out);
    Ok(())
}
