//! The program: reads the command line and runs one command.

mod config;
#[cfg(unix)]
mod control;
mod notify;
mod probe;
mod serve;
mod user;

use std::ffi::OsString;
use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use config::Config;

const HELP: &str = "\
rocks5, a SOCKS5, SOCKS4a and HTTP proxy server

  rocks5 init [NAME]          write rocks5.toml here, with one account
  rocks5 serve                run the server
  rocks5 check                look for mistakes in the settings

  rocks5 user list
  rocks5 user add NAME [OPTIONS]
  rocks5 user set NAME OPTIONS
  rocks5 user remove NAME
  rocks5 user reset NAME      count the traffic from zero
      --password            ask for a password (default: make one up and show it)
      --token               make up a token to use in place of name and password
      --quota 100GB         --sessions 50       --expires 2027-01-31
      --speed-down 50Mbit/s --speed-up 10Mbit/s --groups staff,guests
      --disable  --enable   (an empty value, as in --quota=, removes a limit)
                            A new password or token ends the sessions that are open.

  rocks5 status               what the running server is doing
  rocks5 reload               put changed settings and accounts in force
  rocks5 stop                 finish sessions and stop
  rocks5 upgrade              start the program that is on disk now, and wait until it has taken over

  rocks5 test ADDRESS [--login NAME:PASSWORD] [--target HOST:PORT]
                              try out any SOCKS5 proxy

Every command but `init` and `test` takes --config FILE (default: rocks5.toml here, or in /etc/rocks5).
";

/// Prints to the terminal. A reader that has gone away is no reason to panic.
pub(crate) fn print(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

/// The program as it was started, to start it again later. Not the file that runs now: after an update that one may
/// have another name, or be an old version that is still around.
#[cfg(unix)]
pub(crate) fn program() -> PathBuf {
    use std::sync::OnceLock;
    static PROGRAM: OnceLock<PathBuf> = OnceLock::new();
    let find = || {
        let name = PathBuf::from(std::env::args_os().next().unwrap_or_default());
        match name.components().count() {
            0 => std::env::current_exe().unwrap_or_default(),
            // Found by the system in one of its folders, and it will be again.
            1 => name,
            _ => std::path::absolute(&name).unwrap_or(name),
        }
    };
    PROGRAM.get_or_init(find).clone()
}

fn main() -> ExitCode {
    #[cfg(unix)]
    program();
    match run(std::env::args_os().skip(1).collect()) {
        Ok(code) => code,
        Err(why) => {
            let _ = writeln!(std::io::stderr(), "rocks5: {why}");
            ExitCode::FAILURE
        }
    }
}

/// The words of a command line, and `--config`.
struct Line {
    args: lexopt::Parser,
    config: Option<PathBuf>,
}

impl Line {
    fn path(&self) -> Result<PathBuf, String> {
        if let Some(path) = &self.config {
            return Ok(path.clone());
        }
        let places = ["rocks5.toml", "/etc/rocks5/rocks5.toml"];
        let found = places.iter().map(Path::new).find(|path| path.exists());
        found.map(Path::to_owned).ok_or_else(|| {
            "there is no rocks5.toml here or in /etc/rocks5; `rocks5 init` writes one, --config FILE names one".into()
        })
    }
}

fn wrong(e: lexopt::Error) -> String {
    format!("{e}. `rocks5 help` shows how it goes")
}

fn run(args: Vec<OsString>) -> Result<ExitCode, String> {
    // --config and --take-over may stand anywhere, so take them out first.
    let (mut rest, mut config, mut take_over) = (Vec::new(), None, false);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config" | "-c") => config = Some(args.next().ok_or("--config needs a file")?.into()),
            Some(text) if text.starts_with("--config=") => config = Some(text["--config=".len()..].into()),
            Some("--take-over") => take_over = true,
            _ => rest.push(arg),
        }
    }
    let mut words = rest.into_iter();
    let command = words.next();
    let line = Line { args: lexopt::Parser::from_args(words), config };
    match command.as_ref().and_then(|command| command.to_str()) {
        None | Some("help" | "--help" | "-h") => print(HELP),
        Some("version" | "--version" | "-V") => print(concat!("rocks5 ", env!("CARGO_PKG_VERSION"), "\n")),
        Some("serve") => {
            let path = line.path()?;
            no_more(line.args)?;
            return serve::run(&path, take_over);
        }
        Some("init") => init(line.args)?,
        Some("check") => check(&line.path()?)?,
        Some("user") => user::run(&line.path()?, line.args)?,
        Some("test") => return probe::run(line.args),
        Some(word @ ("status" | "reload" | "stop" | "upgrade")) => {
            let word = word.to_owned();
            let path = line.path()?;
            no_more(line.args)?;
            if matches!(&*word, "reload" | "upgrade") {
                // Better to hear about a mistake here than to look for it in the log.
                Config::read(&path)?.read_users()?;
            }
            let (control, mistake) = Config::control_path(&path);
            let answer = match &*word {
                #[cfg(unix)]
                "upgrade" => control::upgrade(&control),
                _ => ask(&control, &word).map_err(|e| match (e, mistake) {
                    // The place may be in the part that cannot be read.
                    (Unanswered::NoServer(why), Some(mistake)) => format!("{why}\n{mistake}"),
                    (e, _) => e.to_string(),
                }),
            };
            print(&format!("{}\n", answer?.trim_end()));
        }
        Some(other) => return Err(format!("there is no command {other:?}. `rocks5 help` shows them all")),
    }
    Ok(ExitCode::SUCCESS)
}

/// The next word of the command line.
pub(crate) fn text(args: &mut lexopt::Parser) -> Result<String, String> {
    args.value().map_err(wrong)?.into_string().map_err(|_| "that is not text".into())
}

pub(crate) fn no_more(mut args: lexopt::Parser) -> Result<(), String> {
    match args.next().map_err(wrong)? {
        Some(arg) => Err(wrong(arg.unexpected())),
        None => Ok(()),
    }
}

/// Why a running server did not do what it was asked for.
#[derive(Debug)]
pub(crate) enum Unanswered {
    /// There is none, as far as we can tell.
    NoServer(String),
    /// It cannot or does not want to.
    #[cfg_attr(not(unix), expect(dead_code))]
    Refused(String),
}

impl fmt::Display for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoServer(why) | Self::Refused(why) => f.write_str(why),
        }
    }
}

/// Asks the running server something.
pub(crate) fn ask(control: &Path, line: &str) -> Result<String, Unanswered> {
    #[cfg(unix)]
    return control::ask(control, line);
    #[cfg(not(unix))]
    {
        let _ = (control, line);
        let why = "talking to a running server does not work on this system; restart it instead";
        Err(Unanswered::NoServer(why.into()))
    }
}

fn check(path: &Path) -> Result<(), String> {
    let config = Config::read(path)?;
    let users = config.read_users()?;
    for advice in config.advice(&users) {
        print(&format!("note: {advice}\n"));
    }
    print(&format!("{}: no mistakes, {} accounts\n", path.display(), users.list.len()));
    Ok(())
}

fn init(mut args: lexopt::Parser) -> Result<(), String> {
    let name = match args.next().map_err(wrong)? {
        Some(lexopt::Arg::Value(name)) => name.into_string().map_err(|_| "the name is not text")?,
        Some(other) => return Err(wrong(other.unexpected())),
        None => "user".into(),
    };
    no_more(args)?;
    let path = Path::new("rocks5.toml");
    if path.exists() || Path::new("users.toml").exists() {
        return Err("there is a rocks5.toml or users.toml here already; nothing was changed".into());
    }
    // First the part that can be refused.
    let secret = user::add_first(Path::new("users.toml"), &name)?;
    // Only a new file, never one that a link leads to.
    let file = std::fs::OpenOptions::new().write(true).create_new(true).open(path);
    let written = file.and_then(|mut file| file.write_all(include_bytes!("../rocks5.example.toml")));
    if let Err(e) = written {
        let _ = std::fs::remove_file("users.toml");
        return Err(format!("cannot write rocks5.toml: {e}"));
    }
    print(&format!(
        "Wrote rocks5.toml and users.toml.\n\n  name      {name}\n  password  {secret}\n\n\
         The password is not stored anywhere in readable form, so write it down.\n\
         Start the server with `rocks5 serve`.\n"
    ));
    Ok(())
}
