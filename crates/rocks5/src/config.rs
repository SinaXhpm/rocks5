//! The settings file.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rocks5_core::network::Network;
use rocks5_core::rules::{Action, Hours, Place, Protection, Rule, Rules};
use rocks5_core::{
    BindSettings, CacheOptions, Direct, DnsClient, Families, GuardOptions, Prefer, Profile, Protocols,
    Settings, UdpSettings,
};
use rocks5_net::{OutOptions, TcpOptions};
use rocks5_proto::socks5::Command;
use rocks5_store::{Span, Users, UsersError};
use serde::Deserialize;

/// The version of the file's format.
const VERSION: u32 = 1;
/// As many as can be handed over to a new version.
#[cfg(unix)]
const MOST_ADDRESSES: usize = crate::control::MOST;
#[cfg(not(unix))]
const MOST_ADDRESSES: usize = 250;

fn place_of(text: &str, e: &toml::de::Error) -> String {
    let line = e.span().map_or(0, |span| text[..span.start].matches('\n').count() + 1);
    format!("line {line}: {}", e.message())
}

/// A time limit of zero would end everything at once.
fn limit(name: &str, span: Option<Span>, default: Duration) -> Result<Duration, String> {
    match span {
        None => Ok(default),
        Some(Span(time)) if time.is_zero() => Err(format!("{name} cannot be zero")),
        Some(Span(time)) => Ok(time),
    }
}

/// A file as it is written.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Checked before the rest is read.
    #[serde(rename = "version")]
    _version: u32,
    #[serde(default = "users")]
    users: PathBuf,
    #[serde(default = "state")]
    state: PathBuf,
    control: Option<PathBuf>,
    #[serde(default)]
    threads: usize,
    listen: Vec<Listen>,
    #[serde(default)]
    log: Log,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    guard: Guard,
    #[serde(default)]
    udp: Udp,
    #[serde(default)]
    bind: Bind,
    #[serde(default)]
    dns: Dns,
    #[serde(default)]
    out: Out,
    #[serde(default)]
    protect: Protect,
    #[serde(default)]
    reveal_address: bool,
    #[serde(default, rename = "rule")]
    rules: Vec<RuleText>,
}

fn users() -> PathBuf {
    "users.toml".into()
}

fn state() -> PathBuf {
    "state".into()
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listen {
    address: SocketAddr,
    protocols: Option<Vec<ProtocolName>>,
    #[serde(default = "yes")]
    login: bool,
    #[serde(default)]
    open_to_everyone: bool,
}

const fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ProtocolName {
    Socks5,
    Socks4,
    Http,
}

/// What and how to log.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Log {
    pub(crate) level: Level,
    pub(crate) format: Format,
    sessions: bool,
    targets: bool,
}

impl Default for Log {
    fn default() -> Self {
        Self { level: Level::Info, format: Format::Text, sessions: false, targets: false }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Format {
    Text,
    Json,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Limits {
    connections: Option<usize>,
    handshake: Option<Span>,
    connect: Option<Span>,
    idle: Option<Span>,
    half_closed: Option<Span>,
    stalled: Option<Span>,
    /// How long sessions may go on after a stop.
    stop: Option<Span>,
    /// How long they may go on in the old process after an upgrade.
    upgrade: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Guard {
    free: Option<u32>,
    delay: Option<Span>,
    exempt: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Udp {
    enabled: bool,
    ports: Option<String>,
    advertise: Vec<IpAddr>,
    idle: Option<Span>,
}

impl Default for Udp {
    fn default() -> Self {
        Self { enabled: true, ports: None, advertise: Vec::new(), idle: None }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Bind {
    enabled: bool,
    wait: Option<Span>,
    advertise: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Dns {
    servers: Vec<String>,
    families: FamilyNames,
    names: Option<usize>,
    timeout: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum FamilyNames {
    #[default]
    Both,
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Out {
    prefer: PreferName,
    source_v4: Option<Ipv4Addr>,
    source_v6: Option<Ipv6Addr>,
    interface: Option<String>,
    mark: Option<u32>,
    mss: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum PreferName {
    #[default]
    Ipv6,
    Ipv4,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Protect {
    private: bool,
    ports: Vec<u16>,
}

impl Default for Protect {
    fn default() -> Self {
        let Protection { private, ports } = Protection::default();
        Self { private, ports }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleText {
    action: ActionName,
    #[serde(default)]
    users: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    commands: Vec<CommandName>,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    ports: Vec<String>,
    hours: Option<HoursText>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ActionName {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CommandName {
    Connect,
    Udp,
    Bind,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct HoursText {
    #[serde(default)]
    days: Vec<Day>,
    from: String,
    until: String,
    #[serde(default)]
    utc_offset: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Day {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

/// A listening address and how it treats its clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place4Clients {
    pub(crate) address: SocketAddr,
    pub(crate) profile: Profile,
}

/// Settings that were read and checked.
#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub(crate) users: PathBuf,
    pub(crate) state: PathBuf,
    pub(crate) control: PathBuf,
    pub(crate) threads: usize,
    pub(crate) listen: Vec<Place4Clients>,
    pub(crate) log: Log,
    pub(crate) settings: Settings,
    pub(crate) cache: CacheOptions,
    pub(crate) dns: Option<DnsClient>,
    pub(crate) out: OutOptions,
    pub(crate) prefer: Prefer,
    pub(crate) stop: Duration,
    pub(crate) upgrade: Duration,
}

impl Config {
    /// Reads a settings file. Other files named in it are looked for next to it.
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
        let folder = path.parent().unwrap_or(Path::new(""));
        Self::from_text(&text, folder).map_err(|e| format!("{shown}: {e}"))
    }

    /// Where the running server can be reached, even if the file has a mistake by now. With the mistake, if
    /// because of it the place is only a guess.
    pub(crate) fn control_path(path: &Path) -> (PathBuf, Option<String>) {
        let table = std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|text| text.parse::<toml::Table>().map_err(|e| place_of(&text, &e)));
        let named = |key| table.as_ref().ok()?.get(key)?.as_str().map(PathBuf::from);
        let folder = path.parent().unwrap_or(Path::new(""));
        let control = folder.join(
            named("control").unwrap_or_else(|| named("state").unwrap_or_else(state).join("control.sock")),
        );
        (control, table.err().map(|e| format!("{}: {e}", path.display())))
    }

    /// Reads the accounts. If someone has to log in, there has to be a file with them.
    pub(crate) fn read_users(&self) -> Result<Users, String> {
        let needed = self.listen.iter().any(|place| place.profile.login);
        let shown = self.users.display();
        match if needed { Users::read(&self.users) } else { Users::read_if_any(&self.users) } {
            Err(UsersError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(format!("{shown}: there is no such file; `rocks5 user add NAME` writes one"))
            }
            other => other.map_err(|e| format!("{shown}: {e}")),
        }
    }

    fn from_text(text: &str, folder: &Path) -> Result<Self, String> {
        // First the version: what is unknown here may just be new.
        let table: toml::Table = text.parse().map_err(|e| place_of(text, &e))?;
        match table.get("version") {
            None => return Err(format!("the first line has to be: version = {VERSION}")),
            Some(toml::Value::Integer(version)) if *version == i64::from(VERSION) => {}
            Some(other) => {
                return Err(format!("this program reads version {VERSION} of the settings, not {other}"));
            }
        }
        let file: File = toml::from_str(text).map_err(|e| place_of(text, &e))?;
        if file.listen.is_empty() {
            return Err("there is no [[listen]] with an address".into());
        }
        if file.listen.len() > MOST_ADDRESSES {
            return Err(format!("{MOST_ADDRESSES} addresses to listen on are the most"));
        }
        let mut listen = Vec::new();
        for one in &file.listen {
            let place = one.read()?;
            if listen.iter().any(|other: &Place4Clients| other.address == place.address) {
                return Err(format!("{} is there twice", place.address));
            }
            listen.push(place);
        }
        let stalled =
            file.limits.stalled.map(|span| span.0).or(TcpOptions::default().stalled).unwrap_or_default();
        let out = OutOptions {
            source_v4: file.out.source_v4,
            source_v6: file.out.source_v6,
            interface: file.out.interface.clone(),
            mark: file.out.mark,
            mss: file.out.mss,
            tcp: TcpOptions { stalled: Some(stalled).filter(|time| !time.is_zero()), ..Default::default() },
        };
        let state = folder.join(&file.state);
        Ok(Self {
            users: folder.join(&file.users),
            control: file
                .control
                .as_ref()
                .map_or_else(|| state.join("control.sock"), |path| folder.join(path)),
            state,
            threads: file.threads,
            listen,
            settings: file.settings()?,
            cache: {
                let default = CacheOptions::default();
                CacheOptions {
                    names: file.dns.names.unwrap_or(default.names),
                    timeout: limit("dns.timeout", file.dns.timeout, default.timeout)?,
                    ..default
                }
            },
            dns: file.dns.client(&out)?,
            out,
            prefer: match file.out.prefer {
                PreferName::Ipv6 => Prefer::V6,
                PreferName::Ipv4 => Prefer::V4,
            },
            stop: file.limits.stop.map_or(Duration::from_secs(10), |span| span.0),
            upgrade: file.limits.upgrade.map_or(Duration::from_secs(3600), |span| span.0),
            log: file.log,
        })
    }

    /// The way out.
    pub(crate) fn route(&self) -> Direct {
        Direct::new(self.out.clone(), self.prefer)
    }

    /// Things that are allowed, but probably not meant.
    pub(crate) fn advice(&self, users: &Users) -> Vec<String> {
        let mut advice = Vec::new();
        if users.list.is_empty() && self.listen.iter().any(|place| place.profile.login) {
            advice.push(format!("{} has no accounts, so nobody can log in", self.users.display()));
        }
        for rule in &self.settings.rules.list {
            for name in &rule.users {
                if !users.list.iter().any(|user| user.name == *name) {
                    advice.push(format!("a rule names the user {name}, who does not exist"));
                }
            }
            for group in &rule.groups {
                if !users.list.iter().any(|user| user.groups.contains(group)) {
                    advice.push(format!("a rule names the group {group}, which nobody is in"));
                }
            }
        }
        if !self.settings.rules.protection.private {
            advice.push("clients can reach this server's own network, because protect.private is off".into());
        }
        advice
    }
}

impl Listen {
    fn read(&self) -> Result<Place4Clients, String> {
        let public = !self.address.ip().to_canonical().is_loopback();
        if !self.login && public && !self.open_to_everyone {
            return Err(format!(
                "{} would let everyone in without a login. Such proxies are found and abused within hours. \
                 Use login = true, or an address like 127.0.0.1. If you really want this, add \
                 open_to_everyone = true",
                self.address
            ));
        }
        let protocols = match &self.protocols {
            None => Profile::default().protocols,
            Some(list) if list.is_empty() => return Err(format!("{} has no protocols", self.address)),
            Some(list) => Protocols {
                socks5: list.contains(&ProtocolName::Socks5),
                socks4: list.contains(&ProtocolName::Socks4),
                http: list.contains(&ProtocolName::Http),
            },
        };
        Ok(Place4Clients { address: self.address, profile: Profile { protocols, login: self.login } })
    }
}

impl Dns {
    fn client(&self, out: &OutOptions) -> Result<Option<DnsClient>, String> {
        if self.servers.is_empty() {
            return if self.families == FamilyNames::Both {
                Ok(None)
            } else {
                Err("dns.families needs dns.servers".into())
            };
        }
        let read = |text: &String| {
            let addr = text.parse().or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)));
            addr.map_err(|_| format!("{text:?} is not a DNS server; expected an address like 1.1.1.1"))
        };
        let servers = self.servers.iter().map(read).collect::<Result<_, _>>()?;
        let families = match self.families {
            FamilyNames::Both => Families::Both,
            FamilyNames::Ipv4 => Families::V4,
            FamilyNames::Ipv6 => Families::V6,
        };
        Ok(Some(DnsClient { servers, families, out: out.clone() }))
    }
}

impl File {
    fn settings(&self) -> Result<Settings, String> {
        let default = Settings::default();
        let guard = GuardOptions::default();
        let exempt =
            |text: &String| text.parse::<Network>().map_err(|e| format!("guard.exempt: {text:?}: {e}"));
        let udp = UdpSettings::default();
        let bind = BindSettings::default();
        Ok(Settings {
            connections: self.limits.connections.unwrap_or(0),
            handshake: limit("limits.handshake", self.limits.handshake, default.handshake)?,
            connect: limit("limits.connect", self.limits.connect, default.connect)?,
            idle: match self.limits.idle {
                Some(Span(time)) => (!time.is_zero()).then_some(time),
                None => default.idle,
            },
            half_closed: limit("limits.half_closed", self.limits.half_closed, default.half_closed)?,
            rules: Rules {
                list: self
                    .rules
                    .iter()
                    .enumerate()
                    .map(|(i, rule)| rule.read().map_err(|e| format!("rule {}: {e}", i + 1)))
                    .collect::<Result<_, _>>()?,
                protection: Protection { private: self.protect.private, ports: self.protect.ports.clone() },
            },
            guard: GuardOptions {
                free: self.guard.free.unwrap_or(guard.free),
                delay: self.guard.delay.map_or(guard.delay, |span| span.0),
                exempt: self.guard.exempt.iter().map(exempt).collect::<Result<_, _>>()?,
            },
            udp: UdpSettings {
                enabled: self.udp.enabled,
                ports: match &self.udp.ports {
                    Some(text) => {
                        Some(ports(text).filter(|p| *p.start() > 0).ok_or("udp.ports: not a range")?)
                    }
                    None => None,
                },
                advertise: self.udp.advertise.clone(),
                idle: limit("udp.idle", self.udp.idle, udp.idle)?,
            },
            bind: BindSettings {
                enabled: self.bind.enabled,
                wait: limit("bind.wait", self.bind.wait, bind.wait)?,
                advertise: self.bind.advertise.clone(),
            },
            reveal_address: self.reveal_address,
            targets: self.log.targets,
            sessions: self.log.sessions,
            ..default
        })
    }
}

/// `80` or `8000-9000`.
fn ports(text: &str) -> Option<RangeInclusive<u16>> {
    let (from, to) = text.split_once('-').unwrap_or((text, text));
    let (from, to) = (from.trim().parse().ok()?, to.trim().parse().ok()?);
    (from <= to).then_some(from..=to)
}

/// `18:30` in minutes. `24:00` is the end of the day.
fn minutes(text: &str) -> Option<u16> {
    let (hour, minute) = text.split_once(':')?;
    let two = |text: &str| (text.len() == 2).then(|| text.parse::<u16>().ok())?;
    let (hour, minute) = (two(hour)?, two(minute)?);
    (minute < 60 && hour * 60 + minute <= 1440).then_some(hour * 60 + minute)
}

impl RuleText {
    fn read(&self) -> Result<Rule, String> {
        Ok(Rule {
            action: match self.action {
                ActionName::Allow => Action::Allow,
                ActionName::Deny => Action::Deny,
            },
            users: self.users.clone(),
            groups: self.groups.clone(),
            commands: self
                .commands
                .iter()
                .map(|command| match command {
                    CommandName::Connect => Command::Connect,
                    CommandName::Udp => Command::UdpAssociate,
                    CommandName::Bind => Command::Bind,
                })
                .collect(),
            to: self
                .to
                .iter()
                .map(|text| {
                    let why = || format!("{text:?} is not an address, a range, a name or *.name");
                    Place::from_text(text).ok_or_else(why)
                })
                .collect::<Result<_, _>>()?,
            ports: self
                .ports
                .iter()
                .map(|text| {
                    ports(text).ok_or_else(|| format!("{text:?} is not a port or a range like 8000-9000"))
                })
                .collect::<Result<_, _>>()?,
            hours: self.hours.as_ref().map(HoursText::read).transpose()?,
        })
    }
}

impl HoursText {
    fn read(&self) -> Result<Hours, String> {
        let time = |text: &str| minutes(text).ok_or_else(|| format!("{text:?} is not a time like 18:30"));
        let offset = match &self.utc_offset {
            None => 0,
            Some(text) => {
                let (sign, rest) = match text.split_at_checked(1) {
                    Some(("+", rest)) => (1, rest),
                    Some(("-", rest)) => (-1, rest),
                    _ => return Err(format!("{text:?} is not an offset like +03:30")),
                };
                sign * time(rest)? as i16
            }
        };
        let mut days = [self.days.is_empty(); 7];
        for day in &self.days {
            days[*day as usize] = true;
        }
        let (from, until) = (time(&self.from)?, time(&self.until)?);
        if from == until {
            return Err("from and until are the same; for whole days, use 00:00 and 24:00".into());
        }
        Ok(Hours { days, from, until, offset })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: &str = "version = 1\n[[listen]]\naddress = \"127.0.0.1:1080\"\n";

    fn read(text: &str) -> Result<Config, String> {
        Config::from_text(text, Path::new("/etc/rocks5"))
    }

    #[test]
    fn the_smallest_file_gives_safe_settings() {
        let config = read(SMALL).unwrap();
        assert!(config.listen[0].profile.login);
        assert_eq!(config.users, Path::new("/etc/rocks5/users.toml"));
        assert_eq!(config.control, Path::new("/etc/rocks5/state/control.sock"));
        let (control, mistake) = Config::control_path(Path::new("/etc/rocks5/none"));
        assert!(control == config.control && mistake.unwrap().contains("none"));
        assert_eq!(config.settings, Settings { connections: 0, ..Settings::default() });
        assert!(config.settings.rules.protection.private);
    }

    #[test]
    fn the_example_file_is_right() {
        let text = include_str!("../rocks5.example.toml");
        read(text).unwrap();
        // With every line switched on, it must still be right.
        let all: Vec<_> = text
            .lines()
            .map(|line| {
                line.strip_prefix("#")
                    .filter(|rest| !rest.starts_with([' ', '#']) && !rest.is_empty())
                    .unwrap_or(line)
            })
            .collect();
        let config = read(&all.join("\n")).unwrap();
        assert_eq!((config.listen.len(), config.settings.rules.list.len()), (3, 3));
        assert_eq!(config.control, Path::new("/etc/rocks5/state/control.sock"));
        // What it shows as defaults are the defaults.
        let same = read(SMALL).unwrap();
        assert_eq!(
            (config.stop, config.upgrade, config.out.tcp.stalled),
            (same.stop, same.upgrade, same.out.tcp.stalled)
        );
        assert_eq!(
            (config.settings.idle, config.settings.half_closed),
            (same.settings.idle, same.settings.half_closed)
        );
        assert_eq!(
            (&config.settings.guard.delay, config.settings.guard.free),
            (&same.settings.guard.delay, same.settings.guard.free)
        );
        assert_eq!(
            (config.settings.udp.idle, config.settings.bind.wait),
            (same.settings.udp.idle, same.settings.bind.wait)
        );
        assert_eq!((config.settings.connect, &config.cache), (same.settings.connect, &same.cache));
        assert_eq!(config.settings.rules.list[2].hours.as_ref().unwrap().offset, 60);
        assert_eq!(config.settings.handshake, Duration::from_secs(10));
        assert!(config.dns.is_some());
    }

    #[test]
    fn mistakes_are_found_and_explained() {
        for (more, wanted) in [
            ("[limits]\nconections = 5", "line 5"),
            ("[limits]\nidle = 5", "line 5"),
            ("[[listen]]\naddress = \"0.0.0.0:1081\"\nlogin = false", "open_to_everyone"),
            ("[[listen]]\naddress = \"[::ffff:192.0.2.1]:1081\"\nlogin = false", "open_to_everyone"),
            ("[[listen]]\naddress = \"127.0.0.1:1080\"", "twice"),
            ("[[listen]]\naddress = \"localhost:1080\"", "line 5"),
            ("[[rule]]\naction = \"deny\"\nto = [\"ok.example\", \"a b\"]", "rule 1: \"a b\""),
            ("[[rule]]\naction = \"deny\"\nports = [\"9-5\"]", "9-5"),
            ("[[rule]]\naction = \"deny\"\nhours = { from = \"25:00\", until = \"26:00\" }", "25:00"),
            ("[dns]\nservers = [\"dns.example\"]", "dns.example"),
            ("[udp]\nports = \"0-5\"", "udp.ports"),
            ("[guard]\nexempt = [\"x\"]", "guard.exempt"),
            ("[limits]\nhandshake = \"0s\"", "limits.handshake"),
            ("[limits]\nconnect = \"0ms\"", "limits.connect"),
            ("[limits]\nhalf_closed = \"0s\"", "limits.half_closed"),
            ("[udp]\nidle = \"0s\"", "udp.idle"),
            ("[bind]\nwait = \"0s\"", "bind.wait"),
            ("[dns]\nservers = [\"1.1.1.1\"]\ntimeout = \"0s\"", "dns.timeout"),
            ("[[rule]]\naction = \"deny\"\nhours = { from = \"09:00\", until = \"09:00\" }", "24:00"),
        ] {
            let why = read(&format!("{SMALL}{more}")).unwrap_err();
            assert!(why.contains(wanted), "{more}\n{why}");
        }
        // Newer settings can have words this program does not know.
        for newer in ["version = 2\nlisten = []", "version = 2\nfuture = true"] {
            assert!(read(newer).unwrap_err().contains("version 1 of the settings, not 2"));
        }
        assert!(read("[[listen]]\naddress = \"127.0.0.1:1\"").unwrap_err().contains("version = 1"));
        let many: String = (1..=251).map(|i| format!("[[listen]]\naddress = \"127.0.0.2:{i}\"\n")).collect();
        assert!(read(&format!("version = 1\n{many}")).unwrap_err().contains("250"));
        assert!(read("version = 1\nlisten = []").unwrap_err().contains("listen"));
        assert!(read(&format!("{SMALL}login = false")).is_ok());
        assert!(
            read("version = 1\n[[listen]]\naddress = \"0.0.0.0:1\"\nlogin = false\nopen_to_everyone = true")
                .is_ok()
        );
    }

    #[test]
    fn advice() {
        let more =
            "[protect]\nprivate = false\n[[rule]]\naction = \"deny\"\nusers = [\"bob\"]\ngroups = [\"x\"]";
        let advice = read(&format!("{SMALL}{more}")).unwrap().advice(&Users::default());
        assert_eq!(advice.len(), 4, "{advice:?}");
    }
}
