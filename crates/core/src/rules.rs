//! Who may go where.
//!
//! Rules are read from the top, and the first that matches decides. What no rule matches is allowed, but
//! stays within the [`Protection`]: private networks, this machine and the mail port are closed unless a
//! rule opens exactly them.

use std::collections::HashSet;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rocks5_proto::socks5::Command;

use crate::network::{Network, is_public, translated};

/// What a matching rule says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Let it through.
    Allow,
    /// Refuse it.
    Deny,
}

/// A destination a rule names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// An address range.
    Network(Network),
    /// Exactly this name, in lower case.
    Name(String),
    /// Every name below this one, but not the name itself, in lower case and without a leading dot.
    Below(String),
}

impl Place {
    /// Reads `10.0.0.0/8`, `example.org` or `*.example.org`.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        if let Ok(network) = text.parse() {
            return Some(Self::Network(network));
        }
        let name = text.strip_prefix("*.").unwrap_or(text);
        let good = !name.is_empty()
            && !name.starts_with('.')
            && !name.contains("..")
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && name.bytes().any(|b| b.is_ascii_alphabetic());
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        good.then(|| if text.starts_with("*.") { Self::Below(name) } else { Self::Name(name) })
    }

    fn matches(&self, name: Option<&str>, ip: Option<IpAddr>) -> bool {
        match self {
            // An IPv4 address can also be written as an IPv6 one, and lead to the same place.
            Self::Network(network) => ip.is_some_and(|ip| {
                network.contains(ip) || translated(ip).is_some_and(|ip| network.contains(ip))
            }),
            Self::Name(wanted) => name == Some(wanted),
            Self::Below(parent) => name
                .and_then(|name| name.strip_suffix(parent.as_str()))
                .is_some_and(|front| front.len() > 1 && front.ends_with('.')),
        }
    }
}

/// A part of the week, in UTC shifted by a fixed offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hours {
    /// The days it applies to, Monday first.
    pub days: [bool; 7],
    /// Minutes since midnight. An end before the start means past midnight; those hours belong to the day
    /// they began on.
    pub from: u16,
    /// The first minute that is outside again.
    pub until: u16,
    /// Minutes east of UTC.
    pub offset: i16,
}

impl Hours {
    fn contain(&self, now: SystemTime) -> bool {
        let seconds = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs() as i64;
        let minutes = seconds.div_euclid(60) + i64::from(self.offset);
        let (day, minute) = (minutes.div_euclid(1440), minutes.rem_euclid(1440) as u16);
        // 1970-01-01 was a Thursday.
        let on = |day: i64| self.days[(day + 3).rem_euclid(7) as usize];
        if self.from <= self.until {
            on(day) && (self.from..self.until).contains(&minute)
        } else {
            (on(day) && minute >= self.from) || (on(day - 1) && minute < self.until)
        }
    }
}

/// One rule. Every list that is not empty has to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What to do on a match.
    pub action: Action,
    /// Account names.
    pub users: Vec<String>,
    /// Groups, of which the account needs one.
    pub groups: Vec<String>,
    /// Commands.
    pub commands: Vec<Command>,
    /// Destinations.
    pub to: Vec<Place>,
    /// Ports.
    pub ports: Vec<RangeInclusive<u16>>,
    /// Times.
    pub hours: Option<Hours>,
}

impl Rule {
    /// A rule that matches everything.
    #[must_use]
    pub const fn new(action: Action) -> Self {
        Self {
            action,
            users: Vec::new(),
            groups: Vec::new(),
            commands: Vec::new(),
            to: Vec::new(),
            ports: Vec::new(),
            hours: None,
        }
    }
}

/// What is closed unless a rule opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    /// Addresses that are not on the public internet, and this machine's own.
    pub private: bool,
    /// Ports. 25 by default, because open proxies are used to send spam.
    pub ports: Vec<u16>,
}

impl Default for Protection {
    fn default() -> Self {
        Self { private: true, ports: vec![25] }
    }
}

/// All rules of a server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// The rules, most important first.
    pub list: Vec<Rule>,
    /// What applies behind them.
    pub protection: Protection,
}

/// Who asks, and for what.
#[derive(Debug, Clone, Copy)]
pub struct Question<'a> {
    /// The account's name.
    pub user: &'a str,
    /// The account's groups.
    pub groups: &'a [Arc<str>],
    /// The command.
    pub command: Command,
    /// The port.
    pub port: u16,
    /// The time.
    pub now: SystemTime,
}

/// What the rules say about a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It may be reached.
    Allow,
    /// It may not.
    Deny,
    /// It depends on the address behind the name.
    Unclear,
}

impl Rules {
    /// Judges a destination of which the name, the address or both are known.
    ///
    /// Ask with the name first and look it up only if the answer is not [`Answer::Deny`]. Then ask again
    /// for every address that was found, because only then the address is checked.
    #[must_use]
    pub fn judge(
        &self,
        q: &Question<'_>,
        name: Option<&str>,
        ip: Option<IpAddr>,
        own: &HashSet<IpAddr>,
    ) -> Answer {
        self.walk(q, name, ip, own, false)
    }

    /// Judges a name whose address will never be known here, because something further on looks it up. Rules
    /// about addresses do not match it, and neither does the protection of private ones.
    #[must_use]
    pub fn allows_name(&self, q: &Question<'_>, name: &str) -> bool {
        self.walk(q, Some(name), None, &HashSet::new(), true) == Answer::Allow
    }

    fn walk(
        &self,
        q: &Question<'_>,
        name: Option<&str>,
        ip: Option<IpAddr>,
        own: &HashSet<IpAddr>,
        name_only: bool,
    ) -> Answer {
        let lower;
        let name = match name.map(|name| name.trim_end_matches('.')) {
            Some(name) if name.bytes().any(|b| b.is_ascii_uppercase()) => {
                lower = name.to_ascii_lowercase();
                Some(lower.as_str())
            }
            name => name,
        };
        let ip = ip.map(|ip| ip.to_canonical());
        let (mut address_opened, mut port_opened) = (false, false);
        for rule in &self.list {
            let applies = (rule.users.is_empty() || rule.users.iter().any(|user| user == q.user))
                && (rule.groups.is_empty()
                    || rule.groups.iter().any(|g| q.groups.iter().any(|has| **has == **g)))
                && (rule.commands.is_empty() || rule.commands.contains(&q.command))
                && (rule.ports.is_empty() || rule.ports.iter().any(|ports| ports.contains(&q.port)))
                && rule.hours.as_ref().is_none_or(|hours| hours.contain(q.now));
            if !applies {
                continue;
            }
            if !rule.to.is_empty() && !rule.to.iter().any(|place| place.matches(name, ip)) {
                if ip.is_none()
                    && !name_only
                    && rule.to.iter().any(|place| matches!(place, Place::Network(_)))
                {
                    return Answer::Unclear;
                }
                continue;
            }
            if rule.action == Action::Deny {
                return Answer::Deny;
            }
            // Only what a rule names is opened. "Allow everything for this user" must not open the
            // server's own network, and neither must a name that points there.
            address_opened =
                rule.to.iter().any(|place| matches!(place, Place::Network(_)) && place.matches(name, ip));
            port_opened = !rule.ports.is_empty();
            break;
        }
        if !port_opened && self.protection.ports.contains(&q.port) {
            return Answer::Deny;
        }
        match ip {
            None if name_only => Answer::Allow,
            None => Answer::Unclear,
            Some(ip)
                if self.protection.private && !address_opened && (!is_public(ip) || own.contains(&ip)) =>
            {
                Answer::Deny
            }
            Some(_) => Answer::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THURSDAY_NOON: u64 = 12 * 3600;

    fn judge(rules: &Rules, user: &str, port: u16, name: Option<&str>, ip: Option<&str>) -> Answer {
        let groups = [Arc::from("staff")];
        let question = Question {
            user,
            groups: if user == "alice" { &groups } else { &[] },
            command: Command::Connect,
            port,
            now: UNIX_EPOCH + Duration::from_secs(THURSDAY_NOON),
        };
        let own = HashSet::from(["198.20.0.1".parse().unwrap()]);
        rules.judge(&question, name, ip.map(|ip| ip.parse().unwrap()), &own)
    }

    fn to(action: Action, places: &[&str]) -> Rule {
        Rule { to: places.iter().map(|p| Place::from_text(p).unwrap()).collect(), ..Rule::new(action) }
    }

    #[test]
    fn places() {
        let matches = |place: &str, name| Place::from_text(place).unwrap().matches(Some(name), None);
        assert!(matches("example.org", "example.org") && !matches("example.org", "www.example.org"));
        assert!(matches("*.example.org", "a.b.example.org") && !matches("*.example.org", "example.org"));
        assert!(!matches("*.example.org", "notexample.org") && !matches("*.example.org", ".example.org"));
        assert!(matches("Example.ORG.", "example.org"));
        for bad in ["", "*", "*.", ".a", "a..b", "a b", "10.0.0.0/99", "1.2.3", "*a.example"] {
            assert_eq!(Place::from_text(bad), None, "{bad}");
        }
    }

    #[test]
    fn closed_unless_opened() {
        let rules = Rules::default();
        assert_eq!(judge(&rules, "bob", 443, None, Some("1.1.1.1")), Answer::Allow);
        assert_eq!(judge(&rules, "bob", 443, Some("a.example"), None), Answer::Unclear);
        for inside in ["127.0.0.1", "10.0.0.1", "::1", "::ffff:127.0.0.1", "198.20.0.1", "169.254.169.254"] {
            assert_eq!(judge(&rules, "bob", 443, Some("a.example"), Some(inside)), Answer::Deny, "{inside}");
        }
        assert_eq!(judge(&rules, "bob", 25, None, Some("1.1.1.1")), Answer::Deny);
        assert_eq!(judge(&rules, "bob", 25, Some("a.example"), None), Answer::Deny);

        // A rule opens what it names, nothing more.
        let mut open = to(Action::Allow, &["10.0.0.0/8"]);
        let rules = Rules { list: vec![open.clone()], ..Default::default() };
        assert_eq!(judge(&rules, "bob", 443, None, Some("10.0.0.1")), Answer::Allow);
        assert_eq!(judge(&rules, "bob", 443, None, Some("192.168.0.1")), Answer::Deny);
        assert_eq!(judge(&rules, "bob", 25, None, Some("10.0.0.1")), Answer::Deny);
        open.ports.push(25..=25);
        let rules = Rules { list: vec![open], ..Default::default() };
        assert_eq!(judge(&rules, "bob", 25, None, Some("10.0.0.1")), Answer::Allow);
        for rule in [Rule::new(Action::Allow), to(Action::Allow, &["a.example"])] {
            let rules = Rules { list: vec![rule], ..Default::default() };
            assert_eq!(judge(&rules, "bob", 443, Some("a.example"), Some("127.0.0.1")), Answer::Deny);
        }
    }

    #[test]
    fn the_first_match_decides() {
        let mut staff = Rule::new(Action::Allow);
        staff.groups = vec!["staff".into()];
        let rules = Rules {
            list: vec![
                to(Action::Deny, &["bad.example", "*.bad.example"]),
                staff,
                to(Action::Deny, &["1.0.0.0/8"]),
            ],
            ..Default::default()
        };
        assert_eq!(judge(&rules, "alice", 443, Some("WWW.bad.example."), None), Answer::Deny);
        assert_eq!(judge(&rules, "alice", 443, None, Some("1.1.1.1")), Answer::Allow);
        assert_eq!(judge(&rules, "bob", 443, None, Some("1.1.1.1")), Answer::Deny);
        // Bob's answer depends on the address, so the name alone is not enough.
        assert_eq!(judge(&rules, "bob", 443, Some("a.example"), None), Answer::Unclear);
        assert_eq!(judge(&rules, "bob", 443, Some("a.example"), Some("1.1.1.1")), Answer::Deny);
        assert_eq!(judge(&rules, "bob", 443, Some("a.example"), Some("8.8.8.8")), Answer::Allow);
    }

    #[test]
    fn names_that_are_looked_up_elsewhere() {
        let list = vec![
            to(Action::Allow, &["1.2.3.0/24"]),
            to(Action::Allow, &["ok.example"]),
            Rule::new(Action::Deny),
        ];
        let rules = Rules { list, ..Default::default() };
        let allows = |name, port| {
            let question =
                Question { user: "bob", groups: &[], command: Command::Connect, port, now: UNIX_EPOCH };
            rules.allows_name(&question, name)
        };
        assert!(allows("OK.example", 443) && !allows("other.example", 443) && !allows("ok.example", 25));
    }

    #[test]
    fn an_ipv4_rule_holds_for_the_translated_address() {
        let rules = Rules { list: vec![to(Action::Deny, &["1.2.3.0/24"])], ..Default::default() };
        assert_eq!(judge(&rules, "bob", 443, None, Some("64:ff9b::1.2.3.4")), Answer::Deny);
        assert_eq!(judge(&rules, "bob", 443, None, Some("64:ff9b::1.2.4.4")), Answer::Allow);
    }

    #[test]
    fn hours() {
        let day = |days: &[usize]| std::array::from_fn(|i| days.contains(&i));
        let at = |hours: &Hours, day: u64, hour: u64| {
            hours.contain(UNIX_EPOCH + Duration::from_secs(day * 86400 + hour * 3600))
        };
        // Day 0 is a Thursday.
        let work = Hours { days: day(&[3]), from: 9 * 60, until: 17 * 60, offset: 0 };
        assert!(
            at(&work, 0, 9) && at(&work, 0, 16) && !at(&work, 0, 17) && !at(&work, 0, 8) && !at(&work, 1, 12)
        );
        let night = Hours { days: day(&[3]), from: 22 * 60, until: 6 * 60, offset: 0 };
        assert!(
            at(&night, 0, 23)
                && at(&night, 1, 5)
                && !at(&night, 1, 6)
                && !at(&night, 0, 5)
                && !at(&night, 1, 23)
        );
        let east = Hours { offset: 210, ..work };
        assert!(at(&east, 0, 6) && !at(&east, 0, 14) && !at(&east, 0, 5));
    }
}
