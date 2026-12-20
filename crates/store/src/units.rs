//! Sizes, speeds and times as people write them.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, de};

/// Splits `1.5 GB` into its number, in thousandths, and its unit.
fn split(text: &str) -> Option<(u128, &str)> {
    let text = text.trim();
    let end = text.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(text.len());
    let (number, unit) = text.split_at(end);
    let (whole, part) = number.split_once('.').unwrap_or((number, "0"));
    if part.is_empty() || part.len() > 3 {
        return None;
    }
    let thousandths = format!("{part:0<3}").parse::<u128>().ok()?;
    Some((u128::from(whole.parse::<u64>().ok()?) * 1000 + thousandths, unit.trim()))
}

const PREFIXES: [(&str, u64); 9] = [
    ("", 1),
    ("k", 1_000),
    ("M", 1_000_000),
    ("G", 1_000_000_000),
    ("T", 1_000_000_000_000),
    ("Ki", 1 << 10),
    ("Mi", 1 << 20),
    ("Gi", 1 << 30),
    ("Ti", 1 << 40),
];

/// The factor of a unit that ends in `last`.
fn factor(unit: &str, last: &str) -> Option<u64> {
    let prefix = unit.strip_suffix(last)?;
    PREFIXES.iter().find(|(name, _)| name.eq_ignore_ascii_case(prefix)).map(|(_, factor)| *factor)
}

macro_rules! from_text {
    ($type:ident, $what:literal) => {
        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::from_text(&text).ok_or_else(|| de::Error::custom(format!("{text:?} is not {}", $what)))
            }
        }
    };
}

/// An amount of data: `100 GB` is 100 billion bytes, `100 GiB` is 100 x 2^30.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size(pub u64);

impl Size {
    /// Reads a size.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        let (number, unit) = split(text)?;
        Some(Self(u64::try_from(number * u128::from(factor(unit, "B")?) / 1000).ok()?))
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (factor, unit) = match self.0 {
            0..1_000 => return write!(f, "{} B", self.0),
            1_000..1_000_000 => (1e3, "kB"),
            1_000_000..1_000_000_000 => (1e6, "MB"),
            1_000_000_000..1_000_000_000_000 => (1e9, "GB"),
            _ => (1e12, "TB"),
        };
        write!(f, "{:.2} {unit}", self.0 as f64 / factor)
    }
}

from_text!(Size, "a size like 100 GB");

/// A speed in bytes per second, written in bits (`50 Mbit/s`) or bytes (`6 MB/s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Speed(pub u64);

impl Speed {
    /// Reads a speed. Zero is none, so it is refused.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        let (number, unit) = split(text)?;
        let unit = unit.strip_suffix("/s")?;
        let (factor, bits) = match factor(unit, "bit") {
            Some(factor) => (factor, 8),
            None => (factor(unit, "B")?, 1),
        };
        let speed = number * u128::from(factor) / 1000 / bits;
        u64::try_from(speed).ok().filter(|speed| *speed > 0).map(Self)
    }
}

from_text!(Speed, "a speed like 50 Mbit/s");

/// A length of time: `500ms`, `10s`, `5m`, `2h`, `30d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span(pub Duration);

impl Span {
    /// Reads a length of time.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        let (number, unit) = split(text)?;
        let milliseconds = match unit {
            "ms" => 1,
            "s" => 1000,
            "m" => 60 * 1000,
            "h" => 3600 * 1000,
            "d" => 24 * 3600 * 1000,
            _ => return None,
        };
        Some(Self(Duration::from_millis(u64::try_from(number * milliseconds / 1000).ok()?)))
    }
}

from_text!(Span, "a time like 10s or 5m");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_people_write() {
        for (text, bytes) in [
            ("0 B", 0),
            ("100 GB", 100_000_000_000),
            ("1.5GiB", 3 << 29),
            ("0.001 kB", 1),
            ("7 mb", 0),
            (" 2 TB ", 2_000_000_000_000),
            ("99999 TB", 99_999_000_000_000_000),
            ("18446744073709551615 B", u64::MAX),
        ] {
            // "mb" could be bits or bytes.
            assert_eq!(Size::from_text(text), (text != "7 mb").then_some(Size(bytes)), "{text}");
        }
        for (text, speed) in
            [("8 bit/s", 1), ("50 Mbit/s", 6_250_000), ("6 MB/s", 6_000_000), ("1 Gbit/s", 125_000_000)]
        {
            assert_eq!(Speed::from_text(text), Some(Speed(speed)), "{text}");
        }
        for (text, ms) in
            [("500ms", 500), ("1.5s", 1500), ("5m", 300_000), ("2 h", 7_200_000), ("30d", 2_592_000_000)]
        {
            assert_eq!(Span::from_text(text), Some(Span(Duration::from_millis(ms))), "{text}");
        }
        for bad in [
            "",
            "12",
            "GB",
            "-1 GB",
            "1..5 GB",
            "1.2345 GB",
            "1. GB",
            "99999999999999999999 GB",
            "18446745 TB",
            "5 Mbit",
            "0 bit/s",
            "5 s",
        ] {
            assert!(Size::from_text(bad).is_none() && Speed::from_text(bad).is_none(), "{bad}");
        }
        assert_eq!(Size(1_500_000_000).to_string(), "1.50 GB");
        assert_eq!((Size(999).to_string(), Size(1000).to_string()), ("999 B".into(), "1.00 kB".into()));
    }
}
