//! Message formats of SOCKS5 (RFC 1928, RFC 1929), SOCKS4/4a and HTTP proxies.
//!
//! This crate does no I/O, allocates nothing and contains no `unsafe`. A parser looks at the bytes
//! received so far and gives one of three answers: a whole message and its length, "more bytes are
//! needed", or "this can never become a valid message". No input makes it panic.
//!
//! ```
//! use rocks5_proto::{Parsed, socks5};
//!
//! // A client offers "no login" and "password", one byte is still missing.
//! assert_eq!(socks5::Greeting::parse(&[5, 2, 0]), Ok(Parsed::Need(4)));
//!
//! let Ok(Parsed::Done(greeting, 4)) = socks5::Greeting::parse(&[5, 2, 0, 2]) else { panic!() };
//! assert!(greeting.offers(socks5::Method::PASSWORD));
//! ```
#![no_std]

#[cfg(test)]
extern crate std;

mod host;
pub mod http;
mod message;
pub mod socks4;
pub mod socks5;

pub use host::{Host, Name, Target};
pub use message::{Encoded, Malformed, Parsed};
