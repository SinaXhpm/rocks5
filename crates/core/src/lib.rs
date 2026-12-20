//! The rocks5 engine: serves SOCKS5, SOCKS4a and HTTP proxy clients, with accounts, rules, limits and exact
//! traffic counts.
//!
//! ```no_run
//! use rocks5_core::{Engine, Profile};
//! use rocks5_net::{ListenOptions, Listener};
//!
//! # async fn run() -> std::io::Result<()> {
//! // For everyone who can reach this port, so keep it on loopback.
//! let engine = Engine::builder().build();
//! let listener = Listener::bind("127.0.0.1:1080".parse().unwrap(), &ListenOptions::default())?;
//! engine.serve(listener, Profile { login: false, ..Default::default() }).await;
//! # Ok(())
//! # }
//! ```
//!
//! What the engine does not decide itself comes in through traits: [`Accounts`] checks logins, [`Ledger`]
//! writes traffic down, [`Resolve`] finds addresses, [`Route`] makes the outgoing connections, and
//! [`Observer`] hears about every session that has ended.

mod account;
mod dns;
mod engine;
mod forward;
mod guard;
mod lobby;
mod lookup;
pub mod network;
mod race;
mod route;
pub mod rules;
mod session;
mod stats;
mod udp;

pub use account::{Account, Balance, Denied, Policy, Usage};
pub use dns::{DnsClient, Families};
pub use engine::{
    ANYONE, Accounts, Balances, BindSettings, Builder, Change, Engine, Grant, Ledger, Observer, Profile,
    Protocols, Report, Settings, UdpSettings,
};
pub use guard::GuardOptions;
pub use lookup::{CacheOptions, Found, LookupError, Resolve, SystemResolver};
pub use route::{Destination, Direct, Failure, Prefer, Reached, Route};
pub use session::{Credentials, End, Protocol, Session};
pub use stats::{Brake, Counter, Stats};

/// A boxed future, as the plug-in traits return it.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;
