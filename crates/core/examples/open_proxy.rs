//! The smallest server: no login, everything allowed, for use on your own machine only.
//!
//!     cargo run --release --example open_proxy -- 127.0.0.1:1080

use rocks5_core::rules::{Protection, Rules};
use rocks5_core::{Engine, Profile, Settings};
use rocks5_net::{ListenOptions, Listener, raise_open_files};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::args().nth(1).ok_or("which address?")?.parse()?;
    // Two open files per session: take as many as we may have.
    let _ = raise_open_files();
    let protection = Protection { private: false, ports: Vec::new() };
    let rules = Rules { protection, ..Default::default() };
    let engine = Engine::builder().settings(Settings { rules, ..Default::default() }).build();
    let listener = Listener::bind(addr, &ListenOptions::default())?;
    engine.serve(listener, Profile { login: false, ..Default::default() }).await;
    Ok(())
}
