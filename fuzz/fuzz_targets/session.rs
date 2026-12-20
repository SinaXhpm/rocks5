//! Any bytes from a client into a whole session, cut into pieces at will. The route leads nowhere real.
#![no_main]

use std::sync::LazyLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rocks5_core::{
    Accounts, BoxFuture, Credentials, Denied, Destination, Engine, Failure, Found, Grant, LookupError,
    Policy, Profile, Reached, Resolve, Route, Settings,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;

struct Fake;

impl Accounts for Fake {
    fn login<'a>(&'a self, login: &'a Credentials<'a>) -> BoxFuture<'a, Result<Grant, Denied>> {
        let good = login.user.len() % 2 == 1;
        let grant = Grant { name: "a".into(), policy: std::sync::Arc::new(Policy::unlimited()) };
        Box::pin(std::future::ready(if good { Ok(grant) } else { Err(Denied::BadLogin) }))
    }
}

impl Resolve for Fake {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
        assert!(!name.is_empty() && name.is_ascii());
        let found = Found { addresses: vec!["1.1.1.1".parse().unwrap()], keep: Duration::from_secs(60) };
        Box::pin(std::future::ready(if name.len() % 3 == 0 {
            Err(LookupError::NoSuchName)
        } else {
            Ok(found)
        }))
    }
}

impl Route for Fake {
    fn connect<'a>(&'a self, to: Destination<'a>) -> BoxFuture<'a, Result<Reached, Failure>> {
        // The rules must have done their work before anything comes here.
        assert!(to.addresses.iter().all(|ip| rocks5_core::network::is_public(*ip)) && to.port != 25);
        let (near, mut far) = tokio::io::duplex(256);
        tokio::spawn(async move {
            let mut buf = [0; 100];
            while let Ok(n @ 1..) = far.read(&mut buf).await {
                if far.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Box::pin(std::future::ready(Ok(Reached { stream: Box::new(near), local: None })))
    }
}

static ENGINE: LazyLock<(Runtime, Engine)> = LazyLock::new(|| {
    let runtime =
        tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    let mut settings = Settings::default();
    settings.guard.free = 0;
    settings.guard.delay = Duration::ZERO;
    let engine = Engine::builder().settings(settings).accounts(Fake).resolver(Fake).route(Fake).build();
    (runtime, engine)
});

fuzz_target!(|input: &[u8]| {
    let [how, bytes @ ..] = input else { return };
    let (runtime, engine) = &*ENGINE;
    runtime.block_on(async {
        let (client, server) = tokio::io::duplex(4096);
        let (mut reader, mut writer) = tokio::io::split(client);
        let step = usize::from(how >> 1) + 1;
        let profile = Profile { login: how & 1 == 1, ..Default::default() };
        let talking = async {
            for piece in bytes.chunks(step) {
                if writer.write_all(piece).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let _ = writer.shutdown().await;
        };
        let listening = async {
            let mut sink = Vec::new();
            let _ = reader.read_to_end(&mut sink).await;
        };
        let session = engine.handle(server, "192.0.2.1:9".parse().unwrap(), &profile);
        tokio::join!(session, talking, listening);
    });
    assert_eq!(engine.open(), 0);
});
