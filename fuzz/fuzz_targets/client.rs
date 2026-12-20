//! Any bytes from a server into our client: an error or a connection, never a crash or a hang.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rocks5_client::{Login, connect_over};
use tokio::io::AsyncWriteExt;

fuzz_target!(|input: &[u8]| {
    let [how, bytes @ ..] = input else { return };
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    runtime.block_on(async {
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        server.write_all(&bytes[..bytes.len().min(60_000)]).await.unwrap();
        server.shutdown().await.unwrap();
        let login = (how & 1 == 1).then(|| Login::new("a", "b").unwrap());
        let _ = connect_over(&mut client, login.as_ref(), "a.example:1").await;
    });
});
