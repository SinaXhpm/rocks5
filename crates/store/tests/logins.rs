//! Logins with chosen passwords, whose check takes long on purpose, when many come at once.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use rocks5_core::{Accounts, Credentials, Denied, End, Engine, Profile, Protocol};
use rocks5_store::{FileStore, Secret, User, Users};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A store with alice, whose password is "chosen".
fn store(name: &str) -> (FileStore, Folder) {
    let dir = std::env::temp_dir().join(format!("rocks5-logins-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let alice =
        User { password: Some(Secret::from_password("chosen").unwrap()), ..User::new("alice".into()) };
    Users { list: vec![alice] }.write(&dir.join("users.toml")).unwrap();
    (FileStore::open(dir.join("users.toml"), dir.join("state")).unwrap(), Folder(dir))
}

/// Logs in, and tells how the session ended.
async fn login(engine: Engine, peer: &str, user: String, password: &str) -> End {
    let (mut client, server) = tokio::io::duplex(1024);
    let hello = [&[5, 1, 2, 1, user.len() as u8][..], user.as_bytes(), &[password.len() as u8]].concat();
    client.write_all(&[&hello, password.as_bytes()].concat()).await.unwrap();
    let peer = peer.parse().unwrap();
    let session = tokio::spawn(async move { engine.handle(server, peer, &Profile::default()).await });
    let _ = client.read_exact(&mut [0; 4]).await;
    drop(client);
    session.await.unwrap().end
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guesses_from_one_address_do_not_keep_others_out() {
    let (store, _folder) = store("burst");
    let engine = Engine::builder().accounts(store).build();
    let mut guesses = tokio::task::JoinSet::new();
    for i in 0..1500 {
        guesses.spawn(login(engine.clone(), "198.51.100.7:5", format!("user{i}"), "123456"));
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let end = login(engine, "192.0.2.9:5", "alice".into(), "chosen").await;
    assert_eq!(end, End::Gone, "for alice, from elsewhere");
    guesses.abort_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_time_does_not_tell_which_names_exist() {
    let (store, _folder) = store("names");
    let mut times = [Vec::new(), Vec::new()];
    for round in 0..8 {
        for (name, times) in ["alice", "nobody"].into_iter().zip(&mut times) {
            let begin = Instant::now();
            let mut all = tokio::task::JoinSet::new();
            // As many as the guard lets pass at once. Equal ones share the work, so it has to be so for both.
            for _ in 0..8 {
                let (store, password) = (store.clone(), format!("guess {round}").into_bytes());
                all.spawn(async move {
                    let (user, client) = (name.as_bytes(), "192.0.2.1:1".parse().unwrap());
                    let login = Credentials { user, password: &password, client, protocol: Protocol::Socks5 };
                    assert_eq!(store.login(&login).await.unwrap_err(), Denied::BadLogin);
                });
            }
            all.join_all().await;
            times.push(begin.elapsed());
        }
    }
    let [alice, nobody] = times.map(|times| times.into_iter().min().unwrap().as_secs_f64());
    assert!((0.4..2.5).contains(&(alice / nobody)), "{alice} s for alice, {nobody} s for nobody");
}
