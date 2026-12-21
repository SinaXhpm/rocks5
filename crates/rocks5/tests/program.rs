//! The program as its users run it: commands, reload, a crash, and an upgrade in the middle of traffic.
#![cfg(unix)]
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use common::{Place, echo, round_trip};
use rocks5_client::{Error, Proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn commands() {
    let mut place = Place::new("commands");
    assert!(place.fails("serve").contains("rocks5 init"));
    // A name that cannot be leaves nothing behind.
    assert!(place.fails("init a:b").contains("not a valid name"));
    assert_eq!(std::fs::read_dir(&place.dir).unwrap().count(), 0);
    let shown = place.run("init alice");
    assert!(shown.contains("alice") && shown.contains("password"));
    assert!(place.fails("init").contains("already"));
    assert!(place.run("check").contains("no mistakes, 1 accounts"));

    place.run(
        "user add bob --quota 10GB --expires 2099-12-31 --speed-down 50Mbit/s --groups staff,x --sessions 5",
    );
    let list = place.run("user list");
    assert!(
        list.contains("10.00 GB") && list.contains("down 50 Mbit/s") && list.contains("in staff, x"),
        "{list}"
    );
    place.run("user set bob --quota= --speed-down= --disable");
    let list = place.run("user list");
    assert!(!list.contains("10.00 GB") && !list.contains("Mbit") && list.contains("disabled"), "{list}");
    assert!(place.run("user add carol --token").contains("token of carol"));
    let added = place.try_run("user add dave --password", "a chosen one\n");
    assert!(added.status.success());
    place.run("user remove dave");
    for (line, wanted) in [
        ("user add bob", "exists already"),
        ("user set nobody --disable", "no account nobody"),
        ("user set bob --quota lots", "size"),
        ("user set bob --sessions 0", "number"),
        ("user add - ", "name is missing"),
        ("user add --quota 5GB", "name is missing"),
        ("user frobnicate x", "frobnicate"),
        ("frobnicate", "rocks5 help"),
        ("status", "no server is running"),
        ("serve --loud", "--loud"),
    ] {
        let why = place.fails(line);
        assert!(why.contains(wanted), "{line}: {why}");
    }
    assert!(place.run("help").contains("rocks5 upgrade"));
    // Without its accounts, a server that asks for logins is of no use to anyone.
    let (here, away) = (place.dir.join("users.toml"), place.dir.join("away.toml"));
    std::fs::rename(&here, &away).unwrap();
    for line in ["check", "serve"] {
        assert!(place.fails(line).contains("user add NAME"));
    }
    std::fs::rename(&away, &here).unwrap();
    place.write("login = false\n[limits]\nconections = 1");
    assert!(place.fails("check").contains("line 6"));
    place.addr = "0.0.0.0:1080".parse().unwrap();
    place.write("login = false");
    assert!(place.fails("serve").contains("open_to_everyone"));
}

#[tokio::test]
async fn a_new_account_does_not_inherit_the_traffic_of_an_old_one() {
    let target = echo().await;
    let mut place = Place::new("again");
    place.write("");
    for running in [true, false] {
        let first = place.add("bob", "--quota 10kB");
        if running {
            place.serve();
        }
        assert!(round_trip(&place.proxy(&first), target, 9000).await.is_err());
        if !running {
            place.run("stop");
            place.running.last_mut().unwrap().wait().unwrap();
        }
        place.run("user remove bob");
        let second = place.add("bob", "--quota 10kB");
        if !running {
            assert_eq!(place.total("bob"), (0, 0));
            place.serve();
        }
        round_trip(&place.proxy(&second), target, 3000).await.unwrap();
        place.run("user remove bob");
    }
}

#[test]
fn a_server_that_refuses_is_not_taken_for_success() {
    use std::io::{BufRead, BufReader, Write};
    let place = Place::new("refuses");
    place.write("");
    place.add("alice", "");
    std::fs::create_dir(place.dir.join("state")).unwrap();
    let socket = std::os::unix::net::UnixListener::bind(place.dir.join("state/control.sock")).unwrap();
    std::thread::spawn(move || {
        for mut stream in socket.incoming().flatten() {
            BufReader::new(&stream).read_line(&mut String::new()).unwrap();
            stream.write_all(b"error\nnot today").unwrap();
        }
    });
    let why = place.fails("user set alice --disable");
    assert!(why.contains("saved, but not in force") && why.contains("not today"), "{why}");
    assert!(place.run("user list").contains("disabled"));
    for line in ["user reset alice", "reload", "status", "upgrade"] {
        assert!(place.fails(line).contains("not today"), "{line}");
    }
}

#[tokio::test]
async fn two_servers_do_not_get_in_each_others_way() {
    let target = echo().await;
    let mut place = Place::new("second");
    place.write("");
    let alice = place.add("alice", "");
    place.serve();
    // The same folder, and another folder but the same control socket.
    assert!(place.fails("serve").contains("in use by another server"));
    let other =
        format!("version = 1\nstate = \"other\"\ncontrol = \"{}/state/control.sock\"\n", place.dir.display());
    std::fs::write(place.dir.join("other.toml"), other + "[[listen]]\naddress = \"127.0.0.1:0\"\n").unwrap();
    assert!(place.fails("serve --config other.toml").contains("another server answers there"));
    round_trip(&place.proxy(&alice), target, 100).await.unwrap();
    assert!(place.run("status").contains("alice") || place.run("status").contains("connections"));
}

#[tokio::test]
async fn a_new_account_does_not_pay_for_sessions_of_an_old_one() {
    let target = echo().await;
    let mut place = Place::new("heir");
    place.write("");
    let first = place.add("bob", "");
    place.serve();
    let mut old = place.proxy(&first).connect(target).await.unwrap();
    old.write_all(&[1; 100]).await.unwrap();
    old.read_exact(&mut [0; 100]).await.unwrap();
    place.run("user remove bob");
    let second = place.add("bob", "--quota 1MB");
    // At once, not only at the next regular look.
    let begin = Instant::now();
    let mut buf = vec![1; 10_000];
    while old.write_all(&buf).await.is_ok() && old.read_exact(&mut buf).await.is_ok() {
        assert!(begin.elapsed() < Duration::from_secs(2), "the old session goes on");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    round_trip(&place.proxy(&second), target, 1000).await.unwrap();
    // The same for a new password.
    let mut old = place.proxy(&second).connect(target).await.unwrap();
    assert!(place.try_run("user set bob --password", "a chosen one\n").status.success());
    let cut = tokio::time::timeout(Duration::from_secs(3), old.read(&mut [0; 1])).await;
    assert!(matches!(cut, Ok(Ok(0) | Err(_))), "who knows the old password is still in");
    place.run("stop");
    place.running.last_mut().unwrap().wait().unwrap();
    assert_eq!(place.total("bob"), (1000, 1000));
}

#[tokio::test]
async fn an_address_that_is_given_up_after_an_upgrade_is_closed() {
    let target = echo().await;
    let mut place = Place::new("given-up");
    let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    place.write(&format!("[[listen]]\naddress = \"{second}\"\nlogin = false"));
    let alice = place.add("alice", "");
    place.serve();
    // This one keeps the old server alive.
    let mut open = place.proxy(&alice).connect(target).await.unwrap();
    place.run("upgrade");
    round_trip(&Proxy::new(second), target, 10).await.unwrap();
    place.write("");
    place.run("reload");
    let begin = Instant::now();
    while tokio::net::TcpStream::connect(second).await.is_ok() {
        assert!(begin.elapsed() < Duration::from_secs(3), "somebody still listens there");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    open.write_all(b"x").await.unwrap();
    open.read_exact(&mut [0; 1]).await.unwrap();
}

#[tokio::test]
async fn a_stop_reaches_the_server_before_this_one_too() {
    let target = echo().await;
    let mut place = Place::new("chain");
    place.write("[limits]\nstop = \"1s\"");
    let alice = place.add("alice", "");
    place.serve();
    let mut open = Vec::new();
    // Three servers, each with a session.
    for upgrade in [true, true, false] {
        open.push(place.proxy(&alice).connect(target).await.unwrap());
        if upgrade {
            place.run("upgrade");
        }
    }
    assert_eq!(place.processes(), 3, "{}", place.log());
    place.run("stop");
    let begin = Instant::now();
    while place.processes() > 0 {
        assert!(begin.elapsed() < Duration::from_secs(10), "{} left:\n{}", place.processes(), place.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Runs only as root, or as root of a user namespace: `unshare -Ur`.
#[test]
fn root_is_not_led_elsewhere_by_others() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    if std::process::Command::new("id").arg("-u").output().unwrap().stdout != b"0\n" {
        return;
    }
    let place = Place::new("led");
    let outside = place.dir.with_extension("outside");
    std::fs::create_dir_all(&outside).unwrap();
    place.write("");
    place.add("alice", "");
    let mode = |mode| std::fs::set_permissions(&place.dir, std::fs::Permissions::from_mode(mode)).unwrap();
    // The accounts are elsewhere, and only root can have said so: fine.
    mode(0o755);
    place.before(&format!("users = \"{}/nologin\"\n", outside.display()));
    place.run("user add bob");
    std::fs::remove_file(outside.join("nologin")).unwrap();
    // Anybody can have said so.
    mode(0o777);
    for link in [false, true] {
        if link {
            place.write("");
            std::fs::remove_file(place.dir.join("users.toml")).unwrap();
            symlink(outside.join("nologin"), place.dir.join("users.toml")).unwrap();
            std::fs::write(outside.join("nologin"), "").unwrap();
        }
        let why = place.fails("user add bob");
        assert!(why.contains("others than root could have written that"), "{why}");
        assert_eq!(std::fs::read(outside.join("nologin")).unwrap_or_default(), b"");
    }
    // In the same folder there is no reason to refuse.
    std::fs::remove_file(place.dir.join("users.toml")).unwrap();
    place.run("user add bob");
    std::fs::remove_dir_all(&outside).unwrap();
}

#[test]
fn many_commands_at_the_same_time_lose_nothing() {
    let place = Place::new("parallel");
    place.write("");
    std::thread::scope(|scope| {
        for i in 0..12 {
            let place = &place;
            scope.spawn(move || place.run(&format!("user add user{i} --quota {}GB", i + 1)));
        }
    });
    let list = place.run("user list");
    let missing: Vec<_> = (0..12).filter(|i| !list.contains(&format!("user{i} "))).collect();
    assert!(missing.is_empty(), "lost {missing:?}:\n{list}");
}

#[tokio::test]
async fn serving_changing_and_stopping() {
    let target = echo().await;
    let mut place = Place::new("serving");
    place.write("");
    let alice = place.add("alice", "--quota 1MB");
    place.serve();
    round_trip(&place.proxy(&alice), target, 1000).await.unwrap();

    // A new account and a change reach the running server at once.
    let bob = place.add("bob", "");
    round_trip(&place.proxy(&bob), target, 10).await.unwrap();
    let mut open = place.proxy(&bob).connect(target).await.unwrap();
    let status = place.run("status");
    assert!(status.contains("1 connections open") && status.contains("bob"), "{status}");
    place.run("user remove bob");
    assert!(matches!(place.proxy(&bob).connect(target).await, Err(Error::Login)));
    let cut = tokio::time::timeout(Duration::from_secs(8), open.read(&mut [0; 1])).await;
    assert!(matches!(cut, Ok(Ok(0) | Err(_))), "bob's session goes on");

    // The quota: 1 MB in all, 2 kB of it are used.
    assert!(round_trip(&place.proxy(&alice), target, 600_000).await.is_err());
    assert!(matches!(place.proxy(&alice).connect(target).await, Err(Error::Login)));
    place.run("user reset alice");
    round_trip(&place.proxy(&alice), target, 1000).await.unwrap();

    // A mistake changes nothing, a right file does.
    place.write("[limits]\nhandshake = 5");
    assert!(place.fails("reload").contains("line 5"));
    round_trip(&place.proxy(&alice), target, 10).await.unwrap();
    let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    place.write(&format!("[[listen]]\naddress = \"{second}\"\nlogin = false"));
    assert!(place.run("reload").contains("1 accounts"));
    round_trip(&Proxy::new(second), target, 10).await.unwrap();
    round_trip(&place.proxy(&alice), target, 10).await.unwrap();
    // Off again, this time by signal.
    place.write("");
    place.signal("-HUP");
    let begin = Instant::now();
    while Proxy::new(second).connect(target).await.is_ok() {
        assert!(begin.elapsed() < Duration::from_secs(5), "still listening");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // A command about accounts puts only accounts in force, not a file that is being edited.
    place.write(&format!("[[listen]]\naddress = \"{second}\"\nlogin = false"));
    place.run("user set alice --sessions 3");
    assert!(Proxy::new(second).connect(target).await.is_err());

    // The accounts can move. As long as they cannot be found, everything stays as it is.
    std::fs::rename(place.dir.join("users.toml"), place.dir.join("accounts.toml")).unwrap();
    place.write("");
    assert!(place.fails("reload").contains("user add NAME"));
    round_trip(&place.proxy(&alice), target, 10).await.unwrap();
    place.before("users = \"accounts.toml\"\nthreads = 3\n");
    for _ in 0..2 {
        // It is told each time, until it is so.
        let said = place.run("reload");
        assert!(said.contains("1 accounts") && said.contains("threads takes effect after"), "{said}");
    }
    round_trip(&place.proxy(&alice), target, 10).await.unwrap();

    // What was told last counts, also for stopping.
    place.write("[limits]\nstop = \"0s\"");
    place.before("users = \"accounts.toml\"\n");
    place.run("reload");
    let _open = place.proxy(&alice).connect(target).await.unwrap();
    let begin = Instant::now();
    place.signal("-TERM");
    assert!(place.running.last_mut().unwrap().wait().unwrap().success());
    assert!(begin.elapsed() < Duration::from_secs(5), "{:?}", begin.elapsed());
    assert!(!place.dir.join("state/control.sock").exists());
    assert_eq!(place.total("alice"), (1040, 1040));
    let log = place.log();
    assert!(log.contains("stopped") && !log.contains("panicked"), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_loses_two_seconds_at_most() {
    let target = echo().await;
    let mut place = Place::new("crash");
    place.write("");
    let alice = place.add("alice", "");
    let mut lost = 0.0_f64;
    let mut before = 0;
    for _ in 0..3 {
        place.serve();
        let proxy = place.proxy(&alice);
        let sent = Arc::new(AtomicU64::new(0));
        let history = Arc::new(std::sync::Mutex::new(Vec::new()));
        for _ in 0..4 {
            let (proxy, sent) = (proxy.clone(), sent.clone());
            tokio::spawn(async move {
                let mut stream = proxy.connect(target).await.unwrap();
                let mut buf = vec![1; 5000];
                // Back here, so it went through the proxy twice.
                while stream.write_all(&buf).await.is_ok() && stream.read_exact(&mut buf).await.is_ok() {
                    sent.fetch_add(buf.len() as u64, SeqCst);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
        }
        let begin = Instant::now();
        while begin.elapsed() < Duration::from_millis(3300) {
            history.lock().unwrap().push((begin.elapsed(), sent.load(SeqCst)));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        place.signal("-KILL");
        let died = begin.elapsed();
        place.running.last_mut().unwrap().wait().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let all = sent.load(SeqCst);
        let booked = place.total("alice").1 - before;
        before += booked;
        // Never more than there was, apart from what was on its way in 4 sessions.
        assert!(booked > 0 && booked <= all + 4 * 5000, "{booked} of {all}");
        let known = history.lock().unwrap().iter().rfind(|(_, sent)| *sent <= booked).unwrap().0;
        lost = lost.max((died - known).as_secs_f64());
    }
    assert!(lost < 2.0, "lost {lost} seconds");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upgrade_drops_nobody_and_counts_everything() {
    let target = echo().await;
    let mut place = Place::new("upgrade");
    place.write("");
    let alice = place.add("alice", "--quota 1TB");
    place.serve();
    let old = place.running.last().unwrap().id();
    let proxy = place.proxy(&alice);
    let (going, total) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicU64::new(0)));
    let mut work = tokio::task::JoinSet::new();
    // New connections all the time.
    for _ in 0..8 {
        let (proxy, going, total) = (proxy.clone(), going.clone(), total.clone());
        work.spawn(async move {
            while going.load(SeqCst) {
                round_trip(&proxy, target, 3000).await.expect("a connection was lost");
                total.fetch_add(3000, SeqCst);
                // Elsewhere a closed connection keeps its port for 30 seconds, and there are fewer of them.
                if !cfg!(target_os = "linux") {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        });
    }
    // Sessions that live through both upgrades.
    for _ in 0..4 {
        let (proxy, going, total) = (proxy.clone(), going.clone(), total.clone());
        work.spawn(async move {
            let mut stream = proxy.connect(target).await.unwrap();
            let mut buf = vec![5; 20_000];
            while going.load(SeqCst) {
                stream.write_all(&buf).await.expect("a session was cut");
                stream.read_exact(&mut buf).await.expect("a session was cut");
                total.fetch_add(20_000, SeqCst);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
    }
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(place.run("upgrade").contains("has taken over"));
        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
    // The old server's traffic is known to the new one. Its status lists accounts with an open session, so one
    // stays open meanwhile: the long sessions are all in the older servers.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let held = place.proxy(&alice).connect(target).await.unwrap();
    let status = place.run("status");
    drop(held);
    going.store(false, SeqCst);
    while let Some(done) = work.join_next().await {
        done.unwrap();
    }
    assert!(status.contains("alice"), "{status}");
    // With its last session, the first server ends by itself.
    let begin = Instant::now();
    while place.running[0].try_wait().unwrap().is_none() {
        assert!(begin.elapsed() < Duration::from_secs(10), "process {old} stays:\n{}", place.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    place.run("stop");
    while place.dir.join("state/control.sock").exists() {
        assert!(begin.elapsed() < Duration::from_secs(20), "does not stop:\n{}", place.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let total = total.load(SeqCst);
    assert_eq!(place.total("alice"), (total, total), "{}", place.log());
}

#[tokio::test]
async fn sessions_of_the_old_server_keep_to_the_limits() {
    let target = echo().await;
    let mut place = Place::new("watched");
    place.write("");
    let alice = place.add("alice", "--quota 1MB");
    let bob = place.add("bob", "");
    place.serve();
    let mut stream = place.proxy(&alice).connect(target).await.unwrap();
    let mut other = place.proxy(&bob).connect(target).await.unwrap();
    let control = place.dir.join("state/control.sock");
    let early: Vec<_> = (0..2).map(|_| std::os::unix::net::UnixStream::connect(&control).unwrap()).collect();
    place.run("upgrade");
    // Who still has a line to the old server is sent to the new one, above all a third server.
    for (mut line, word) in early.into_iter().zip(["takeover\n", "status\n"]) {
        use std::io::{Read, Write};
        line.write_all(word.as_bytes()).unwrap();
        let mut answer = String::new();
        line.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "moved\n");
    }
    // Only the new server is told, and bob's session is in the old one.
    place.run("user remove bob");
    let cut = tokio::time::timeout(Duration::from_secs(10), other.read(&mut [0; 1])).await;
    assert!(matches!(cut, Ok(Ok(0) | Err(_))), "bob's session goes on");
    // The quota holds for both servers together: 600 kB here, and what is left there. Each server writes its
    // traffic down every second while it has some, and then reads what the other one wrote. So an account that
    // was quiet on the old server learns there of the new one's traffic with its next bytes, a second later.
    round_trip(&place.proxy(&alice), target, 300_000).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut buf = vec![1; 10_000];
    stream.write_all(&buf).await.unwrap();
    stream.read_exact(&mut buf).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut sent = 2 * buf.len();
    while stream.write_all(&buf).await.is_ok() && stream.read_exact(&mut buf).await.is_ok() {
        sent += 2 * buf.len();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(sent < 1_000_000, "the quota was spent twice");
    }
    assert!((350_000..=400_000).contains(&sent), "{sent}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_upgrade_starts_the_new_program_not_the_old_one() {
    let target = echo().await;
    let mut place = Place::new("moved");
    place.write("");
    let alice = place.add("alice", "");
    let (program, old) = (place.dir.join("rocks5"), place.dir.join("rocks5.old"));
    // By another process: a program that other tests start at this moment would inherit the open file, and as
    // long as it is open for writing, nobody can run it.
    let copy = |from: &std::path::Path| {
        assert!(std::process::Command::new("cp").args([from, &program]).status().unwrap().success());
    };
    copy(env!("CARGO_BIN_EXE_rocks5").as_ref());
    place.program = program.clone();
    place.serve();
    // The old one is kept for going back, as careful people do.
    std::fs::rename(&program, &old).unwrap();
    copy(&old);
    let said = place.run("upgrade");
    let process = said.split_whitespace().nth(1).unwrap();
    assert_eq!(std::fs::read_link(format!("/proc/{process}/exe")).unwrap(), program);
    assert!(place.run("status").contains(&format!("process {process},")));
    round_trip(&place.proxy(&alice), target, 100).await.unwrap();
}

#[tokio::test]
async fn two_upgrades_at_once_leave_one_server() {
    let target = echo().await;
    let mut place = Place::new("twice");
    place.write("");
    let alice = place.add("alice", "");
    place.serve();
    let done: Vec<bool> = std::thread::scope(|scope| {
        let runs: Vec<_> =
            (0..3).map(|_| scope.spawn(|| place.try_run("upgrade", "").status.success())).collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    assert!(done.contains(&true), "{}", place.log());
    let begin = Instant::now();
    while place.processes() != 1 {
        assert!(begin.elapsed() < Duration::from_secs(10), "{} servers:\n{}", place.processes(), place.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    round_trip(&place.proxy(&alice), target, 100).await.unwrap();
    assert!(place.run("status").contains("rocks5"));
}

#[tokio::test]
async fn a_new_version_that_does_not_start_changes_nothing() {
    let target = echo().await;
    let mut place = Place::new("broken");
    place.write("");
    let alice = place.add("alice", "");
    place.serve();
    round_trip(&place.proxy(&alice), target, 100).await.unwrap();
    // A mistake in the settings is found before anything is started.
    place.write("[limits]\nhandshake = 5");
    assert!(place.fails("upgrade").contains("line 5") && place.fails("reload").contains("line 5"));
    round_trip(&place.proxy(&alice), target, 100).await.unwrap();
    assert!(place.run("status").contains("rocks5"));
    // This one takes the sockets and then fails, because it cannot have the new address.
    place.write("[[listen]]\naddress = \"192.0.2.1:1\"");
    let why = place.fails("upgrade");
    assert!(why.contains("the old one carries on"), "{why}");
    assert!(place.log().contains("cannot listen on 192.0.2.1:1"));
    round_trip(&place.proxy(&alice), target, 100).await.unwrap();
    // And the next try works.
    place.write("");
    place.run("upgrade");
    round_trip(&place.proxy(&alice), target, 100).await.unwrap();
    place.run("stop");
    let begin = Instant::now();
    while place.processes() > 0 {
        assert!(begin.elapsed() < Duration::from_secs(10), "{}", place.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    place.running.last_mut().unwrap().wait().unwrap();
    assert_eq!(place.total("alice"), (400, 400), "{}", place.log());
}
