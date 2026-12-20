//! `rocks5 test`: tries out a SOCKS5 proxy and tells what works.

use std::net::{SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use lexopt::Arg;
use rocks5_client::{Error, Login, Proxy};
use tokio::time::timeout;

use crate::{print, text, wrong};

const PATIENCE: Duration = Duration::from_secs(15);
/// A resolver that answers everyone. It sees the question and the proxy's address.
const RESOLVER: ([u8; 4], u16) = ([1, 1, 1, 1], 53);
/// "Where is example.com?", as a DNS packet.
const QUESTION: &[u8] =
    b"\x52\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

pub(crate) fn run(mut args: lexopt::Parser) -> Result<ExitCode, String> {
    let (mut addresses, mut login, mut target) = (Vec::new(), None, "example.com:80".to_owned());
    while let Some(arg) = args.next().map_err(wrong)? {
        match arg {
            Arg::Value(text) if addresses.is_empty() => {
                let text = text.into_string().map_err(|_| "the address is not text")?;
                addresses = text.to_socket_addrs().map(Vec::from_iter).unwrap_or_default();
                if addresses.is_empty() {
                    return Err(format!("{text:?} is not an address like 127.0.0.1:1080"));
                }
            }
            Arg::Long("login") => {
                let text = text(&mut args)?;
                let (name, password) = text.split_once(':').unwrap_or((&text, ""));
                login = Some(Login::new(name, password).map_err(|e| e.to_string())?);
            }
            Arg::Long("target") => target = text(&mut args)?,
            other => return Err(wrong(other.unexpected())),
        }
    }
    if addresses.is_empty() {
        return Err("which proxy? Give an address like 127.0.0.1:1080".into());
    }
    let runtime =
        tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let good = runtime.block_on(async {
        let mut last = None;
        for address in addresses {
            let mut proxy = Proxy::new(address);
            if let Some(login) = &login {
                proxy = proxy.with_login(login.clone());
            }
            let result = within(connect(&proxy, &target)).await;
            let reached = !matches!(result, Err(Failed::Proxy(Error::Io(_)) | Failed::Silent));
            last = Some((proxy, result));
            // A name can have several addresses, and the proxy may listen on one of them only.
            if reached {
                break;
            }
        }
        let Some((proxy, result)) = last else { return false };
        let good = report("connect by name", result);
        report("UDP", within(udp(&proxy)).await) && good
    });
    Ok(if good { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

enum Failed {
    Proxy(Error),
    Silent,
}

async fn within(work: impl Future<Output = Result<String, Error>>) -> Result<String, Failed> {
    timeout(PATIENCE, work).await.map_or(Err(Failed::Silent), |done| done.map_err(Failed::Proxy))
}

fn report(what: &str, result: Result<String, Failed>) -> bool {
    let (good, text) = match result {
        Ok(text) => (true, text),
        Err(Failed::Proxy(e)) => (false, e.to_string()),
        Err(Failed::Silent) => (false, "no answer".into()),
    };
    print(&format!("{} {what:16} {text}\n", if good { "ok  " } else { "FAIL" }));
    good
}

async fn connect(proxy: &Proxy, target: &str) -> Result<String, Error> {
    let begin = Instant::now();
    proxy.connect(target).await?;
    Ok(format!("{target} in {} ms", begin.elapsed().as_millis()))
}

async fn udp(proxy: &Proxy) -> Result<String, Error> {
    let udp = proxy.udp().await?;
    let begin = Instant::now();
    let mut buf = [0; 1500];
    loop {
        // Packets get lost, so ask again now and then.
        udp.send_to(QUESTION, SocketAddr::from(RESOLVER)).await?;
        if let Ok(got) = timeout(Duration::from_secs(2), udp.recv_from(&mut buf)).await {
            got?;
            return Ok(format!("an answer in {} ms", begin.elapsed().as_millis()));
        }
    }
}
