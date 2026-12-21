//! A folder with a server in it, and what is needed to use that server.
#![allow(dead_code, missing_docs, unreachable_pub, clippy::unwrap_used, clippy::panic)]

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rocks5_client::{Error, Login, Proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub struct Place {
    pub dir: PathBuf,
    pub program: PathBuf,
    pub addr: SocketAddr,
    pub running: Vec<Child>,
}

impl Place {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rocks5-program-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        Self { dir, program: env!("CARGO_BIN_EXE_rocks5").into(), addr, running: Vec::new() }
    }

    /// Puts something at the top of the settings.
    pub fn before(&self, text: &str) {
        let path = self.dir.join("rocks5.toml");
        let rest = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}{rest}")).unwrap();
    }

    /// How many servers run here.
    pub fn processes(&mut self) -> usize {
        for child in &mut self.running {
            let _ = child.try_wait();
        }
        self.servers().len()
    }

    /// The numbers of the processes that were started in this folder to serve.
    #[cfg(target_os = "linux")]
    fn servers(&self) -> Vec<String> {
        let is_ours = |entry: std::io::Result<std::fs::DirEntry>| {
            let entry = entry.ok()?;
            let command = std::fs::read(entry.path().join("cmdline")).ok()?;
            let here = std::fs::read_link(entry.path().join("cwd")).ok()? == self.dir.canonicalize().ok()?;
            let serves = command.windows(6).any(|part| part == b"\0serve");
            (here && serves).then(|| entry.file_name().to_string_lossy().into_owned())
        };
        std::fs::read_dir("/proc").map(|all| all.filter_map(is_ours).collect()).unwrap_or_default()
    }

    /// The same without /proc: `lsof` tells each program's folder, `ps` its words.
    #[cfg(not(target_os = "linux"))]
    fn servers(&self) -> Vec<String> {
        let here = self.dir.canonicalize().unwrap();
        let lsof =
            Command::new("lsof").args(["-a", "-d", "cwd", "-c", "rocks5", "-F", "pn"]).output().unwrap();
        let serves = |pid: &str| {
            let words = Command::new("ps").args(["-o", "args=", "-p", pid]).output().unwrap().stdout;
            String::from_utf8_lossy(&words).split_whitespace().any(|word| word == "serve")
        };
        let (mut found, mut pid) = (Vec::new(), None);
        for line in String::from_utf8_lossy(&lsof.stdout).lines() {
            if let Some(number) = line.strip_prefix('p') {
                pid = Some(number.to_owned());
            } else if let Some(folder) = line.strip_prefix('n')
                && let Some(number) = pid.take()
                && std::path::Path::new(folder) == here
                && serves(&number)
            {
                found.push(number);
            }
        }
        found
    }

    pub fn write(&self, more: &str) {
        let listen = format!("[[listen]]\naddress = \"{}\"\n", self.addr);
        let text =
            format!("version = 1\n{listen}{more}\n[protect]\nprivate = false\n[guard]\ndelay = \"1ms\"\n");
        std::fs::write(self.dir.join("rocks5.toml"), text).unwrap();
    }

    pub fn try_run(&self, args: &str, input: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    pub fn run(&self, args: &str) -> String {
        let output = self.try_run(args, "");
        assert!(output.status.success(), "{args}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    }

    pub fn fails(&self, args: &str) -> String {
        let output = self.try_run(args, "");
        assert!(!output.status.success(), "{args} worked");
        String::from_utf8(output.stderr).unwrap()
    }

    pub fn command(&self, args: &str) -> Command {
        let mut command = Command::new(&self.program);
        command.current_dir(&self.dir).args(args.split_whitespace());
        command
    }

    /// Adds an account and returns its login.
    pub fn add(&self, name: &str, options: &str) -> Login {
        let shown = self.run(&format!("user add {name} {options}"));
        let password = shown.split_whitespace().nth(3).unwrap();
        Login::new(name, password).unwrap()
    }

    pub fn serve(&mut self) {
        let log = std::fs::File::options().create(true).append(true).open(self.dir.join("log")).unwrap();
        self.running.push(self.command("serve").stderr(log).spawn().unwrap());
        let begin = Instant::now();
        while self.try_run("status", "").status.code() != Some(0) {
            assert!(begin.elapsed() < Duration::from_secs(10), "does not start:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    pub fn signal(&self, name: &str) {
        let pid = self.running.last().unwrap().id().to_string();
        assert!(Command::new("kill").args([name, &pid]).status().unwrap().success());
    }

    pub fn proxy(&self, login: &Login) -> Proxy {
        Proxy::new(self.addr).with_login(login.clone())
    }

    /// Sent and received bytes, as the totals on disk have them. The server must not run.
    pub fn total(&self, name: &str) -> (u64, u64) {
        let total = rocks5_store::Journal::open(self.dir.join("state")).unwrap().total(name);
        (total.up, total.down)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // Also those that were started by an upgrade.
        for process in self.servers() {
            let _ = Command::new("kill").args(["-9", &process]).status();
        }
        for child in &mut self.running {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Sends back what it gets.
pub async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    addr
}

pub async fn round_trip(proxy: &Proxy, target: SocketAddr, size: usize) -> Result<(), Error> {
    let mut stream = proxy.connect(target).await?;
    let data = vec![7; size];
    stream.write_all(&data).await?;
    stream.shutdown().await?;
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await?;
    // A session that is cut ends early.
    if back == data { Ok(()) } else { Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()) }
}
