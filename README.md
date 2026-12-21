<p align="center">
  <img src="docs/images/logo.svg" width="112" height="112" alt="rocks5 logo, a blue low-poly rock">
</p>

<h1 align="center">rocks5: fast, safe SOCKS5 proxy server in Rust</h1>

<p align="center">
  <b>SOCKS5, SOCKS4a and HTTP proxy on one port</b>, with user accounts, traffic quotas, speed limits, rules and
  live upgrades.<br>One small program. No <code>unsafe</code> code.
</p>

<p align="center">
  <a href="https://github.com/SinaXhpm/rocks5/actions/workflows/checks.yml"><img alt="Checks" src="https://github.com/SinaXhpm/rocks5/actions/workflows/checks.yml/badge.svg"></a>
  <a href="#license"><img alt="License: MIT or Apache-2.0" src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue"></a>
  <img alt="Rust 1.95 or newer" src="https://img.shields.io/badge/rust-1.95%2B-orange">
  <img alt="No unsafe code" src="https://img.shields.io/badge/unsafe-forbidden-success">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#user-accounts">User accounts</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#faq">FAQ</a>
</p>

**rocks5** is a SOCKS5 proxy server for Linux, macOS, Windows and FreeBSD. Point any app that can use a proxy
at it: a web browser, Telegram, curl, git, a game. rocks5 checks the login, applies your rules, moves the data
and counts every byte. Each user can have their own password, quota, speed and end date.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works-light.svg" alt="How rocks5 works: apps connect with SOCKS5, SOCKS4a or HTTP on one port. rocks5 logs them in, checks the rules, finds the target, moves the data and counts every byte, then reaches the internet over TCP and UDP.">
</picture>

## Why rocks5?

- **Fast.** On Linux, large transfers go through the kernel without being copied. In
  [our benchmark](#benchmarks): 32 Gbit/s over ten streams on 4 processor cores, at 0.67 s of processor time per
  gigabyte.
- **Safe by default.** Public addresses need a login. Clients cannot reach your private network or the server
  itself, and cannot send mail spam. Password guessing gets slow. No `unsafe` code, and every parser is fuzzed.
- **Accounts with limits.** Each user can have a traffic quota, a download and an upload speed, a number of
  sessions, an end date, groups and rules.
- **Exact counting.** Every byte is counted once. A quota is used to the last byte, even by many sessions at
  once. A crash loses at most two seconds of counting.
- **No interruptions.** New settings, new accounts and even a new version take effect while connections go on.
- **Small and simple.** One program of about 3 MB, one settings file with comments, one command per task.

## Quick start

**1. Install.** Download the program for your system from the [latest release](https://github.com/SinaXhpm/rocks5/releases/latest) and unpack it. On
Linux, for example:

```sh
curl -L https://github.com/SinaXhpm/rocks5/releases/latest/download/rocks5-x86_64-unknown-linux-musl.tar.gz | tar -xz
sudo install -m 755 rocks5-x86_64-unknown-linux-musl/rocks5 /usr/local/bin/
```

| System | File |
|---|---|
| Linux on x86_64 or ARM64, any distribution | `rocks5-x86_64-unknown-linux-musl.tar.gz`, `rocks5-aarch64-unknown-linux-musl.tar.gz` |
| macOS on Apple silicon or Intel | `rocks5-aarch64-apple-darwin.tar.gz`, `rocks5-x86_64-apple-darwin.tar.gz` |
| Windows | `rocks5-x86_64-pc-windows-msvc.zip` |
| FreeBSD | `rocks5-x86_64-unknown-freebsd.tar.gz` |

Or build it with [Rust](https://rustup.rs) 1.95 or newer. No C compiler is needed.

```sh
cargo install --locked --git https://github.com/SinaXhpm/rocks5 rocks5
```

**2. Write the settings and the first account.** This creates `rocks5.toml` (the settings, explained in
comments) and `users.toml` (the accounts), and shows the new password once.

```sh
mkdir rocks5 && cd rocks5
rocks5 init alice
```

**3. Start the server.** It listens on port 1080.

```sh
rocks5 serve
```

**4. Use it.** Try it with curl, or let rocks5 test the proxy for you:

```sh
curl -x socks5h://alice:PASSWORD@127.0.0.1:1080 https://example.org
rocks5 test 127.0.0.1:1080 --login alice:PASSWORD
```

<p align="center">
  <img src="docs/images/terminal.svg" alt="A terminal session: rocks5 init alice shows the new password, rocks5 serve starts listening on port 1080, rocks5 user add bob sets a 100 GB quota, a 50 Mbit/s download speed and an end date, rocks5 user list shows both accounts, and rocks5 status shows the two users' sessions, traffic and what is left of their quotas.">
</p>

> [!TIP]
> Use `socks5h://` rather than `socks5://`. With the `h`, the proxy looks up the site's name. Your local network
> does not see the lookup, and rules that name sites can work.

## Run it as a service (systemd)

On a Linux server, rocks5 runs as its own user, with its settings in `/etc/rocks5`. With the program in
`/usr/local/bin`, as in step 1:

```sh
sudo useradd --system --user-group rocks5
sudo install -d -g rocks5 -m 750 /etc/rocks5
sudo sh -c 'cd /etc/rocks5 && rocks5 init alice'
```

Open `/etc/rocks5/rocks5.toml` and add this line right below `version = 1`:

```toml
state = "/var/lib/rocks5"
```

Then install the unit file, which comes with the Linux download and is also in [contrib/](contrib/rocks5.service),
and start the service:

```sh
sudo cp rocks5-x86_64-unknown-linux-musl/rocks5.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rocks5
```

The unit file locks rocks5 down: its own user, settings it can only read, no new privileges and a strict
system-call filter. `sudo systemctl reload rocks5` puts changed settings in force, and `sudo rocks5 status` shows
what the server is doing.

## Features

| | |
|---|---|
| **Protocols** | SOCKS5 ([RFC 1928](https://www.rfc-editor.org/rfc/rfc1928)) with username and password ([RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)), SOCKS4 and SOCKS4a, HTTP proxy (`CONNECT` and plain HTTP requests). All on one port: rocks5 tells them apart by the first byte. |
| **SOCKS5 commands** | `CONNECT`, `UDP ASSOCIATE` with full-size packets, `BIND` (off by default) |
| **Logins** | Name and password, or a token for apps that keep only one secret. Chosen passwords are hashed with Argon2id. |
| **Limits per user** | Traffic quota, download speed, upload speed, sessions at the same time, end date |
| **Rules** | Allow or deny by user, group, site name (`*.example.com`), address or range, port, command, day and time |
| **Protection** | Private networks, the server itself and port 25 are closed unless a rule opens them. Password guessing gets slow. An open proxy on a public address needs `open_to_everyone = true`. |
| **Names** | Your system's resolver or your own DNS servers, a cache, IPv6 and IPv4 tried side by side (Happy Eyeballs), up to 8 addresses per name |
| **Outgoing traffic** | Choose the source address, network interface, firewall mark or MSS; prefer IPv4 or IPv6 |
| **Operations** | `status`, live `reload` and `upgrade`, `check` before you reload, systemd `Type=notify`, logs as text or JSON |
| **Counting** | Totals on disk every second, with checksums. Every byte is counted once. |
| **Speed** | Zero-copy relay on Linux (`splice`), little memory per session, all processor cores |
| **Library** | Five crates: a SOCKS5 client, the engine, the message formats (`no_std`), the network layer and the file store |

## Benchmarks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/benchmarks-dark.svg">
  <img src="docs/images/benchmarks-light.svg" alt="Bar charts. rocks5 moves 32 Gbit/s over ten streams (fast-socks5 13, hev-socks5-server 27), needs 0.67 s of processor time per GB (2.42 and 0.89), and a slow client costs the machine 688 KB (698 and 1,086). hev-socks5-server is better for a small message beside large streams (1.7 ms against 2.2 ms), memory per idle session (2.2 KB against 2.5 KB) and UDP packets per second (50,000 against 40,400).">
</picture>

| | rocks5 | fast-socks5 1.0.0 | hev-socks5-server |
|---|---|---|---|
| Ten large streams at once | **32 Gbit/s** | 13 Gbit/s | 27 Gbit/s |
| One large stream | **11.5 Gbit/s** | 4.0 Gbit/s | 9.1 Gbit/s |
| Processor time per GB moved, ten streams | **0.67 s** | 2.42 s | 0.89 s |
| New sessions per second | **3,112** | 1,954 | 2,856 |
| Processor time per new session | **0.58 ms** | 0.74 ms | 0.78 ms |
| Small messages back and forth, 64 sessions | 11,900 per second | **12,900** | 10,300 |
| UDP packets back and forth, 8 clients | 40,400 per second | 42,600 | **50,000** |
| A small message beside 10 large streams, median | 2.2 ms | 4.0 ms | **1.7 ms** |
| The same, the slowest 1% | 41 ms | **25 ms** | 33 ms |
| Memory per idle session | 2.5 KB | 18.9 KB | **2.2 KB** |
| Memory a slow client costs the machine | **688 KB** | 698 KB | 1,086 KB |
| Of that, in the server program itself | 20.6 KB | 18.9 KB | **3.2 KB** |

**How we measured.** One laptop with 8 threads, Linux in a virtual machine, everything over loopback. Each server
got 4 of the threads and the load generator the other 4, so that they do not get in each other's way;
hev-socks5-server was set to 4 workers to match. Each number is the median of five rounds, and in each round the
servers ran one after the other. Other programs kept the laptop busy at the same time, so all numbers are lower
than on a quiet machine; because the servers took turns, the comparison stays fair. rocks5 ran with a login, a
quota and its traffic journal on. fast-socks5 1.0.0 ran as a small server on its library, with a login.
hev-socks5-server ran without a login.

**Memory a slow client costs** is what the whole machine gave up for 500 downloads read at 250 KB/s, minus the
same downloads without a proxy: the server program, and the kernel's buffers and pipes for its connections.
Counting only the program's own memory would favour servers that keep waiting data in the kernel.

**Where others are better.** hev-socks5-server is a smaller program in C, without accounts, quotas or rules. It
moves more UDP packets per second, needs a little less memory per idle session, and passes a small message beside
heavy streams a little sooner. fast-socks5 moves slightly more small messages, and its slowest ones beside heavy
streams were the least slow.

**Run it yourself.** The load generator is in [`bench/`](bench/src/main.rs) and works with any SOCKS5 server. It
runs its own target on loopback, so for rocks5 add `[protect]` with `private = false` to a test configuration.

```sh
cargo run --release -p rocks5-bench -- 127.0.0.1:1080 "$(pgrep -x rocks5)" --login alice:PASSWORD down 10
```

Modes: `down` and `up` (streams at full speed), `open` (new sessions), `idle`, `ping` (small messages), `mixed`
(small messages beside large streams), `slow` (clients that read at 250 KB/s, like phones) and `udp`. With
`direct` in place of the proxy's address, it measures the same load without a proxy. Give the server and the load
generator their own processor cores, for example with `taskset`, or they get in each other's way.

## User accounts

Accounts live in `users.toml`. Change them with `rocks5 user`, and a running server hears of it at once.

```sh
rocks5 user add bob --quota 100GB --speed-down 50Mbit/s --expires 2027-01-31
rocks5 user set bob --sessions 5 --groups staff
rocks5 user set bob --quota=        # an empty value removes a limit
rocks5 user reset bob               # count bob's traffic from zero
rocks5 user remove bob
rocks5 user list
```

| Option | Example | What it does |
|---|---|---|
| `--quota` | `100GB`, `1.5TiB` | Traffic in both directions together. When it is used up, the user's sessions end. |
| `--speed-down` | `50Mbit/s`, `6MB/s` | Download speed: data from the internet to the user, for all their sessions together |
| `--speed-up` | `10Mbit/s` | Upload speed, the same way |
| `--sessions` | `50` | Sessions at the same time |
| `--expires` | `2027-01-31` | The account ends after this day (UTC) |
| `--groups` | `staff,guests` | Groups, for [rules](#rule-allow-or-deny) |
| `--password` | | Ask for a password, instead of making one up |
| `--token` | | Make up a token: one secret that replaces name and password |
| `--disable`, `--enable` | | Keep the account, but let nobody log in with it |

A new password or token ends the user's open sessions, and so does removing the account. Made-up passwords and
tokens are shown once and stored only as a hash, so write them down.

**Tokens** are for apps that can keep only one secret. Send the token as the user name; the password can be
anything, or empty. SOCKS4 clients, which have only a user ID, log in this way.

## Configuration

`rocks5 init` writes `rocks5.toml` with every setting explained in comments
([see it here](crates/rocks5/rocks5.example.toml)). Only `version` and one `[[listen]]` are required; everything
else has a safe default. Check your changes with `rocks5 check`, then put them in force with `rocks5 reload`.

Times are written like `500ms`, `10s`, `5m`, `2h` or `30d`. Sizes like `100GB` (10⁹ bytes) or `100GiB`
(2³⁰ bytes). Speeds in bits, like `50Mbit/s`, or in bytes, like `6MB/s`.

### Top level

| Setting | Default | What it does |
|---|---|---|
| `version` | required | The format of the file: `1` |
| `users` | `"users.toml"` | The file with the accounts. Paths are relative to the settings file. |
| `state` | `"state"` | The folder for the traffic totals |
| `control` | `"<state>/control.sock"` | Where `rocks5 status` and the other commands find the server |
| `threads` | `0` | Worker threads; `0` means one per processor core |
| `reveal_address` | `false` | Tell clients from which address their connections leave |

### `[[listen]]`: where clients connect

Add one block for each address.

| Setting | Default | What it does |
|---|---|---|
| `address` | required | For example `"0.0.0.0:1080"`, or `"[::]:1080"` for IPv6 |
| `protocols` | `["socks5", "socks4", "http"]` | The protocols this address accepts |
| `login` | `true` | Ask for a login |
| `open_to_everyone` | `false` | Allows `login = false` on an address other than loopback. Open proxies are found and abused within hours. |

### `[log]`

Logs go to standard error, so systemd's journal collects them.

| Setting | Default | What it does |
|---|---|---|
| `level` | `"info"` | `error`, `warn`, `info` or `debug` |
| `format` | `"text"` | `text` or `json` |
| `sessions` | `false` | One line for every session |
| `targets` | `false` | Put the target in those lines. Think twice: it is your users' privacy. |

### `[limits]`

| Setting | Default | What it does |
|---|---|---|
| `connections` | what the system allows, 50,000 at most | Open connections at most. When the server is full, silent clients make room. |
| `handshake` | `"10s"` | Time for each message until the connection stands |
| `connect` | `"10s"` | Time to reach the target |
| `idle` | `"125m"` | A session without data for this long ends; `"0s"` for never |
| `half_closed` | `"60s"` | The same, once one side has finished |
| `stalled` | `"3m"` | Sent data gets no answer, or a client does not read; `"0s"` leaves it to the system |
| `stop` | `"10s"` | How long sessions may go on after `rocks5 stop` |
| `upgrade` | `"1h"` | How long the old process keeps its sessions after `rocks5 upgrade` |

### `[guard]`: slows down password guessing

| Setting | Default | What it does |
|---|---|---|
| `free` | `10` | Wrong logins per minute from one address before logins from it get slow; `0` turns the guard off |
| `delay` | `"500ms"` | How long a wrong login waits for its answer |
| `exempt` | `[]` | Addresses or ranges that are never slowed down, such as a relay that all your clients come through |

### `[protect]`: closed unless a rule opens it

| Setting | Default | What it does |
|---|---|---|
| `private` | `true` | Close private networks, loopback, link-local and the server's own addresses |
| `ports` | `[25]` | Closed ports. Port 25 keeps out mail spam. |

### `[udp]`

| Setting | Default | What it does |
|---|---|---|
| `enabled` | `true` | Allow `UDP ASSOCIATE` |
| `ports` | any free port | A range like `"40000-40999"`, if a firewall has to know them |
| `advertise` | `[]` | Your public address, if the server is behind NAT |
| `idle` | `"5m"` | A UDP session without packets for this long ends |

### `[bind]`

| Setting | Default | What it does |
|---|---|---|
| `enabled` | `false` | Allow `BIND`, which old protocols like active FTP need |
| `wait` | `"60s"` | How long to wait for the incoming connection |
| `advertise` | `[]` | Your public address, if the server is behind NAT |

### `[dns]`

| Setting | Default | What it does |
|---|---|---|
| `servers` | the system's resolver | For example `["1.1.1.1", "9.9.9.9"]` |
| `families` | `"both"` | `ipv4` or `ipv6` to look up only one kind of address (needs `servers`) |
| `names` | `10000` | How many names the cache keeps |
| `timeout` | `"5s"` | Time for one lookup |

### `[out]`: how connections leave the server

| Setting | Default | What it does |
|---|---|---|
| `prefer` | `"ipv6"` | Which kind of address to try first: `ipv6` or `ipv4` |
| `source_v4`, `source_v6` | the system's choice | Source address for outgoing connections |
| `interface` | the system's choice | Network interface, for example `"eth0"` |
| `mark` | none | Firewall mark for outgoing connections. Needs the right to set it (`CAP_NET_ADMIN`). |
| `mss` | the system's choice | Maximum segment size for outgoing TCP |

### `[[rule]]`: allow or deny

Rules are checked in order, and the first one that matches decides. A rule matches when all of its conditions
match; a condition that is left out matches everything. What no rule matches is allowed, except what
`[protect]` closes.

| Setting | Default | What it does |
|---|---|---|
| `action` | required | `allow` or `deny` |
| `users` | everyone | User names |
| `groups` | everyone | Group names |
| `commands` | all | `connect`, `udp`, `bind` |
| `to` | everywhere | Site names (`example.com`, `*.example.com`), addresses and ranges (`10.0.0.5`, `198.18.0.0/15`) |
| `ports` | all | Ports and ranges, like `"443"` or `"8000-8010"` |
| `hours` | always | Days and times, like `{ days = ["mon", "fri"], from = "09:00", until = "17:00", utc_offset = "+01:00" }` |

### Examples

```toml
version = 1

# SOCKS5, SOCKS4a and HTTP with a login, on IPv4 and IPv6.
[[listen]]
address = "0.0.0.0:1080"

[[listen]]
address = "[::]:1080"

# An HTTP proxy without a login, for this machine only.
[[listen]]
address = "127.0.0.1:8080"
protocols = ["http"]
login = false

# Block ad servers for everyone.
[[rule]]
action = "deny"
to = ["ads.example", "*.ads.example"]

# Let the staff group reach one office server.
[[rule]]
action = "allow"
groups = ["staff"]
to = ["10.0.0.5"]
ports = ["443"]

# No UDP for guests during office hours.
[[rule]]
action = "deny"
groups = ["guests"]
commands = ["udp"]
hours = { days = ["mon", "tue", "wed", "thu", "fri"], from = "09:00", until = "17:00", utc_offset = "+01:00" }
```

## Command line

| Command | What it does |
|---|---|
| `rocks5 init [NAME]` | Write `rocks5.toml` and `users.toml` in this folder, with one account |
| `rocks5 serve` | Run the server |
| `rocks5 check` | Look for mistakes in the settings and the accounts |
| `rocks5 status` | Show open connections, and the sessions, traffic and quota of each active user |
| `rocks5 reload` | Put changed settings and accounts in force |
| `rocks5 stop` | Let sessions finish (up to `limits.stop`), then stop |
| `rocks5 upgrade` | Start the program that is on disk now, and wait until it has taken over |
| `rocks5 user list\|add\|set\|remove\|reset` | Manage accounts, see [User accounts](#user-accounts) |
| `rocks5 test ADDRESS [--login NAME:PASSWORD] [--target HOST:PORT]` | Try out any SOCKS5 proxy: a connection by name, and a UDP question to a public DNS server |
| `rocks5 version` | Show the version |

Every command except `init` and `test` takes `--config FILE`. Without it, rocks5 looks for `rocks5.toml` in the
current folder, then for `/etc/rocks5/rocks5.toml`.

## Live reload and upgrade

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/upgrade-dark.svg">
  <img src="docs/images/upgrade-light.svg" alt="Timeline of rocks5 upgrade: the old process serves every session until the upgrade. Then the new process holds the port and serves every new session, while the old one only finishes its open sessions, for one hour at most, and ends.">
</picture>

- **`rocks5 reload`** reads the settings and the accounts again. New listening addresses open, removed ones
  close, and sessions go on. A mistake changes nothing, and the message names its line.
- **Account changes** reach running sessions within seconds. A new password or token ends the open sessions of
  that user, and so does removing the account.
- **`rocks5 upgrade`** starts the program that is on disk now. The new process takes over the listening sockets,
  so no client is refused. The old one finishes its open sessions for up to `limits.upgrade`, then exits. If the
  new version does not start, the old one simply carries on.
- **While both run,** they share quotas and bans. Each learns what the other has used when it writes down its
  own traffic, every second while it has some. So during an upgrade, a user can get about one second of traffic
  past the quota. Speed limits and session limits count in each process by itself.
- **On Windows** there is no reload or upgrade yet: restart the program instead.

## Security

rocks5 is made to stand open on the internet:

- Public addresses need a login. An open proxy needs `open_to_everyone = true`.
- Clients cannot reach private networks, cloud metadata services (169.254.169.254) or the server itself, also not
  through a name or an IPv6 form of the address. A rule can open a single address.
- Port 25 is closed, so nobody can send mail spam through the server.
- Password guessing gets slow for each address and each name, without locking out the real owner.
- Chosen passwords are hashed with Argon2id. Made-up passwords and tokens have 120 random bits. Logs never contain
  passwords.
- Every session belongs to a login. A new password, a removed account or an end date ends it.
- Plain HTTP proxy requests cannot leak the proxy login or another site's cookies.
- No `unsafe` code. The parsers and whole sessions are fuzzed.

> [!WARNING]
> **SOCKS5 is not encrypted.** Names, passwords and data cross the network as they are, unless the traffic is
> encrypted itself, like HTTPS. Use rocks5 for encrypted traffic, or inside a tunnel you trust. TLS between client
> and server is planned.

The full list of threats, with the test that guards against each one, is in [docs/threats.md](docs/threats.md).
Found a security problem? Please report it privately, as [SECURITY.md](SECURITY.md) explains.

## Use it as a Rust library

| Crate | What it is for |
|---|---|
| `rocks5-client` | Connect through a SOCKS5 proxy over any async stream: `CONNECT` and UDP, clear errors |
| `rocks5-core` | The engine. Bring your own accounts, billing, DNS or outgoing route. |
| `rocks5-proto` | The message formats of SOCKS5, SOCKS4/4a and HTTP proxies: no I/O, no allocation, `no_std` |
| `rocks5-net` | Listeners, outgoing connections and the zero-copy relay |
| `rocks5-store` | Accounts in a file and crash-safe traffic totals |

The crates are not on crates.io yet. Use them from git:

```toml
[dependencies]
rocks5-client = { git = "https://github.com/SinaXhpm/rocks5" }
```

A SOCKS5 client in a few lines:

```rust
use rocks5_client::{Login, Proxy};
use tokio::io::AsyncWriteExt;

let proxy = Proxy::new("192.0.2.1:1080".parse()?).with_login(Login::new("alice", "secret")?);
let mut stream = proxy.connect("example.org:80").await?;
stream.write_all(b"GET / HTTP/1.0\r\nHost: example.org\r\n\r\n").await?;
```

Errors say where the problem is: on the way to the proxy, with the login, or between the proxy and the target.

The smallest server is in [crates/core/examples/open_proxy.rs](crates/core/examples/open_proxy.rs):

```sh
cargo run --release -p rocks5-core --example open_proxy -- 127.0.0.1:1080
```

## Platforms

| | Linux | macOS | Windows | FreeBSD |
|---|---|---|---|---|
| Ready-made program | x86_64, ARM64 | Apple silicon, Intel | x86_64 | x86_64 |
| Tests on every change | yes | yes | yes | compiler checks only |
| SOCKS5, SOCKS4a, HTTP, UDP, accounts, rules | yes | yes | yes | yes |
| Zero-copy relay | yes | no | no | no |
| `status`, `reload`, `upgrade` | yes | yes | no: restart instead | yes |
| systemd unit | yes | | | |

Linux is the main system. FreeBSD is built and checked by the compiler on every change, but its tests have not
run on a real FreeBSD system yet.

## Quality and tests

- **231 tests**: the message formats, the engine, whole sessions over real sockets, and the program as people run
  it, with upgrades in the middle of traffic and crashes. GitHub Actions runs them on Linux, macOS and Windows
  for every change, and checks the oldest supported Rust, 1.95.
- **Fuzzing** of the message parsers, the HTTP proxy, whole sessions and the client ([`fuzz/`](fuzz)), also in
  every CI run.
- **A soak test** against the real program: a minute of mixed load with broken clients. In our run it carried
  124,186 sessions, 93 GB and 185,618 broken clients. Memory was back at 21 MB afterwards, and every byte was
  counted.
- **Lints:** `unsafe_code = "forbid"` in every crate, Clippy with `-D warnings`, and `cargo audit` for the
  dependencies.

## FAQ

### How do I set up a SOCKS5 proxy server with a username and password?

Install rocks5, then run `rocks5 init NAME` and `rocks5 serve`. You now have a SOCKS5 server with a login on
port 1080. Add more users with `rocks5 user add`. See [Quick start](#quick-start).

### Which apps work with rocks5?

Every app that supports a SOCKS5, SOCKS4a or HTTP proxy: web browsers, Telegram, curl, git, Python's
`requests`, download managers and many games. Each port speaks all three protocols.

### Does rocks5 support UDP?

Yes. SOCKS5 `UDP ASSOCIATE` works with full-size packets, for games, voice calls and DNS. If the server is behind
NAT, set `[udp] advertise` to its public address. If a firewall is in front of it, set `[udp] ports` and open
that range.

### Can I limit traffic or speed for each user?

Yes: `--quota`, `--speed-down`, `--speed-up`, `--sessions` and `--expires` on `rocks5 user add` or
`rocks5 user set`. Each limit holds for all sessions of a user together.

### What is the difference between `socks5://` and `socks5h://`?

With `socks5h://`, the proxy looks up the site's name. With `socks5://`, your computer does it. `socks5h` hides
the lookup from your local network and lets rules that name sites work.

### Can I run an HTTP proxy and a SOCKS5 proxy on the same port?

Yes, that is the default: every `[[listen]]` address accepts SOCKS5, SOCKS4/4a and HTTP. Use `protocols` to
allow fewer.

### Is rocks5 a VPN? Is the connection encrypted?

No. SOCKS5 carries the data as it is. HTTPS sites stay encrypted end to end, but the proxy login and the names
of the sites cross the network in clear text. Use a trusted tunnel for that part. TLS is on the roadmap.

### Can I update rocks5 without disconnecting users?

Yes. Replace the program file and run `rocks5 upgrade`. Sessions go on, see
[Live reload and upgrade](#live-reload-and-upgrade).

### Can people use my proxy to reach my home or office network?

Not by default. Private networks, loopback and the server's own addresses are closed. An `allow` rule can open
a single address for one user or group.

### How many connections can one server handle?

As many as the system allows, at most 50,000 by default (`limits.connections`). An idle session needs about
2.5 KB of memory, so memory is rarely the limit. File handles and bandwidth usually are.

### How do I see who is connected?

`rocks5 status` shows the open connections, and for each active user their sessions, their traffic and what is
left of their quota.

## Roadmap

- TLS between client and server
- WebSocket and QUIC as carriers
- Encrypted DNS (DNS over HTTPS or TLS)
- Ready-made binaries and a Docker image
- A release on crates.io

## Contributing

Issues and pull requests are welcome. Before you send a change, please run:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

rocks5 is licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in rocks5 by you,
as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.
