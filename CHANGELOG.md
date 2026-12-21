# Changelog

## 0.1.0 (2026-12-21)

The first release of rocks5, a fast, safe SOCKS5 proxy server written in Rust.

**What it does**

- SOCKS5, SOCKS4/4a and HTTP proxy on one port, with `CONNECT`, full-size UDP and `BIND`.
- User accounts with a password or a token, and per-user limits: traffic quota, download and upload speed,
  sessions at the same time, end date. Groups and rules by user, group, site, address, port, command and time.
- Safe defaults: a login on public addresses, private networks and port 25 closed, password guessing slowed down.
- `rocks5 reload` and `rocks5 upgrade` without dropping a connection, `rocks5 status`, `rocks5 check`, and a
  locked-down systemd unit.
- Traffic totals that survive crashes, with every byte counted once.
- Zero-copy relay on Linux.
- Rust crates for a SOCKS5 client, the engine, the message formats, the network layer and the file store.

**Downloads**

| System | File |
|---|---|
| Linux x86_64, static | `rocks5-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64, static | `rocks5-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `rocks5-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `rocks5-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `rocks5-x86_64-pc-windows-msvc.zip` |
| FreeBSD x86_64 | `rocks5-x86_64-unknown-freebsd.tar.gz` |

`SHA256SUMS` lists the checksum of every file. The tests run on Linux, macOS and Windows for every change.
FreeBSD is built and checked by the compiler, but has not been tested on a real FreeBSD system yet.

**Fixed while preparing the release**

- Windows: the traffic journal works (its lock is in a file of its own, and logs can be shortened again), a
  client that resets the connection while it waits for its login is noticed, and the client library receives
  large UDP packets whole.
- macOS: the client library sends UDP packets of any size, not only up to 9 KB.
- A host name of only dots reached the resolver as an empty name. The fuzzer found it.
- Several upgrades at once could leave the control socket leading to a server that had given up, so that
  `rocks5 status` and the other commands no longer reached the running one. A slow macOS test machine found it.
- During an upgrade, the old process could miss a line of the new one's traffic for a moment.
- An idle session needs 176 bytes less: the relay keeps its stop signal and its settings only once.
