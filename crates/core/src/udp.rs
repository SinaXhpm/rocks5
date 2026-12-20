//! UDP: carries packets for one client for as long as its TCP connection stays open.
//!
//! Only the client can use its port. Packets from other addresses are dropped, and so are packets from
//! another port of the same address, because several people can share that. If the client's own port goes
//! silent, as happens when a phone's network hands it a new one, another may take over; the first one gets
//! its place back as soon as it speaks again.

use std::collections::HashMap;
use std::future::poll_fn;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context as Task, Poll};
use std::time::Duration;

use rocks5_net::{
    BUFFER, Ended, Gate, Stream, Watch, Way, Why, send_now, step_back, udp_socket, with_buffer,
};
use rocks5_proto::socks5::{Command, UdpHeader};
use rocks5_proto::{Host, Target};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::BoxFuture;
use crate::account::Seat;
use crate::lookup::LookupError;
use crate::route::Failure;
use crate::rules::Answer;
use crate::session::{Context, without_port};
use crate::stats::Stats;

/// Space in front of a packet for its header.
const HEAD: usize = UdpHeader::MAX;
const LARGEST: usize = 65_535;
/// The most data an IPv4 packet can carry.
const SENDABLE: usize = 65_507;
/// Packets handled before others get their turn.
const TURN: usize = 64;
/// Packets that may wait for a name to be looked up.
const WAITING: usize = 16;
/// How long a client's port must be silent before another port of the same address may take over.
const SILENT: Duration = Duration::from_secs(5);
/// After this long, the first port loses its privilege.
const FORGOTTEN: Duration = Duration::from_secs(60);

/// How many names, and how many addresses behind them, are remembered.
const NAMES: usize = 64;
/// How long a name keeps its address after its last packet. A conversation must not move to another server
/// because the name has several.
const PINNED: Duration = Duration::from_secs(120);
/// What a client may say on the TCP connection meanwhile. Nobody has anything to say there.
const CHATTER: usize = 64 * 1024;
/// How many ports are tried.
const TRIES: u32 = 500;

const _: () = assert!(BUFFER >= HEAD + LARGEST);

/// A packet to a name that is being looked up.
struct Pending {
    lookup: BoxFuture<'static, Result<Arc<[IpAddr]>, LookupError>>,
    name: Box<str>,
    port: u16,
    data: Vec<u8>,
}

/// An address the client sends from, and when it last did.
type Seen = (SocketAddr, Instant);

pub(crate) struct Association<'a> {
    cx: Context<'a>,
    seat: &'a Seat,
    /// Towards the client.
    inner: UdpSocket,
    /// Towards the world: IPv4 and IPv6.
    outer: [Option<UdpSocket>; 2],
    from_port: Option<u16>,
    first: Option<Seen>,
    current: Option<Seen>,
    waiting: Vec<Pending>,
    /// Which address a name stands for in this association, and when it was last used.
    names: HashMap<Box<str>, (IpAddr, Instant)>,
    /// Addresses that were reached by a name. They may answer, even where a rule allows only the name.
    reached: Vec<IpAddr>,
    /// The last address the rules allowed, for each way, so that a stream of packets asks them once.
    allowed: [Option<SocketAddr>; 2],
    moved: [u64; 2],
    /// Packets that went through, both ways. Some have no data in them.
    packets: u64,
}

impl<'a> Association<'a> {
    /// Opens the client's port. Returns it with the address to tell the client.
    pub(crate) fn open(
        cx: Context<'a>,
        seat: &'a Seat,
        local: SocketAddr,
        from_port: Option<u16>,
    ) -> Result<(Self, SocketAddr), Failure> {
        // Find out now whether this route carries UDP, not at the first packet.
        let v4 = match cx.engine.route().udp(false) {
            Ok(socket) => Some(socket),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Err(Failure::NotSupported),
            Err(_) => None,
        };
        let inner = inner_socket(local, cx.set.udp.ports.as_ref())?;
        let mut address = inner.local_addr()?;
        address.set_ip(cx.set.udp.advertised(local.ip()));
        let association = Self {
            cx,
            seat,
            inner,
            outer: [v4, None],
            from_port,
            first: None,
            current: None,
            waiting: Vec::new(),
            names: HashMap::new(),
            reached: Vec::new(),
            allowed: [None; 2],
            moved: [0; 2],
            packets: 0,
        };
        Ok((association, address))
    }

    /// Carries packets until the client's connection closes or falls silent.
    pub(crate) async fn run<C: Stream>(mut self, client: &mut C) -> Ended {
        let mut stopped = pin!(self.seat.until_stopped());
        let mut watch = Watch::default();
        let (mut ignored, mut chatter) = ([0; 256], 0);
        let why = poll_fn(|cx| {
            if stopped.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Why::Stopped);
            }
            // The client has nothing to say here, but its hanging up ends the association.
            while chatter < CHATTER {
                let mut buf = ReadBuf::new(&mut ignored);
                match Pin::new(&mut *client).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) if !buf.filled().is_empty() => chatter += buf.filled().len(),
                    Poll::Ready(Ok(())) => return Poll::Ready(Why::Finished),
                    Poll::Ready(Err(e)) => return Poll::Ready(Why::Client(e.kind())),
                    Poll::Pending => break,
                }
            }
            if chatter >= CHATTER {
                return Poll::Ready(Why::Client(io::ErrorKind::InvalidData));
            }
            self.poll_waiting(cx);
            let mut turn = 0;
            while self.poll_inner(cx) | self.poll_outer(cx, 0) | self.poll_outer(cx, 1) {
                turn += 1;
                if turn == TURN {
                    step_back(cx);
                    break;
                }
            }
            let silent = watch.poll(cx, self.packets, Some(self.cx.set.udp.idle));
            if silent { Poll::Ready(Why::Idle) } else { Poll::Pending }
        })
        .await;
        Ended { up: self.moved[0], down: self.moved[1], up_done: false, down_done: false, why }
    }

    fn stats(&self) -> &Stats {
        self.cx.engine.stats()
    }

    /// Takes one packet from the client. False if there is none.
    fn poll_inner(&mut self, cx: &mut Task<'_>) -> bool {
        if self.inner.poll_recv_ready(cx).is_pending() {
            return false;
        }
        with_buffer(|buf| {
            if let Ok((len, from)) = self.inner.try_recv_from(buf) {
                self.take_from_client(cx, &buf[..len], from);
            }
        });
        true
    }

    fn take_from_client(&mut self, cx: &mut Task<'_>, packet: &[u8], from: SocketAddr) {
        if from.ip().to_canonical() != self.cx.peer.ip().to_canonical()
            || self.from_port.is_some_and(|port| port != from.port())
        {
            return self.stats().udp_stranger.add(1);
        }
        let Ok((header, data)) = UdpHeader::split(packet) else {
            return self.stats().udp_malformed.add(1);
        };
        if header.fragment != 0 {
            return self.stats().udp_malformed.add(1);
        }
        if !self.recognise(from) {
            return self.stats().udp_stranger.add(1);
        }
        let Target { host, port } = header.target.normalised();
        match host {
            Host::V4(ip) => self.send_out(None, SocketAddr::new(ip.into(), port), data),
            Host::V6(ip) => self.send_out(None, SocketAddr::new(ip.into(), port), data),
            Host::Name(name) => self.send_to_name(cx, name.as_str(), port, data),
        }
    }

    /// Whether this port may speak for the client.
    fn recognise(&mut self, from: SocketAddr) -> bool {
        let now = Instant::now();
        let silent = |seen: &Option<Seen>, time| seen.is_none_or(|(_, at)| now.duration_since(at) >= time);
        if self.first.is_some_and(|(addr, _)| addr == from) || silent(&self.first, FORGOTTEN) {
            self.first = Some((from, now));
        } else if self.current.is_none_or(|(addr, _)| addr != from) && !silent(&self.current, SILENT) {
            return false;
        }
        self.current = Some((from, now));
        true
    }

    fn send_to_name(&mut self, cx: &mut Task<'_>, name: &str, port: u16, data: &[u8]) {
        if self.cx.judge(self.seat, Command::UdpAssociate, Some(name), None, port) == Answer::Deny {
            return self.stats().udp_denied.add(1);
        }
        let now = Instant::now();
        if let Some((ip, used)) = self.names.get_mut(name)
            && now.duration_since(*used) < PINNED
        {
            *used = now;
            let to = SocketAddr::new(*ip, port);
            return self.send_out(Some(name), to, data);
        }
        // Packets do not queue for a lookup. If this account has too many of them running, they are lost.
        let Ok(turn) = self.seat.lookups().clone().try_acquire_owned() else {
            return self.stats().udp_dropped.add(1);
        };
        let found = self.cx.engine.lookup(name);
        let mut lookup: BoxFuture<'static, _> = Box::pin(async move {
            let _turn = turn;
            found.await
        });
        match lookup.as_mut().poll(cx) {
            Poll::Ready(found) => self.send_to_found(found, name, port, data),
            Poll::Pending if self.waiting.len() < WAITING => {
                self.waiting.push(Pending { lookup, name: name.into(), port, data: data.into() });
            }
            Poll::Pending => self.stats().udp_dropped.add(1),
        }
    }

    fn poll_waiting(&mut self, cx: &mut Task<'_>) {
        let mut i = 0;
        while i < self.waiting.len() {
            match self.waiting[i].lookup.as_mut().poll(cx) {
                Poll::Ready(found) => {
                    let Pending { name, port, data, .. } = self.waiting.remove(i);
                    self.send_to_found(found, &name, port, &data);
                }
                Poll::Pending => i += 1,
            }
        }
    }

    fn send_to_found(
        &mut self,
        found: Result<Arc<[IpAddr]>, LookupError>,
        name: &str,
        port: u16,
        data: &[u8],
    ) {
        let found = found.unwrap_or_default();
        // There is no way to find out which address answers, so take IPv4: it works nearly everywhere. If
        // another packet to this name was faster, stay with the address that one got.
        let pinned = self.names.get(name).map(|(ip, _)| ip).filter(|ip| found.contains(ip));
        let v4 = || found.iter().find(|ip| ip.is_ipv4());
        let Some(ip) = pinned.or_else(v4).or(found.first()).copied() else {
            return self.stats().udp_dropped.add(1);
        };
        if self.names.len() >= NAMES && !self.names.contains_key(name) {
            let oldest = self.names.iter().min_by_key(|(_, (_, used))| *used).map(|(name, _)| name.clone());
            oldest.and_then(|oldest| self.names.remove(&oldest));
        }
        self.names.insert(name.into(), (ip, Instant::now()));
        self.send_out(Some(name), SocketAddr::new(ip, port), data);
    }

    fn send_out(&mut self, name: Option<&str>, to: SocketAddr, data: &[u8]) {
        let allowed = match name {
            None => self.is_allowed(Way::Up, to),
            Some(_) => {
                let udp = Command::UdpAssociate;
                self.cx.judge(self.seat, udp, name, Some(to.ip()), to.port()) == Answer::Allow
            }
        };
        if !allowed {
            return self.stats().udp_denied.add(1);
        }
        if name.is_some() && !self.reached.contains(&to.ip()) {
            if self.reached.len() >= NAMES {
                self.reached.remove(0);
            }
            self.reached.push(to.ip());
        }
        let socket = &mut self.outer[usize::from(to.is_ipv6())];
        if socket.is_none() {
            *socket = self.cx.engine.route().udp(to.is_ipv6()).ok();
        }
        let Some(socket) = socket else { return self.stats().udp_dropped.add(1) };
        if !self.seat.admit_packet(Way::Up, data.len()) {
            return self.stats().udp_dropped.add(1);
        }
        let sent = send_now(socket, data, to);
        self.settle(Way::Up, data.len(), sent);
    }

    /// Takes one packet from the world. False if there is none.
    fn poll_outer(&mut self, cx: &mut Task<'_>, family: usize) -> bool {
        match &self.outer[family] {
            Some(socket) if socket.poll_recv_ready(cx).is_ready() => {}
            _ => return false,
        }
        with_buffer(|buf| {
            let Some(socket) = &self.outer[family] else { return };
            if let Ok((len, from)) = socket.try_recv_from(&mut buf[HEAD..]) {
                self.pass_to_client(buf, len, from);
            }
        });
        true
    }

    fn pass_to_client(&mut self, buf: &mut [u8], len: usize, from: SocketAddr) {
        let Some((client, _)) = self.current else { return self.stats().udp_dropped.add(1) };
        if !self.is_allowed(Way::Down, from) && !self.reached.contains(&from.ip().to_canonical()) {
            return self.stats().udp_denied.add(1);
        }
        let header = UdpHeader::new(Target::from(from).normalised()).encode();
        let start = HEAD - header.len();
        if header.len() + len > SENDABLE || !self.seat.admit_packet(Way::Down, len) {
            return self.stats().udp_dropped.add(1);
        }
        buf[start..HEAD].copy_from_slice(&header);
        let sent = send_now(&self.inner, &buf[start..HEAD + len], client);
        self.settle(Way::Down, len, sent);
    }

    /// Counts a packet that was sent, or gives its share back.
    fn settle(&mut self, way: Way, len: usize, sent: io::Result<usize>) {
        if sent.is_ok() {
            self.seat.moved_packet(way, len);
            self.moved[usize::from(way == Way::Down)] += len as u64;
            self.packets += 1;
        } else {
            // A full buffer, or a destination without a route. UDP may lose packets.
            self.seat.give_back(way, len);
            self.stats().udp_dropped.add(1);
        }
    }

    /// Whether the rules allow this address by itself.
    fn is_allowed(&mut self, way: Way, addr: SocketAddr) -> bool {
        let known = &mut self.allowed[usize::from(way == Way::Down)];
        if *known == Some(addr) {
            return true;
        }
        let answer = self.cx.judge(self.seat, Command::UdpAssociate, None, Some(addr.ip()), addr.port());
        if answer == Answer::Allow {
            *known = Some(addr);
        }
        answer == Answer::Allow
    }
}

/// The client's port, on the address its TCP connection came to.
fn inner_socket(local: SocketAddr, ports: Option<&RangeInclusive<u16>>) -> io::Result<UdpSocket> {
    let mut local = without_port(local);
    let Some(ports) = ports else { return udp_socket(local, None) };
    let count = u32::from(*ports.end()).saturating_sub((*ports.start()).into()) + 1;
    // Start anywhere, so that nobody can tell from his own port which one the next client gets.
    let start = RandomState::new().build_hasher().finish() as u32 % count;
    let mut last = io::ErrorKind::AddrInUse.into();
    // If this many in a row are taken, looking further would only keep others waiting.
    for i in 0..count.min(TRIES) {
        local.set_port(ports.start() + ((start + i) % count) as u16);
        match udp_socket(local, None) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = e,
            other => return other,
        }
    }
    Err(last)
}
