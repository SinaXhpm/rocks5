//! A small DNS client: asks given servers for addresses, over UDP and, if an answer does not fit, TCP.
//!
//! It trusts the servers it is told to use, and nobody else: each question goes out from a fresh port with
//! a random number, and an answer counts only if both fit and the question is repeated in it.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rocks5_net::{OutOptions, connect, udp_socket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::BoxFuture;
use crate::lookup::{Found, LookupError, Resolve};
use crate::race::race;

/// Which addresses to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Families {
    /// IPv4 and IPv6.
    #[default]
    Both,
    /// Only IPv4.
    V4,
    /// Only IPv6.
    V6,
}

/// Asks DNS servers directly.
#[derive(Debug, Clone)]
pub struct DnsClient {
    /// The servers, best first. The next one is asked when an answer takes too long.
    pub servers: Vec<SocketAddr>,
    /// Which addresses to ask for.
    pub families: Families,
    /// How questions leave the machine.
    pub out: OutOptions,
}

/// When the next server is asked as well, and when to give up on one.
const NEXT: Duration = Duration::from_millis(400);
const GIVE_UP: Duration = Duration::from_millis(2500);
/// Once one family has answered, how long to wait for the other.
const OTHER_FAMILY: Duration = Duration::from_millis(200);
/// How long to keep an answer with one family missing.
const HALF_ANSWER: Duration = Duration::from_secs(30);
/// The largest answer over UDP that passes every network unfragmented.
const LARGEST: usize = 1232;

const A: u16 = 1;
const AAAA: u16 = 28;

impl Resolve for DnsClient {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
        Box::pin(async move {
            match self.families {
                Families::V4 => self.ask(name, A).await,
                Families::V6 => self.ask(name, AAAA).await,
                Families::Both => self.ask_both(name).await,
            }
        })
    }
}

impl DnsClient {
    async fn ask_both(&self, name: &str) -> Result<Found, LookupError> {
        let (v4, v6) = (self.ask(name, A), self.ask(name, AAAA));
        tokio::pin!(v4, v6);
        let (first, second) = tokio::select! {
            first = &mut v4 => { let second = second(&first, v6).await; (first, second) }
            first = &mut v6 => { let second = second(&first, v4).await; (first, second) }
        };
        match (first, second) {
            (Ok(mut found), Some(Ok(more))) => {
                found.addresses.extend(more.addresses);
                found.keep = found.keep.min(more.keep);
                Ok(found)
            }
            // The other family has no address, which is an answer too.
            (Ok(found), Some(Err(LookupError::NoSuchName))) => Ok(found),
            (Ok(found), _) => Ok(Found { keep: found.keep.min(HALF_ANSWER), ..found }),
            (Err(LookupError::NoSuchName), Some(Ok(found))) => Ok(found),
            (Err(_), Some(Ok(found))) => Ok(Found { keep: found.keep.min(HALF_ANSWER), ..found }),
            (Err(LookupError::NoSuchName), _) | (_, Some(Err(LookupError::NoSuchName))) => {
                Err(LookupError::NoSuchName)
            }
            _ => Err(LookupError::Failed),
        }
    }

    async fn ask(&self, name: &str, kind: u16) -> Result<Found, LookupError> {
        // Two rounds, in case a packet is lost.
        let servers = self.servers.iter().copied().chain(self.servers.iter().copied());
        let answer = race(NEXT, servers.map(|server| self.ask_server(server, name, kind))).await;
        let answer = answer.map_err(|_| LookupError::Failed)?;
        let keep = answer.records.iter().map(|(_, ttl)| *ttl).min().unwrap_or(0);
        if answer.records.is_empty() {
            return Err(LookupError::NoSuchName);
        }
        let addresses = answer.records.into_iter().map(|(ip, _)| ip).collect();
        Ok(Found { addresses, keep: Duration::from_secs(keep.into()) })
    }

    async fn ask_server(&self, server: SocketAddr, name: &str, kind: u16) -> io::Result<Answer> {
        let question = Question::new(name, kind).ok_or(io::ErrorKind::InvalidInput)?;
        timeout(GIVE_UP, async {
            let answer = self.over_udp(server, &question).await?;
            if answer.cut_off { self.over_tcp(server, &question).await } else { Ok(answer) }
        })
        .await?
    }

    async fn over_udp(&self, server: SocketAddr, question: &Question) -> io::Result<Answer> {
        let local: IpAddr =
            if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = udp_socket(SocketAddr::new(local, 0), Some(&self.out))?;
        // A connected socket takes packets from this server only.
        socket.connect(server).await?;
        socket.send(&question.packet).await?;
        let mut buf = [0; LARGEST];
        loop {
            let len = socket.recv(&mut buf).await?;
            // Something else on this port: a late answer, or a guess. Keep waiting for ours.
            if let Some(answer) = question.read(&buf[..len]) {
                return answer;
            }
        }
    }

    async fn over_tcp(&self, server: SocketAddr, question: &Question) -> io::Result<Answer> {
        let mut stream = connect(server, &self.out).await?;
        let mut packet = (question.packet.len() as u16).to_be_bytes().to_vec();
        packet.extend_from_slice(&question.packet);
        stream.write_all(&packet).await?;
        let len = stream.read_u16().await?;
        let mut buf = vec![0; len.into()];
        stream.read_exact(&mut buf).await?;
        question.read(&buf).unwrap_or_else(|| Err(io::ErrorKind::InvalidData.into()))
    }
}

/// Waits for the second family: to the end if the first has nothing, otherwise only a moment.
async fn second<T, E>(
    first: &Result<T, E>,
    second: impl Future<Output = Result<T, E>>,
) -> Option<Result<T, E>> {
    if first.is_err() { Some(second.await) } else { timeout(OTHER_FAMILY, second).await.ok() }
}

/// What a server said.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    records: Vec<(IpAddr, u32)>,
    cut_off: bool,
}

struct Question {
    packet: Vec<u8>,
    /// Where the question ends and the rest begins.
    end: usize,
    kind: u16,
}

const HEADER: usize = 12;

impl Question {
    /// `None` if no DNS packet can hold the name.
    fn new(name: &str, kind: u16) -> Option<Self> {
        let number = RandomState::new().build_hasher().finish() as u16;
        let mut packet = Vec::with_capacity(HEADER + name.len() + 2 + 4 + 11);
        packet.extend_from_slice(&number.to_be_bytes());
        // A standard question that the server should follow to the end; one question, one extra record.
        packet.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        for label in name.trim_end_matches('.').split('.') {
            let len = u8::try_from(label.len()).ok().filter(|len| (1..=63).contains(len))?;
            packet.push(len);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        if packet.len() > HEADER + 255 {
            return None;
        }
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&[0, 1]);
        let end = packet.len();
        // EDNS: we take answers up to this size.
        let [high, low] = (LARGEST as u16).to_be_bytes();
        packet.extend_from_slice(&[0, 0, 41, high, low, 0, 0, 0, 0, 0, 0]);
        Some(Self { packet, end, kind })
    }

    /// Reads an answer. `None` if it does not belong to this question, an error if the server refused or
    /// sent nonsense.
    fn read(&self, bytes: &[u8]) -> Option<io::Result<Answer>> {
        let header = bytes.first_chunk::<HEADER>()?;
        if header[..2] != self.packet[..2] || header[2] & 0x80 == 0 {
            return None;
        }
        let nonsense = || Some(Err(io::ErrorKind::InvalidData.into()));
        match header[3] & 0x0f {
            // "No such name" is an answer like any other, without records.
            0 | 3 => {}
            // Some servers leave the question out when they refuse.
            _ => return nonsense(),
        }
        let question = bytes.get(HEADER..self.end)?;
        if !question.eq_ignore_ascii_case(&self.packet[HEADER..self.end]) {
            return None;
        }
        let cut_off = header[2] & 0x02 != 0;
        let count = u16::from_be_bytes([header[6], header[7]]);
        let mut records = Vec::new();
        let mut rest = &bytes[self.end..];
        for _ in 0..count {
            let Some((kind, ttl, data, after)) = read_record(rest) else {
                return if cut_off { Some(Ok(Answer { records, cut_off })) } else { nonsense() };
            };
            rest = after;
            let ip = match kind {
                A => <[u8; 4]>::try_from(data).ok().map(|ip| IpAddr::V4(ip.into())),
                AAAA => <[u8; 16]>::try_from(data).ok().map(|ip| IpAddr::V6(ip.into())),
                _ => None,
            };
            if let Some(ip) = ip.filter(|_| kind == self.kind) {
                records.push((ip, ttl));
            }
        }
        Some(Ok(Answer { records, cut_off }))
    }
}

/// Type, time to live and data of the first record, and what follows it.
fn read_record(bytes: &[u8]) -> Option<(u16, u32, &[u8], &[u8])> {
    let mut rest = bytes;
    loop {
        match rest.split_first()? {
            (0, after) => {
                rest = after;
                break;
            }
            // A pointer to a name elsewhere, always the last part. The name itself does not matter.
            (len, after) if len & 0xc0 == 0xc0 => {
                rest = after.get(1..)?;
                break;
            }
            (len, after) if len & 0xc0 == 0 => rest = after.get(usize::from(*len)..)?,
            _ => return None,
        }
    }
    let (head, rest) = rest.split_first_chunk::<10>()?;
    let [k1, k0, _, _, t3, t2, t1, t0, l1, l0] = *head;
    let (data, rest) = rest.split_at_checked(u16::from_be_bytes([l1, l0]).into())?;
    Some((u16::from_be_bytes([k1, k0]), u32::from_be_bytes([t3, t2, t1, t0]), data, rest))
}

impl Resolve for Arc<DnsClient> {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
        (**self).lookup(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, UdpSocket};

    /// The answer to a question: a CNAME, then the given addresses.
    fn answer(question: &[u8], code: u8, cut_off: bool, addresses: &[IpAddr]) -> Vec<u8> {
        let end = HEADER + question[HEADER..].iter().position(|b| *b == 0).unwrap() + 5;
        let mut out = question[..end].to_vec();
        out[2] = 0x81 | if cut_off { 2 } else { 0 };
        out[3] = 0x80 | code;
        out[7] = addresses.len() as u8 + 1;
        out[11] = 0;
        out.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 3, 1, b'x', 0]);
        for ip in addresses {
            let (kind, data) = match ip {
                IpAddr::V4(ip) => (A as u8, ip.octets().to_vec()),
                IpAddr::V6(ip) => (AAAA as u8, ip.octets().to_vec()),
            };
            out.extend_from_slice(&[1, b'x', 0, 0, kind, 0, 1, 0, 0, 1, 0, 0, data.len() as u8]);
            out.extend_from_slice(&data);
        }
        out
    }

    #[test]
    fn packets() {
        let question = Question::new("www.Example.org.", A).unwrap();
        assert_eq!(&question.packet[HEADER..question.end], b"\x03www\x07Example\x03org\x00\x00\x01\x00\x01");
        let (one, six) = (IpAddr::from([192, 0, 2, 1]), "2001:db8::1".parse().unwrap());
        let good = answer(&question.packet, 0, false, &[one, six]);
        // An address of the other family was not asked for.
        let wanted = Answer { records: vec![(one, 256)], cut_off: false };
        assert_eq!(question.read(&good).unwrap().unwrap(), wanted);
        // The server may write the name in other letters.
        let lower = [&good[..2], &good[2..].to_ascii_lowercase()].concat();
        assert_eq!(question.read(&lower).unwrap().unwrap().records.len(), 1);
        for len in 0..good.len() {
            assert!(question.read(&good[..len]).is_none_or(|answer| answer.is_err()), "{len}");
        }
        let cut = answer(&question.packet, 0, true, &[one, one]);
        assert!(question.read(&cut[..cut.len() - 3]).unwrap().unwrap().cut_off);
        assert!(question.read(&answer(&question.packet, 2, false, &[])).unwrap().is_err());
        // Someone else's number, someone else's question.
        let mut other = good.clone();
        other[0] ^= 1;
        assert!(question.read(&other).is_none());
        assert!(Question::new("www.example.net", A).unwrap().read(&good).is_none());

        for bad in ["", ".", "a..b", &"a".repeat(64), &["abcdefgh"; 32].join(".")] {
            assert!(Question::new(bad, A).is_none(), "{bad}");
        }
    }

    #[test]
    fn random_answers_do_not_crash_it() {
        let question = Question::new("a.example", A).unwrap();
        let good = answer(&question.packet, 0, false, &[IpAddr::from([192, 0, 2, 1]); 3]);
        let mut random = 1u64;
        for _ in 0..200_000 {
            let mut bytes = good.clone();
            for _ in 0..3 {
                random =
                    random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let at = (random >> 33) as usize % bytes.len();
                bytes[at] = (random >> 56) as u8;
            }
            bytes.truncate((random >> 20) as usize % (bytes.len() + 1));
            let _ = question.read(&bytes);
        }
    }

    /// A server that answers on UDP and TCP with whatever `say` returns, or not at all.
    async fn server(say: impl Fn(&[u8], bool) -> Option<Vec<u8>> + Send + Sync + 'static) -> SocketAddr {
        // One port for both. Something else may hold that number for TCP already; then take another one.
        let mut tries = 0;
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            match TcpListener::bind(udp.local_addr().unwrap()).await {
                Ok(tcp) => break (udp, tcp),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries < 100 => tries += 1,
                Err(e) => panic!("{e}"),
            }
        };
        let addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            loop {
                tokio::select! {
                    got = udp.recv_from(&mut buf) => {
                        let (len, from) = got.unwrap();
                        if let Some(answer) = say(&buf[..len], false) {
                            udp.send_to(&answer, from).await.unwrap();
                        }
                    }
                    got = tcp.accept() => {
                        let mut stream = got.unwrap().0;
                        let len = stream.read_u16().await.unwrap();
                        stream.read_exact(&mut buf[..len.into()]).await.unwrap();
                        let answer = say(&buf[..len.into()], true).unwrap();
                        stream.write_u16(answer.len() as u16).await.unwrap();
                        stream.write_all(&answer).await.unwrap();
                    }
                }
            }
        });
        addr
    }

    fn is_v6(question: &[u8]) -> bool {
        question[question.iter().skip(HEADER).position(|b| *b == 0).unwrap() + HEADER + 2] == AAAA as u8
    }

    fn client(servers: &[SocketAddr]) -> DnsClient {
        DnsClient { servers: servers.to_vec(), families: Families::Both, out: OutOptions::default() }
    }

    #[tokio::test]
    async fn both_families_and_the_fallbacks() {
        let (one, six): (IpAddr, IpAddr) = ([192, 0, 2, 1].into(), "2001:db8::1".parse().unwrap());
        let good = server(move |q, _| Some(answer(q, 0, false, &[if is_v6(q) { six } else { one }]))).await;
        let mut found = client(&[good]).lookup("a.example").await.unwrap();
        found.addresses.sort();
        assert_eq!(found, Found { addresses: vec![one, six], keep: Duration::from_secs(256) });

        // One silent server, one that fails: the third answers, and soon.
        let silent = server(|_, _| None).await;
        let failing = server(|q, _| Some(answer(q, 2, false, &[]))).await;
        let begin = std::time::Instant::now();
        assert!(client(&[silent, failing, good]).lookup("a.example").await.is_ok());
        assert!(begin.elapsed() < GIVE_UP, "{:?}", begin.elapsed());

        // Too long for UDP.
        let long = server(move |q, tcp| {
            let all: Vec<IpAddr> = (0..200).map(|i| [192, 0, 2, i].into()).collect();
            Some(if tcp { answer(q, 0, false, &all) } else { answer(q, 0, true, &all[..3]) })
        })
        .await;
        let only_v4 = DnsClient { families: Families::V4, ..client(&[long]) };
        assert_eq!(only_v4.lookup("a.example").await.unwrap().addresses.len(), 200);

        // No IPv6 answer at all: go on with IPv4 after a moment.
        let half = server(move |q, _| (!is_v6(q)).then(|| answer(q, 0, false, &[one]))).await;
        let begin = std::time::Instant::now();
        let found = client(&[half]).lookup("a.example").await.unwrap();
        assert_eq!(found, Found { addresses: vec![one], keep: HALF_ANSWER });
        assert!(begin.elapsed() < GIVE_UP, "{:?}", begin.elapsed());

        let none = server(|q, _| Some(answer(q, 3, false, &[]))).await;
        assert_eq!(client(&[none]).lookup("a.example").await, Err(LookupError::NoSuchName));
        assert_eq!(client(&[failing]).lookup("a.example").await, Err(LookupError::Failed));
        assert_eq!(client(&[]).lookup("a.example").await, Err(LookupError::Failed));
    }
}
