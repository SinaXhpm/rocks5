//! Any bytes as an HTTP proxy request, its body, and an answer. What we pass on must be one clean message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rocks5_proto::{Parsed, http};

/// A head as it was written by us: the first line and the headers.
fn read(sent: &[u8]) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    // Nothing a client writes may turn into a second message or a second set of headers.
    assert_eq!(http::head_end(sent, 0), Some(sent.len()));
    let mut rest = &sent[..sent.len() - 2];
    let mut lines = Vec::new();
    while !rest.is_empty() {
        let end = rest.windows(2).position(|two| two == b"\r\n").unwrap();
        assert!(!rest[..end].iter().any(|b| matches!(b, b'\r' | b'\n' | 0)));
        lines.push(rest[..end].to_vec());
        rest = &rest[end + 2..];
    }
    let first = lines.remove(0);
    let split = |line: Vec<u8>| {
        let colon = line.iter().position(|b| *b == b':').unwrap();
        (String::from_utf8(line[..colon].to_vec()).unwrap().to_lowercase(), line[colon + 1..].to_vec())
    };
    (first, lines.into_iter().map(split).collect())
}

/// How many bytes belong to the request, and whether it is complete. The pieces they come in must not matter.
fn follow(body: http::Body, bytes: &[u8], step: usize) -> Option<(usize, bool)> {
    let (mut rest, mut taken) = (http::Rest::new(body), 0);
    for piece in bytes.chunks(step) {
        let mine = rest.take(piece).ok()?;
        taken += mine;
        if mine < piece.len() {
            assert!(rest.is_over());
            break;
        }
    }
    Some((taken, rest.is_over()))
}

fuzz_target!(|bytes: &[u8]| {
    if let Ok(Parsed::Done(answer, _)) = http::Answer::parse(bytes) {
        let mut sent = Vec::new();
        answer.forward(|part| sent.extend_from_slice(part));
        let (_, headers) = read(&sent);
        let says: Vec<_> = headers.iter().filter(|(name, _)| name == "connection").collect();
        assert_eq!(says.len(), usize::from(!answer.is_interim()));
        assert!(says.iter().all(|(_, value)| value == b" close"));
        let again = http::Answer::parse(&sent);
        assert!(matches!(again, Ok(Parsed::Done(a, l)) if a.status() == answer.status() && l == sent.len()));
    }

    let Ok(Parsed::Done(request, len)) = http::Request::parse(bytes) else { return };
    assert_eq!(http::head_end(bytes, 0), Some(len));
    let mut buf = [0; http::MAX_LOGIN];
    let _ = request.login(&mut buf);
    let http::Kind::Forward(_) = request.kind() else { return };
    let mut sent = Vec::new();
    request.forward(|part| sent.extend_from_slice(part));
    let (first, headers) = read(&sent);
    let first = String::from_utf8(first).unwrap();
    assert!(first.starts_with(request.method()) && first.contains(" HTTP/1."));
    assert_eq!(first.split(' ').count(), 3);
    let count = |name: &str| headers.iter().filter(|(n, _)| n == name).count();
    assert_eq!((count("host"), count("connection"), count("proxy-authorization")), (1, 1, 0));
    // The target must see the same end as we do.
    assert_eq!(count("transfer-encoding"), usize::from(request.body() == http::Body::Chunked));
    let behind = &bytes[len..];
    let whole = follow(request.body(), behind, behind.len().max(1));
    for step in [1, 2, 3, 7] {
        assert_eq!(follow(request.body(), behind, step), whole, "{step}");
    }
    if let http::Body::Length(length) = request.body() {
        let mine = behind.len().min(usize::try_from(length).unwrap_or(usize::MAX));
        assert_eq!(whole, Some((mine, mine as u64 == length)));
    }
});
