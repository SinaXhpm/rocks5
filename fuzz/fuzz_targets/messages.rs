//! Any bytes into every SOCKS parser. What is accepted must come back as the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rocks5_proto::{Malformed, Parsed, socks4, socks5};

/// Says "more" only for more than there is, and the same for the message alone as with bytes behind it.
fn check<T: PartialEq + std::fmt::Debug>(
    bytes: &[u8],
    parse: impl Fn(&[u8]) -> Result<Parsed<T>, Malformed>,
    again: impl Fn(&T) -> Option<Vec<u8>>,
) {
    match parse(bytes) {
        Ok(Parsed::Done(value, len)) => {
            assert!(len <= bytes.len());
            assert!(matches!(parse(&bytes[..len]), Ok(Parsed::Done(v, l)) if v == value && l == len));
            if let Some(written) = again(&value) {
                assert!(
                    matches!(parse(&written), Ok(Parsed::Done(v, l)) if v == value && l == written.len())
                );
            }
        }
        Ok(Parsed::Need(total)) => assert!(total > bytes.len() && total <= 600),
        Err(e) => assert!(!e.to_string().is_empty()),
    }
}

fuzz_target!(|bytes: &[u8]| {
    // Results borrow from the input, so compare their debug forms, which hold every public field.
    let text = |value: &dyn std::fmt::Debug| format!("{value:?}");
    macro_rules! each {
        ($($parse:path => $write:expr),* $(,)?) => {$(
            check(
                bytes,
                |b| Ok(match $parse(b)? {
                    Parsed::Done(value, len) => Parsed::Done((text(&value), $write(&value)), len),
                    Parsed::Need(n) => Parsed::Need(n),
                }),
                |(_, written): &(String, Option<Vec<u8>>)| written.clone(),
            );
        )*};
    }
    each! {
        socks5::Greeting::parse => |v: &socks5::Greeting<'_>| Some(v.encode().to_vec()),
        socks5::Choice::parse => |v: &socks5::Choice| Some(v.encode().to_vec()),
        socks5::Login::parse => |v: &socks5::Login<'_>| v.encode().ok().map(|b| b.to_vec()),
        socks5::LoginResult::parse => |v: &socks5::LoginResult| Some(v.encode().to_vec()),
        socks5::Request::parse => |v: &socks5::Request<'_>| Some(v.encode().to_vec()),
        socks5::Reply::parse => |v: &socks5::Reply<'_>| Some(v.encode().to_vec()),
        socks4::Request::parse => |v: &socks4::Request<'_>| v.encode().ok().map(|b| b.to_vec()),
        socks4::Reply::parse => |v: &socks4::Reply| Some(v.encode().to_vec()),
    }
    if let Ok((header, data)) = socks5::UdpHeader::split(bytes) {
        let packet = [&header.encode()[..], data].concat();
        assert_eq!(socks5::UdpHeader::split(&packet), Ok((header, data)));
        let _ = header.target.normalised().to_string();
    }
});
