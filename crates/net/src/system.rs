//! Questions to the operating system that are not about one socket.

use std::io;
use std::net::IpAddr;

/// Raises this process's limit of open files to the most it may have, and returns it. Every session
/// needs two. `None` where there is no such limit.
#[must_use]
pub fn raise_open_files() -> Option<u64> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let limit = getrlimit(Resource::Nofile);
        if limit.current != limit.maximum {
            // Not being allowed to is fine: the caller gets the limit that applies.
            let _ = setrlimit(Resource::Nofile, Rlimit { current: limit.maximum, maximum: limit.maximum });
        }
        getrlimit(Resource::Nofile).current
    }
    #[cfg(not(unix))]
    None
}

/// The addresses of this machine's network interfaces.
///
/// # Errors
/// If the operating system does not tell.
pub fn own_addresses() -> io::Result<Vec<IpAddr>> {
    Ok(if_addrs::get_if_addrs()?.into_iter().map(|interface| interface.ip()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn loopback_is_one_of_our_addresses() {
        assert!(own_addresses().unwrap().contains(&Ipv4Addr::LOCALHOST.into()));
    }

    #[cfg(unix)]
    #[test]
    fn the_file_limit_is_known() {
        assert!(raise_open_files().is_none_or(|limit| limit >= 256));
    }
}
