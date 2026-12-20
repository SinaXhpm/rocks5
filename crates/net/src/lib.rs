//! The socket side of rocks5: listeners that stay calm under load, outgoing connections, and the relay
//! that carries data between two streams.
//!
//! Nothing here knows about SOCKS or accounts. There is no `unsafe` code.

mod listen;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod pipe;
mod relay;
mod socket;
mod stream;
mod system;

pub use listen::{ListenOptions, Listener};
pub use relay::{
    BUFFER, Ended, Gate, Open, Permit, RelayOptions, Watch, Way, Why, close_gently, cut_off, relay,
    step_back, with_buffer,
};
pub use socket::{Keepalive, OutOptions, TcpOptions, connect, send_now, udp_socket};
pub use stream::{Any, Stream};
pub use system::{own_addresses, raise_open_files};
