//! Kernel pipes for moving data between sockets without copying it through this process.
//!
//! A pipe is only held while a lot of data is on its way. Idle sessions have none.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};

use rustix::pipe::{PipeFlags, SpliceFlags, fcntl_getpipe_size, fcntl_setpipe_size, pipe_with, splice};

/// How much a pipe should hold. Packets from a real network fill a slot of 4 KB with 1.4 KB, so this is
/// about 90 KB of them.
const SIZE: usize = 256 * 1024;
/// Below this, copying is faster. A process that has used up its share of pipe memory gets such pipes.
const SMALLEST: usize = 64 * 1024;
/// Pipes open at the same time. Sessions beyond that are copied. Each takes two file handles. Linux gives a
/// user without special rights 16,384 pages of 4 KB for all pipes together, which is just this many.
const MOST: usize = 256;
/// Unused pipes kept for the next session.
const SPARE: usize = 64;

static OPEN: AtomicUsize = AtomicUsize::new(0);
static UNUSED: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

/// A pipe, and how many bytes are in it.
#[derive(Debug)]
pub(crate) struct Pipe {
    reader: OwnedFd,
    writer: OwnedFd,
    held: usize,
}

impl Pipe {
    /// An empty pipe, or `None` if there are too many already.
    pub(crate) fn get() -> Option<Self> {
        let unused = UNUSED.lock().unwrap_or_else(PoisonError::into_inner).pop();
        unused.or_else(Self::open)
    }

    fn open() -> Option<Self> {
        if OPEN.fetch_add(1, Relaxed) >= MOST {
            OPEN.fetch_sub(1, Relaxed);
            return None;
        }
        let Ok((reader, writer)) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK) else {
            OPEN.fetch_sub(1, Relaxed);
            return None;
        };
        // From here on, dropping it keeps the count right.
        let pipe = Self { reader, writer, held: 0 };
        let _ = fcntl_setpipe_size(&pipe.writer, SIZE);
        (fcntl_getpipe_size(&pipe.writer).ok()? >= SMALLEST).then_some(pipe)
    }

    /// Keeps the pipe for later. One that still holds data is closed instead: the next session must
    /// never see it.
    pub(crate) fn put_back(self) {
        if self.held == 0 {
            let mut unused = UNUSED.lock().unwrap_or_else(PoisonError::into_inner);
            if unused.len() < SPARE {
                unused.push(self);
            }
        }
    }

    pub(crate) const fn held(&self) -> usize {
        self.held
    }

    /// Moves up to `most` bytes from a socket into the empty pipe. Zero means the socket's other side has
    /// finished. "Would block" can only come from the socket.
    pub(crate) fn fill(&mut self, from: impl AsFd, most: usize) -> io::Result<usize> {
        debug_assert_eq!(self.held, 0);
        let flags = SpliceFlags::NONBLOCK | SpliceFlags::MOVE;
        let moved = splice(from, None, &self.writer, None, most, flags)?;
        self.held += moved;
        Ok(moved)
    }

    /// Moves what the pipe holds into a socket, as much as it takes. "Would block" can only come from the
    /// socket.
    pub(crate) fn drain(&mut self, to: impl AsFd) -> io::Result<usize> {
        let flags = SpliceFlags::NONBLOCK | SpliceFlags::MOVE;
        let moved = splice(&self.reader, None, to, None, self.held, flags)?;
        self.held -= moved;
        Ok(moved)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Relaxed);
    }
}
