//! One plain HTTP request on a connection that could carry many.
//!
//! The first request was checked, and the login for this proxy was taken out of it. What a client sends behind
//! it was not: it can be a request to another site, with the login and that site's cookies. So the target gets
//! the first request and nothing more. The client is told that the connection ends after the answer, and then it
//! does, whatever the target thinks about its own.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rocks5_net::Stream;
use rocks5_proto::Parsed;
use rocks5_proto::http::{Answer, Rest, head_end};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::timeout;

/// The longest head of an answer that is read. A longer one passes unchanged.
const LONGEST_HEAD: usize = 64 * 1024;
/// After this many answers like "100 Continue", nobody looks for the real one any more.
const MOST_INTERIM: usize = 100;
/// How much is thrown away of what a client sends behind its request. After that, it has to wait.
const IGNORED: usize = 1024 * 1024;

/// The client during one plain HTTP request. Reading gives its body, writing takes the answer.
pub(crate) struct OneRequest<'a, C> {
    client: &'a mut C,
    /// What is missing of the request.
    rest: Rest,
    /// The target has all of it.
    delivered: bool,
    /// Bytes behind it, thrown away so far.
    ignored: usize,
    /// It was a `HEAD`, so the answer has no body.
    to_head: bool,
    answer: Part,
    /// How much of the answer's head was searched for its end.
    checked: usize,
    interim: usize,
    /// Written by the target, not yet taken by the client: `out[sent..]`.
    out: Vec<u8>,
    sent: usize,
    /// Told when nothing is left to do.
    done: &'a Notify,
}

/// What comes next of the answer.
enum Part {
    /// Its head. This much is there already.
    Head(Vec<u8>),
    /// Its body. This is missing.
    Body(Rest),
    /// Something that ends when the target hangs up.
    Open,
    /// Nothing.
    Over,
}

impl<'a, C: Stream> OneRequest<'a, C> {
    /// `rest` is what is missing of the body, and `to_head` says whether this is a `HEAD` request.
    pub(crate) fn new(client: &'a mut C, rest: Rest, to_head: bool, done: &'a Notify) -> Self {
        Self {
            client,
            rest,
            delivered: false,
            ignored: 0,
            to_head,
            answer: Part::Head(Vec::new()),
            checked: 0,
            interim: 0,
            out: Vec::new(),
            sent: 0,
            done,
        }
    }

    /// Whether the target has the request, and the client the answer.
    pub(crate) const fn is_complete(&self) -> bool {
        self.delivered && matches!(self.answer, Part::Over) && self.sent == self.out.len()
    }

    /// Gives the client back, to end its connection. Before that, it gets what is there of the answer, if it
    /// takes it within `limit`.
    pub(crate) async fn into_client(mut self, limit: Duration) -> &'a mut C {
        self.give_up_head();
        let _ = timeout(limit, poll_fn(|cx| self.poll_out(cx))).await;
        self.client
    }

    /// Looks whether something is over.
    fn check(&mut self, cx: &mut Context<'_>) {
        if self.is_complete() {
            self.done.notify_one();
        } else if matches!(self.answer, Part::Over) && self.sent == self.out.len() {
            // An answer before the end of the request, such as "log in first". The client may go on, but it
            // has to know that nothing more will come.
            let _ = Pin::new(&mut *self.client).poll_shutdown(cx);
        }
    }

    /// The target has the whole request. What comes now is not for it. Notices when the client hangs up.
    fn poll_behind(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.delivered {
            self.delivered = true;
            self.check(cx);
        }
        while self.ignored < IGNORED {
            let mut bytes = [0; 1024];
            let mut buf = ReadBuf::new(&mut bytes);
            ready!(Pin::new(&mut *self.client).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            self.ignored += buf.filled().len();
        }
        Poll::Pending
    }

    /// Looks at what there is of the answer's head. When it is complete, it goes out with the right words.
    fn read_head(&mut self) {
        let Part::Head(mut all) = std::mem::replace(&mut self.answer, Part::Open) else { return };
        let mut at = 0;
        loop {
            let head = &all[at..];
            let whole = head_end(head, self.checked).is_some();
            if !whole && head.len() < LONGEST_HEAD && is_like_http(head, self.checked) {
                self.checked = head.len();
                all.drain(..at);
                self.answer = Part::Head(all);
                return;
            }
            self.checked = 0;
            // Something else than HTTP/1, or a very long head. The client may know what to do with it.
            let Ok(Parsed::Done(answer, len)) = Answer::parse(head) else { break };
            answer.forward(|part| self.out.extend_from_slice(part));
            at += len;
            if answer.is_interim() && self.interim < MOST_INTERIM {
                // "Go on": the real answer is still to come.
                self.interim += 1;
                continue;
            }
            let Some(mut missing) = answer.body(self.to_head).map(Rest::new) else { break };
            let Ok(mine) = missing.take(&all[at..]) else { break };
            self.out.extend_from_slice(&all[at..at + mine]);
            self.answer = if missing.is_over() { Part::Over } else { Part::Body(missing) };
            return;
        }
        self.out.extend_from_slice(&all[at..]);
    }

    /// The target has hung up, maybe in the middle of its head. The client gets what there is.
    fn give_up_head(&mut self) {
        if let Part::Head(head) = &mut self.answer {
            self.out.append(head);
        }
    }

    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let n = ready!(Pin::new(&mut *self.client).poll_write(cx, &self.out[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        if self.sent > 0 {
            (self.out, self.sent) = (Vec::new(), 0);
        }
        Poll::Ready(Ok(()))
    }

    /// Passes on a piece of the answer, but nothing beyond its end.
    fn poll_answer(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let client = Pin::new(&mut *self.client);
        match &mut self.answer {
            Part::Head(head) => {
                head.extend_from_slice(bytes);
                self.read_head();
                // What the client does not take now goes out with the next write or flush.
                if let Poll::Ready(Err(e)) = self.poll_out(cx) {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(bytes.len()))
            }
            Part::Body(missing) => {
                let mut after = *missing;
                let Ok(mine) = after.take(bytes) else {
                    // Not the chunks it promised. The client will see for itself.
                    self.answer = Part::Open;
                    return client.poll_write(cx, bytes);
                };
                let n = ready!(client.poll_write(cx, &bytes[..mine]))?;
                if n < mine {
                    // These bytes were fine a moment ago, so they are fine again.
                    let _ = missing.take(&bytes[..n]);
                    return Poll::Ready(Ok(n));
                }
                *missing = after;
                if missing.is_over() {
                    self.answer = Part::Over;
                }
                Poll::Ready(Ok(bytes.len()))
            }
            Part::Open => client.poll_write(cx, bytes),
            // More than it promised. Nobody has asked for this.
            Part::Over => Poll::Ready(Ok(bytes.len())),
        }
    }
}

/// Whether this can still become the head of an answer. If not, there is no reason to hold it back.
fn is_like_http(head: &[u8], checked: usize) -> bool {
    const BEGIN: &[u8] = b"HTTP/1.";
    let len = head.len().min(BEGIN.len());
    // A few old servers end their lines with a bare line feed. Then there is no end as we look for it.
    let bare = || head[checked.saturating_sub(1)..].windows(2).any(|two| two == b"\n\n");
    head[..len] == BEGIN[..len] && !bare()
}

impl<C: Stream> AsyncRead for OneRequest<'_, C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.rest.is_over() {
            // The relay reads again only after it has handed over what it got before.
            return this.poll_behind(cx);
        }
        let most = this.rest.at_most().map_or(usize::MAX, |most| usize::try_from(most).unwrap_or(usize::MAX));
        let room = buf.initialize_unfilled_to(most.min(buf.remaining()));
        let mut part = ReadBuf::new(room);
        ready!(Pin::new(&mut *this.client).poll_read(cx, &mut part))?;
        let Ok(mine) = this.rest.take(part.filled()) else {
            // Not the chunks it promised. Where this request ends is anyone's guess now.
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        };
        this.ignored += part.filled().len() - mine;
        buf.advance(mine);
        Poll::Ready(Ok(()))
    }
}

impl<C: Stream> AsyncWrite for OneRequest<'_, C> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.poll_out(cx))?;
        let n = ready!(self.poll_answer(cx, bytes))?;
        self.check(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_out(cx))?;
        self.check(cx);
        Pin::new(&mut *self.client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.give_up_head();
        self.answer = Part::Over;
        ready!(self.poll_out(cx))?;
        self.check(cx);
        Pin::new(&mut *self.client).poll_shutdown(cx)
    }
}

impl<C: Stream> Stream for OneRequest<'_, C> {}
