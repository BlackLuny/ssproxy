//! `ChannelStream`: an `AsyncRead + AsyncWrite` handle over one SSH
//! `direct-tcpip` channel. It shares a bounded buffer with the driver task; a
//! full write buffer or an undrained read queue applies backpressure to that
//! one channel only and never blocks the session.
//!
//! Peer → application is a bounded queue of *owned* chunks moved straight out
//! of the protocol core (no copy); the reader keeps the chunk it is currently
//! serving to itself and touches the shared state only at chunk boundaries.
//!
//! Window credit is returned when a chunk is moved into this queue, not when
//! the application reads it. Returning it on consumption instead was measured
//! to cost 25–35% single-stream throughput: it makes the peer's window an
//! end-to-end control loop through the relay task's scheduling, and every
//! WINDOW_ADJUST then waits on another task getting CPU. The queue is capped
//! (`rx_cap`, plus at most one chunk) so the memory commitment per channel
//! stays `window + rx_cap`; a full queue simply leaves further chunks in the
//! core, un-credited, and the peer stops at its window.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// Channels with application-side work for the driver, deduplicated: a
/// channel is listed at most once until the driver has looked at it.
pub(crate) struct ReadyList {
    list: Mutex<Vec<u32>>,
    driver: Arc<Notify>,
}

impl ReadyList {
    pub fn new(driver: Arc<Notify>) -> Self {
        Self {
            list: Mutex::new(Vec::new()),
            driver,
        }
    }

    /// Move everything queued so far into `ids`, which must be empty. The two
    /// lists trade places, so neither is reallocated per wake-up.
    pub fn take_into(&self, ids: &mut Vec<u32>) {
        debug_assert!(ids.is_empty());
        std::mem::swap(&mut *self.list.lock(), ids);
    }
}

pub(crate) struct ChanShared {
    id: u32,
    /// Peer → application: owned chunks, in order.
    pub to_app: VecDeque<Bytes>,
    pub to_app_bytes: usize,
    /// Every byte the peer will ever send has been queued.
    pub to_app_eof: bool,
    /// The session died; reads fail once the queue is drained.
    pub aborted: bool,
    /// Stop moving chunks in once `to_app_bytes` reaches this.
    pub rx_cap: usize,
    /// The driver left chunks in the core because the queue was full; the
    /// reader signals for a refill once it has drained half the cap.
    pub starved: bool,
    /// Application → peer.
    pub from_app: BytesMut,
    /// Emptied buffer the driver lends the writer while it seals `from_app`.
    /// Only held after a write actually overlapped a seal, so the two buffers
    /// alternate instead of being regrown and freed on every pump (#585).
    pub spare: BytesMut,
    /// Written to since the last idle sweep; see `release_idle`.
    pub wrote: bool,
    pub from_app_fin: bool,
    /// The stream handle was dropped.
    pub dropped: bool,
    /// The channel accepts no more application data.
    pub closed: bool,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    /// Listed in `ready` and not yet visited by the driver.
    pub queued: bool,
    /// Listed in the driver's output-backlog retry list.
    pub out_blocked: bool,
    ready: Arc<ReadyList>,
    pub tx_cap: usize,
}

impl ChanShared {
    pub fn new(id: u32, tx_cap: usize, rx_cap: usize, ready: Arc<ReadyList>) -> Self {
        Self {
            id,
            to_app: VecDeque::new(),
            to_app_bytes: 0,
            to_app_eof: false,
            aborted: false,
            rx_cap,
            starved: false,
            from_app: BytesMut::new(),
            spare: BytesMut::new(),
            wrote: false,
            from_app_fin: false,
            dropped: false,
            closed: false,
            read_waker: None,
            write_waker: None,
            queued: false,
            out_blocked: false,
            ready,
            tx_cap,
        }
    }

    /// Tell the driver this channel has application-side work. A channel
    /// already listed is not re-notified: the driver will get to it.
    pub fn signal(&mut self) {
        if !self.queued {
            self.queued = true;
            self.ready.list.lock().push(self.id);
            self.ready.driver.notify_one();
        }
    }
    /// Idle sweep: free the write buffers of a channel nothing was written to
    /// since the previous sweep. Returns whether it is still in use, i.e.
    /// whether another sweep is needed.
    pub fn release_idle(&mut self) -> bool {
        if std::mem::take(&mut self.wrote) {
            return true;
        }
        if self.from_app.is_empty() {
            self.from_app = BytesMut::new();
        }
        self.spare = BytesMut::new();
        false
    }
    pub fn wake_reader(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
    }
    pub fn wake_writer(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }
    /// Terminal state for a session that is going away: no more writes, and
    /// reads end (with EOF if `clean`, else with an error) once drained.
    pub fn terminate(&mut self, clean: bool) {
        self.closed = true;
        if clean {
            self.to_app_eof = true;
        } else {
            self.aborted = true;
        }
        self.wake_reader();
        self.wake_writer();
    }
}

/// One SSH direct-tcpip channel as a byte stream.
pub struct ChannelStream {
    shared: Arc<Mutex<ChanShared>>,
    /// Chunk currently being served to the reader; owned here, so the shared
    /// state is touched once per chunk rather than once per `poll_read`.
    cur: Bytes,
}

impl ChannelStream {
    pub(crate) fn new(shared: Arc<Mutex<ChanShared>>) -> Self {
        Self {
            shared,
            cur: Bytes::new(),
        }
    }

    /// Load the next non-empty chunk into `cur`; `false` at EOF. An empty
    /// CHANNEL_DATA is legal and skipped: to a borrower it would read as EOF.
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut s = self.shared.lock();
        while let Some(b) = s.to_app.pop_front() {
            s.to_app_bytes -= b.len();
            if s.starved && s.to_app_bytes <= s.rx_cap / 2 {
                s.starved = false;
                s.signal(); // room again: let the driver refill from the core
            }
            if !b.is_empty() {
                drop(s);
                self.cur = b;
                return Poll::Ready(Ok(true));
            }
        }
        if s.to_app_eof {
            return Poll::Ready(Ok(false));
        }
        if s.aborted {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "ssh session ended",
            )));
        }
        s.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if !me.cur.is_empty() {
                let n = me.cur.len().min(buf.remaining());
                buf.put_slice(&me.cur[..n]);
                me.cur.advance(n);
                if me.cur.is_empty() {
                    // An emptied `Bytes` still owns its whole chunk (up to
                    // 32 KiB); a channel that goes quiet must not keep it.
                    me.cur = Bytes::new();
                }
                return Poll::Ready(Ok(()));
            }
            if !ready!(me.poll_chunk(cx))? {
                return Poll::Ready(Ok(())); // EOF, after every queued byte
            }
        }
    }
}

/// Borrow the received chunk instead of copying it out: a relay can write a
/// whole SSH packet's payload to its target in one call. Shares the read
/// position with `AsyncRead`, so the two can be mixed.
impl AsyncBufRead for ChannelStream {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let me = self.get_mut();
        if me.cur.is_empty() {
            ready!(me.poll_chunk(cx))?;
        }
        Poll::Ready(Ok(&me.cur))
    }

    fn consume(self: Pin<&mut Self>, n: usize) {
        let me = self.get_mut();
        debug_assert!(n <= me.cur.len(), "consumed past the borrowed chunk");
        if n >= me.cur.len() {
            me.cur = Bytes::new(); // let go of the chunk's allocation
        } else {
            me.cur.advance(n);
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut s = self.shared.lock();
        if s.closed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "channel closed")));
        }
        let room = s.tx_cap.saturating_sub(s.from_app.len());
        if room == 0 {
            s.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = data.len().min(room);
        s.from_app.extend_from_slice(&data[..n]);
        s.wrote = true;
        s.signal();
        Poll::Ready(Ok(n))
    }

    /// Ready at once: every accepted byte is already queued for the driver,
    /// which was signalled by `poll_write`, and EOF/CLOSE wait for the queue
    /// to drain, so nothing depends on a flush to be delivered.
    ///
    /// Waiting here until the driver had sealed the queue cost ~40% of
    /// single-stream download throughput (#585): relays flush after every
    /// write, so each relay read became its own small SSH packet plus a
    /// relay↔driver round trip, and `tx_cap` never got to batch. Same
    /// contract as russh's `ChannelTx`.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.shared.lock();
        s.from_app_fin = true;
        s.signal();
        Poll::Ready(Ok(()))
    }
}

impl Drop for ChannelStream {
    fn drop(&mut self) {
        let mut s = self.shared.lock();
        s.dropped = true;
        // Nobody will read these; release them immediately rather than
        // waiting for the driver (which may not visit us until the peer CLOSE).
        s.to_app.clear();
        s.to_app_bytes = 0;
        s.signal();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    fn stream(rx_cap: usize, chunks: &[&'static [u8]]) -> ChannelStream {
        let ready = Arc::new(ReadyList::new(Arc::new(Notify::new())));
        let mut s = ChanShared::new(1, 64 * 1024, rx_cap, ready);
        for c in chunks {
            s.to_app_bytes += c.len();
            s.to_app.push_back(Bytes::from_static(c));
        }
        ChannelStream::new(Arc::new(Mutex::new(s)))
    }

    #[tokio::test]
    async fn borrowed_and_copied_reads_share_one_position() {
        let mut s = stream(1024, &[b"abcdef", b"", b"ghi"]);
        let base = s.fill_buf().await.unwrap().as_ptr();
        s.consume(2);
        let rest = s.fill_buf().await.unwrap();
        assert_eq!(rest, b"cdef");
        assert_eq!(rest.as_ptr(), base.wrapping_add(2), "must borrow the chunk, not copy it");
        let mut one = [0u8; 1];
        s.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"c");
        assert_eq!(s.fill_buf().await.unwrap(), b"def");
        s.consume(3);
        // The empty chunk in between is not EOF.
        assert_eq!(s.fill_buf().await.unwrap(), b"ghi");
        s.consume(3);
        s.shared.lock().to_app_eof = true;
        assert!(s.fill_buf().await.unwrap().is_empty());
        assert_eq!(s.read(&mut one).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn borrowed_reads_refill_and_report_abort() {
        let mut s = stream(8, &[b"12345678"]);
        s.shared.lock().starved = true;
        assert_eq!(s.fill_buf().await.unwrap(), b"12345678");
        {
            let g = s.shared.lock();
            assert!(!g.starved && g.queued, "draining the queue must ask the driver for more");
        }
        s.shared.lock().terminate(false);
        // Bytes already borrowed stay readable; the abort shows up after them.
        assert_eq!(s.fill_buf().await.unwrap().len(), 8);
        s.consume(8);
        assert_eq!(s.fill_buf().await.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }
}
