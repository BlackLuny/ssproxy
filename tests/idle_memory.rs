//! Buffers held by quiet sessions and channels. Its own binary with a single
//! test: it counts every live heap byte of the process.

mod common;
use common::*;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;

use ssproxy::driver::{self, IncomingChannel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Live bytes once the client side holds no transport buffers of its own.
fn live(c: &mut Client) -> isize {
    c.conn.shrink_idle();
    LIVE.load(Ordering::Relaxed)
}

/// Let the sweeps run while answering whatever the server sends.
async fn quiet(c: &mut Client) {
    let end = std::time::Instant::now() + Duration::from_millis(1500);
    while std::time::Instant::now() < end {
        c.pump_once().await;
    }
}

/// Keep the session busy on `id` for 1.5 s and return the lowest live count
/// seen between transfers over the last half second.
async fn busy_floor(c: &mut Client, id: u32, payload: &[u8]) -> isize {
    let start = std::time::Instant::now();
    let mut floor = isize::MAX;
    while start.elapsed() < Duration::from_millis(1500) {
        assert!(c.echo_roundtrip(id, payload).await == payload);
        if start.elapsed() > Duration::from_millis(1000) {
            floor = floor.min(live(c));
        }
    }
    floor
}

const CHANNELS: usize = 16;
const BYTES: usize = 1024 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiet_channels_and_sessions_release_their_buffers() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (tx, mut rx) = mpsc::unbounded_channel::<IncomingChannel>();
    // Echo without a long-lived buffer of its own, so what is left is ours.
    tokio::spawn(async move {
        while let Some(ch) = rx.recv().await {
            let mut s = ch.stream;
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                while s.read_exact(&mut first).await.is_ok() {
                    let mut buf = vec![0u8; 16 * 1024];
                    let mut left = BYTES - 1;
                    s.write_all(&first).await.unwrap();
                    while left > 0 {
                        let n = s.read(&mut buf).await.unwrap();
                        s.write_all(&buf[..n]).await.unwrap();
                        left -= n;
                    }
                }
            });
        }
    });
    tokio::spawn(async move {
        let _ = driver::serve(server_io, server_cfg(), hooks(), tx).await;
    });

    let start = LIVE.load(Ordering::Relaxed);
    let mut c = Client::connect(client_io, "proxy", "proxy").await;
    quiet(&mut c).await;
    // Both ends of a session without channels, less the client's own 32 KiB
    // read buffer. The server's read buffer alone used to be another 32 KiB.
    let session = live(&mut c) - start - c.buf.capacity() as isize;
    assert!(session < 28 * 1024, "a quiet session holds {session} bytes");
    let payload: Vec<u8> = (0..BYTES).map(|i| (i % 251) as u8).collect();
    let mut ids = Vec::new();
    for i in 0..CHANNELS {
        ids.push(c.open("h", 1 + i as u16).await);
    }
    // The pipe grows its own buffers on first use; get that out of the way.
    assert!(c.echo_roundtrip(ids[0], &payload).await == payload);
    quiet(&mut c).await;
    let before = live(&mut c);

    for &id in &ids {
        assert!(c.echo_roundtrip(id, &payload).await == payload);
    }
    quiet(&mut c).await;
    let after = live(&mut c);
    let grown = after - before;
    // One 32 KiB chunk or write buffer per channel would already be 512 KiB.
    assert!(grown < 48 * 1024, "{CHANNELS} quiet channels still hold {grown} bytes");

    // A session kept busy by one channel must not pin the buffers of the
    // rest: it holds what it held when only that channel had ever been used.
    let one_used = busy_floor(&mut c, ids[0], &payload).await;
    for &id in &ids {
        assert!(c.echo_roundtrip(id, &payload).await == payload, "traffic after release");
    }
    let all_used = busy_floor(&mut c, ids[0], &payload).await;
    let extra = all_used - one_used;
    assert!(extra < 256 * 1024, "idle channels of a busy session hold {extra} bytes");
}
