//! Receive window growth, on a simulated path: core to core, with a fixed
//! delay per direction counted in ticks and no real clock, so the numbers are
//! exact and do not depend on the machine.

mod common;
use common::*;

use std::collections::VecDeque;
use std::sync::Arc;

use ssproxy::config::{ClientConfig, ServerConfig};
use ssproxy::core::{Connection, Event};
use ssproxy::hostkey::HostKey;

const MIB: u64 = 1024 * 1024;
const ONE_WAY: usize = 50;
const RTT: usize = 2 * ONE_WAY;

struct Path {
    c: Connection,
    s: Connection,
    up: VecDeque<Vec<u8>>,
    down: VecDeque<Vec<u8>>,
    /// Upstream bytes the path carries per tick.
    rate: usize,
    /// Server-side id of the last channel opened through the path.
    opened: Option<u32>,
}

impl Path {
    fn new(sc: ServerConfig, rate: usize) -> (Self, u32, u32) {
        let mut c = Connection::client(Arc::new(ClientConfig::new("proxy", "proxy")));
        let mut s = Connection::server(Arc::new(sc));
        core_handshake(&mut c, &mut s, false);
        let cch = c.open_direct_tcpip("h", 1).unwrap();
        let sch = core_handshake(&mut c, &mut s, true).unwrap();
        while c.send_capacity(cch) == 0 {
            xfer(&mut s, &mut c);
            c.process_in().unwrap();
        }
        let up = (0..ONE_WAY).map(|_| Vec::new()).collect();
        let down = (0..ONE_WAY).map(|_| Vec::new()).collect();
        (Self { c, s, up, down, rate, opened: None }, cch, sch)
    }

    fn take(conn: &mut Connection, max: usize) -> Vec<u8> {
        let b = conn.out_pending();
        let b = b[..b.len().min(max)].to_vec();
        conn.consume_out(b.len());
        b
    }

    /// One tick: a bulk sender on `cch`, an application that reads
    /// up to `read` bytes. Returns the payload bytes delivered.
    fn tick(&mut self, cch: u32, sch: u32, read: usize) -> u64 {
        const DATA: [u8; 32 * 1024] = [7; 32 * 1024];
        while self.c.send_data(cch, &DATA).unwrap() > 0 {}
        self.up.push_back(Self::take(&mut self.c, self.rate));
        self.down.push_back(Self::take(&mut self.s, usize::MAX));
        let u = self.up.pop_front().unwrap();
        self.s.read_buf_mut().extend_from_slice(&u);
        self.s.process_in().unwrap();
        let d = self.down.pop_front().unwrap();
        self.c.read_buf_mut().extend_from_slice(&d);
        self.c.process_in().unwrap();
        while self.c.pop_event().is_some() {}
        while let Some(ev) = self.s.pop_event() {
            if let Event::OpenDirectTcpIp { local_id, .. } = ev {
                self.s.accept_channel(local_id).unwrap();
                self.opened = Some(local_id);
            }
        }
        let mut got = 0;
        while got < read {
            let Some(n) = self.s.inbound_front(sch).map(|b| b.len().min(read - got)) else { break };
            self.s.consume_inbound(sch, n);
            got += n;
        }
        got as u64
    }

    fn run(&mut self, cch: u32, sch: u32, rtts: usize) -> u64 {
        (0..rtts * RTT).map(|_| self.tick(cch, sch, usize::MAX)).sum()
    }
}

fn cfg(f: impl FnOnce(&mut ServerConfig)) -> ServerConfig {
    let mut sc = ServerConfig::new(HostKey::generate());
    sc.methods.publickey = false;
    f(&mut sc);
    sc
}

/// Growth switched on, up to 16 MiB; it is off by default.
fn growing(f: impl FnOnce(&mut ServerConfig)) -> ServerConfig {
    cfg(|sc| {
        sc.base.window_max = 16 * MIB as u32;
        f(sc);
    })
}

#[test]
fn windows_grow_only_when_enabled() {
    // By default one 2 MiB window per round trip, whatever the path could do.
    let (mut p, c, s) = Path::new(cfg(|_| {}), usize::MAX);
    p.run(c, s, 12);
    let fixed = p.run(c, s, 10) / 10;
    assert_eq!(p.s.channel_recv_max(s) as u64, 2 * MIB);
    assert!(fixed <= 2 * MIB + 64 * 1024, "{fixed} bytes per RTT");

    let (mut p, c, s) = Path::new(growing(|_| {}), usize::MAX);
    p.run(c, s, 12);
    assert_eq!(p.s.channel_recv_max(s) as u64, 16 * MIB);
    let grown = p.run(c, s, 10) / 10;
    assert!(grown > 7 * fixed, "{grown} bytes per RTT, was {fixed}");
}

#[test]
fn slow_path_and_lagging_application_keep_the_initial_window() {
    // ~0.8 MiB per round trip: the 2 MiB window is not the limit.
    let (mut p, c, s) = Path::new(growing(|_| {}), 8 * 1024);
    p.run(c, s, 30);
    assert_eq!(p.s.channel_recv_max(s) as u64, 2 * MIB);

    // Nobody reads: the peer stops after one window and stays there.
    let (mut p, c, s) = Path::new(growing(|_| {}), usize::MAX);
    for _ in 0..10 * RTT {
        p.tick(c, s, 0);
    }
    assert_eq!(p.s.channel_recv_max(s) as u64, 2 * MIB);

    // The application sets the pace, at 0.6 of a window per round trip.
    let (mut p, c, s) = Path::new(growing(|_| {}), usize::MAX);
    for _ in 0..30 * RTT {
        p.tick(c, s, 12_500);
    }
    assert_eq!(p.s.channel_recv_max(s) as u64, 2 * MIB);
}

#[test]
fn growth_stops_at_half_the_budget_and_is_returned_on_close() {
    let (mut p, c, s) = Path::new(growing(|sc| sc.base.window_budget = 16 * MIB), usize::MAX);
    p.run(c, s, 20);
    assert_eq!(p.s.channel_recv_max(s) as u64, 8 * MIB);
    // Room is left for a full-size window on the next channel.
    let c2 = p.c.open_direct_tcpip("h", 2).unwrap();
    p.run(c, s, 3);
    let s2 = p.opened.expect("second channel accepted");
    assert_eq!(p.s.channel_recv_max(s2) as u64, 2 * MIB);
    // Closing the grown channel gives its whole window back, so the other one
    // can grow in turn.
    p.c.send_close(c).unwrap();
    p.run(c, s, 3); // what was in flight still has to be read
    assert!(!p.s.channel_alive(s));
    p.run(c2, s2, 20);
    assert_eq!(p.s.channel_recv_max(s2) as u64, 8 * MIB);
}

/// Bulk upload across rekeys: probes must neither be sent inside a key
/// exchange nor get lost around one, and every byte still arrives.
#[test]
fn growth_survives_rekeys() {
    let (mut p, c, s) = Path::new(growing(|sc| sc.base.rekey_bytes = 5 * MIB), usize::MAX);
    let got = p.run(c, s, 60);
    assert!(p.s.channel_recv_max(s) as u64 > 2 * MIB);
    assert!(got > 60 * 2 * MIB, "{got}");
}

/// A channel opened at `window_floor` because the budget was spent, after the
/// channels that spent it have closed.
fn floor_channel_after_budget_returns(sc: ServerConfig) -> u32 {
    // A finite rate: a window this small must not arrive all in one tick, or
    // the probe is answered before the data its credit allows.
    let (mut p, c, s) = Path::new(sc, 64 * 1024);
    let mut open = |p: &mut Path, port| {
        let id = p.c.open_direct_tcpip("h", port).unwrap();
        p.run(c, s, 3);
        (id, p.opened.take().expect("channel accepted"))
    };
    let (c2, s2) = open(&mut p, 2);
    let (c3, s3) = open(&mut p, 3);
    assert_eq!(p.s.channel_recv_max(s2) as u64, 2 * MIB);
    assert_eq!(p.s.channel_recv_max(s3), 256 * 1024);
    p.c.send_close(c).unwrap();
    p.c.send_close(c2).unwrap();
    p.run(c, s, 3);
    assert!(!p.s.channel_alive(s) && !p.s.channel_alive(s2));
    p.run(c3, s3, 20);
    p.s.channel_recv_max(s3)
}

#[test]
fn fixed_windows_stay_fixed_for_floor_channels_too() {
    let budget = |sc: &mut ServerConfig| sc.base.window_budget = 4 * MIB;
    assert_eq!(floor_channel_after_budget_returns(cfg(budget)), 256 * 1024);
    // With growth on, the same channel does recover.
    assert_eq!(floor_channel_after_budget_returns(growing(budget)) as u64, 2 * MIB);
}
