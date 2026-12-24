//! Reliable, ordered byte streams between two cards.
//!
//! Streams ride inside sealed datagrams and are keyed by (peer card, stream
//! id), never by address, so a transfer carries on across epoch changes.
//!
//! - Data is cut into numbered chunks; the last one carries FIN.
//! - The receiver acks with "next chunk I need" plus a 64-bit bitmap of the
//!   chunks it already holds beyond that (selective ack).
//! - The sender keeps a congestion window: grows on acks (slow start, then
//!   +1 per window), halves on loss. Missing chunks are resent when three
//!   later ones have been acked (fast retransmit) or on timeout.
//!
//! This module does no I/O: the node feeds it frames and sends what it returns.

use ed25519_dalek::VerifyingKey;
use rand::RngCore;
use rand::rngs::OsRng;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

/// Payload bytes per chunk. Leaves room for headers, a first-contact cert, the
/// cipher tag and several routed-envelope layers inside a 1400-byte UDP packet.
pub const CHUNK: usize = 1000;

const F_DATA: u8 = 0x01;
const F_ACK: u8 = 0x02;
const F_RST: u8 = 0x03;
const FIN: u8 = 0x80;

const INIT_CWND: f64 = 10.0;
const MAX_CWND: f64 = 512.0;
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(4);
const MAX_TRIES: u8 = 10;
/// Give up on a peer only after this long without any acknowledgement, so a
/// slow or busy peer isn't mistaken for a dead one.
const GIVE_UP: Duration = Duration::from_secs(30);
const RECV_WINDOW: u32 = 4096;
const IDLE: Duration = Duration::from_secs(60);
const LINGER: Duration = Duration::from_secs(30);

pub type StreamKey = (VerifyingKey, u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// The peer started a stream with us, to this service port.
    Opened { peer: VerifyingKey, id: u32, port: u16 },
    /// The next bytes of the stream, in order.
    Data { peer: VerifyingKey, id: u32, data: Vec<u8> },
    /// The peer finished sending and we have every byte.
    Finished { peer: VerifyingKey, id: u32 },
    /// Everything we wrote, including the finish, has been acknowledged.
    Delivered { peer: VerifyingKey, id: u32 },
    Reset { peer: VerifyingKey, id: u32, reason: &'static str },
}

#[derive(Debug, PartialEq, Eq)]
pub enum StreamError {
    NoSuchStream,
    AlreadyFinished,
}

struct Chunk {
    data: Vec<u8>,
    fin: bool,
    sent: Option<Instant>,
    tries: u8,
    sacked: bool,
    lost: bool,
    fast_done: bool,
}

struct Stream {
    // sending
    next_seq: u32,
    out: BTreeMap<u32, Chunk>,
    wrote_any: bool,
    fin_written: bool,
    fin_acked: bool,
    cwnd: f64,
    ssthresh: f64,
    srtt: Option<Duration>,
    rttvar: Duration,
    // receiving
    expect: u32,
    buf: BTreeMap<u32, (Vec<u8>, bool)>,
    got_any: bool,
    fin_delivered: bool,
    last_activity: Instant,
    last_ack: Instant,
}

impl Stream {
    fn new(now: Instant) -> Self {
        Stream {
            next_seq: 0,
            out: BTreeMap::new(),
            wrote_any: false,
            fin_written: false,
            fin_acked: false,
            cwnd: INIT_CWND,
            ssthresh: MAX_CWND,
            srtt: None,
            rttvar: Duration::ZERO,
            expect: 0,
            buf: BTreeMap::new(),
            got_any: false,
            fin_delivered: false,
            last_activity: now,
            last_ack: now,
        }
    }

    fn rto(&self) -> Duration {
        match self.srtt {
            None => Duration::from_millis(500),
            Some(s) => (s + self.rttvar * 4).clamp(MIN_RTO, MAX_RTO),
        }
    }

    fn sample_rtt(&mut self, rtt: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
            Some(s) => {
                let diff = s.abs_diff(rtt);
                self.rttvar = self.rttvar * 3 / 4 + diff / 4;
                self.srtt = Some(s * 7 / 8 + rtt / 8);
            }
        }
    }

    fn grow(&mut self) {
        self.cwnd += if self.cwnd < self.ssthresh { 1.0 } else { 1.0 / self.cwnd };
        self.cwnd = self.cwnd.min(MAX_CWND);
    }

    fn shrink(&mut self) {
        self.ssthresh = (self.cwnd / 2.0).max(2.0);
        self.cwnd = self.ssthresh;
    }

    /// One acknowledged chunk: RTT sample (Karn: first transmissions only) and window growth.
    fn acked(&mut self, c: &Chunk, now: Instant) {
        if c.tries == 1
            && let Some(t) = c.sent
        {
            self.sample_rtt(now.duration_since(t));
        }
        self.grow();
    }

    /// Closed when both directions are finished, as in TCP: our finish was
    /// acknowledged and the peer's finish arrived. A side that hasn't written
    /// yet may be about to reply (request and response), so it isn't done.
    /// A stream whose other side never finishes is tidied up once idle.
    fn done(&self) -> bool {
        self.fin_acked && self.fin_delivered
    }
}

fn data_frame(id: u32, seq: u32, c: &Chunk) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + c.data.len());
    f.push(F_DATA | if c.fin { FIN } else { 0 });
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&c.data);
    f
}

fn ack_frame(id: u32, cum: u32, sack: u64) -> Vec<u8> {
    let mut f = Vec::with_capacity(17);
    f.push(F_ACK);
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(&cum.to_be_bytes());
    f.extend_from_slice(&sack.to_be_bytes());
    f
}

fn rst_frame(id: u32) -> Vec<u8> {
    let mut f = vec![F_RST];
    f.extend_from_slice(&id.to_be_bytes());
    f
}

#[derive(Default)]
pub struct Streams {
    map: HashMap<StreamKey, Stream>,
    /// Recently closed streams and the final "next chunk" to re-ack late retransmits.
    closed: HashMap<StreamKey, (u32, Instant)>,
    events: Vec<StreamEvent>,
}

impl Streams {
    pub fn open(&mut self, peer: VerifyingKey) -> u32 {
        loop {
            let id = OsRng.next_u32();
            if id != 0 && !self.map.contains_key(&(peer, id)) && !self.closed.contains_key(&(peer, id)) {
                self.map.insert((peer, id), Stream::new(Instant::now()));
                return id;
            }
        }
    }

    pub fn is_open(&self, peer: &VerifyingKey, id: u32) -> bool {
        self.map.contains_key(&(*peer, id))
    }

    pub fn count(&self) -> usize {
        self.map.len()
    }

    pub fn write(&mut self, peer: &VerifyingKey, id: u32, data: &[u8]) -> Result<(), StreamError> {
        let s = self.map.get_mut(&(*peer, id)).ok_or(StreamError::NoSuchStream)?;
        if s.fin_written {
            return Err(StreamError::AlreadyFinished);
        }
        for part in data.chunks(CHUNK) {
            s.out.insert(
                s.next_seq,
                Chunk { data: part.to_vec(), fin: false, sent: None, tries: 0, sacked: false, lost: false, fast_done: false },
            );
            s.next_seq += 1;
            s.wrote_any = true;
        }
        Ok(())
    }

    pub fn finish(&mut self, peer: &VerifyingKey, id: u32) -> Result<(), StreamError> {
        let s = self.map.get_mut(&(*peer, id)).ok_or(StreamError::NoSuchStream)?;
        if s.fin_written {
            return Err(StreamError::AlreadyFinished);
        }
        s.fin_written = true;
        s.out.insert(
            s.next_seq,
            Chunk { data: Vec::new(), fin: true, sent: None, tries: 0, sacked: false, lost: false, fast_done: false },
        );
        s.next_seq += 1;
        Ok(())
    }

    /// Abort a stream. Returns the frame that tells the peer.
    pub fn reset(&mut self, peer: &VerifyingKey, id: u32) -> Option<Vec<u8>> {
        let s = self.map.remove(&(*peer, id))?;
        self.closed.insert((*peer, id), (s.expect, Instant::now()));
        Some(rst_frame(id))
    }

    /// (chunks acknowledged, chunks written) for our side of a stream.
    pub fn progress(&self, peer: &VerifyingKey, id: u32) -> Option<(u32, u32)> {
        let s = self.map.get(&(*peer, id))?;
        Some((s.next_seq - s.out.len() as u32, s.next_seq))
    }

    /// Chunks written on our side that the peer hasn't acknowledged yet:
    /// how much is still queued in memory for this stream.
    pub fn backlog(&self, peer: &VerifyingKey, id: u32) -> Option<usize> {
        Some(self.map.get(&(*peer, id))?.out.len())
    }

    pub fn take_events(&mut self) -> Vec<StreamEvent> {
        std::mem::take(&mut self.events)
    }

    fn close_if_done(&mut self, key: StreamKey, now: Instant) {
        if self.map.get(&key).is_some_and(|s| s.done()) {
            let s = self.map.remove(&key).unwrap();
            self.closed.insert(key, (s.expect, now));
        }
    }

    /// Handle a frame from `peer`. Returns frames to send back to it.
    pub fn on_frame(&mut self, peer: VerifyingKey, f: &[u8], now: Instant) -> Vec<Vec<u8>> {
        if f.len() < 5 {
            return Vec::new();
        }
        let id = u32::from_be_bytes(f[1..5].try_into().unwrap());
        let key = (peer, id);
        match f[0] & !FIN {
            F_DATA if f.len() >= 9 => {
                let seq = u32::from_be_bytes(f[5..9].try_into().unwrap());
                let fin = f[0] & FIN != 0;
                if let Some((final_expect, _)) = self.closed.get(&key) {
                    return vec![ack_frame(id, *final_expect, 0)]; // late retransmit: re-ack
                }
                let s = self.map.entry(key).or_insert_with(|| {
                    self.events.push(StreamEvent::Opened { peer, id, port: 0 });
                    Stream::new(now)
                });
                s.last_activity = now;
                s.got_any = true;
                if seq >= s.expect && seq < s.expect.saturating_add(RECV_WINDOW) {
                    s.buf.entry(seq).or_insert_with(|| (f[9..].to_vec(), fin));
                }
                let mut finished = false;
                while let Some((data, fin)) = s.buf.remove(&s.expect) {
                    s.expect += 1;
                    if !data.is_empty() {
                        self.events.push(StreamEvent::Data { peer, id, data });
                    }
                    if fin {
                        s.fin_delivered = true;
                        finished = true;
                    }
                }
                let mut sack = 0u64;
                for i in 0..64u32 {
                    if s.buf.contains_key(&(s.expect + 1 + i)) {
                        sack |= 1 << i;
                    }
                }
                let ack = ack_frame(id, s.expect, sack);
                if finished {
                    self.events.push(StreamEvent::Finished { peer, id });
                    self.close_if_done(key, now);
                }
                vec![ack]
            }
            F_ACK if f.len() >= 17 => {
                let cum = u32::from_be_bytes(f[5..9].try_into().unwrap());
                let sack = u64::from_be_bytes(f[9..17].try_into().unwrap());
                let Some(s) = self.map.get_mut(&key) else { return Vec::new() };
                s.last_activity = now;
                s.last_ack = now;
                let below: Vec<u32> = s.out.range(..cum).map(|(k, _)| *k).collect();
                for seq in below {
                    let c = s.out.remove(&seq).unwrap();
                    if !c.sacked {
                        s.acked(&c, now);
                    }
                }
                let mut sacked_count = 0;
                for i in 0..64u32 {
                    if sack >> i & 1 == 1 {
                        sacked_count += 1;
                        let seq = cum + 1 + i;
                        let newly = s.out.get_mut(&seq).filter(|c| !c.sacked).map(|c| {
                            c.sacked = true;
                            (c.tries, c.sent)
                        });
                        if let Some((tries, sent)) = newly {
                            if tries == 1
                                && let Some(t) = sent
                            {
                                s.sample_rtt(now.duration_since(t));
                            }
                            s.grow();
                        }
                    }
                }
                // three later chunks arrived but `cum` didn't: assume it was lost
                if sacked_count >= 3 {
                    let lost_now =
                        s.out.get_mut(&cum).filter(|c| c.sent.is_some() && !c.fast_done).map(|c| {
                            c.lost = true;
                            c.fast_done = true;
                        });
                    if lost_now.is_some() {
                        s.shrink();
                    }
                }
                if s.fin_written && !s.fin_acked && s.out.is_empty() {
                    s.fin_acked = true;
                    self.events.push(StreamEvent::Delivered { peer, id });
                    self.close_if_done(key, now);
                }
                Vec::new()
            }
            F_RST => {
                if let Some(s) = self.map.remove(&key) {
                    self.closed.insert(key, (s.expect, now));
                    self.events.push(StreamEvent::Reset { peer, id, reason: "peer reset the stream" });
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Frames due now: retransmissions first, then new chunks within the window.
    pub fn poll_transmit(&mut self, now: Instant) -> Vec<(VerifyingKey, Vec<u8>)> {
        self.closed.retain(|_, (_, t)| now.duration_since(*t) < LINGER);
        let mut out = Vec::new();
        let mut dead = Vec::new();
        for (key, s) in self.map.iter_mut() {
            if s.out.is_empty() {
                if now.duration_since(s.last_activity) > IDLE {
                    dead.push((*key, None));
                }
                continue;
            }
            let rto = s.rto();
            let mut timed_out = false;
            let mut gave_up = false;
            let mut inflight = 0usize;
            for (seq, c) in s.out.iter_mut() {
                if c.sacked {
                    continue;
                }
                let Some(sent) = c.sent else { continue };
                let backoff = (rto * (1u32 << c.tries.saturating_sub(1).min(5))).min(MAX_RTO);
                let expired = now.duration_since(sent) > backoff;
                if c.lost || expired {
                    if c.tries >= MAX_TRIES && now.duration_since(s.last_ack) > GIVE_UP {
                        gave_up = true;
                        break;
                    }
                    timed_out |= expired && !c.lost;
                    out.push((key.0, data_frame(key.1, *seq, c)));
                    c.sent = Some(now);
                    c.tries += 1;
                    c.lost = false;
                }
                inflight += 1;
            }
            if gave_up {
                dead.push((*key, Some("peer stopped answering")));
                continue;
            }
            if timed_out {
                s.shrink();
            }
            let window = s.cwnd as usize;
            for (seq, c) in s.out.iter_mut() {
                if inflight >= window {
                    break;
                }
                if c.sent.is_none() {
                    out.push((key.0, data_frame(key.1, *seq, c)));
                    c.sent = Some(now);
                    c.tries = 1;
                    inflight += 1;
                }
            }
        }
        for (key, reason) in dead {
            let s = self.map.remove(&key).unwrap();
            self.closed.insert(key, (s.expect, now));
            if let Some(reason) = reason {
                self.events.push(StreamEvent::Reset { peer: key.0, id: key.1, reason });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    /// Shuttle frames between two Streams with a drop pattern, no network.
    fn run(drop_every: usize, bytes: usize) -> (Vec<u8>, Vec<StreamEvent>, Vec<StreamEvent>) {
        let (a_id, b_id) = (Identity::generate().public(), Identity::generate().public());
        let (mut a, mut b) = (Streams::default(), Streams::default());
        let id = a.open(b_id);
        let msg: Vec<u8> = (0..bytes).map(|i| (i * 7 % 251) as u8).collect();
        a.write(&b_id, id, &msg).unwrap();
        a.finish(&b_id, id).unwrap();
        let (mut got, mut ea, mut eb) = (Vec::new(), Vec::new(), Vec::new());
        let mut n = 0usize;
        let mut now = Instant::now();
        for _ in 0..5000 {
            now += Duration::from_millis(5);
            for (_, f) in a.poll_transmit(now) {
                n += 1;
                if drop_every > 0 && n.is_multiple_of(drop_every) {
                    continue;
                }
                for back in b.on_frame(a_id, &f, now) {
                    n += 1;
                    if drop_every > 0 && n.is_multiple_of(drop_every) {
                        continue;
                    }
                    a.on_frame(b_id, &back, now);
                }
            }
            for e in b.take_events() {
                if let StreamEvent::Data { data, .. } = &e {
                    got.extend_from_slice(data);
                }
                eb.push(e);
            }
            ea.extend(a.take_events());
            if ea.iter().any(|e| matches!(e, StreamEvent::Delivered { .. })) {
                break;
            }
        }
        assert_eq!(got, msg, "bytes arrive intact and in order");
        (got, ea, eb)
    }

    #[test]
    fn clean_transfer() {
        let (_, ea, eb) = run(0, 200_000);
        assert!(matches!(eb[0], StreamEvent::Opened { .. }));
        assert!(eb.iter().any(|e| matches!(e, StreamEvent::Finished { .. })));
        assert!(ea.iter().any(|e| matches!(e, StreamEvent::Delivered { .. })));
    }

    #[test]
    fn survives_heavy_loss() {
        run(5, 150_000); // every 5th frame dropped, both directions
    }

    #[test]
    fn empty_stream_just_finishes() {
        let (_, ea, _) = run(0, 0);
        assert!(ea.iter().any(|e| matches!(e, StreamEvent::Delivered { .. })));
    }

    #[test]
    fn unreachable_peer_resets() {
        let peer = Identity::generate().public();
        let mut a = Streams::default();
        let id = a.open(peer);
        a.write(&peer, id, b"hello?").unwrap();
        let mut now = Instant::now();
        for _ in 0..400 {
            now += Duration::from_millis(100);
            a.poll_transmit(now); // nothing ever answers
        }
        assert!(a.take_events().iter().any(|e| matches!(e, StreamEvent::Reset { .. })));
        assert!(!a.is_open(&peer, id));
    }

    #[test]
    fn reply_after_the_request_finished() {
        // the client says everything and finishes; the server only then answers
        let (a_id, b_id) = (Identity::generate().public(), Identity::generate().public());
        let (mut a, mut b) = (Streams::default(), Streams::default());
        let id = a.open(b_id);
        a.write(&b_id, id, b"GET file\n").unwrap();
        a.finish(&b_id, id).unwrap();
        let mut now = Instant::now();
        let shuttle = |a: &mut Streams, b: &mut Streams, now: Instant| {
            for (_, f) in a.poll_transmit(now) {
                for back in b.on_frame(a_id, &f, now) {
                    a.on_frame(b_id, &back, now);
                }
            }
            for (_, f) in b.poll_transmit(now) {
                for back in a.on_frame(b_id, &f, now) {
                    b.on_frame(a_id, &back, now);
                }
            }
        };
        for _ in 0..20 {
            now += Duration::from_millis(5);
            shuttle(&mut a, &mut b, now);
        }
        let eb = b.take_events();
        assert!(eb.iter().any(|e| matches!(e, StreamEvent::Finished { .. })), "request fully received");
        assert!(b.is_open(&a_id, id), "still open: the server hasn't answered yet");
        b.write(&a_id, id, b"here it is").unwrap();
        b.finish(&a_id, id).unwrap();
        for _ in 0..20 {
            now += Duration::from_millis(5);
            shuttle(&mut a, &mut b, now);
        }
        let ea = a.take_events();
        assert!(ea.iter().any(|e| matches!(e, StreamEvent::Data { data, .. } if data == b"here it is")));
        assert!(ea.iter().any(|e| matches!(e, StreamEvent::Finished { .. })));
        assert!(!a.is_open(&b_id, id) && !b.is_open(&a_id, id), "both sides done: closed");
    }

    #[test]
    fn write_after_finish_refused() {
        let peer = Identity::generate().public();
        let mut a = Streams::default();
        let id = a.open(peer);
        a.finish(&peer, id).unwrap();
        assert_eq!(a.write(&peer, id, b"x"), Err(StreamError::AlreadyFinished));
    }
}
