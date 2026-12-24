//! One interface for programs that use epochnet, whether they run their own
//! node ([`Local`]) or share the machine's node through the daemon
//! ([`crate::daemon::Client`]). Apps written against [`Net`] work both ways.
//!
//! A program `listen`s on service ports; streams and port datagrams that
//! arrive for ports nobody listens on are refused.

use crate::stream::StreamEvent;
use crate::{ClaimResult, EchoReply, Node, parse_card};
use ed25519_dalek::VerifyingKey;
use std::collections::HashSet;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Well-known service ports. Any u16 works; these are just agreed on.
pub mod ports {
    /// Plain streams and datagrams: `epochnet node` chat and `/send`.
    pub const DEFAULT: u16 = 0;
    pub const FILES: u16 = 21;
    pub const SPEED: u16 = 5201;
    pub const IRC: u16 = 6667;

    /// A port from a number or one of the names above.
    pub fn parse(s: &str) -> Option<u16> {
        match s {
            "default" => Some(DEFAULT),
            "files" => Some(FILES),
            "speed" => Some(SPEED),
            "irc" => Some(IRC),
            n => n.parse().ok(),
        }
    }

    pub fn name(p: u16) -> String {
        match p {
            DEFAULT => "default".into(),
            FILES => "files".into(),
            SPEED => "speed".into(),
            IRC => "irc".into(),
            n => n.to_string(),
        }
    }
}

/// A datagram that arrived on one of our ports.
#[derive(Debug, Clone)]
pub struct Datagram {
    pub from: VerifyingKey,
    pub port: u16,
    pub src_port: u16,
    pub hops: u8,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub enum NetEvent {
    Stream(StreamEvent),
    Dgram(Datagram),
    Echo(EchoReply),
    Claim(ClaimResult),
}

pub type NetResult<T> = Result<T, String>;

pub trait Net {
    /// Our card (for a daemon client, the shared node's card).
    fn card(&self) -> VerifyingKey;
    /// Move packets for a moment. Call it in every loop.
    fn step(&mut self);
    fn take_events(&mut self) -> Vec<NetEvent>;
    /// Accept streams and datagrams for this port.
    fn listen(&mut self, port: u16) -> NetResult<()>;
    /// A card from "name.ek" or a full card, made reachable. Blocks (while
    /// still moving packets) for up to about 20 s.
    fn reach(&mut self, who: &str) -> NetResult<VerifyingKey>;
    fn open(&mut self, peer: &VerifyingKey, port: u16) -> NetResult<u32>;
    fn write(&mut self, peer: &VerifyingKey, id: u32, data: &[u8]) -> NetResult<()>;
    fn finish(&mut self, peer: &VerifyingKey, id: u32) -> NetResult<()>;
    fn reset(&mut self, peer: &VerifyingKey, id: u32);
    /// Bytes written to a stream and not yet acknowledged; `None` once it's gone.
    fn backlog(&mut self, peer: &VerifyingKey, id: u32) -> Option<usize>;
    fn send_dgram(&mut self, peer: &VerifyingKey, port: u16, src_port: u16, data: &[u8]) -> NetResult<()>;
    /// Send an echo request; replies come as `NetEvent::Echo`.
    fn ping(&mut self, peer: &VerifyingKey, id: u32, size: usize) -> NetResult<()>;
    /// Register a name for this node; the outcome comes as `NetEvent::Claim`.
    fn claim(&mut self, name: &str) -> NetResult<()>;
    fn release(&mut self, name: &str) -> NetResult<()>;
    /// The node itself, if this is a program's own node.
    fn into_local(self: Box<Self>) -> Option<Local> {
        None
    }
}

/// A program running its own node.
pub struct Local {
    pub node: Node,
    listening: HashSet<u16>,
    queue: Vec<NetEvent>,
    refused: HashSet<(VerifyingKey, u32)>,
}

impl Local {
    pub fn new(node: Node) -> Self {
        Local { node, listening: HashSet::new(), queue: Vec::new(), refused: HashSet::new() }
    }

    /// Like `listen`, but every port: for programs that sort streams themselves.
    pub fn listen_all(&mut self) {
        self.listening.clear();
        self.listening.insert(u16::MAX);
    }

    fn accepts(&self, port: u16) -> bool {
        self.listening.contains(&port) || self.listening.contains(&u16::MAX)
    }
}

impl Net for Local {
    fn card(&self) -> VerifyingKey {
        self.node.public()
    }

    fn step(&mut self) {
        let _ = self.node.tick();
        for r in self.node.poll().unwrap_or_default() {
            if self.accepts(r.port) {
                let d = Datagram { from: r.from, port: r.port, src_port: r.src_port, hops: r.hops, data: r.data };
                self.queue.push(NetEvent::Dgram(d));
            }
        }
        for c in self.node.take_claim_results() {
            self.queue.push(NetEvent::Claim(c));
        }
        for e in self.node.take_echo_replies() {
            self.queue.push(NetEvent::Echo(e));
        }
        sleep(Duration::from_millis(1));
    }

    fn take_events(&mut self) -> Vec<NetEvent> {
        let mut out = std::mem::take(&mut self.queue);
        for e in self.node.take_stream_events() {
            let conn = match &e {
                StreamEvent::Opened { peer, id, .. }
                | StreamEvent::Data { peer, id, .. }
                | StreamEvent::Finished { peer, id }
                | StreamEvent::Delivered { peer, id }
                | StreamEvent::Reset { peer, id, .. } => (*peer, *id),
            };
            if let StreamEvent::Opened { peer, id, port } = e
                && !self.accepts(port)
            {
                self.node.stream_reset(&peer, id);
                self.refused.insert((peer, id));
                continue;
            }
            if self.refused.contains(&conn) {
                if matches!(e, StreamEvent::Reset { .. } | StreamEvent::Finished { .. }) {
                    self.refused.remove(&conn);
                }
                continue;
            }
            out.push(NetEvent::Stream(e));
        }
        if self.refused.len() > 4096 {
            self.refused.clear();
        }
        out
    }

    fn listen(&mut self, port: u16) -> NetResult<()> {
        self.listening.insert(port);
        Ok(())
    }

    fn reach(&mut self, who: &str) -> NetResult<VerifyingKey> {
        let card = if let Some(name) = who.strip_suffix(".ek") {
            self.node.resolve_name(name).map_err(|_| format!("{who} isn't a valid name"))?;
            let t = Instant::now();
            loop {
                self.step();
                if let Some(r) = self.node.take_name_results().into_iter().find(|r| r.name == name) {
                    match r.holder {
                        Some(c) => break c,
                        None if t.elapsed() < Duration::from_secs(15) => {
                            sleep(Duration::from_millis(500)); // maybe it's still being claimed
                            let _ = self.node.resolve_name(name);
                        }
                        None => return Err(format!("nobody holds {who}")),
                    }
                }
                if t.elapsed() > Duration::from_secs(20) {
                    return Err(format!("no answer about {who}"));
                }
            }
        } else {
            parse_card(who).map_err(|_| format!("{who}: give a name like files.ek or a full card"))?
        };
        if self.node.resolve(&card).is_none() {
            self.node.find(&card);
            let t = Instant::now();
            while self.node.resolve(&card).is_none() {
                self.step();
                if t.elapsed() > Duration::from_secs(15) {
                    return Err(format!("can't find {who} on the network"));
                }
            }
        }
        Ok(card)
    }

    fn open(&mut self, peer: &VerifyingKey, port: u16) -> NetResult<u32> {
        Ok(self.node.open_stream_port(peer, port))
    }

    fn write(&mut self, peer: &VerifyingKey, id: u32, data: &[u8]) -> NetResult<()> {
        self.node.stream_write(peer, id, data).map_err(|e| e.to_string())
    }

    fn finish(&mut self, peer: &VerifyingKey, id: u32) -> NetResult<()> {
        self.node.stream_finish(peer, id).map_err(|e| e.to_string())
    }

    fn reset(&mut self, peer: &VerifyingKey, id: u32) {
        self.node.stream_reset(peer, id);
    }

    fn backlog(&mut self, peer: &VerifyingKey, id: u32) -> Option<usize> {
        self.node.stream_backlog(peer, id)
    }

    fn send_dgram(&mut self, peer: &VerifyingKey, port: u16, src_port: u16, data: &[u8]) -> NetResult<()> {
        self.node.send_port(peer, port, src_port, data).map_err(|e| e.to_string())
    }

    fn ping(&mut self, peer: &VerifyingKey, id: u32, size: usize) -> NetResult<()> {
        self.node.ping(peer, id, size).map_err(|e| e.to_string())
    }

    fn claim(&mut self, name: &str) -> NetResult<()> {
        self.node.claim_name(name).map_err(|_| format!("{name}: names are a-z, 0-9 and '-', up to 32 chars"))
    }

    fn release(&mut self, name: &str) -> NetResult<()> {
        self.node.release_name(name).map_err(|e| e.to_string())
    }

    fn into_local(self: Box<Self>) -> Option<Local> {
        Some(*self)
    }
}
