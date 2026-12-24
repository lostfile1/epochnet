//! The epochnet daemon: one node per machine, shared by every program on it.
//!
//! `epochnet daemon` runs the node and listens on a Unix socket. Programs
//! connect with [`Client`], which implements [`Net`], so the same app code
//! runs against the daemon or a node of its own. Each program `listen`s on
//! the service ports it serves; the daemon hands it the streams and
//! datagrams for those ports and nothing else.
//!
//! Socket protocol: frames of `u32 length ‖ u8 op ‖ body`, big-endian.
//! Cards are 32 bytes, strings `u16 length ‖ UTF-8`, a stream is
//! `card ‖ u32 id`.
//!
//! | op | from | body |
//! |---|---|---|
//! | 0x01 HELLO | client | (nothing) |
//! | 0x02 LISTEN | client | port u16 |
//! | 0x03 REACH | client | request u32 ‖ who str |
//! | 0x04 OPEN | client | request u32 ‖ card ‖ port u16 |
//! | 0x05 WRITE | client | stream ‖ data |
//! | 0x06 FINISH | client | stream |
//! | 0x07 RESET | client | stream |
//! | 0x08 BACKLOG | client | request u32 ‖ stream |
//! | 0x09 DGRAM | client | card ‖ port u16 ‖ src port u16 ‖ data |
//! | 0x0a PING | client | card ‖ id u32 ‖ size u16 |
//! | 0x0b CLAIM | client | name str |
//! | 0x0c RELEASE | client | name str |
//! | 0x81 WELCOME | daemon | card |
//! | 0x82 LISTENING | daemon | port u16 ‖ ok u8 (0 = another program has it) |
//! | 0x83 REACHED | daemon | request u32 ‖ card |
//! | 0x84 FAILED | daemon | request u32 ‖ reason str |
//! | 0x85 OPENED | daemon | request u32 ‖ stream |
//! | 0x86 BACKLOG | daemon | request u32 ‖ bytes u64 (u64::MAX: no such stream) |
//! | 0x90 INCOMING | daemon | stream ‖ port u16 |
//! | 0x91 DATA | daemon | stream ‖ data |
//! | 0x92 FINISHED | daemon | stream |
//! | 0x93 DELIVERED | daemon | stream |
//! | 0x94 CLOSED | daemon | stream ‖ reason str |
//! | 0x95 GOT_DGRAM | daemon | card ‖ port u16 ‖ src port u16 ‖ hops u8 ‖ data |
//! | 0x96 ECHO | daemon | card ‖ id u32 ‖ hops u8 ‖ bytes u16 |
//! | 0x97 CLAIMED | daemon | kind u8 (0 held, 1 taken, 2 lost, 3 released) ‖ name str ‖ holder card ‖ lease end u64 |

use crate::net::{Datagram, Local, Net, NetEvent, NetResult};
use crate::stream::StreamEvent;
use crate::{ClaimResult, EchoReply, Node, parse_card};
use ed25519_dalek::VerifyingKey;
use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

const HELLO: u8 = 0x01;
const LISTEN: u8 = 0x02;
const REACH: u8 = 0x03;
const OPEN: u8 = 0x04;
const WRITE: u8 = 0x05;
const FINISH: u8 = 0x06;
const RESET: u8 = 0x07;
const BACKLOG: u8 = 0x08;
const DGRAM: u8 = 0x09;
const PING: u8 = 0x0a;
const CLAIM: u8 = 0x0b;
const RELEASE: u8 = 0x0c;
const WELCOME: u8 = 0x81;
const LISTENING: u8 = 0x82;
const REACHED: u8 = 0x83;
const FAILED: u8 = 0x84;
const OPENED: u8 = 0x85;
const BACKLOG_IS: u8 = 0x86;
const INCOMING: u8 = 0x90;
const DATA: u8 = 0x91;
const FINISHED: u8 = 0x92;
const DELIVERED: u8 = 0x93;
const CLOSED: u8 = 0x94;
const GOT_DGRAM: u8 = 0x95;
const ECHO: u8 = 0x96;
const CLAIMED: u8 = 0x97;

/// Largest frame either side accepts.
const MAX_FRAME: usize = 1 << 20;
/// Stop reading a client's requests while this much is waiting to go out to it.
const OUT_LIMIT: usize = 8 << 20;

type Conn = (VerifyingKey, u32);

/// Where the daemon listens unless told otherwise.
pub fn default_socket() -> PathBuf {
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d).join("epochnet.sock");
    }
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/tmp/epochnet-{uid}.sock"))
}

// ------------------------------------------------------------------ codec

struct W(Vec<u8>);
impl W {
    fn new(op: u8) -> Self {
        W(vec![0, 0, 0, 0, op])
    }
    fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    fn u16(mut self, v: u16) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn card(mut self, c: &VerifyingKey) -> Self {
        self.0.extend_from_slice(c.as_bytes());
        self
    }
    fn conn(self, c: &Conn) -> Self {
        self.card(&c.0).u32(c.1)
    }
    fn str(mut self, s: &str) -> Self {
        let b = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
        self.0.extend_from_slice(&(b.len() as u16).to_be_bytes());
        self.0.extend_from_slice(b);
        self
    }
    fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    fn done(mut self) -> Vec<u8> {
        let n = (self.0.len() - 4) as u32;
        self.0[..4].copy_from_slice(&n.to_be_bytes());
        self.0
    }
}

struct R<'a>(&'a [u8]);
impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn card(&mut self) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(self.take(32)?.try_into().ok()?).ok()
    }
    fn conn(&mut self) -> Option<Conn> {
        Some((self.card()?, self.u32()?))
    }
    fn str(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

/// A socket with frame buffers both ways; never blocks.
struct Pipe {
    sock: UnixStream,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    dead: bool,
}

impl Pipe {
    fn new(sock: UnixStream) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        Ok(Pipe { sock, inbuf: Vec::new(), out: Vec::new(), dead: false })
    }

    fn send(&mut self, frame: Vec<u8>) {
        self.out.extend_from_slice(&frame);
    }

    fn flush(&mut self) {
        while !self.out.is_empty() && !self.dead {
            match self.sock.write(&self.out) {
                Ok(0) => self.dead = true,
                Ok(n) => {
                    self.out.drain(..n);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => self.dead = true,
            }
        }
    }

    /// Complete frames that have arrived: (op, body).
    fn frames(&mut self, read: bool) -> Vec<(u8, Vec<u8>)> {
        let mut buf = [0u8; 65536];
        while read && !self.dead {
            match self.sock.read(&mut buf) {
                Ok(0) => self.dead = true,
                Ok(n) => {
                    self.inbuf.extend_from_slice(&buf[..n]);
                    if self.inbuf.len() > 4 * MAX_FRAME {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => self.dead = true,
            }
        }
        let mut out = Vec::new();
        loop {
            if self.inbuf.len() < 4 {
                break;
            }
            let n = u32::from_be_bytes(self.inbuf[..4].try_into().unwrap()) as usize;
            if n == 0 || n > MAX_FRAME {
                self.dead = true; // not speaking our protocol
                break;
            }
            if self.inbuf.len() < 4 + n {
                break;
            }
            let op = self.inbuf[4];
            let body = self.inbuf[5..4 + n].to_vec();
            self.inbuf.drain(..4 + n);
            out.push((op, body));
        }
        out
    }
}

// ----------------------------------------------------------------- server

/// A REACH or OPEN that is waiting on the network.
struct Waiting {
    client: u64,
    req: u32,
    who: String,
    open_port: Option<u16>,
    stage: Stage,
    started: Instant,
}

enum Stage {
    Name { name: String, retry_at: Option<Instant> },
    Find(VerifyingKey),
}

struct ClientState {
    pipe: Pipe,
    ports: HashSet<u16>,
    names: HashSet<String>,
}

pub struct Server {
    pub net: Local,
    listener: UnixListener,
    path: PathBuf,
    clients: HashMap<u64, ClientState>,
    next_client: u64,
    /// Which client owns each stream.
    streams: HashMap<Conn, u64>,
    ports: HashMap<u16, u64>,
    waiting: Vec<Waiting>,
    /// Echo ids handed out to clients: ours → (client, theirs).
    echoes: HashMap<u32, (u64, u32)>,
    next_echo: u32,
}

impl Server {
    /// Listen at `path`. A stale socket from a daemon that's no longer
    /// running is replaced; a live one is an error.
    pub fn bind(node: Node, path: &Path) -> io::Result<Self> {
        if path.exists() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(ErrorKind::AddrInUse, "a daemon is already running there"));
            }
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        listener.set_nonblocking(true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // only this user's programs may use the node
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        let mut net = Local::new(node);
        net.listen_all(); // we sort ports ourselves
        Ok(Server {
            net,
            listener,
            path: path.to_path_buf(),
            clients: HashMap::new(),
            next_client: 1,
            streams: HashMap::new(),
            ports: HashMap::new(),
            waiting: Vec::new(),
            echoes: HashMap::new(),
            next_echo: 1,
        })
    }

    pub fn clients(&self) -> usize {
        self.clients.len()
    }

    fn send(&mut self, client: u64, frame: Vec<u8>) {
        if let Some(c) = self.clients.get_mut(&client) {
            c.pipe.send(frame);
        }
    }

    /// One turn: accept programs, carry out their requests, move packets,
    /// deliver events. Returns log lines.
    pub fn step(&mut self) -> Vec<String> {
        let mut log = Vec::new();
        while let Ok((sock, _)) = self.listener.accept() {
            if let Ok(pipe) = Pipe::new(sock) {
                let id = self.next_client;
                self.next_client += 1;
                self.clients.insert(id, ClientState { pipe, ports: HashSet::new(), names: HashSet::new() });
            }
        }
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        for id in &ids {
            let c = self.clients.get_mut(id).unwrap();
            let read = c.pipe.out.len() < OUT_LIMIT; // backpressure on busy readers
            let frames = c.pipe.frames(read);
            for (op, body) in frames {
                if let Err(e) = self.request(*id, op, &body) {
                    log.push(format!("program {id}: {e}"));
                }
            }
        }
        self.net.step();
        self.progress_waiting();
        for e in self.net.take_events() {
            self.deliver(e, &mut log);
        }
        let mut gone = Vec::new();
        for (id, c) in self.clients.iter_mut() {
            c.pipe.flush();
            if c.pipe.dead {
                gone.push(*id);
            }
        }
        for id in gone {
            self.drop_client(id, &mut log);
        }
        log
    }

    fn drop_client(&mut self, id: u64, log: &mut Vec<String>) {
        let Some(c) = self.clients.remove(&id) else { return };
        let conns: Vec<Conn> = self.streams.iter().filter(|(_, o)| **o == id).map(|(k, _)| *k).collect();
        for (peer, sid) in conns {
            self.net.reset(&peer, sid);
            self.streams.remove(&(peer, sid));
        }
        self.ports.retain(|_, o| *o != id);
        self.waiting.retain(|w| w.client != id);
        self.echoes.retain(|_, (o, _)| *o != id);
        for n in c.names {
            let _ = self.net.release(&n);
        }
        if !c.ports.is_empty() {
            let mut p: Vec<String> = c.ports.iter().map(|p| crate::net::ports::name(*p)).collect();
            p.sort();
            log.push(format!("program {id} left (was serving {})", p.join(", ")));
        }
    }

    fn request(&mut self, client: u64, op: u8, body: &[u8]) -> Result<(), String> {
        let mut r = R(body);
        let bad = || "malformed request".to_string();
        match op {
            HELLO => {
                let card = self.net.card();
                self.send(client, W::new(WELCOME).card(&card).done());
            }
            LISTEN => {
                let port = r.u16().ok_or_else(bad)?;
                let ok = match self.ports.get(&port) {
                    Some(o) if *o != client => false,
                    _ => {
                        self.ports.insert(port, client);
                        self.clients.get_mut(&client).unwrap().ports.insert(port);
                        true
                    }
                };
                self.send(client, W::new(LISTENING).u16(port).u8(ok as u8).done());
            }
            REACH | OPEN => {
                let req = r.u32().ok_or_else(bad)?;
                let (who, open_port) = if op == REACH {
                    (r.str().ok_or_else(bad)?, None)
                } else {
                    let c = r.card().ok_or_else(bad)?;
                    (hex::encode(c.as_bytes()), Some(r.u16().ok_or_else(bad)?))
                };
                self.start_reach(client, req, who, open_port);
            }
            WRITE => {
                let conn = r.conn().ok_or_else(bad)?;
                if self.streams.get(&conn) == Some(&client) && self.net.write(&conn.0, conn.1, r.rest()).is_err() {
                    self.send(client, W::new(CLOSED).conn(&conn).str("stream is gone").done());
                }
            }
            FINISH => {
                let conn = r.conn().ok_or_else(bad)?;
                if self.streams.get(&conn) == Some(&client) {
                    let _ = self.net.finish(&conn.0, conn.1);
                }
            }
            RESET => {
                let conn = r.conn().ok_or_else(bad)?;
                if self.streams.get(&conn) == Some(&client) {
                    self.net.reset(&conn.0, conn.1);
                    self.streams.remove(&conn);
                }
            }
            BACKLOG => {
                let req = r.u32().ok_or_else(bad)?;
                let conn = r.conn().ok_or_else(bad)?;
                let b = if self.streams.get(&conn) == Some(&client) { self.net.backlog(&conn.0, conn.1) } else { None };
                self.send(client, W::new(BACKLOG_IS).u32(req).u64(b.map_or(u64::MAX, |b| b as u64)).done());
            }
            DGRAM => {
                let card = r.card().ok_or_else(bad)?;
                let port = r.u16().ok_or_else(bad)?;
                let src = r.u16().ok_or_else(bad)?;
                self.net.send_dgram(&card, port, src, r.rest())?;
            }
            PING => {
                let card = r.card().ok_or_else(bad)?;
                let theirs = r.u32().ok_or_else(bad)?;
                let size = r.u16().ok_or_else(bad)?;
                let ours = self.next_echo;
                self.next_echo = self.next_echo.wrapping_add(1);
                self.echoes.insert(ours, (client, theirs));
                if self.echoes.len() > 65536 {
                    self.echoes.clear();
                }
                self.net.ping(&card, ours, size as usize)?;
            }
            CLAIM => {
                let name = r.str().ok_or_else(bad)?;
                self.net.claim(&name)?;
                self.clients.get_mut(&client).unwrap().names.insert(name);
            }
            RELEASE => {
                let name = r.str().ok_or_else(bad)?;
                if self.clients.get_mut(&client).unwrap().names.remove(&name) {
                    self.net.release(&name)?;
                }
            }
            _ => return Err(format!("unknown request 0x{op:02x}")),
        }
        Ok(())
    }

    fn start_reach(&mut self, client: u64, req: u32, who: String, open_port: Option<u16>) {
        let now = Instant::now();
        let stage = if let Some(name) = who.strip_suffix(".ek") {
            if self.net.node.resolve_name(name).is_err() {
                self.send(client, W::new(FAILED).u32(req).str(&format!("{who} isn't a valid name")).done());
                return;
            }
            Stage::Name { name: name.to_string(), retry_at: None }
        } else {
            match parse_card(&who) {
                Ok(c) => {
                    if self.net.node.resolve(&c).is_none() {
                        self.net.node.find(&c);
                    }
                    Stage::Find(c)
                }
                Err(_) => {
                    let msg = format!("{who}: give a name like files.ek or a full card");
                    self.send(client, W::new(FAILED).u32(req).str(&msg).done());
                    return;
                }
            }
        };
        self.waiting.push(Waiting { client, req, who, open_port, stage, started: now });
    }

    fn progress_waiting(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        let results = self.net.node.take_name_results();
        let mut keep = Vec::new();
        for mut w in std::mem::take(&mut self.waiting) {
            let age = w.started.elapsed();
            if let Stage::Name { name, retry_at } = &mut w.stage {
                if let Some(r) = results.iter().find(|r| &r.name == name) {
                    match r.holder {
                        Some(c) => {
                            if self.net.node.resolve(&c).is_none() {
                                self.net.node.find(&c);
                            }
                            w.stage = Stage::Find(c);
                        }
                        // maybe it's still being claimed: ask again shortly
                        None if age < Duration::from_secs(15) => *retry_at = Some(Instant::now() + Duration::from_millis(500)),
                        None => {
                            let msg = format!("nobody holds {}", w.who);
                            self.send(w.client, W::new(FAILED).u32(w.req).str(&msg).done());
                            continue;
                        }
                    }
                } else if retry_at.is_some_and(|t| Instant::now() >= t) {
                    let _ = self.net.node.resolve_name(name);
                    *retry_at = None;
                }
            }
            if let Stage::Find(c) = w.stage
                && self.net.node.resolve(&c).is_some()
            {
                match w.open_port {
                    None => self.send(w.client, W::new(REACHED).u32(w.req).card(&c).done()),
                    Some(port) => {
                        let id = self.net.open(&c, port).unwrap_or(0);
                        self.streams.insert((c, id), w.client);
                        self.send(w.client, W::new(OPENED).u32(w.req).conn(&(c, id)).done());
                    }
                }
                continue;
            }
            if age > Duration::from_secs(20) {
                let msg = format!("can't find {} on the network", w.who);
                self.send(w.client, W::new(FAILED).u32(w.req).str(&msg).done());
                continue;
            }
            keep.push(w);
        }
        self.waiting.extend(keep);
    }

    fn deliver(&mut self, e: NetEvent, log: &mut Vec<String>) {
        match e {
            NetEvent::Stream(StreamEvent::Opened { peer, id, port }) => match self.ports.get(&port).copied() {
                Some(client) => {
                    self.streams.insert((peer, id), client);
                    self.send(client, W::new(INCOMING).conn(&(peer, id)).u16(port).done());
                }
                None => self.net.reset(&peer, id), // nobody serves that port
            },
            NetEvent::Stream(StreamEvent::Data { peer, id, data }) => {
                if let Some(c) = self.streams.get(&(peer, id)).copied() {
                    self.send(c, W::new(DATA).conn(&(peer, id)).bytes(&data).done());
                }
            }
            NetEvent::Stream(StreamEvent::Finished { peer, id }) => {
                if let Some(c) = self.streams.get(&(peer, id)).copied() {
                    self.send(c, W::new(FINISHED).conn(&(peer, id)).done());
                }
            }
            NetEvent::Stream(StreamEvent::Delivered { peer, id }) => {
                if let Some(c) = self.streams.get(&(peer, id)).copied() {
                    self.send(c, W::new(DELIVERED).conn(&(peer, id)).done());
                }
            }
            NetEvent::Stream(StreamEvent::Reset { peer, id, reason }) => {
                if let Some(c) = self.streams.remove(&(peer, id)) {
                    self.send(c, W::new(CLOSED).conn(&(peer, id)).str(reason).done());
                }
            }
            NetEvent::Dgram(d) => {
                if let Some(c) = self.ports.get(&d.port).copied() {
                    let f = W::new(GOT_DGRAM).card(&d.from).u16(d.port).u16(d.src_port).u8(d.hops).bytes(&d.data);
                    self.send(c, f.done());
                }
            }
            NetEvent::Echo(e) => {
                if let Some((c, theirs)) = self.echoes.remove(&e.id) {
                    self.send(c, W::new(ECHO).card(&e.from).u32(theirs).u8(e.hops).u16(e.bytes as u16).done());
                }
            }
            NetEvent::Claim(r) => {
                let me = self.net.card();
                let (kind, name, card, expires) = match &r {
                    ClaimResult::Held { name, expires } => (0u8, name.clone(), me, *expires),
                    ClaimResult::Taken { name, holder, expires } => (1, name.clone(), *holder, *expires),
                    ClaimResult::Lost { name, holder } => (2, name.clone(), holder.unwrap_or(me), 0),
                    ClaimResult::Released { name } => (3, name.clone(), me, 0),
                };
                match kind {
                    0 => log.push(format!("holding {name}.ek")),
                    1 => log.push(format!("{name}.ek is taken")),
                    2 => log.push(format!("lost {name}.ek")),
                    _ => {}
                }
                let owners: Vec<u64> =
                    self.clients.iter().filter(|(_, c)| c.names.contains(&name)).map(|(id, _)| *id).collect();
                for o in owners {
                    self.send(o, W::new(CLAIMED).u8(kind).str(&name).card(&card).u64(expires).done());
                }
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ----------------------------------------------------------------- client

/// A program using the machine's daemon.
pub struct Client {
    pipe: Pipe,
    card: VerifyingKey,
    queue: Vec<NetEvent>,
    replies: Vec<(u8, Vec<u8>)>,
    next_req: u32,
}

impl Client {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let sock = UnixStream::connect(path)?;
        let mut c = Client {
            pipe: Pipe::new(sock)?,
            card: VerifyingKey::from_bytes(&[0; 32]).map_err(|_| io::Error::other("key"))?,
            queue: Vec::new(),
            replies: Vec::new(),
            next_req: 1,
        };
        c.pipe.send(W::new(HELLO).done());
        let (_, body) = c
            .wait(Duration::from_secs(5), |op, _| op == WELCOME)
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "the daemon didn't answer"))?;
        c.card = R(&body).card().ok_or_else(|| io::Error::other("bad welcome"))?;
        Ok(c)
    }

    fn pump(&mut self) {
        self.pipe.flush();
        for (op, body) in self.pipe.frames(true) {
            if let Some(e) = event(op, &body) {
                self.queue.push(e);
            } else {
                self.replies.push((op, body));
            }
        }
    }

    /// Wait for a reply matching `want`, keeping events for later.
    fn wait(&mut self, timeout: Duration, want: impl Fn(u8, &[u8]) -> bool) -> NetResult<(u8, Vec<u8>)> {
        let t = Instant::now();
        loop {
            self.pump();
            if let Some(i) = self.replies.iter().position(|(op, b)| want(*op, b)) {
                return Ok(self.replies.remove(i));
            }
            if self.pipe.dead {
                return Err("the daemon went away".into());
            }
            if t.elapsed() > timeout {
                return Err("the daemon didn't answer".into());
            }
            sleep(Duration::from_millis(1));
        }
    }

    fn req(&mut self) -> u32 {
        self.next_req = self.next_req.wrapping_add(1);
        self.next_req
    }

    fn answer_to(req: u32) -> impl Fn(u8, &[u8]) -> bool {
        move |op, b| matches!(op, REACHED | FAILED | OPENED | BACKLOG_IS) && b.get(..4) == Some(&req.to_be_bytes()[..])
    }
}

/// Turn an event frame from the daemon into a `NetEvent`.
fn event(op: u8, body: &[u8]) -> Option<NetEvent> {
    let mut r = R(body);
    Some(match op {
        INCOMING => {
            let (peer, id) = r.conn()?;
            NetEvent::Stream(StreamEvent::Opened { peer, id, port: r.u16()? })
        }
        DATA => {
            let (peer, id) = r.conn()?;
            NetEvent::Stream(StreamEvent::Data { peer, id, data: r.rest().to_vec() })
        }
        FINISHED => {
            let (peer, id) = r.conn()?;
            NetEvent::Stream(StreamEvent::Finished { peer, id })
        }
        DELIVERED => {
            let (peer, id) = r.conn()?;
            NetEvent::Stream(StreamEvent::Delivered { peer, id })
        }
        CLOSED => {
            let (peer, id) = r.conn()?;
            let why = r.str().unwrap_or_default();
            // StreamEvent carries a static reason; keep the common ones exact
            let reason: &'static str = match why.as_str() {
                "peer reset the stream" => "peer reset the stream",
                "peer stopped answering" => "peer stopped answering",
                "refused: nobody serves that port" => "refused: nobody serves that port",
                _ => "stream closed",
            };
            NetEvent::Stream(StreamEvent::Reset { peer, id, reason })
        }
        GOT_DGRAM => {
            let from = r.card()?;
            let port = r.u16()?;
            let src_port = r.u16()?;
            let hops = r.u8()?;
            NetEvent::Dgram(Datagram { from, port, src_port, hops, data: r.rest().to_vec() })
        }
        ECHO => {
            let from = r.card()?;
            let id = r.u32()?;
            let hops = r.u8()?;
            let bytes = r.u16()? as usize;
            NetEvent::Echo(EchoReply { from, id, hops, bytes })
        }
        CLAIMED => {
            let kind = r.u8()?;
            let name = r.str()?;
            let card = r.card()?;
            let expires = r.u64()?;
            NetEvent::Claim(match kind {
                0 => ClaimResult::Held { name, expires },
                1 => ClaimResult::Taken { name, holder: card, expires },
                2 => ClaimResult::Lost { name, holder: Some(card) },
                _ => ClaimResult::Released { name },
            })
        }
        _ => return None,
    })
}

impl Net for Client {
    fn card(&self) -> VerifyingKey {
        self.card
    }

    fn step(&mut self) {
        self.pump();
        sleep(Duration::from_millis(1));
    }

    fn take_events(&mut self) -> Vec<NetEvent> {
        self.pump();
        std::mem::take(&mut self.queue)
    }

    fn listen(&mut self, port: u16) -> NetResult<()> {
        self.pipe.send(W::new(LISTEN).u16(port).done());
        let (_, b) = self.wait(Duration::from_secs(5), |op, b| op == LISTENING && b.get(..2) == Some(&port.to_be_bytes()[..]))?;
        if b.get(2) == Some(&1) {
            Ok(())
        } else {
            Err(format!("another program is already serving port {}", crate::net::ports::name(port)))
        }
    }

    fn reach(&mut self, who: &str) -> NetResult<VerifyingKey> {
        let req = self.req();
        self.pipe.send(W::new(REACH).u32(req).str(who).done());
        let (op, b) = self.wait(Duration::from_secs(30), Self::answer_to(req))?;
        let mut r = R(&b[4..]);
        match op {
            REACHED => r.card().ok_or_else(|| "bad answer".into()),
            _ => Err(r.str().unwrap_or_else(|| "failed".into())),
        }
    }

    fn open(&mut self, peer: &VerifyingKey, port: u16) -> NetResult<u32> {
        let req = self.req();
        self.pipe.send(W::new(OPEN).u32(req).card(peer).u16(port).done());
        let (op, b) = self.wait(Duration::from_secs(30), Self::answer_to(req))?;
        let mut r = R(&b[4..]);
        match op {
            OPENED => r.conn().map(|(_, id)| id).ok_or_else(|| "bad answer".into()),
            _ => Err(r.str().unwrap_or_else(|| "failed".into())),
        }
    }

    fn write(&mut self, peer: &VerifyingKey, id: u32, data: &[u8]) -> NetResult<()> {
        for part in data.chunks(MAX_FRAME - 64) {
            self.pipe.send(W::new(WRITE).conn(&(*peer, id)).bytes(part).done());
        }
        self.pipe.flush();
        if self.pipe.dead { Err("the daemon went away".into()) } else { Ok(()) }
    }

    fn finish(&mut self, peer: &VerifyingKey, id: u32) -> NetResult<()> {
        self.pipe.send(W::new(FINISH).conn(&(*peer, id)).done());
        self.pipe.flush();
        Ok(())
    }

    fn reset(&mut self, peer: &VerifyingKey, id: u32) {
        self.pipe.send(W::new(RESET).conn(&(*peer, id)).done());
        self.pipe.flush();
    }

    fn backlog(&mut self, peer: &VerifyingKey, id: u32) -> Option<usize> {
        let req = self.req();
        self.pipe.send(W::new(BACKLOG).u32(req).conn(&(*peer, id)).done());
        let (_, b) = self.wait(Duration::from_secs(5), Self::answer_to(req)).ok()?;
        let n = R(&b[4..]).u64()?;
        // what's still in our socket buffer counts too
        (n != u64::MAX).then_some(n as usize + self.pipe.out.len())
    }

    fn send_dgram(&mut self, peer: &VerifyingKey, port: u16, src_port: u16, data: &[u8]) -> NetResult<()> {
        self.pipe.send(W::new(DGRAM).card(peer).u16(port).u16(src_port).bytes(data).done());
        self.pipe.flush();
        Ok(())
    }

    fn ping(&mut self, peer: &VerifyingKey, id: u32, size: usize) -> NetResult<()> {
        self.pipe.send(W::new(PING).card(peer).u32(id).u16(size.min(u16::MAX as usize) as u16).done());
        self.pipe.flush();
        Ok(())
    }

    fn claim(&mut self, name: &str) -> NetResult<()> {
        if !crate::names::valid_name(name) {
            return Err(format!("{name}: names are a-z, 0-9 and '-', up to 32 chars"));
        }
        self.pipe.send(W::new(CLAIM).str(name).done());
        self.pipe.flush();
        Ok(())
    }

    fn release(&mut self, name: &str) -> NetResult<()> {
        self.pipe.send(W::new(RELEASE).str(name).done());
        self.pipe.flush();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Clock, Identity, Link, UdpTransport};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};

    fn udp_node() -> Node {
        let mut n = Node::new(Identity::generate(), Clock::new(3600));
        n.add_transport(Box::new(UdpTransport::bind("127.0.0.1:0").unwrap()));
        n
    }

    /// Step `b` and collect the daemon client's events until `done` says so.
    fn until(b: &mut Local, a: &mut Client, secs: u64, mut done: impl FnMut(&mut Local, &mut Client, Vec<NetEvent>) -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(secs) {
            b.step();
            let ev = a.take_events();
            if done(b, a, ev) {
                return true;
            }
        }
        false
    }

    #[test]
    fn programs_share_one_node_through_the_daemon() {
        let sock = std::env::temp_dir().join(format!("epochnet-test-{}.sock", std::process::id()));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let st = stop.clone();
        let path = sock.clone();
        let daemon = std::thread::spawn(move || {
            let node = udp_node();
            tx.send((node.underlay(), node.public())).unwrap();
            let mut srv = Server::bind(node, &path).unwrap();
            while !st.load(Ordering::Relaxed) {
                srv.step();
            }
        });
        let (seed, dcard): (Link, VerifyingKey) = rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(Server::bind(udp_node(), &sock).is_err(), "a second daemon on the same socket is refused");

        // a standalone node elsewhere on the network
        let mut b = Local::new(udp_node());
        b.listen(9).unwrap();
        b.node.add_peer(seed);
        b.node.announce().unwrap();

        // two programs on the daemon's machine
        let mut a = Client::connect(&sock).unwrap();
        let mut a2 = Client::connect(&sock).unwrap();
        assert_eq!(a.card(), dcard, "programs share the daemon's identity");
        a.listen(77).unwrap();
        assert!(a2.listen(77).is_err(), "one program per port");
        a2.listen(78).unwrap();

        let t = Instant::now();
        while b.node.table_size() == 0 && t.elapsed() < Duration::from_secs(10) {
            b.step();
        }
        let card = b.reach(&hex::encode(dcard.as_bytes())).unwrap();

        // b → port 77 (program a) gets an answer; port 79 (nobody) is refused
        let s = b.open(&card, 77).unwrap();
        b.write(&card, s, b"hello daemon").unwrap();
        b.finish(&card, s).unwrap();
        let nobody = b.open(&card, 79).unwrap();
        b.write(&card, nobody, b"anyone?").unwrap();
        let (mut got, mut back, mut refused) = (Vec::new(), Vec::new(), false);
        let ok = until(&mut b, &mut a, 15, |b, a, ev| {
            for e in ev {
                match e {
                    NetEvent::Stream(StreamEvent::Opened { port, .. }) => assert_eq!(port, 77),
                    NetEvent::Stream(StreamEvent::Data { data, .. }) => got.extend(data),
                    NetEvent::Stream(StreamEvent::Finished { peer, id }) => {
                        let reply: Vec<u8> = got.iter().rev().copied().collect();
                        a.write(&peer, id, &reply).unwrap();
                        a.finish(&peer, id).unwrap();
                    }
                    _ => {}
                }
            }
            for e in b.take_events() {
                match e {
                    NetEvent::Stream(StreamEvent::Data { id, data, .. }) if id == s => back.extend(data),
                    NetEvent::Stream(StreamEvent::Reset { id, .. }) if id == nobody => refused = true,
                    _ => {}
                }
            }
            back.len() == 12 && refused
        });
        assert!(ok, "got {:?}, back {:?}, refused {refused}", String::from_utf8_lossy(&got), String::from_utf8_lossy(&back));
        assert_eq!(back, b"nomead olleh");

        // a program opens a stream out, sends a datagram and pings
        let out = a.open(&b.card(), 9).unwrap();
        a.write(&b.card(), out, b"from a program").unwrap();
        a.finish(&b.card(), out).unwrap();
        b.send_dgram(&card, 78, 5, b"dgram for a2").unwrap();
        a.ping(&b.card(), 42, 32).unwrap();
        let (mut heard, mut echo, mut delivered) = (Vec::new(), false, false);
        let ok = until(&mut b, &mut a, 15, |b, _, ev| {
            for e in ev {
                match e {
                    NetEvent::Echo(r) if r.id == 42 && r.from == b.card() => echo = true,
                    NetEvent::Stream(StreamEvent::Delivered { id, .. }) if id == out => delivered = true,
                    _ => {}
                }
            }
            for e in b.take_events() {
                if let NetEvent::Stream(StreamEvent::Data { data, .. }) = e {
                    heard.extend(data);
                }
            }
            echo && delivered && heard == b"from a program"
        });
        assert!(ok, "echo {echo}, delivered {delivered}, heard {:?}", String::from_utf8_lossy(&heard));
        let t = Instant::now();
        let mut dgram = None;
        while dgram.is_none() && t.elapsed() < Duration::from_secs(5) {
            b.step();
            dgram = a2.take_events().into_iter().find_map(|e| match e {
                NetEvent::Dgram(d) => Some(d),
                _ => None,
            });
        }
        let d = dgram.expect("a2 got the datagram for its port");
        assert_eq!((d.from, d.port, d.src_port, d.data.as_slice()), (b.card(), 78, 5, &b"dgram for a2"[..]));

        // a program claims a name for the shared node; others resolve it
        a.claim("daemonsvc").unwrap();
        let held = until(&mut b, &mut a, 15, |_, _, ev| ev.iter().any(|e| matches!(e, NetEvent::Claim(ClaimResult::Held { .. }))));
        assert!(held, "the name was registered");
        assert_eq!(b.reach("daemonsvc.ek").unwrap(), dcard);

        // when a program exits its ports are free again
        drop(a);
        let t = Instant::now();
        let mut freed = false;
        while !freed && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
            freed = a2.listen(77).is_ok();
        }
        assert!(freed, "port 77 is free after its program left");

        stop.store(true, Ordering::Relaxed);
        daemon.join().unwrap();
        assert!(!sock.exists(), "the socket is removed when the daemon stops");
    }
}
