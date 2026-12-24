//! A small IRC server whose only transport is epochnet.
//!
//! This is the protocol logic, with no I/O: feed it lines from connections,
//! send back the lines it returns. The command-line runner (`epochnet
//! irc-server`) carries each connection as one long-lived epochnet stream.
//!
//! It speaks a real subset of IRC (enough for standard clients like irssi,
//! HexChat or WeeChat): registration, nicknames, #channels, private
//! messages, topics, names, list, who, whois, ping. Every connection is an
//! authenticated epochnet card, so a user's host is their card's first hex
//! characters: two people can share a nickname, never a card.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;

pub const MAX_LINE: usize = 510;
const MAX_NICK: usize = 30;
const MAX_CHANNEL: usize = 50;

/// A parsed IRC line: COMMAND param param :trailing.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub command: String,
    pub params: Vec<String>,
}

pub fn parse(line: &str) -> Option<Message> {
    let mut rest = line.trim_end_matches(['\r', '\n']);
    if rest.starts_with(':') {
        rest = rest.split_once(' ').map(|(_, r)| r)?; // a client prefix is ignored
    }
    let rest = rest.trim_start();
    if rest.is_empty() {
        return None;
    }
    let (head, trailing) = match rest.split_once(" :") {
        Some((h, t)) => (h, Some(t)),
        None => (rest, None),
    };
    let mut words = head.split_whitespace();
    let command = words.next()?.to_ascii_uppercase();
    let mut params: Vec<String> = words.map(str::to_string).collect();
    if let Some(t) = trailing {
        params.push(t.to_string());
    }
    Some(Message { command, params })
}

fn valid_nick(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NICK
        && !n.starts_with(|c: char| c.is_ascii_digit() || c == '-')
        && n.chars().all(|c| c.is_ascii_alphanumeric() || "_-[]\\`^{}|".contains(c))
}

fn valid_channel(c: &str) -> bool {
    c.starts_with('#') && c.len() > 1 && c.len() <= MAX_CHANNEL && !c.contains([' ', ',', '\x07'])
}

struct ClientState {
    nick: Option<String>,
    user: Option<String>,
    host: String,
    registered: bool,
    channels: BTreeSet<String>,
}

#[derive(Default)]
struct Channel {
    name: String,
    topic: Option<String>,
}

pub struct Server<C> {
    name: String,
    clients: HashMap<C, ClientState>,
    /// lowercase channel name -> channel
    channels: BTreeMap<String, Channel>,
}

/// Lines to send: (connection, line without CRLF).
pub type Out<C> = Vec<(C, String)>;

impl<C: Copy + Eq + Hash> Server<C> {
    pub fn new(name: &str) -> Self {
        Server { name: name.to_string(), clients: HashMap::new(), channels: BTreeMap::new() }
    }

    pub fn users(&self) -> usize {
        self.clients.len()
    }

    /// A new connection. `host` is how it's shown, e.g. the card prefix.
    pub fn connect(&mut self, c: C, host: &str) {
        self.clients.insert(
            c,
            ClientState { nick: None, user: None, host: host.to_string(), registered: false, channels: BTreeSet::new() },
        );
    }

    fn nick(&self, c: &C) -> String {
        self.clients.get(c).and_then(|x| x.nick.clone()).unwrap_or_else(|| "*".into())
    }

    fn prefix(&self, c: &C) -> String {
        let cl = &self.clients[c];
        format!(
            "{}!{}@{}",
            cl.nick.as_deref().unwrap_or("*"),
            cl.user.as_deref().unwrap_or("user"),
            cl.host
        )
    }

    fn reply(&self, c: C, code: &str, text: &str) -> (C, String) {
        (c, format!(":{} {} {} {}", self.name, code, self.nick(&c), text))
    }

    fn by_nick(&self, nick: &str) -> Option<C> {
        self.clients
            .iter()
            .find(|(_, cl)| cl.nick.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(nick)))
            .map(|(c, _)| *c)
    }

    fn members(&self, chan: &str) -> Vec<C> {
        let key = chan.to_ascii_lowercase();
        self.clients.iter().filter(|(_, cl)| cl.channels.contains(&key)).map(|(c, _)| *c).collect()
    }

    fn to_channel(&self, chan: &str, line: &str, except: Option<C>, out: &mut Out<C>) {
        for m in self.members(chan) {
            if Some(m) != except {
                out.push((m, line.to_string()));
            }
        }
    }

    /// Everyone sharing a channel with `c` (each once), not `c` itself.
    fn neighbours(&self, c: &C) -> Vec<C> {
        let mine = &self.clients[c].channels;
        self.clients
            .iter()
            .filter(|(o, cl)| *o != c && cl.channels.iter().any(|ch| mine.contains(ch)))
            .map(|(o, _)| *o)
            .collect()
    }

    fn welcome(&mut self, c: C, out: &mut Out<C>) {
        let cl = self.clients.get_mut(&c).unwrap();
        if cl.registered || cl.nick.is_none() || cl.user.is_none() {
            return;
        }
        cl.registered = true;
        let p = self.prefix(&c);
        out.push(self.reply(c, "001", &format!(":Welcome to epochnet IRC, {p}")));
        out.push(self.reply(c, "002", &format!(":Your host is {}, running over epochnet (no IP)", self.name)));
        out.push(self.reply(c, "003", ":This server was created just now"));
        out.push(self.reply(c, "004", &format!("{} epochnet-irc i nt", self.name)));
        out.push(self.reply(c, "375", &format!(":- {} message of the day -", self.name)));
        out.push(self.reply(c, "372", ":- Every user here is an epochnet card. The host after @ is the"));
        out.push(self.reply(c, "372", ":- start of their card, so nobody can pretend to be someone else."));
        out.push(self.reply(c, "376", ":End of message of the day"));
    }

    /// Handle one line from `c`.
    pub fn handle(&mut self, c: C, line: &str) -> Out<C> {
        let mut out = Vec::new();
        if !self.clients.contains_key(&c) || line.len() > MAX_LINE + 2 {
            return out;
        }
        let Some(m) = parse(line) else { return out };
        let p = |i: usize| m.params.get(i).map(String::as_str);
        let registered = self.clients[&c].registered;
        match m.command.as_str() {
            "CAP" => {
                if p(0).is_some_and(|s| s.eq_ignore_ascii_case("LS")) {
                    out.push((c, format!(":{} CAP * LS :", self.name)));
                }
            }
            "PING" => out.push((c, format!(":{} PONG {} :{}", self.name, self.name, p(0).unwrap_or("")))),
            "PONG" => {}
            "NICK" => {
                let Some(new) = p(0) else {
                    out.push(self.reply(c, "431", ":No nickname given"));
                    return out;
                };
                if !valid_nick(new) {
                    out.push(self.reply(c, "432", &format!("{new} :Erroneous nickname")));
                } else if self.by_nick(new).is_some_and(|o| o != c) {
                    out.push(self.reply(c, "433", &format!("{new} :Nickname is already in use")));
                } else if registered {
                    let line = format!(":{} NICK :{new}", self.prefix(&c));
                    for n in self.neighbours(&c) {
                        out.push((n, line.clone()));
                    }
                    out.push((c, line));
                    self.clients.get_mut(&c).unwrap().nick = Some(new.to_string());
                } else {
                    self.clients.get_mut(&c).unwrap().nick = Some(new.to_string());
                    self.welcome(c, &mut out);
                }
            }
            "USER" => {
                if registered {
                    out.push(self.reply(c, "462", ":You may not reregister"));
                } else if let Some(u) = p(0) {
                    let u: String = u.chars().filter(|ch| ch.is_ascii_alphanumeric()).take(16).collect();
                    self.clients.get_mut(&c).unwrap().user = Some(if u.is_empty() { "user".into() } else { u });
                    self.welcome(c, &mut out);
                }
            }
            "QUIT" => {
                let reason = p(0).unwrap_or("Quit").to_string();
                out.extend(self.disconnect(c, &reason));
            }
            _ if !registered => out.push(self.reply(c, "451", ":You have not registered")),
            "JOIN" => {
                for chan in p(0).unwrap_or("").split(',').filter(|s| !s.is_empty()) {
                    if !valid_channel(chan) {
                        out.push(self.reply(c, "403", &format!("{chan} :No such channel")));
                        continue;
                    }
                    let key = chan.to_ascii_lowercase();
                    if self.clients[&c].channels.contains(&key) {
                        continue;
                    }
                    let name = self
                        .channels
                        .entry(key.clone())
                        .or_insert_with(|| Channel { name: chan.to_string(), topic: None })
                        .name
                        .clone();
                    self.clients.get_mut(&c).unwrap().channels.insert(key.clone());
                    let line = format!(":{} JOIN {name}", self.prefix(&c));
                    self.to_channel(&name, &line, None, &mut out);
                    if let Some(t) = self.channels[&key].topic.clone() {
                        out.push(self.reply(c, "332", &format!("{name} :{t}")));
                    }
                    out.extend(self.names(c, &name));
                }
            }
            "PART" => {
                for chan in p(0).unwrap_or("").split(',').filter(|s| !s.is_empty()) {
                    let key = chan.to_ascii_lowercase();
                    if !self.clients[&c].channels.contains(&key) {
                        out.push(self.reply(c, "442", &format!("{chan} :You're not on that channel")));
                        continue;
                    }
                    let name = self.channels[&key].name.clone();
                    let line = match p(1) {
                        Some(r) => format!(":{} PART {name} :{r}", self.prefix(&c)),
                        None => format!(":{} PART {name}", self.prefix(&c)),
                    };
                    self.to_channel(&name, &line, None, &mut out);
                    self.clients.get_mut(&c).unwrap().channels.remove(&key);
                    self.drop_if_empty(&key);
                }
            }
            "PRIVMSG" | "NOTICE" => {
                let (Some(target), Some(text)) = (p(0), p(1)) else {
                    out.push(self.reply(c, "412", ":No text to send"));
                    return out;
                };
                let line = format!(":{} {} {target} :{text}", self.prefix(&c), m.command);
                if target.starts_with('#') {
                    let key = target.to_ascii_lowercase();
                    if !self.channels.contains_key(&key) {
                        out.push(self.reply(c, "403", &format!("{target} :No such channel")));
                    } else if !self.clients[&c].channels.contains(&key) {
                        out.push(self.reply(c, "404", &format!("{target} :Cannot send to channel (join it first)")));
                    } else {
                        self.to_channel(target, &line, Some(c), &mut out);
                    }
                } else if let Some(o) = self.by_nick(target) {
                    out.push((o, line));
                } else if m.command == "PRIVMSG" {
                    out.push(self.reply(c, "401", &format!("{target} :No such nick")));
                }
            }
            "NAMES" => match p(0) {
                Some(chans) => {
                    for chan in chans.split(',') {
                        out.extend(self.names(c, chan));
                    }
                }
                None => out.push(self.reply(c, "366", "* :End of /NAMES list")),
            },
            "LIST" => {
                out.push(self.reply(c, "321", "Channel :Users  Name"));
                for (key, ch) in &self.channels {
                    let n = self.clients.values().filter(|cl| cl.channels.contains(key)).count();
                    out.push(self.reply(c, "322", &format!("{} {n} :{}", ch.name, ch.topic.as_deref().unwrap_or(""))));
                }
                out.push(self.reply(c, "323", ":End of /LIST"));
            }
            "TOPIC" => {
                let Some(chan) = p(0) else { return out };
                let key = chan.to_ascii_lowercase();
                let Some(ch) = self.channels.get(&key) else {
                    out.push(self.reply(c, "403", &format!("{chan} :No such channel")));
                    return out;
                };
                let name = ch.name.clone();
                match p(1) {
                    None => match ch.topic.clone() {
                        Some(t) => out.push(self.reply(c, "332", &format!("{name} :{t}"))),
                        None => out.push(self.reply(c, "331", &format!("{name} :No topic is set"))),
                    },
                    Some(t) if self.clients[&c].channels.contains(&key) => {
                        self.channels.get_mut(&key).unwrap().topic = Some(t.to_string());
                        let line = format!(":{} TOPIC {name} :{t}", self.prefix(&c));
                        self.to_channel(&name, &line, None, &mut out);
                    }
                    Some(_) => out.push(self.reply(c, "442", &format!("{name} :You're not on that channel"))),
                }
            }
            "WHO" => {
                let mask = p(0).unwrap_or("*");
                let list: Vec<C> = if mask.starts_with('#') { self.members(mask) } else { self.by_nick(mask).into_iter().collect() };
                for o in list {
                    let cl = &self.clients[&o];
                    out.push(self.reply(
                        c,
                        "352",
                        &format!(
                            "{mask} {} {} {} {} H :0 {}",
                            cl.user.as_deref().unwrap_or("user"),
                            cl.host,
                            self.name,
                            cl.nick.as_deref().unwrap_or("*"),
                            cl.user.as_deref().unwrap_or("user")
                        ),
                    ));
                }
                out.push(self.reply(c, "315", &format!("{mask} :End of /WHO list")));
            }
            "WHOIS" => {
                let target = p(1).or(p(0)).unwrap_or("");
                match self.by_nick(target) {
                    Some(o) => {
                        let cl = &self.clients[&o];
                        let nick = cl.nick.clone().unwrap_or_default();
                        out.push(self.reply(
                            c,
                            "311",
                            &format!("{nick} {} {} * :epochnet card {}", cl.user.as_deref().unwrap_or("user"), cl.host, cl.host),
                        ));
                        let chans: Vec<String> = cl.channels.iter().map(|k| self.channels[k].name.clone()).collect();
                        if !chans.is_empty() {
                            out.push(self.reply(c, "319", &format!("{nick} :{}", chans.join(" "))));
                        }
                        out.push(self.reply(c, "318", &format!("{nick} :End of /WHOIS list")));
                    }
                    None => out.push(self.reply(c, "401", &format!("{target} :No such nick"))),
                }
            }
            "MODE" => match p(0) {
                Some(t) if t.starts_with('#') => out.push(self.reply(c, "324", &format!("{t} +nt"))),
                Some(_) => out.push(self.reply(c, "221", "+i")),
                None => {}
            },
            "MOTD" => {
                out.push(self.reply(c, "375", &format!(":- {} message of the day -", self.name)));
                out.push(self.reply(c, "372", ":- Every user here is an epochnet card."));
                out.push(self.reply(c, "376", ":End of message of the day"));
            }
            "AWAY" | "USERHOST" | "ISON" => {}
            other => out.push(self.reply(c, "421", &format!("{other} :Unknown command"))),
        }
        out
    }

    fn names(&self, c: C, chan: &str) -> Out<C> {
        let key = chan.to_ascii_lowercase();
        let mut out = Vec::new();
        if let Some(ch) = self.channels.get(&key) {
            let nicks: Vec<String> = self.members(&ch.name).iter().map(|m| self.nick(m)).collect();
            out.push(self.reply(c, "353", &format!("= {} :{}", ch.name, nicks.join(" "))));
        }
        out.push(self.reply(c, "366", &format!("{chan} :End of /NAMES list")));
        out
    }

    fn drop_if_empty(&mut self, key: &str) {
        if !self.clients.values().any(|cl| cl.channels.contains(key)) {
            self.channels.remove(key);
        }
    }

    /// A connection went away (QUIT, closed or unreachable).
    pub fn disconnect(&mut self, c: C, reason: &str) -> Out<C> {
        let mut out = Vec::new();
        if !self.clients.contains_key(&c) {
            return out;
        }
        if self.clients[&c].registered {
            let line = format!(":{} QUIT :{reason}", self.prefix(&c));
            for n in self.neighbours(&c) {
                out.push((n, line.clone()));
            }
        }
        let gone = self.clients.remove(&c).unwrap();
        for key in gone.channels {
            self.drop_if_empty(&key);
        }
        out
    }
}

// ------------------------------------------------- running it on epochnet

use crate::stream::StreamEvent;
use crate::net::Net;
use ed25519_dalek::VerifyingKey;
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Splits a byte stream into lines.
#[derive(Default)]
pub struct LineBuf(Vec<u8>);

impl LineBuf {
    /// Add bytes; get back every complete line (without CR/LF).
    pub fn push(&mut self, data: &[u8]) -> Vec<String> {
        self.0.extend_from_slice(data);
        let mut lines = Vec::new();
        while let Some(i) = self.0.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = self.0.drain(..=i).collect();
            lines.push(String::from_utf8_lossy(&raw).trim_end_matches(['\r', '\n']).to_string());
        }
        if self.0.len() > 4 * MAX_LINE {
            self.0.clear(); // a "line" this long is garbage
        }
        lines
    }
}

/// A connection: the client's card and the stream it opened.
pub type Conn = (VerifyingKey, u32);

const KEEPALIVE: Duration = Duration::from_secs(30);

/// Hosts the IRC server on a node: each incoming stream is a connection.
pub struct Host {
    pub server: Server<Conn>,
    bufs: HashMap<Conn, LineBuf>,
    conns: HashSet<Conn>,
    last_ping: Instant,
}

impl Host {
    pub fn new(name: &str) -> Self {
        Host { server: Server::new(name), bufs: HashMap::new(), conns: HashSet::new(), last_ping: Instant::now() }
    }

    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    /// Process the node's stream events. Returns log lines for the operator.
    pub fn on_events(&mut self, node: &mut dyn Net, events: Vec<StreamEvent>) -> Vec<String> {
        let mut log = Vec::new();
        for e in events {
            match e {
                StreamEvent::Opened { peer, id, .. } => {
                    let host = format!("{}.card", &hex::encode(peer.as_bytes())[..8]);
                    self.server.connect((peer, id), &host);
                    self.conns.insert((peer, id));
                    log.push(format!("+ connection from {host}"));
                }
                StreamEvent::Data { peer, id, data } => {
                    let lines = self.bufs.entry((peer, id)).or_default().push(&data);
                    for line in lines {
                        let out = self.server.handle((peer, id), &line);
                        self.send(node, out);
                        if self.conns.contains(&(peer, id)) && !self.server.clients.contains_key(&(peer, id)) {
                            // they sent QUIT
                            let _ = node.write(&peer, id, b"ERROR :Closing link\r\n");
                            let _ = node.finish(&peer, id);
                            self.drop_conn((peer, id));
                        }
                    }
                }
                StreamEvent::Finished { peer, id } => {
                    let out = self.server.disconnect((peer, id), "Connection closed");
                    self.send(node, out);
                    let _ = node.finish(&peer, id);
                    if self.drop_conn((peer, id)) {
                        log.push(format!("- {} left", &hex::encode(peer.as_bytes())[..8]));
                    }
                }
                StreamEvent::Reset { peer, id, reason } => {
                    let out = self.server.disconnect((peer, id), "Connection lost");
                    self.send(node, out);
                    if self.drop_conn((peer, id)) {
                        log.push(format!("- {} lost ({reason})", &hex::encode(peer.as_bytes())[..8]));
                    }
                }
                StreamEvent::Delivered { .. } => {}
            }
        }
        if self.last_ping.elapsed() > KEEPALIVE {
            self.last_ping = Instant::now();
            let ping = format!("PING :{}\r\n", self.server.name);
            for (peer, id) in self.conns.clone() {
                let _ = node.write(&peer, id, ping.as_bytes());
            }
        }
        log
    }

    fn drop_conn(&mut self, c: Conn) -> bool {
        self.bufs.remove(&c);
        self.conns.remove(&c)
    }

    fn send(&mut self, node: &mut dyn Net, out: Out<Conn>) {
        for ((peer, id), line) in out {
            if node.write(&peer, id, format!("{line}\r\n").as_bytes()).is_err() {
                self.server.disconnect((peer, id), "Connection lost");
                self.drop_conn((peer, id));
            }
        }
    }
}

/// The client side: one stream to the server.
pub struct Client {
    pub server: VerifyingKey,
    pub id: u32,
    buf: LineBuf,
}

impl Client {
    /// Open a connection and register with `nick`.
    pub fn connect(node: &mut dyn Net, server: &VerifyingKey, nick: &str) -> Result<Self, String> {
        let id = node.open(server, crate::net::ports::IRC)?;
        node.write(server, id, format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes())?;
        Ok(Client { server: *server, id, buf: LineBuf::default() })
    }

    pub fn send(&self, node: &mut dyn Net, line: &str) -> Result<(), String> {
        node.write(&self.server, self.id, format!("{line}\r\n").as_bytes())
    }

    /// Lines from the server in these events (PINGs are answered for you).
    /// The bool is false once the connection has ended.
    pub fn on_events(&mut self, node: &mut dyn Net, events: &[StreamEvent]) -> (Vec<String>, bool) {
        let mut lines = Vec::new();
        let mut alive = true;
        for e in events {
            match e {
                StreamEvent::Data { peer, id, data } if *peer == self.server && *id == self.id => {
                    for l in self.buf.push(data) {
                        if let Some(m) = parse(&l).filter(|m| m.command == "PING") {
                            let _ = self.send(node, &format!("PONG :{}", m.params.first().map(String::as_str).unwrap_or("")));
                        } else {
                            lines.push(l);
                        }
                    }
                }
                StreamEvent::Finished { peer, id } | StreamEvent::Reset { peer, id, .. }
                    if *peer == self.server && *id == self.id =>
                {
                    alive = false;
                }
                _ => {}
            }
        }
        (lines, alive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server<u32> {
        Server::new("chat.ek")
    }

    fn login(s: &mut Server<u32>, c: u32, nick: &str) -> Out<u32> {
        s.connect(c, &format!("host{c}"));
        let mut o = s.handle(c, &format!("NICK {nick}"));
        o.extend(s.handle(c, &format!("USER {nick} 0 * :{nick}")));
        o
    }

    fn lines_for(out: &Out<u32>, c: u32) -> Vec<&str> {
        out.iter().filter(|(x, _)| *x == c).map(|(_, l)| l.as_str()).collect()
    }

    #[test]
    fn parses_irc_lines() {
        let m = parse(":x!y@z PRIVMSG #chan :hello there\r\n").unwrap();
        assert_eq!(m.command, "PRIVMSG");
        assert_eq!(m.params, vec!["#chan", "hello there"]);
        let m = parse("join #a,#b").unwrap();
        assert_eq!(m.command, "JOIN");
        assert_eq!(m.params, vec!["#a,#b"]);
        assert!(parse("   ").is_none());
    }

    #[test]
    fn registration_and_welcome() {
        let mut s = server();
        let o = login(&mut s, 1, "alice");
        assert!(o.iter().any(|(_, l)| l.contains(" 001 alice ") && l.contains("alice!alice@host1")));
        assert!(o.iter().any(|(_, l)| l.contains(" 376 ")));
        assert!(lines_for(&s.handle(9, "JOIN #x"), 9).is_empty(), "unknown connection ignored");
    }

    #[test]
    fn must_register_first() {
        let mut s = server();
        s.connect(1, "h");
        assert!(s.handle(1, "JOIN #a")[0].1.contains(" 451 "));
    }

    #[test]
    fn nick_rules() {
        let mut s = server();
        login(&mut s, 1, "alice");
        s.connect(2, "h2");
        assert!(s.handle(2, "NICK Alice")[0].1.contains(" 433 "), "taken, case-insensitively");
        assert!(s.handle(2, "NICK 9bad")[0].1.contains(" 432 "));
        assert!(s.handle(2, "NICK bob").is_empty(), "accepted, waiting for USER");
    }

    #[test]
    fn channel_conversation() {
        let mut s = server();
        login(&mut s, 1, "alice");
        login(&mut s, 2, "bob");
        let o = s.handle(1, "JOIN #epoch");
        assert!(lines_for(&o, 1).iter().any(|l| l.ends_with("JOIN #epoch")));
        assert!(lines_for(&o, 1).iter().any(|l| l.contains(" 353 ") && l.contains("alice")));
        let o = s.handle(2, "JOIN #EPOCH");
        assert!(lines_for(&o, 1).iter().any(|l| l.starts_with(":bob!bob@host2 JOIN #epoch")), "alice sees bob join");
        let o = s.handle(1, "PRIVMSG #epoch :hi bob");
        assert_eq!(lines_for(&o, 2), vec![":alice!alice@host1 PRIVMSG #epoch :hi bob"]);
        assert!(lines_for(&o, 1).is_empty(), "no echo to the sender");
        let o = s.handle(2, "PART #epoch :bye");
        assert!(lines_for(&o, 1).iter().any(|l| l.contains("PART #epoch :bye")));
    }

    #[test]
    fn private_messages_and_errors() {
        let mut s = server();
        login(&mut s, 1, "alice");
        login(&mut s, 2, "bob");
        let o = s.handle(1, "PRIVMSG BOB :psst");
        assert_eq!(lines_for(&o, 2), vec![":alice!alice@host1 PRIVMSG BOB :psst"]);
        assert!(s.handle(1, "PRIVMSG carol :x")[0].1.contains(" 401 "));
        assert!(s.handle(1, "PRIVMSG #nowhere :x")[0].1.contains(" 403 "));
        s.handle(2, "JOIN #b");
        assert!(s.handle(1, "PRIVMSG #b :x")[0].1.contains(" 404 "), "join before talking");
    }

    #[test]
    fn topic_list_who_whois() {
        let mut s = server();
        login(&mut s, 1, "alice");
        s.handle(1, "JOIN #a");
        let o = s.handle(1, "TOPIC #a :building a network");
        assert!(o[0].1.contains("TOPIC #a :building a network"));
        let o = s.handle(1, "LIST");
        assert!(o.iter().any(|(_, l)| l.contains(" 322 alice #a 1 :building a network")));
        let o = s.handle(1, "WHO #a");
        assert!(o.iter().any(|(_, l)| l.contains(" 352 ") && l.contains("host1")));
        let o = s.handle(1, "WHOIS alice");
        assert!(o.iter().any(|(_, l)| l.contains(" 311 ") && l.contains("epochnet card host1")));
    }

    #[test]
    fn quit_tells_channel_neighbours_once() {
        let mut s = server();
        login(&mut s, 1, "alice");
        login(&mut s, 2, "bob");
        login(&mut s, 3, "carol");
        s.handle(1, "JOIN #a,#b");
        s.handle(2, "JOIN #a,#b");
        let o = s.handle(1, "QUIT :gone home");
        assert_eq!(lines_for(&o, 2).len(), 1, "one QUIT even though they share two channels");
        assert!(lines_for(&o, 3).is_empty(), "carol shares no channel");
        assert_eq!(s.users(), 2);
        let o = s.disconnect(2, "lost");
        assert!(o.is_empty());
        assert!(s.handle(3, "LIST").iter().all(|(_, l)| !l.contains(" 322 ")), "empty channels vanish");
    }

    #[test]
    fn nick_change_is_announced() {
        let mut s = server();
        login(&mut s, 1, "alice");
        login(&mut s, 2, "bob");
        s.handle(1, "JOIN #a");
        s.handle(2, "JOIN #a");
        let o = s.handle(1, "NICK alicia");
        assert!(lines_for(&o, 2).iter().any(|l| l.starts_with(":alice!alice@host1 NICK :alicia")));
        assert!(s.handle(2, "PRIVMSG alicia :hey").iter().any(|(c, _)| *c == 1));
    }

    #[test]
    fn standard_client_handshake() {
        let mut s = server();
        s.connect(1, "h");
        assert!(s.handle(1, "CAP LS 302")[0].1.contains("CAP * LS"));
        assert!(s.handle(1, "PING :123")[0].1.contains("PONG"));
        login(&mut s, 2, "x");
        assert!(s.handle(2, "FROB")[0].1.contains(" 421 "));
    }

    // ---------------------------------------------- over a real epochnet

    use crate::net::{Local, NetEvent, ports};
    use crate::stream::StreamEvent;
    use crate::{Clock, Identity, Node, UdpTransport};

    fn streams(net: &mut Local) -> Vec<StreamEvent> {
        net.take_events()
            .into_iter()
            .filter_map(|e| match e {
                NetEvent::Stream(s) => Some(s),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn chat_over_epochnet() {
        let clock = Clock::new(3600);
        let mk = || {
            let mut n = Node::new(Identity::generate(), clock);
            n.add_transport(Box::new(UdpTransport::bind("127.0.0.1:0").unwrap()));
            Local::new(n)
        };
        let (mut srv, mut a, mut b) = (mk(), mk(), mk());
        srv.listen(ports::IRC).unwrap();
        let seed = srv.node.underlay();
        for n in [&mut a, &mut b] {
            n.node.add_peer(seed);
            n.node.announce().unwrap();
        }
        let mut host = Host::new("chat.ek");
        let card = srv.card();
        let step = |srv: &mut Local, a: &mut Local, b: &mut Local, host: &mut Host| {
            for n in [&mut *srv, &mut *a, &mut *b] {
                n.step();
            }
            let ev = streams(srv);
            host.on_events(srv, ev);
        };
        for _ in 0..100 {
            step(&mut srv, &mut a, &mut b, &mut host);
        }
        // a stream to a port nobody listens on is refused, and never reaches the host
        let wrong = a.open(&card, 7).unwrap();
        a.write(&card, wrong, b"NICK sneaky\r\n").unwrap();
        let mut ca = Client::connect(&mut a, &card, "alice").unwrap();
        let mut cb = Client::connect(&mut b, &card, "bob").unwrap();
        ca.send(&mut a, "JOIN #epoch").unwrap();
        cb.send(&mut b, "JOIN #epoch").unwrap();
        let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
        let mut sent = false;
        let mut refused = false;
        for _ in 0..800 {
            step(&mut srv, &mut a, &mut b, &mut host);
            let ea = streams(&mut a);
            refused |= ea.iter().any(|e| matches!(e, StreamEvent::Reset { id, .. } if *id == wrong));
            got_a.extend(ca.on_events(&mut a, &ea).0);
            let eb = streams(&mut b);
            got_b.extend(cb.on_events(&mut b, &eb).0);
            if !sent && got_b.iter().any(|l| l.contains("366 bob #epoch")) && got_a.iter().any(|l| l.contains("JOIN #epoch")) {
                ca.send(&mut a, "PRIVMSG #epoch :hello over epochnet").unwrap();
                sent = true;
            }
            if got_b.iter().any(|l| l.contains("PRIVMSG #epoch :hello over epochnet")) && refused {
                break;
            }
        }
        assert!(refused, "the stream to port 7 was refused");
        assert!(got_a.iter().any(|l| l.contains(" 001 alice ")), "alice registered");
        assert_eq!(host.connections(), 2);
        let host_a = &hex::encode(a.card().as_bytes())[..8];
        assert!(
            got_b.iter().any(|l| l == &format!(":alice!alice@{host_a}.card PRIVMSG #epoch :hello over epochnet")),
            "bob got alice's message, tagged with her card: {got_b:?}"
        );
        // alice quits: bob is told, the server forgets her
        ca.send(&mut a, "QUIT :bye").unwrap();
        for _ in 0..300 {
            step(&mut srv, &mut a, &mut b, &mut host);
            let eb = streams(&mut b);
            got_b.extend(cb.on_events(&mut b, &eb).0);
            if got_b.iter().any(|l| l.contains("QUIT :bye")) {
                break;
            }
        }
        assert!(got_b.iter().any(|l| l.contains("QUIT :bye")));
        assert_eq!(host.server.users(), 1);
    }
}
