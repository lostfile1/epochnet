mod apps;
mod config;

use epochnet::*;
use epochnet::stream::StreamEvent;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::sleep;
use std::time::{Duration, Instant};

fn usage() {
    eprintln!(
        "epochnet — addresses from epoch keys instead of IPs

  epochnet init                      make a key and a starter config (~/.config/epochnet)
  epochnet keygen [--save [file]]    new identity (secret + contact card)
  epochnet addr <card> [secs]        where that identity lives now
  epochnet demo [nodes]              network from one seed: lookups, names, a bulk transfer
  epochnet node [options]            run a node (chat from stdin, or relay only)

  epochnet daemon [options]          one node for the whole machine: the apps below use it
                                     automatically (same network options as node, plus
                                     --socket <path>)

apps that run natively on epochnet. With a daemon running they share its node;
otherwise (or with --own-node, or any network option) each runs a node of its own:
  epochnet ping <who>                round-trip times and loss (every node answers)
  epochnet speed --serve | <who>     throughput test over a reliable stream (--mb N)
  epochnet share <folder>            serve a folder's files (add --name files)
  epochnet get <who> [file]          list or download from a share (--out dir)
  epochnet irc-server [--name chat]  IRC chat server (default name chat.ek)
  epochnet irc [--server chat.ek]    chat client (--nick, --channel #epochnet,
                                     --bridge 127.0.0.1:6667 for irssi/HexChat)
  <who> is a name like files.ek or a full card

node options (combine freely; a node with several transports is a gateway):
  --udp <ip:port>      UDP transport bound here
  --peer <ip:port>     UDP peer to bootstrap from (repeatable)
  --raw <iface>        optional: epochnet straight on an Ethernet cable, no IP/UDP (root, Linux).
                       Repeat it, or use --raw all, to route between several cables
  --epoch <secs>       epoch length, default 300; every node must agree
  --key <hex|file>     identity from `keygen` or a key file (otherwise a fresh one)
  --name <name>        register a name once joined, e.g. --name alice (repeatable)
  --names <file>       keep pinned names here between runs
  --recv <dir>         where received files go (default ./received)
  --tun <name>         virtual network interface (e.g. ek0, root, Linux). Only then does a card
                       get IP addresses (IPv6 + IPv4), so ordinary programs (ping, ssh, web) work
  --config <file>      settings file (default ~/.config/epochnet/config); --no-config skips it
  --dns <ip:port>      where to answer DNS for *.ek names (default 127.0.0.1:5353 with --tun;
                       off to disable)

who you can talk to:  a full card, a few hex chars of a card you already know,
                      or a name like alice.ek

node commands:
  @<who> <message>     send a message (long ones go as a stream automatically)
  /send <who> <file>   send a file
  /claim <name>        register a name (if it's free)
  /release <name>      give a name up so someone else can have it
  /whois <name>        who holds a name
  /pin <name> <who>    decide which card a name means to you
  /ip <who>            the IP addresses of a card or name (only with --tun)
  /unpin <name>  /names  /find <card>  /routes  /table  /card  /addr  /stats  /quit"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") => {
            let id = Identity::generate();
            match args.get(2).map(String::as_str) {
                Some("--save") => {
                    let path = args.get(3).map(|p| config::expand(p)).or_else(|| config::config_dir().map(|d| d.join("key")));
                    let Some(path) = path else { return usage() };
                    if let Err(e) = config::save_key(&path, &id) {
                        eprintln!("error: {e}");
                        std::process::exit(1);
                    }
                    println!("saved:  {} (use --key {})", path.display(), path.display());
                }
                _ => println!("secret: {}", hex::encode(id.secret_bytes())),
            }
            println!("card:   {}", id.card());
        }
        Some("addr") => {
            let Some(card) = args.get(2) else { return usage() };
            let secs = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(300);
            let id = parse_card(card).expect("bad card");
            let now = Clock::new(secs).epoch();
            for e in now.saturating_sub(1)..=now + 1 {
                let tag = if e == now { "  <- now" } else { "" };
                println!("epoch {e}: {}{tag}", epoch_address(&id, e));
            }
        }
        Some("demo") => demo(args.get(2).and_then(|s| s.parse().ok()).unwrap_or(200)),
        Some(app @ ("ping" | "speed" | "share" | "get" | "irc-server" | "irc")) => {
            let rest = match config::with_config(app, &args[2..]) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let rest = &rest[..];
            let r = match app {
                "ping" => apps::ping(rest),
                "speed" => apps::speed(rest),
                "share" => apps::share(rest),
                "get" => apps::get(rest),
                "irc-server" => apps::irc_server(rest),
                _ => apps::irc_client(rest),
            };
            if let Err(e) = r {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Some("fuzz") => {
            // hidden: hammer every packet parser with mutated valid packets
            let cases: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
            let seed: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or_else(rand::random);
            println!("fuzzing {cases} cases, seed {seed} (rerun with this seed to reproduce)");
            let t = Instant::now();
            let mut h = epochnet::node::fuzz::Harness::new(seed);
            let mut total = epochnet::node::fuzz::FuzzStats::default();
            let step = (cases / 10).max(1);
            while total.cases < cases {
                let s = h.run(step.min(cases - total.cases));
                total.cases += s.cases;
                total.accepted += s.accepted;
                println!("  {} cases, {} accepted, {:.0}/s", total.cases, total.accepted, total.cases as f64 / t.elapsed().as_secs_f64());
            }
            epochnet::node::fuzz::fuzz_irc(seed, cases / 10);
            println!("no panics");
        }
        #[cfg(unix)]
        Some("daemon") => {
            let r = config::with_config("daemon", &args[2..]).and_then(|a| apps::daemon(&a));
            if let Err(e) = r {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Some("init") => {
            if let Err(e) = config::init() {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Some("node") => {
            if let Err(e) = config::with_config("node", &args[2..]).map_err(Into::into).and_then(|a| run_node(&a)) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        _ => usage(),
    }
}

// --------------------------------------------------------------------- node

type Card = ed25519_dalek::VerifyingKey;

/// Marks a stream as a file: "EPF1\n<name>\n<size>\n" then the bytes.
const FILE_MAGIC: &[u8] = b"EPF1\n";
/// Messages longer than this go as a stream instead of one packet.
const DGRAM_LIMIT: usize = 1000;

enum Action {
    Msg(String),
    File(PathBuf),
    ShowIp,
}

/// Packets for an address whose owner we're still looking up, ARP-style.
const IP_WAIT: Duration = Duration::from_secs(5);
const IP_QUEUE: usize = 16;

struct App {
    node: Node,
    /// Whether --tun is on: IP addresses are only shown and used then.
    tun_on: bool,
    /// Things to do once a name resolves.
    pending: Vec<(String, Action)>,
    /// Our outgoing streams: what they carry, size, when started.
    sending: HashMap<(Card, u32), (String, usize, Instant)>,
    /// Incoming streams being collected.
    incoming: HashMap<(Card, u32), Vec<u8>>,
    pins_file: Option<PathBuf>,
    recv_dir: PathBuf,
    epoch_secs: u64,
    #[cfg(target_os = "linux")]
    tun: Option<epochnet::tun::Tun>,
    ip_waiting: HashMap<IpAddr, (Vec<Vec<u8>>, Instant)>,
    dns: Option<UdpSocket>,
    dns_waiting: Vec<(String, epochnet::dns::Query, SocketAddr, Instant)>,
}

enum Who {
    Card(Card),
    Name(String),
}

impl App {
    fn label(&self, card: &Card) -> String {
        let mut names: Vec<&String> =
            self.node.pins().iter().filter(|(_, c)| *c == card).map(|(n, _)| n).collect();
        names.sort();
        match names.first() {
            Some(n) => format!("{n}.ek"),
            None => hex::encode(card.as_bytes())[..8].to_string(),
        }
    }

    fn who(&self, s: &str) -> Result<Who, String> {
        if let Some(name) = s.strip_suffix(".ek") {
            return if names::valid_name(name) { Ok(Who::Name(name.into())) } else { Err(format!("{s} isn't a valid name")) };
        }
        if s.len() == 64 {
            return parse_card(s).map(Who::Card).map_err(|_| format!("{s} isn't a card"));
        }
        let mut m: Vec<Card> = self
            .node
            .routes()
            .into_iter()
            .map(|r| r.identity)
            .filter(|c| hex::encode(c.as_bytes()).starts_with(s))
            .collect();
        m.dedup();
        match m.as_slice() {
            [c] => Ok(Who::Card(*c)),
            [] => Err(format!("nobody known matches {s}; use a full card or a name.ek")),
            _ => Err(format!("{s} matches several cards, type more of it")),
        }
    }

    fn save_pins(&self) {
        let Some(path) = &self.pins_file else { return };
        let mut lines: Vec<String> =
            self.node.pins().iter().map(|(n, c)| format!("{n} {}", hex::encode(c.as_bytes()))).collect();
        lines.sort();
        if let Err(e) = std::fs::write(path, lines.join("\n") + "\n") {
            println!("! couldn't save names to {}: {e}", path.display());
        }
    }

    fn load_pins(&mut self) {
        let Some(path) = &self.pins_file else { return };
        let Ok(text) = std::fs::read_to_string(path) else { return };
        for line in text.lines() {
            if let Some((n, c)) = line.split_once(' ')
                && let Ok(card) = parse_card(c)
            {
                self.node.pin(n, card);
            }
        }
    }

    fn act(&mut self, card: Card, action: Action) {
        match action {
            Action::ShowIp => println!("  {} is {} and {}", self.label(&card), ipv6_of(&card), ipv4_of(&card)),
            Action::Msg(text) => {
                let r = if text.len() > DGRAM_LIMIT {
                    self.node.send_bulk(&card, text.as_bytes()).map(|_| ())
                } else {
                    self.node.send(&card, text.as_bytes())
                };
                if let Err(e) = r {
                    println!("! send failed: {e}");
                }
            }
            Action::File(path) => {
                let data = match std::fs::read(&path) {
                    Ok(d) => d,
                    Err(e) => return println!("! can't read {}: {e}", path.display()),
                };
                let fname = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or("file".into());
                let mut body = FILE_MAGIC.to_vec();
                body.extend_from_slice(format!("{fname}\n{}\n", data.len()).as_bytes());
                body.extend_from_slice(&data);
                match self.node.send_bulk(&card, &body) {
                    Ok(id) => {
                        println!("sending {fname} ({} bytes) to {}...", data.len(), self.label(&card));
                        self.sending.insert((card, id), (fname, data.len(), Instant::now()));
                    }
                    Err(e) => println!("! send failed: {e}"),
                }
            }
        }
    }

    fn do_to(&mut self, who: Who, action: Action) {
        match who {
            Who::Card(c) => self.act(c, action),
            Who::Name(n) => {
                if let Err(e) = self.node.resolve_name(&n) {
                    return println!("! {e}");
                }
                self.pending.push((n, action));
            }
        }
    }

    fn short(c: &Card) -> String {
        hex::encode(c.as_bytes())[..8].to_string()
    }

    /// "in about 23h" for a lease ending at epoch `e`.
    fn until(&self, e: u64) -> String {
        let secs = e.saturating_sub(self.node.epoch()) * self.epoch_secs;
        if secs >= 7200 { format!("about {}h", secs / 3600) } else { format!("about {}m", secs / 60) }
    }

    fn on_name(&mut self, r: names::NameResult) {
        self.answer_dns(&r);
        let (waiting, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending).into_iter().partition(|(n, _)| *n == r.name);
        self.pending = rest;
        if r.disputed {
            println!("! storers disagree about {}.ek; going with the majority", r.name);
        }
        match (r.holder, r.pinned) {
            (None, Some(p)) => println!("! {}.ek is free now (you had it pinned to {}). Not sending.", r.name, Self::short(&p)),
            (None, None) => println!("! nobody holds {}.ek right now", r.name),
            _ if r.changed() => println!(
                "! {}.ek is now held by {}, not the card you pinned ({}). Not sending. /pin {} {} to accept.",
                r.name,
                Self::short(&r.holder.unwrap()),
                Self::short(&r.pinned.unwrap()),
                r.name,
                Self::short(&r.holder.unwrap())
            ),
            (Some(h), pinned) => {
                let lease = r.expires.map(|e| self.until(e)).unwrap_or_default();
                if pinned.is_none() {
                    self.node.pin(&r.name, h);
                    self.save_pins();
                    println!("  {}.ek is {} (pinned; lease ends in {lease})", r.name, Self::short(&h));
                } else if waiting.is_empty() {
                    println!("  {}.ek is {} (matches your pin; lease ends in {lease})", r.name, Self::short(&h));
                }
                for (_, a) in waiting {
                    self.act(h, a);
                }
            }
        }
    }

    /// Move packets between the virtual interface and epochnet.
    #[cfg(target_os = "linux")]
    fn pump_tun(&mut self) {
        let Some(tun) = &self.tun else { return };
        let mut out = Vec::new();
        while let Some(pkt) = tun.recv() {
            out.push(pkt);
        }
        for pkt in out {
            let Some(dst) = epochnet::tun::ip_dst(&pkt) else { continue };
            if ip_rid_bits(&dst).is_none() {
                continue; // not an epochnet address
            }
            match self.node.card_for_ip(&dst).filter(|c| self.node.resolve(c).is_some()) {
                Some(card) => {
                    let _ = self.node.send_ip(&card, &pkt);
                }
                None => {
                    let e = self.ip_waiting.entry(dst).or_insert_with(|| (Vec::new(), Instant::now()));
                    if e.0.len() < IP_QUEUE {
                        e.0.push(pkt);
                    }
                    self.node.find_ip(&dst);
                }
            }
        }
        // send what was waiting once its owner is found; give up after a while
        let ready: Vec<(IpAddr, Card)> = self
            .ip_waiting
            .keys()
            .filter_map(|ip| self.node.card_for_ip(ip).filter(|c| self.node.resolve(c).is_some()).map(|c| (*ip, c)))
            .collect();
        for (ip, card) in ready {
            for pkt in self.ip_waiting.remove(&ip).unwrap().0 {
                let _ = self.node.send_ip(&card, &pkt);
            }
        }
        self.ip_waiting.retain(|_, (_, t)| t.elapsed() < IP_WAIT);
        for (_, pkt) in self.node.take_ip() {
            let _ = self.tun.as_ref().unwrap().send(&pkt);
        }
    }

    /// Answer DNS questions about *.ek names.
    fn pump_dns(&mut self) {
        use epochnet::dns::*;
        let Some(sock) = &self.dns else { return };
        let mut buf = [0u8; 1500];
        let mut asks = Vec::new();
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Some(q) = parse_query(&buf[..n]) {
                asks.push((q, from));
            }
        }
        for (q, from) in asks {
            let sock = self.dns.as_ref().unwrap();
            let Some(name) = q.ek_name().map(str::to_string) else {
                let _ = sock.send_to(&answer_empty(&q, REFUSED), from); // not ours: try your other servers
                continue;
            };
            if q.qtype != TYPE_AAAA && q.qtype != TYPE_A {
                let _ = sock.send_to(&answer_empty(&q, NOERROR), from);
                continue;
            }
            if let Some(card) = self.node.pins().get(&name).copied() {
                let _ = sock.send_to(&dns_answer(&q, &card), from);
                continue;
            }
            if self.node.resolve_name(&name).is_ok() {
                self.dns_waiting.push((name, q, from, Instant::now()));
            }
        }
        let (old, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.dns_waiting).into_iter().partition(|w| w.3.elapsed() > IP_WAIT);
        self.dns_waiting = keep;
        for (_, q, from, _) in old {
            let _ = self.dns.as_ref().unwrap().send_to(&answer_empty(&q, SERVFAIL), from);
        }
    }

    fn answer_dns(&mut self, r: &names::NameResult) {
        use epochnet::dns::*;
        let (now, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.dns_waiting).into_iter().partition(|w| w.0 == r.name);
        self.dns_waiting = rest;
        let Some(sock) = &self.dns else { return };
        for (_, q, from, _) in now {
            let reply = match r.unique() {
                Some(card) => dns_answer(&q, &card),
                None if r.changed() => answer_empty(&q, SERVFAIL), // not the card you pinned: don't redirect quietly
                None => answer_empty(&q, NXDOMAIN),
            };
            let _ = sock.send_to(&reply, from);
        }
    }

    fn on_claim(&mut self, r: ClaimResult) {
        match r {
            ClaimResult::Held { name, expires } => {
                println!("  you hold {name}.ek (lease ends in {}, renewed automatically while you run)", self.until(expires))
            }
            ClaimResult::Taken { name, holder, expires } => {
                println!("! {name}.ek is taken by {} (lease ends in {})", Self::short(&holder), self.until(expires))
            }
            ClaimResult::Lost { name, holder } => match holder {
                Some(h) => println!("! someone else got {name}.ek first ({})", Self::short(&h)),
                None => println!("! your claim on {name}.ek didn't reach enough storers; try again"),
            },
            ClaimResult::Released { name } => println!("  released {name}.ek; anyone can claim it now"),
        }
    }

    fn on_stream(&mut self, e: StreamEvent) {
        match e {
            StreamEvent::Opened { peer, id, port: 0 } => {
                self.incoming.insert((peer, id), Vec::new());
            }
            // chat and files use the default port; this node runs no other services
            StreamEvent::Opened { peer, id, .. } => self.node.stream_reset(&peer, id),
            StreamEvent::Data { peer, id, data } => {
                if let Some(b) = self.incoming.get_mut(&(peer, id)) {
                    b.extend_from_slice(&data);
                }
            }
            StreamEvent::Finished { peer, id } => {
                let _ = self.node.stream_finish(&peer, id); // nothing to say back: close our side too
                let body = self.incoming.remove(&(peer, id)).unwrap_or_default();
                let from = self.label(&peer);
                match parse_file(&body) {
                    Some((name, data)) => match save_file(&self.recv_dir, &name, data) {
                        Ok(path) => println!("[{from}] sent you {} ({} bytes), saved to {}", name, data.len(), path.display()),
                        Err(e) => println!("! couldn't save {name} from {from}: {e}"),
                    },
                    None => println!("[{from}] {}", String::from_utf8_lossy(&body)),
                }
            }
            StreamEvent::Delivered { peer, id } => {
                if let Some((name, size, t)) = self.sending.remove(&(peer, id)) {
                    let secs = t.elapsed().as_secs_f64();
                    println!("  {name} delivered to {} in {secs:.1}s ({:.0} KB/s)", self.label(&peer), size as f64 / 1024.0 / secs.max(0.001));
                }
            }
            StreamEvent::Reset { peer, id, reason } => {
                self.incoming.remove(&(peer, id));
                let what = self.sending.remove(&(peer, id)).map(|s| s.0).unwrap_or("stream".into());
                println!("! {what} with {} stopped: {reason}", self.label(&peer));
            }
        }
    }
}

/// A or AAAA answer for a card, whichever was asked.
fn dns_answer(q: &epochnet::dns::Query, card: &Card) -> Vec<u8> {
    use epochnet::dns::*;
    if q.qtype == TYPE_A { answer_a(q, ipv4_of(card), 60) } else { answer_aaaa(q, ipv6_of(card), 60) }
}

fn parse_file(body: &[u8]) -> Option<(String, &[u8])> {
    let rest = body.strip_prefix(FILE_MAGIC)?;
    let nl = rest.iter().position(|&b| b == b'\n')?;
    let name = String::from_utf8(rest[..nl].to_vec()).ok()?;
    let rest = &rest[nl + 1..];
    let nl2 = rest.iter().position(|&b| b == b'\n')?;
    let size: usize = std::str::from_utf8(&rest[..nl2]).ok()?.parse().ok()?;
    let data = &rest[nl2 + 1..];
    (data.len() == size).then_some((name, data))
}

/// Save under `dir` using only the file's base name, never overwriting.
fn save_file(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let base: String = Path::new(name)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .filter(|f| !f.is_empty() && f != "." && f != "..")
        .unwrap_or_else(|| "file".into());
    let mut path = dir.join(&base);
    let mut n = 1;
    while path.exists() {
        path = dir.join(format!("{n}-{base}"));
        n += 1;
    }
    std::fs::write(&path, data)?;
    Ok(path)
}

fn run_node(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut udp = None;
    let mut peers = Vec::new();
    let mut raws = Vec::new();
    let mut secs = 300;
    let mut key = None;
    let mut claims = Vec::new();
    let mut pins_file = None;
    let mut recv_dir = PathBuf::from("received");
    let mut tun_name: Option<String> = None;
    let mut dns_addr: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--udp" => udp = Some(val()?),
            "--peer" => peers.push(val()?),
            "--raw" => raws.push(val()?),
            "--epoch" => secs = val()?.parse()?,
            "--key" => key = Some(val()?),
            "--name" => claims.push(val()?),
            "--names" => pins_file = Some(config::expand(&val()?)),
            "--recv" => recv_dir = PathBuf::from(val()?),
            "--tun" => tun_name = Some(val()?),
            "--dns" => dns_addr = Some(val()?),
            _ => return Err(format!("unknown option {a}").into()),
        }
    }
    let identity = config::load_identity(key.as_deref())?;
    let mut node = Node::new(identity, Clock::new(secs));
    if udp.is_some() || !peers.is_empty() {
        let bind = udp.unwrap_or_else(|| "0.0.0.0:0".into());
        node.add_transport(Box::new(UdpTransport::bind(&bind)?));
        for p in &peers {
            node.add_peer(Link::Udp(p.parse()?));
        }
    }
    #[cfg(target_os = "linux")]
    if raws.iter().any(|r| r == "all") {
        raws.retain(|r| r != "all");
        let found = epochnet::ethernet_interfaces();
        if found.is_empty() {
            return Err("--raw all: no Ethernet interfaces are up".into());
        }
        raws.extend(found);
    }
    for iface in &raws {
        #[cfg(target_os = "linux")]
        node.add_transport(Box::new(EthTransport::open(iface).map_err(|e| {
            format!("raw {iface}: {e} (raw mode needs root or CAP_NET_RAW)")
        })?));
        #[cfg(not(target_os = "linux"))]
        return Err(format!("raw mode ({iface}) is Linux-only for now").into());
    }
    if node.links().is_empty() {
        return Err("give at least one of --udp, --peer or --raw".into());
    }
    for c in &claims {
        node.claim_name(c).map_err(|_| format!("{c}: names are a-z, 0-9 and '-', up to 32 chars"))?;
    }

    println!("card  {}", node.card());
    println!("addr  {}  (epoch {}, {}s)", node.address(), node.epoch(), secs);
    for l in node.links() {
        println!("link  {l}");
    }
    for c in &claims {
        println!("name  {c}.ek (claiming once joined)");
    }
    node.announce()?;

    #[cfg(target_os = "linux")]
    let tun = match &tun_name {
        Some(name) => {
            let t = epochnet::tun::Tun::create(name, ipv6_of(&node.public()), ipv4_of(&node.public()))
                .map_err(|e| format!("--tun {name}: {e} (needs root or CAP_NET_ADMIN, and the ip command)"))?;
            if t.ipv6 {
                println!("ip    {} and {}", ipv6_of(&node.public()), ipv4_of(&node.public()));
                println!("tun   {} is up: fdec::/16 and 100.64.0.0/10 go over epochnet", t.name());
            } else {
                println!("ip    {}", ipv4_of(&node.public()));
                println!("tun   {} is up: 100.64.0.0/10 goes over epochnet (this system has IPv6 turned off)", t.name());
            }
            Some(t)
        }
        None => None,
    };
    #[cfg(not(target_os = "linux"))]
    if tun_name.is_some() {
        return Err("--tun is Linux-only for now".into());
    }
    if tun_name.is_none() && dns_addr.as_deref().is_some_and(|a| a != "off") {
        return Err("--dns answers with IP addresses, which only exist with --tun".into());
    }
    let dns_addr = match dns_addr.as_deref() {
        Some("off") => None,
        Some(a) => Some(a.to_string()),
        None if tun_name.is_some() => Some("127.0.0.1:5353".to_string()),
        None => None,
    };
    let dns = match &dns_addr {
        Some(a) => {
            let s = UdpSocket::bind(a).map_err(|e| format!("--dns {a}: {e}"))?;
            s.set_nonblocking(true)?;
            println!("dns   answering *.ek on {a}");
            Some(s)
        }
        None => None,
    };
    let mut app = App {
        node,
        pending: Vec::new(),
        sending: HashMap::new(),
        incoming: HashMap::new(),
        pins_file,
        recv_dir,
        epoch_secs: secs,
        #[cfg(target_os = "linux")]
        tun,
        ip_waiting: HashMap::new(),
        tun_on: tun_name.is_some(),
        dns,
        dns_waiting: Vec::new(),
    };
    app.load_pins();

    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut known = std::collections::HashSet::new();
    loop {
        if app.node.tick()? {
            println!("-- epoch {} -- now {}", app.node.epoch(), app.node.address());
            known.clear();
        }
        for m in app.node.poll()? {
            let via = if m.hops == 0 {
                "direct".into()
            } else {
                format!("{} hops", m.hops)
            };
            println!("[{} {}] {}", app.label(&m.from), via, String::from_utf8_lossy(&m.data));
        }
        for e in app.node.take_stream_events() {
            app.on_stream(e);
        }
        #[cfg(target_os = "linux")]
        app.pump_tun();
        app.pump_dns();
        for r in app.node.take_name_results() {
            app.on_name(r);
        }
        for r in app.node.take_claim_results() {
            app.on_claim(r);
        }
        let new: Vec<_> = app.node.routes().into_iter().filter(|r| r.in_table && known.insert(r.identity)).collect();
        for r in new {
            println!("+ {}  {}  via {}", app.label(&r.identity), r.addr, r.via);
        }
        for l in app.node.take_lookups() {
            if l.kind == LookupKind::Find {
                let what = if l.found { "found" } else { "not found" };
                println!("  lookup {}: {what} after {} queries, {:?}", l.target, l.queries, l.elapsed);
            }
        }
        for id in app.node.take_failed() {
            println!("! couldn't reach {} (nobody knows that card this epoch)", app.label(&id));
        }
        while let Ok(line) = rx.try_recv() {
            if !command(&mut app, line.trim()) {
                return Ok(());
            }
        }
        sleep(Duration::from_millis(2));
    }
}

fn command(app: &mut App, line: &str) -> bool {
    let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
    let rest = rest.trim();
    match cmd {
        "" => {}
        "/quit" => return false,
        "/card" => println!("{}", app.node.card()),
        "/addr" => println!("{} (epoch {})", app.node.address(), app.node.epoch()),
        "/stats" => println!("{:?}", app.node.stats),
        "/routes" => {
            for r in app.node.routes() {
                let t = if r.in_table { "table" } else { "cache" };
                println!("{}  {}  {t}  {} hops via {}", app.label(&r.identity), r.addr, r.hops, r.via);
            }
        }
        "/table" => {
            println!("{} contacts in {} buckets (bucket: size)", app.node.table_size(), app.node.bucket_sizes().len());
            let b: Vec<String> = app.node.bucket_sizes().iter().map(|(i, n)| format!("{i}:{n}")).collect();
            println!("  {}", b.join("  "));
        }
        "/find" => match parse_card(rest) {
            Ok(id) => app.node.find(&id),
            Err(_) => println!("! that isn't a card"),
        },
        "/claim" => {
            let name = rest.trim_end_matches(".ek");
            match app.node.claim_name(name) {
                Ok(()) => {
                    let extra = names::premium_bits(name);
                    let cost = if extra > 0 { format!(" (short name: {}x the work)", 1u64 << extra) } else { String::new() };
                    println!("  checking {name}.ek is free, then claiming{cost}...");
                }
                Err(_) => println!("! names are a-z, 0-9 and '-', up to 32 chars"),
            }
        }
        "/release" => {
            let name = rest.trim_end_matches(".ek");
            if app.node.release_name(name).is_err() {
                println!("! you don't hold {name}.ek");
            }
        }
        "/ip" if !app.tun_on => println!("! IP addresses only exist with --tun; without it epochnet uses cards and names"),
        "/ip" => match app.who(rest) {
            Ok(w) => app.do_to(w, Action::ShowIp),
            Err(e) => println!("! {e}"),
        },
        "/whois" => {
            let name = rest.trim_end_matches(".ek");
            if let Err(e) = app.node.resolve_name(name) {
                println!("! {e}");
            }
        }
        "/pin" => {
            let (name, who) = rest.split_once(' ').unwrap_or((rest, ""));
            let name = name.trim_end_matches(".ek");
            match app.who(who.trim()) {
                Ok(Who::Card(c)) if names::valid_name(name) => {
                    app.node.pin(name, c);
                    app.save_pins();
                    println!("  {name}.ek now means {} to you", &hex::encode(c.as_bytes())[..8]);
                }
                Ok(_) => println!("! usage: /pin <name> <card or card prefix>"),
                Err(e) => println!("! {e}"),
            }
        }
        "/unpin" => {
            app.node.unpin(rest.trim_end_matches(".ek"));
            app.save_pins();
        }
        "/names" => {
            for (n, exp) in app.node.owned_names() {
                println!("  mine: {n}.ek (lease ends in {})", app.until(exp));
            }
            let mut pins: Vec<_> = app.node.pins().iter().collect();
            pins.sort_by(|a, b| a.0.cmp(b.0));
            for (n, c) in pins {
                println!("  {n}.ek -> {}", &hex::encode(c.as_bytes())[..8]);
            }
        }
        "/send" => {
            let (who, path) = rest.split_once(' ').unwrap_or((rest, ""));
            if path.is_empty() {
                println!("! usage: /send <who> <file>");
            } else {
                match app.who(who) {
                    Ok(w) => app.do_to(w, Action::File(PathBuf::from(path.trim()))),
                    Err(e) => println!("! {e}"),
                }
            }
        }
        c if c.starts_with('@') => match app.who(&c[1..]) {
            Ok(w) => app.do_to(w, Action::Msg(rest.to_string())),
            Err(e) => println!("! {e}"),
        },
        _ => println!("? try @<who> <msg>, /send, /claim, /whois, /pin, /names, /routes, /table, /quit"),
    }
    true
}

// --------------------------------------------------------------------- demo

fn pump(v: &mut [Node], rounds: usize) -> Vec<(usize, Received)> {
    let mut got = Vec::new();
    for _ in 0..rounds {
        for (i, n) in v.iter_mut().enumerate() {
            n.tick().unwrap();
            got.extend(n.poll().unwrap().into_iter().map(|m| (i, m)));
        }
        sleep(Duration::from_millis(2));
    }
    got
}

fn round_of_sends(v: &mut [Node], label: &str, salt: usize) {
    let n = v.len();
    let pairs: Vec<(usize, usize)> = (0..10).map(|k| ((k * 7 + 3 + salt) % n, (k * 13 + 11 + 5 * salt) % n)).filter(|(a, b)| a != b).collect();
    for n in v.iter_mut() {
        n.take_lookups();
    }
    for &(s, d) in &pairs {
        let id = v[d].public();
        v[s].send(&id, format!("{label} {s}->{d}").as_bytes()).unwrap();
    }
    let got = pump(v, 250);
    let finds: Vec<LookupResult> = v
        .iter_mut()
        .flat_map(|n| n.take_lookups())
        .filter(|l| l.kind == LookupKind::Find)
        .collect();
    let q: Vec<u32> = finds.iter().map(|l| l.queries).collect();
    let direct = got.iter().filter(|(_, m)| m.hops == 0).count();
    println!(
        "  {}/{} delivered ({} direct); {} lookups needed, {:.1} queries each on average",
        got.len(),
        pairs.len(),
        direct,
        finds.len(),
        q.iter().sum::<u32>() as f64 / q.len().max(1) as f64
    );
}

fn show_claim(r: &Option<ClaimResult>) -> String {
    match r {
        Some(ClaimResult::Held { .. }) => "got it".into(),
        Some(ClaimResult::Taken { holder, .. }) => format!("refused, held by {}", &hex::encode(holder.as_bytes())[..8]),
        Some(ClaimResult::Lost { .. }) => "lost to a competing claim".into(),
        Some(ClaimResult::Released { .. }) => "released".into(),
        None => "no answer".into(),
    }
}

fn demo(n: usize) {
    let n = n.max(4);
    let clock = Clock::new(3600);
    let mut v: Vec<Node> =
        (0..n).map(|_| Node::udp(Identity::generate(), clock, "127.0.0.1:0").unwrap()).collect();
    let routes_after_join = |v: &[Node]| v.iter().map(|x| x.route_count()).sum::<usize>() as f64 / v.len() as f64;
    let seed = v[0].underlay();
    println!("{n} nodes. Each one is told only the seed's UDP address.");
    for x in v.iter_mut().skip(1) {
        x.add_peer(seed);
        x.announce().unwrap();
    }
    let t0 = Instant::now();
    pump(&mut v, 700); // includes join retries for anyone the seed didn't hear the first time
    let sizes: Vec<usize> = v.iter().map(|x| x.table_size()).collect();
    let joined = sizes.iter().filter(|&&s| s > 0).count();
    println!("{joined}/{n} joined");
    println!(
        "joined in {:?}: tables avg {:.1}, max {} contacts (of {} other nodes)",
        t0.elapsed(),
        sizes.iter().sum::<usize>() as f64 / n as f64,
        sizes.iter().max().unwrap(),
        n - 1
    );
    println!("(plus a cache of ~{:.0} certs per node picked up while answering and asking)", routes_after_join(&v));
    let shape: Vec<String> = v[1].bucket_sizes().iter().map(|(i, c)| format!("{i}:{c}")).collect();
    println!("node 1's buckets (shared prefix bits : contacts): {}", shape.join("  "));
    println!("  -> 8 picked from each big far-away region, everyone in the small nearby ones;");
    println!("     the table grows with log(network size), not with the network\n");

    println!("epoch {}: 10 sends between random nodes, by card only", v[0].epoch());
    round_of_sends(&mut v, "hello", 0);

    // jump everyone to the next epoch
    let before: Vec<usize> = v.iter().map(|x| x.table_size()).collect();
    let q0: u64 = v.iter().map(|x| x.stats.queries_sent).sum();
    for x in v.iter_mut() {
        x.clock.offset = 3600;
        x.tick().unwrap();
    }
    let after: Vec<usize> = v.iter().map(|x| x.table_size()).collect();
    println!(
        "\nepoch {}: every address changed, routing IDs didn't. Tables kept {} of {} contacts, no reshuffle.",
        v[0].epoch(),
        after.iter().sum::<usize>(),
        before.iter().sum::<usize>()
    );
    pump(&mut v, 100);
    let q1: u64 = v.iter().map(|x| x.stats.queries_sent).sum();
    println!("  lookup queries in the moments after the change: {} across all {n} nodes", q1 - q0);
    round_of_sends(&mut v, "again", 17);
    // the name registry
    let (owner, asker, squatter) = (5 % n, (n * 3 / 4).max(1), (n / 2).max(2));
    let wait_claim = |v: &mut [Node], who: usize| -> Option<ClaimResult> {
        for _ in 0..3000 {
            pump(v, 1);
            if let Some(r) = v[who].take_claim_results().into_iter().find(|r| !matches!(r, ClaimResult::Released { .. })) {
                return Some(r);
            }
        }
        None
    };
    let t = Instant::now();
    v[owner].claim_name("alice").unwrap();
    let r = wait_claim(&mut v, owner);
    println!("\nnode {owner} claims alice.ek: {} ({:.1}s incl. proof-of-work)", show_claim(&r), t.elapsed().as_secs_f64());
    pump(&mut v, 50);
    v[squatter].claim_name("alice").unwrap();
    println!("node {squatter} tries to take alice.ek too: {}", show_claim(&wait_claim(&mut v, squatter)));
    v[asker].resolve_name("alice").unwrap();
    let mut card = None;
    for _ in 0..3000 {
        pump(&mut v, 1);
        if let Some(r) = v[asker].take_name_results().pop() {
            println!("node {asker} looks up alice.ek: held by node {owner}: {}", r.holder == Some(v[owner].public()));
            card = r.unique();
            break;
        }
    }
    if let Some(card) = card {
        let data: Vec<u8> = (0..2_000_000u32).map(|i| (i % 251) as u8).collect();
        let t = Instant::now();
        v[asker].send_bulk(&card, &data).unwrap();
        let mut got = 0usize;
        let mut done = false;
        for _ in 0..20_000 {
            for (i, x) in v.iter_mut().enumerate() {
                x.tick().unwrap();
                x.poll().unwrap();
                for e in x.take_stream_events() {
                    match e {
                        epochnet::stream::StreamEvent::Data { data, .. } if i == owner => got += data.len(),
                        epochnet::stream::StreamEvent::Delivered { .. } if i == asker => done = true,
                        _ => {}
                    }
                }
            }
            if done {
                break;
            }
        }
        let secs = t.elapsed().as_secs_f64();
        println!(
            "  2 MB stream to alice.ek: {} bytes arrived, all acknowledged: {done}, {:.1}s ({:.1} MB/s, {} nodes sharing one CPU thread)",
            got,
            secs,
            2.0 / secs,
            n
        );
    }

    v[owner].release_name("alice").unwrap();
    pump(&mut v, 100);
    v[squatter].claim_name("alice").unwrap();
    println!("node {owner} releases alice.ek; node {squatter} claims it again: {}", show_claim(&wait_claim(&mut v, squatter)));

    let fwd: u64 = v.iter().map(|x| x.stats.forwarded).sum();
    let q: u64 = v.iter().map(|x| x.stats.queries_answered).sum();
    println!("\ntotals: {q} lookup queries answered, {fwd} packets forwarded");
}
