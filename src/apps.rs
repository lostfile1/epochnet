//! Demo programs that run natively on epochnet: no IP needed anywhere, so
//! they work straight over an Ethernet cable with `--raw`.
//!
//! Each one runs its own node and takes the same network options as
//! `epochnet node` (--udp, --peer, --raw, --epoch, --key, --name).

use epochnet::irc;
use epochnet::net::{Local, Net, NetEvent, ports};
use epochnet::stream::StreamEvent;
use epochnet::*;
use std::collections::HashMap;
use std::io::{BufRead, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

type Card = ed25519_dalek::VerifyingKey;
type Res<T> = Result<T, String>;

pub struct App {
    pub net: Box<dyn Net>,
    opts: HashMap<String, String>,
    flags: Vec<String>,
    pub args: Vec<String>,
    events: Vec<NetEvent>,
}

fn short(c: &Card) -> String {
    hex::encode(c.as_bytes())[..8].to_string()
}

impl App {
    /// Parse network options plus this app's own (`with_value` take a value,
    /// `flags` don't) and get onto the network: through the machine's daemon
    /// if one is running and no network options were given, otherwise with a
    /// node of our own, waiting until it has joined.
    pub fn start(args: &[String], with_value: &[&str], flags: &[&str]) -> Res<App> {
        let mut udp = None;
        let mut peers = Vec::new();
        let mut raws: Vec<String> = Vec::new();
        let mut secs = 300;
        let mut key = None;
        let mut claims = Vec::new();
        let mut socket: Option<PathBuf> = None;
        let mut own_node = false;
        let mut wait_join = true;
        let (mut opts, mut fl, mut pos) = (HashMap::new(), Vec::new(), Vec::new());
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
            match a.as_str() {
                "--udp" => udp = Some(val()?),
                "--peer" => peers.push(val()?),
                "--raw" => raws.push(val()?),
                "--epoch" => secs = val()?.parse().map_err(|_| "--epoch takes seconds")?,
                "--key" => key = Some(val()?),
                "--name" => claims.push(val()?),
                "--socket" => socket = Some(PathBuf::from(val()?)),
                "--own-node" => own_node = true,
                "--no-join-wait" => wait_join = false, // the daemon may be the first node
                f if flags.contains(&f) => fl.push(f.to_string()),
                o if with_value.contains(&o) => {
                    opts.insert(o.to_string(), val()?);
                }
                o if o.starts_with("--") => return Err(format!("unknown option {o}")),
                p => pos.push(p.to_string()),
            }
        }
        let wants_own = own_node || udp.is_some() || !peers.is_empty() || !raws.is_empty() || key.is_some();
        #[cfg(unix)]
        if !wants_own {
            let path = socket.clone().unwrap_or_else(epochnet::daemon::default_socket);
            match epochnet::daemon::Client::connect(&path) {
                Ok(c) => {
                    println!("using the epochnet daemon ({}), card {}", path.display(), short(&c.card()));
                    let mut app = App { net: Box::new(c), opts, flags: fl, args: pos, events: Vec::new() };
                    for c in &claims {
                        app.net.claim(c)?;
                    }
                    return Ok(app);
                }
                Err(e) if socket.is_some() => return Err(format!("daemon at {}: {e}", path.display())),
                Err(_) => {} // no daemon: run our own node
            }
        }
        let _ = socket;
        let identity = crate::config::load_identity(key.as_deref())?;
        let mut node = Node::new(identity, Clock::new(secs));
        if udp.is_some() || !peers.is_empty() {
            let bind = udp.unwrap_or_else(|| "0.0.0.0:0".into());
            node.add_transport(Box::new(UdpTransport::bind(&bind).map_err(|e| format!("--udp {bind}: {e}"))?));
            for p in &peers {
                node.add_peer(Link::Udp(p.parse().map_err(|_| format!("bad --peer {p}"))?));
            }
        }
        #[cfg(target_os = "linux")]
        {
            if raws.iter().any(|r| r == "all") {
                raws.retain(|r| r != "all");
                raws.extend(ethernet_interfaces());
            }
            for iface in &raws {
                node.add_transport(Box::new(
                    EthTransport::open(iface).map_err(|e| format!("raw {iface}: {e} (needs root or CAP_NET_RAW)"))?,
                ));
            }
        }
        #[cfg(not(target_os = "linux"))]
        if !raws.is_empty() {
            return Err("raw mode is Linux-only for now".into());
        }
        if node.links().is_empty() {
            return Err("give a network: --raw <iface> (Ethernet, no IP) or --udp/--peer, or start `epochnet daemon`".into());
        }
        for c in &claims {
            node.claim_name(c).map_err(|_| format!("{c}: names are a-z, 0-9 and '-'"))?;
        }
        println!("card  {}", node.card());
        for l in node.links() {
            println!("link  {l}");
        }
        node.announce().map_err(|e| e.to_string())?;
        let mut local = Local::new(node);
        if !wait_join {
            return Ok(App { net: Box::new(local), opts, flags: fl, args: pos, events: Vec::new() });
        }
        print!("joining...");
        let _ = std::io::stdout().flush();
        let t = Instant::now();
        while local.node.table_size() == 0 {
            local.step();
            if t.elapsed() > Duration::from_secs(20) {
                println!();
                return Err("nobody answered: check the cable / --peer, and that another node is running".into());
            }
        }
        // a moment for neighbours and any name claims to settle
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(800) {
            local.step();
        }
        println!(" joined ({} neighbours)", local.node.table_size());
        Ok(App { net: Box::new(local), opts, flags: fl, args: pos, events: Vec::new() })
    }

    pub fn opt(&self, name: &str) -> Option<&str> {
        self.opts.get(name).map(String::as_str)
    }
    pub fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }

    /// One turn of the network: keeps things moving, reports name claims.
    pub fn step(&mut self) {
        self.net.step();
        for e in self.net.take_events() {
            match e {
                NetEvent::Claim(r) => match r {
                    ClaimResult::Held { name, .. } => println!("  you hold {name}.ek"),
                    ClaimResult::Taken { name, holder, .. } => println!("! {name}.ek is taken by {}", short(&holder)),
                    ClaimResult::Lost { name, .. } => println!("! lost {name}.ek to a competing claim"),
                    ClaimResult::Released { .. } => {}
                },
                e => self.events.push(e),
            }
        }
    }

    /// Stream events since the last call.
    pub fn streams(&mut self) -> Vec<StreamEvent> {
        let (streams, rest): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.events).into_iter().partition(|e| matches!(e, NetEvent::Stream(_)));
        self.events = rest;
        streams
            .into_iter()
            .filter_map(|e| match e {
                NetEvent::Stream(s) => Some(s),
                _ => None,
            })
            .collect()
    }

    /// Echo replies since the last call.
    pub fn echoes(&mut self) -> Vec<EchoReply> {
        let mut out = Vec::new();
        self.events.retain(|e| match e {
            NetEvent::Echo(r) => {
                out.push(r.clone());
                false
            }
            _ => true,
        });
        // nobody here reads datagrams: don't let them pile up
        self.events.retain(|e| !matches!(e, NetEvent::Dgram(_)));
        out
    }

    pub fn reach(&mut self, who: &str) -> Res<Card> {
        self.net.reach(who)
    }
}

fn stdin_lines() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

// ------------------------------------------------------------------ ping

pub fn ping(args: &[String]) -> Res<()> {
    let mut app = App::start(args, &["--count", "--size"], &[])?;
    let who = app.args.first().cloned().ok_or("usage: epochnet ping <name.ek|card> [--count N] [--size bytes]")?;
    let count: u32 = app.opt("--count").map(|c| c.parse().unwrap_or(5)).unwrap_or(5);
    let size: usize = app.opt("--size").map(|c| c.parse().unwrap_or(56)).unwrap_or(56);
    let card = app.reach(&who)?;
    println!("PING {who} ({}): {size} bytes of data", short(&card));
    let mut sent: HashMap<u32, Instant> = HashMap::new();
    let mut rtts = Vec::new();
    let mut next = Instant::now();
    let mut seq = 0;
    let mut last = Instant::now();
    while seq < count || last.elapsed() < Duration::from_secs(2) {
        if seq < count && Instant::now() >= next {
            app.net.ping(&card, seq, size)?;
            sent.insert(seq, Instant::now());
            seq += 1;
            next += Duration::from_secs(1);
            last = Instant::now();
        }
        app.step();
        for r in app.echoes() {
            if let Some(t) = sent.remove(&r.id) {
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                rtts.push(ms);
                println!("{} bytes from {who}: seq={} time={ms:.2} ms hops={}", r.bytes, r.id, r.hops);
            }
        }
    }
    let lost = count as usize - rtts.len();
    println!("--- {who} ping statistics ---");
    println!("{count} sent, {} received, {:.0}% loss", rtts.len(), 100.0 * lost as f64 / count.max(1) as f64);
    if !rtts.is_empty() {
        let min = rtts.iter().cloned().fold(f64::MAX, f64::min);
        let max = rtts.iter().cloned().fold(0.0, f64::max);
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        println!("rtt min/avg/max = {min:.2}/{avg:.2}/{max:.2} ms");
    }
    Ok(())
}

// ----------------------------------------------------------------- speed

const SPEED_MAGIC: &[u8] = b"EPSPEED\n";

pub fn speed(args: &[String]) -> Res<()> {
    let mut app = App::start(args, &["--mb"], &["--serve"])?;
    if app.flag("--serve") {
        app.net.listen(ports::SPEED)?;
        println!("speed test server ready; run: epochnet speed <this name or card>");
        let mut runs: HashMap<(Card, u32), (Instant, usize)> = HashMap::new();
        loop {
            app.step();
            for e in app.streams() {
                match e {
                    StreamEvent::Opened { peer, id, .. } => {
                        runs.insert((peer, id), (Instant::now(), 0));
                        println!("  test from {} started", short(&peer));
                    }
                    StreamEvent::Data { peer, id, data } => {
                        if let Some(r) = runs.get_mut(&(peer, id)) {
                            r.1 += data.len();
                        }
                    }
                    StreamEvent::Finished { peer, id } => {
                        let _ = app.net.finish(&peer, id);
                        if let Some((t, n)) = runs.remove(&(peer, id)) {
                            let s = t.elapsed().as_secs_f64();
                            let mb = n.saturating_sub(SPEED_MAGIC.len()) as f64 / 1e6;
                            println!("  {}: {mb:.1} MB in {s:.2}s = {:.1} MB/s ({:.0} Mbit/s)", short(&peer), mb / s, 8.0 * mb / s);
                        }
                    }
                    StreamEvent::Reset { peer, id, reason } => {
                        runs.remove(&(peer, id));
                        println!("  test from {} stopped: {reason}", short(&peer));
                    }
                    _ => {}
                }
            }
        }
    }
    let who = app.args.first().cloned().ok_or("usage: epochnet speed --serve   |   epochnet speed <who> [--mb N]")?;
    let mb: usize = app.opt("--mb").map(|m| m.parse().unwrap_or(20)).unwrap_or(20).clamp(1, 1000);
    let card = app.reach(&who)?;
    println!("sending {mb} MB to {who}...");
    let mut data = SPEED_MAGIC.to_vec();
    data.extend((0..mb * 1_000_000).map(|i| (i % 251) as u8));
    let t = Instant::now();
    let id = app.net.open(&card, ports::SPEED)?;
    app.net.write(&card, id, &data)?;
    app.net.finish(&card, id)?;
    drop(data);
    let mut tick = Instant::now();
    loop {
        app.step();
        for e in app.streams() {
            match e {
                StreamEvent::Delivered { id: i, .. } if i == id => {
                    let s = t.elapsed().as_secs_f64();
                    let m = mb as f64;
                    println!("{m:.0} MB delivered and acknowledged in {s:.2}s = {:.1} MB/s ({:.0} Mbit/s)", m / s, 8.0 * m / s);
                    return Ok(());
                }
                StreamEvent::Reset { id: i, reason, .. } if i == id => return Err(format!("stopped: {reason}")),
                _ => {}
            }
        }
        if tick.elapsed() > Duration::from_secs(1) {
            tick = Instant::now();
            if let Some(left) = app.net.backlog(&card, id) {
                let total = (mb * 1_000_000) as f64;
                println!("  {:.0}%", 100.0 * (1.0 - left as f64 / total).max(0.0));
            }
        }
    }
}

// ----------------------------------------------------------- share / get
//
// Files are streamed in pieces on both ends: `share` reads a little more
// whenever the stream's backlog drains, and `get` writes to a .part file as
// data arrives, so file size is limited by disk, not memory.

/// Read more of a file once the stream's unacknowledged backlog is below this.
const SHARE_BACKLOG: usize = 2 * 1024 * 1024;
const SHARE_PIECE: usize = 64 * 1024;

fn listing(dir: &Path) -> String {
    let mut files: Vec<(String, u64)> = std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter_map(|e| {
                    let m = e.metadata().ok()?;
                    m.is_file().then(|| (e.file_name().to_string_lossy().into_owned(), m.len()))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files.iter().map(|(n, s)| format!("{s}\t{n}\n")).collect()
}

/// Only plain names inside the shared folder: no paths, no "..".
fn safe_file(dir: &Path, name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." || name.starts_with('.') {
        return None;
    }
    let p = dir.join(name);
    let m = std::fs::symlink_metadata(&p).ok()?;
    m.is_file().then_some(p)
}

/// A file being sent: what's left to read of it.
struct Upload {
    file: std::fs::File,
    left: u64,
}

pub fn share(args: &[String]) -> Res<()> {
    use std::io::Read;
    let mut app = App::start(args, &[], &[])?;
    let dir = PathBuf::from(app.args.first().cloned().ok_or("usage: epochnet share <folder> [--name files]")?);
    if !dir.is_dir() {
        return Err(format!("{} isn't a folder", dir.display()));
    }
    app.net.listen(ports::FILES)?;
    println!("sharing {} (top-level files only); others run: epochnet get <this name or card> [file]", dir.display());
    let mut reqs: HashMap<(Card, u32), irc::LineBuf> = HashMap::new();
    let mut uploads: HashMap<(Card, u32), Upload> = HashMap::new();
    let mut piece = vec![0u8; SHARE_PIECE];
    loop {
        app.step();
        for e in app.streams() {
            match e {
                StreamEvent::Opened { peer, id, .. } => {
                    reqs.insert((peer, id), irc::LineBuf::default());
                }
                StreamEvent::Data { peer, id, data } => {
                    let Some(buf) = reqs.get_mut(&(peer, id)) else { continue };
                    let Some(line) = buf.push(&data).into_iter().next() else { continue };
                    reqs.remove(&(peer, id));
                    let reply = match line.split_once(' ').unwrap_or((line.as_str(), "")) {
                        ("LIST", _) => {
                            println!("  {} listed the folder", short(&peer));
                            format!("OK list\n{}", listing(&dir))
                        }
                        ("GET", name) => {
                            let opened = safe_file(&dir, name).and_then(|p| {
                                let f = std::fs::File::open(p).ok()?;
                                let len = f.metadata().ok()?.len();
                                Some((f, len))
                            });
                            match opened {
                                Some((file, len)) => {
                                    println!("  {} downloads {name} ({len} bytes)", short(&peer));
                                    uploads.insert((peer, id), Upload { file, left: len });
                                    format!("OK {len}\n")
                                }
                                None => "ERR no such file\n".into(),
                            }
                        }
                        _ => "ERR say LIST or GET <file>\n".into(),
                    };
                    let _ = app.net.write(&peer, id, reply.as_bytes());
                    if !uploads.contains_key(&(peer, id)) {
                        let _ = app.net.finish(&peer, id);
                    }
                }
                StreamEvent::Reset { peer, id, .. } => {
                    reqs.remove(&(peer, id));
                    if uploads.remove(&(peer, id)).is_some() {
                        println!("  {} stopped a download", short(&peer));
                    }
                }
                StreamEvent::Finished { peer, id } => {
                    reqs.remove(&(peer, id));
                }
                _ => {}
            }
        }
        // top up every running upload whose backlog has drained
        let mut done = Vec::new();
        for (&(peer, id), up) in uploads.iter_mut() {
            while app.net.backlog(&peer, id).is_some_and(|b| b < SHARE_BACKLOG) && up.left > 0 {
                let want = up.left.min(SHARE_PIECE as u64) as usize;
                match up.file.read(&mut piece[..want]) {
                    Ok(0) | Err(_) => {
                        // file shrank or broke under us: stop rather than send short
                        app.net.reset(&peer, id);
                        up.left = 0;
                        break;
                    }
                    Ok(n) => {
                        let _ = app.net.write(&peer, id, &piece[..n]);
                        up.left -= n as u64;
                    }
                }
            }
            if up.left == 0 {
                let _ = app.net.finish(&peer, id);
                done.push((peer, id));
            } else if app.net.backlog(&peer, id).is_none() {
                done.push((peer, id)); // stream went away
            }
        }
        for k in done {
            uploads.remove(&k);
        }
    }
}

/// Where a download is going.
struct Download {
    part: PathBuf,
    path: PathBuf,
    file: std::fs::File,
    size: u64,
    got: u64,
}

fn free_path(out_dir: &Path, base: &str) -> PathBuf {
    let mut path = out_dir.join(base);
    let mut n = 1;
    while path.exists() || path.with_extension(part_ext(&path)).exists() {
        path = out_dir.join(format!("{n}-{base}"));
        n += 1;
    }
    path
}

fn part_ext(p: &Path) -> String {
    match p.extension() {
        Some(e) => format!("{}.part", e.to_string_lossy()),
        None => "part".into(),
    }
}

pub fn get(args: &[String]) -> Res<()> {
    use std::io::Write;
    let mut app = App::start(args, &["--out"], &[])?;
    let who = app.args.first().cloned().ok_or("usage: epochnet get <who> [file] [--out dir]")?;
    let file = app.args.get(1).cloned();
    let out_dir = PathBuf::from(app.opt("--out").unwrap_or("."));
    let card = app.reach(&who)?;
    let request = match &file {
        Some(f) => format!("GET {f}\n"),
        None => "LIST\n".into(),
    };
    let id = app.net.open(&card, ports::FILES)?;
    app.net.write(&card, id, request.as_bytes())?;
    app.net.finish(&card, id)?;
    let t = Instant::now();
    let mut head: Vec<u8> = Vec::new(); // until the first newline
    let mut listing_body: Vec<u8> = Vec::new();
    let mut dl: Option<Download> = None;
    let mut last_data = Instant::now();
    let mut tick = Instant::now();
    loop {
        app.step();
        for e in app.streams() {
            match e {
                StreamEvent::Data { peer, id: i, data } if peer == card && i == id => {
                    last_data = Instant::now();
                    let mut rest: &[u8] = &data;
                    if !head.ends_with(b"\n") {
                        let nl = rest.iter().position(|&b| b == b'\n');
                        let take = nl.map_or(rest.len(), |n| n + 1);
                        head.extend_from_slice(&rest[..take]);
                        rest = &rest[take..];
                        if head.len() > 4096 {
                            return Err("bad answer".into());
                        }
                        if nl.is_none() {
                            continue;
                        }
                        let h = String::from_utf8_lossy(&head[..head.len() - 1]).to_string();
                        if let Some(err) = h.strip_prefix("ERR ") {
                            return Err(err.to_string());
                        }
                        if let Some(f) = &file {
                            let size: u64 = h.strip_prefix("OK ").and_then(|n| n.parse().ok()).ok_or("bad answer")?;
                            std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
                            let base = Path::new(f).file_name().map(|b| b.to_string_lossy().into_owned()).unwrap_or("file".into());
                            let path = free_path(&out_dir, &base);
                            let part = path.with_extension(part_ext(&path));
                            let fh = std::fs::File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
                            println!("receiving {base} ({size} bytes)");
                            dl = Some(Download { part, path, file: fh, size, got: 0 });
                        }
                    }
                    match dl.as_mut() {
                        Some(d) => {
                            d.file.write_all(rest).map_err(|e| e.to_string())?;
                            d.got += rest.len() as u64;
                            if d.got > d.size {
                                app.net.reset(&card, id);
                                return Err("sender sent more than it said".into());
                            }
                        }
                        None => {
                            listing_body.extend_from_slice(rest);
                            if listing_body.len() > 16 << 20 {
                                return Err("listing too long".into());
                            }
                        }
                    }
                }
                StreamEvent::Finished { peer, id: i } if peer == card && i == id => {
                    if !head.ends_with(b"\n") {
                        return Err("empty answer".into());
                    }
                    match dl.take() {
                        None => {
                            println!("files on {who}:");
                            for l in String::from_utf8_lossy(&listing_body).lines() {
                                if let Some((size, name)) = l.split_once('\t') {
                                    println!("  {size:>12}  {name}");
                                }
                            }
                        }
                        Some(mut d) => {
                            d.file.flush().map_err(|e| e.to_string())?;
                            if d.got != d.size {
                                return Err(format!("only got {} of {} bytes (kept {})", d.got, d.size, d.part.display()));
                            }
                            drop(d.file);
                            std::fs::rename(&d.part, &d.path).map_err(|e| e.to_string())?;
                            let s = t.elapsed().as_secs_f64();
                            println!(
                                "saved {} ({} bytes in {s:.2}s, {:.1} MB/s)",
                                d.path.display(),
                                d.got,
                                d.got as f64 / 1e6 / s.max(0.001)
                            );
                        }
                    }
                    return Ok(());
                }
                StreamEvent::Reset { peer, id: i, reason } if peer == card && i == id => {
                    return Err(format!("stopped: {reason}"));
                }
                _ => {}
            }
        }
        if let Some(d) = &dl
            && tick.elapsed() > Duration::from_secs(2)
        {
            tick = Instant::now();
            println!("  {:.0}%", 100.0 * d.got as f64 / d.size.max(1) as f64);
        }
        if last_data.elapsed() > Duration::from_secs(60) {
            return Err("no data for a minute".into());
        }
    }
}

// ------------------------------------------------------------------- IRC

pub fn irc_server(args: &[String]) -> Res<()> {
    let mut args = args.to_vec();
    if !args.iter().any(|a| a == "--name") {
        args.extend(["--name".to_string(), "chat".to_string()]);
    }
    let name = args.iter().position(|a| a == "--name").map(|i| args[i + 1].clone()).unwrap_or("chat".into());
    let mut app = App::start(&args, &[], &[])?;
    app.net.listen(ports::IRC)?;
    let mut host = irc::Host::new(&format!("{name}.ek"));
    println!("IRC server {name}.ek running. Join with: epochnet irc --server {name}.ek --nick <you>");
    loop {
        app.step();
        let ev = app.streams();
        for l in host.on_events(app.net.as_mut(), ev) {
            println!("{l}  ({} connected)", host.connections());
        }
    }
}

/// Turn a server line into something readable; None to hide it.
fn show(line: &str, me: &str) -> Option<String> {
    let (prefix, rest) = match line.strip_prefix(':') {
        Some(l) => l.split_once(' ').unwrap_or((l, "")),
        None => ("", line),
    };
    let m = irc::parse(rest)?;
    let nick = prefix.split('!').next().unwrap_or(prefix);
    let host = prefix.split('@').nth(1).unwrap_or("");
    let p = |i: usize| m.params.get(i).map(String::as_str).unwrap_or("");
    Some(match m.command.as_str() {
        "PRIVMSG" if p(0).starts_with('#') => format!("[{}] <{nick}> {}", p(0), p(1)),
        "PRIVMSG" => format!("*{nick}* {}", p(1)),
        "NOTICE" => format!("-{nick}- {}", p(1)),
        "JOIN" => format!("* {nick} ({host}) joined {}", p(0)),
        "PART" => format!("* {nick} left {} {}", p(0), p(1)),
        "QUIT" => format!("* {nick} quit ({})", p(0)),
        "NICK" => format!("* {nick} is now {}", p(0)),
        "TOPIC" => format!("* {nick} set the topic of {}: {}", p(0), p(1)),
        "353" => format!("* in {}: {}", p(2), p(3)),
        "322" => format!("  {} ({} users) {}", p(1), p(2), p(3)),
        "332" => format!("* topic of {}: {}", p(1), p(2)),
        "311" => format!("* {} is {}@{} ({})", p(1), p(2), p(3), p(5)),
        "319" => format!("* {} is on {}", p(1), p(2)),
        "366" | "315" | "318" | "321" | "323" | "004" | "375" | "376" | "221" | "324" | "PONG" => return None,
        "ERROR" => format!("! {}", p(0)),
        c if c.len() == 3 && c.starts_with(['4', '5']) => format!("! {}", m.params.last().map(String::as_str).unwrap_or("")),
        c if c.len() == 3 && c.chars().all(|x| x.is_ascii_digit()) => m.params.last().cloned().unwrap_or_default(),
        _ => {
            let _ = me;
            line.to_string()
        }
    })
}

pub fn irc_client(args: &[String]) -> Res<()> {
    let mut app = App::start(args, &["--server", "--nick", "--channel", "--bridge"], &[])?;
    let server = app.opt("--server").unwrap_or("chat.ek").to_string();
    let card = app.reach(&server)?;
    if let Some(addr) = app.opt("--bridge").map(str::to_string) {
        return irc_bridge(app, card, &addr);
    }
    let mut nick = app.opt("--nick").map(str::to_string).unwrap_or_else(|| format!("user{}", &short(&app.net.card())[..4]));
    let mut client = irc::Client::connect(app.net.as_mut(), &card, &nick)?;
    let mut current = app.opt("--channel").map(str::to_string);
    if let Some(c) = &current {
        client.send(app.net.as_mut(), &format!("JOIN {c}"))?;
    }
    println!("connected to {server}. Type /help for commands.");
    let input = stdin_lines();
    loop {
        app.step();
        let ev = app.streams();
        let (lines, alive) = client.on_events(app.net.as_mut(), &ev);
        for l in lines {
            if let Some(s) = show(&l, &nick) {
                println!("{s}");
            }
            // keep track of our nick if the server confirms a change
            if let Some(rest) = l.strip_prefix(&format!(":{nick}!"))
                && let Some(new) = rest.split(" NICK :").nth(1)
            {
                nick = new.to_string();
            }
        }
        if !alive {
            println!("disconnected from {server}");
            return Ok(());
        }
        while let Ok(line) = input.try_recv() {
            let line = line.trim();
            let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
            let send = |app: &mut App, client: &irc::Client, l: &str| {
                let _ = client.send(app.net.as_mut(), l);
            };
            match cmd {
                "" => {}
                "/help" => println!(
                    "  /join #chan  /part [#chan]  /msg nick text  /nick name  /names [#chan]  /list\n  /topic [#chan] [text]  /whois nick  /quit [msg]  /raw LINE   (plain text talks in the current channel)"
                ),
                "/join" => {
                    send(&mut app, &client, &format!("JOIN {rest}"));
                    current = rest.split(',').next().map(str::to_string);
                }
                "/part" => {
                    let c = if rest.is_empty() { current.clone().unwrap_or_default() } else { rest.to_string() };
                    send(&mut app, &client, &format!("PART {c}"));
                }
                "/msg" => match rest.split_once(' ') {
                    Some((to, text)) => {
                        send(&mut app, &client, &format!("PRIVMSG {to} :{text}"));
                        println!("-> *{to}* {text}");
                    }
                    None => println!("! usage: /msg nick text"),
                },
                "/nick" => send(&mut app, &client, &format!("NICK {rest}")),
                "/names" => send(&mut app, &client, &format!("NAMES {}", if rest.is_empty() { current.clone().unwrap_or_default() } else { rest.to_string() })),
                "/list" => send(&mut app, &client, "LIST"),
                "/whois" => send(&mut app, &client, &format!("WHOIS {rest}")),
                "/topic" => {
                    let (chan, text) = if rest.starts_with('#') { rest.split_once(' ').unwrap_or((rest, "")) } else { (current.as_deref().unwrap_or(""), rest) };
                    let l = if text.is_empty() { format!("TOPIC {chan}") } else { format!("TOPIC {chan} :{text}") };
                    send(&mut app, &client, &l);
                }
                "/raw" => send(&mut app, &client, rest),
                "/quit" => {
                    send(&mut app, &client, &format!("QUIT :{}", if rest.is_empty() { "bye" } else { rest }));
                    let _ = app.net.finish(&client.server, client.id);
                    let t = Instant::now();
                    while t.elapsed() < Duration::from_millis(500) {
                        app.step();
                    }
                    return Ok(());
                }
                c if c.starts_with('/') => println!("! unknown command {c} (try /help)"),
                _ => match &current {
                    Some(chan) => {
                        send(&mut app, &client, &format!("PRIVMSG {chan} :{line}"));
                        println!("[{chan}] <{nick}> {line}");
                    }
                    None => println!("! join a channel first: /join #epochnet"),
                },
            }
        }
    }
}

/// Let a standard IRC app connect locally; each of its connections becomes
/// an epochnet stream to the server.
fn irc_bridge(mut app: App, card: Card, addr: &str) -> Res<()> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("--bridge {addr}: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    println!("bridge ready: point your IRC app at {addr} (no TLS); it reaches the server over epochnet");
    let mut conns: Vec<(TcpStream, u32)> = Vec::new();
    let mut buf = vec![0u8; 16384];
    loop {
        app.step();
        while let Ok((s, from)) = listener.accept() {
            let _ = s.set_nonblocking(true);
            let Ok(id) = app.net.open(&card, ports::IRC) else { continue };
            println!("  IRC app connected from {from}");
            conns.push((s, id));
        }
        for e in app.streams() {
            match e {
                StreamEvent::Data { peer, id, data } if peer == card => {
                    if let Some((s, _)) = conns.iter_mut().find(|(_, i)| *i == id) {
                        let _ = s.set_nonblocking(false);
                        let _ = s.write_all(&data);
                        let _ = s.set_nonblocking(true);
                    }
                }
                StreamEvent::Finished { peer, id } | StreamEvent::Reset { peer, id, .. } if peer == card => {
                    conns.retain(|(s, i)| {
                        if *i == id {
                            let _ = s.shutdown(std::net::Shutdown::Both);
                        }
                        *i != id
                    });
                }
                _ => {}
            }
        }
        let mut closed = Vec::new();
        for (s, id) in conns.iter_mut() {
            match s.read(&mut buf) {
                Ok(0) => closed.push(*id),
                Ok(n) => {
                    let _ = app.net.write(&card, *id, &buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => closed.push(*id),
            }
        }
        for id in closed {
            let _ = app.net.finish(&card, id);
            conns.retain(|(_, i)| *i != id);
            println!("  IRC app disconnected");
        }
    }
}

// ---------------------------------------------------------------- daemon

/// `epochnet daemon`: run the machine's node and serve programs on a socket.
#[cfg(unix)]
pub fn daemon(args: &[String]) -> Res<()> {
    let mut socket = epochnet::daemon::default_socket();
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--socket" => socket = PathBuf::from(it.next().ok_or("--socket needs a path")?),
            _ => rest.push(a.clone()),
        }
    }
    // build the node exactly as a standalone app would, then hand it over
    rest.push("--own-node".into());
    rest.push("--no-join-wait".into());
    let app = App::start(&rest, &[], &[])?;
    if !app.args.is_empty() {
        return Err(format!("unexpected {}", app.args.join(" ")));
    }
    let local = app.net.into_local().ok_or("internal: expected a local node")?;
    let mut srv = epochnet::daemon::Server::bind(local.node, &socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    println!("daemon ready on {}; programs on this machine now share this node", socket.display());
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let stop = stop.clone();
        // On Ctrl-C / kill, stop cleanly so the socket is removed: block the
        // signals everywhere and wait for them in one thread.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
        let _ = std::thread::spawn(move || {
            unsafe {
                let mut sig = 0;
                libc::sigwait(&set, &mut sig);
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }
    let mut last = srv.clients();
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        for l in srv.step() {
            println!("{l}");
        }
        if srv.clients() != last {
            last = srv.clients();
            println!("  {last} program(s) connected");
        }
    }
    println!("stopping");
    Ok(())
}
