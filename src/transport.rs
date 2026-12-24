//! Underlays that carry epochnet packets.
//!
//! - `UdpTransport`: tunnel over UDP/IP (works anywhere, needs one peer address).
//! - `EthTransport` (experimental, Linux): epochnet frames directly on Ethernet
//!   with their own EtherType. No IP and no UDP; peers on the same LAN find each
//!   other by broadcast. Needs root or CAP_NET_RAW.

use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};

/// IEEE "Local Experimental EtherType 1", reserved for exactly this kind of thing.
pub const ETHERTYPE: u16 = 0x88B5;

/// A next-hop on some underlay.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Link {
    Udp(SocketAddr),
    Eth { ifindex: u32, mac: [u8; 6] },
    /// Not a wire: "wrap it in a routed envelope addressed to this node".
    /// Used for nodes on other segments, reached through routers.
    Routed(crate::EpochAddr),
}

impl Link {
    pub fn is_routed(&self) -> bool {
        matches!(self, Link::Routed(_))
    }
}

impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Link::Udp(a) => write!(f, "udp:{a}"),
            Link::Eth { ifindex, mac } => {
                let m: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
                write!(f, "eth{ifindex}:{}", m.join(":"))
            }
            Link::Routed(a) => write!(f, "routed to {a}"),
        }
    }
}

pub trait Transport: Send {
    fn send(&self, to: &Link, pkt: &[u8]) -> io::Result<()>;
    /// Next packet, or `None` when nothing is waiting. Never blocks.
    fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, Link)>>;
    fn local(&self) -> Link;
    /// Does this transport carry packets to `link`?
    fn owns(&self, link: &Link) -> bool;
    /// Where to send to reach everyone on this segment, if that exists.
    fn broadcast(&self) -> Option<Link> {
        None
    }
    fn mtu(&self) -> usize;
}

// ---------------------------------------------------------------------- UDP

pub struct UdpTransport {
    sock: UdpSocket,
}

impl UdpTransport {
    pub fn bind(addr: &str) -> io::Result<Self> {
        let sock = UdpSocket::bind(addr)?;
        sock.set_nonblocking(true)?;
        grow_rcvbuf(&sock);
        Ok(UdpTransport { sock })
    }
}

/// Ask for a 4 MiB receive buffer so a busy node (a seed everyone joins
/// through) doesn't drop bursts. Best effort: the OS may cap it.
#[cfg(unix)]
fn grow_rcvbuf(sock: &UdpSocket) {
    use std::os::fd::AsRawFd;
    let size: libc::c_int = 4 << 20;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &size as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}
#[cfg(not(unix))]
fn grow_rcvbuf(_: &UdpSocket) {}

impl Transport for UdpTransport {
    fn send(&self, to: &Link, pkt: &[u8]) -> io::Result<()> {
        match to {
            Link::Udp(a) => self.sock.send_to(pkt, a).map(|_| ()),
            _ => Err(io::Error::new(ErrorKind::InvalidInput, "not a udp link")),
        }
    }
    fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, Link)>> {
        match self.sock.recv_from(buf) {
            Ok((n, from)) => Ok(Some((n, Link::Udp(from)))),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            // ICMP port-unreachable from a dead peer shows up here on Linux
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn local(&self) -> Link {
        Link::Udp(self.sock.local_addr().unwrap())
    }
    fn owns(&self, link: &Link) -> bool {
        matches!(link, Link::Udp(_))
    }
    fn mtu(&self) -> usize {
        1400 // stay under typical path MTU so nothing fragments
    }
}

// ------------------------------------------------------------ raw Ethernet

#[cfg(target_os = "linux")]
pub use eth::{EthTransport, ethernet_interfaces};

#[cfg(target_os = "linux")]
mod eth {
    use super::*;
    use std::ffi::CString;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub struct EthTransport {
        fd: OwnedFd,
        ifindex: u32,
        mac: [u8; 6],
        mtu: usize,
    }

    fn sockaddr(ifindex: u32, mac: Option<&[u8; 6]>) -> libc::sockaddr_ll {
        let mut sa: libc::sockaddr_ll = unsafe { zeroed() };
        sa.sll_family = libc::AF_PACKET as u16;
        sa.sll_protocol = ETHERTYPE.to_be();
        sa.sll_ifindex = ifindex as i32;
        if let Some(m) = mac {
            sa.sll_halen = 6;
            sa.sll_addr[..6].copy_from_slice(m);
        }
        sa
    }

    fn read_sys(iface: &str, file: &str) -> io::Result<String> {
        Ok(std::fs::read_to_string(format!("/sys/class/net/{iface}/{file}"))?.trim().to_string())
    }

    /// Ethernet interfaces that are up (for `--raw all`): Ethernet link type,
    /// not loopback, operational state up.
    pub fn ethernet_interfaces() -> Vec<String> {
        let mut out = Vec::new();
        let Ok(dir) = std::fs::read_dir("/sys/class/net") else { return out };
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let is_ether = read_sys(&name, "type").is_ok_and(|t| t == "1"); // ARPHRD_ETHER
            let up = read_sys(&name, "operstate").is_ok_and(|s| s == "up");
            if is_ether && up && name != "lo" {
                out.push(name);
            }
        }
        out.sort();
        out
    }

    impl EthTransport {
        /// Open `iface` (e.g. "eth0") for raw epochnet frames.
        pub fn open(iface: &str) -> io::Result<Self> {
            let name = CString::new(iface).map_err(|_| io::Error::from(ErrorKind::InvalidInput))?;
            let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if ifindex == 0 {
                return Err(io::Error::new(ErrorKind::NotFound, format!("no interface {iface}")));
            }
            let mac_s = read_sys(iface, "address")?;
            let mac_v: Vec<u8> = mac_s
                .split(':')
                .map(|h| u8::from_str_radix(h, 16))
                .collect::<Result<_, _>>()
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "bad mac"))?;
            let mac: [u8; 6] = mac_v
                .try_into()
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "not an ethernet interface"))?;
            let mtu = read_sys(iface, "mtu")?.parse().unwrap_or(1500);

            // SOCK_DGRAM: the kernel writes the Ethernet header for us.
            let raw = unsafe {
                libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    ETHERTYPE.to_be() as i32,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let sa = sockaddr(ifindex, None);
            let r = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    &sa as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_ll>() as u32,
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(EthTransport { fd, ifindex, mac, mtu })
        }
    }

    impl Transport for EthTransport {
        fn send(&self, to: &Link, pkt: &[u8]) -> io::Result<()> {
            let Link::Eth { mac, ifindex } = to else {
                return Err(io::Error::new(ErrorKind::InvalidInput, "not an eth link"));
            };
            let sa = sockaddr(*ifindex, Some(mac));
            let r = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    pkt.as_ptr() as *const _,
                    pkt.len(),
                    0,
                    &sa as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_ll>() as u32,
                )
            };
            if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        }

        fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, Link)>> {
            loop {
                let mut sa: libc::sockaddr_ll = unsafe { zeroed() };
                let mut len = size_of::<libc::sockaddr_ll>() as u32;
                let n = unsafe {
                    libc::recvfrom(
                        self.fd.as_raw_fd(),
                        buf.as_mut_ptr() as *mut _,
                        buf.len(),
                        0,
                        &mut sa as *mut _ as *mut libc::sockaddr,
                        &mut len,
                    )
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    return if e.kind() == ErrorKind::WouldBlock { Ok(None) } else { Err(e) };
                }
                // packet sockets also see our own outgoing frames; skip them
                if sa.sll_pkttype == libc::PACKET_OUTGOING {
                    continue;
                }
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&sa.sll_addr[..6]);
                return Ok(Some((n as usize, Link::Eth { ifindex: self.ifindex, mac })));
            }
        }

        fn local(&self) -> Link {
            Link::Eth { ifindex: self.ifindex, mac: self.mac }
        }
        fn owns(&self, link: &Link) -> bool {
            matches!(link, Link::Eth { ifindex, .. } if *ifindex == self.ifindex)
        }
        fn broadcast(&self) -> Option<Link> {
            Some(Link::Eth { ifindex: self.ifindex, mac: [0xff; 6] })
        }
        fn mtu(&self) -> usize {
            self.mtu
        }
    }
}

/// An in-memory Ethernet switch for tests: one `Wire` per cable, nodes attach
/// to wires, frames go to one MAC or to everyone on that wire. A node attached
/// to two wires is a router between them. No root, no real hardware.
#[cfg(test)]
pub(crate) mod mem {
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Arc, Mutex};

    type Queue = VecDeque<(Vec<u8>, [u8; 6])>;

    pub struct Bus {
        id: u32,
        queues: HashMap<[u8; 6], Queue>,
    }
    pub type Wire = Arc<Mutex<Bus>>;

    pub fn wire(id: u32) -> Wire {
        Arc::new(Mutex::new(Bus { id, queues: HashMap::new() }))
    }

    pub struct MemEth {
        wire: Wire,
        ifindex: u32,
        mac: [u8; 6],
    }

    impl MemEth {
        pub fn attach(wire: &Wire) -> Self {
            use rand::RngCore;
            let mut mac = [0u8; 6];
            rand::rngs::OsRng.fill_bytes(&mut mac);
            mac[0] = (mac[0] & 0xfe) | 0x02; // unicast, locally administered
            let mut b = wire.lock().unwrap();
            b.queues.insert(mac, VecDeque::new());
            MemEth { wire: wire.clone(), ifindex: b.id, mac }
        }
    }

    impl Transport for MemEth {
        fn send(&self, to: &Link, pkt: &[u8]) -> io::Result<()> {
            let Link::Eth { mac, .. } = to else { return Err(io::Error::from(ErrorKind::InvalidInput)) };
            let mut b = self.wire.lock().unwrap();
            if *mac == [0xff; 6] {
                for (m, q) in b.queues.iter_mut() {
                    if *m != self.mac {
                        q.push_back((pkt.to_vec(), self.mac));
                    }
                }
            } else if let Some(q) = b.queues.get_mut(mac) {
                q.push_back((pkt.to_vec(), self.mac));
            }
            Ok(())
        }
        fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, Link)>> {
            let mut b = self.wire.lock().unwrap();
            Ok(b.queues.get_mut(&self.mac).and_then(|q| q.pop_front()).map(|(p, from)| {
                buf[..p.len()].copy_from_slice(&p);
                (p.len(), Link::Eth { ifindex: self.ifindex, mac: from })
            }))
        }
        fn local(&self) -> Link {
            Link::Eth { ifindex: self.ifindex, mac: self.mac }
        }
        fn owns(&self, link: &Link) -> bool {
            matches!(link, Link::Eth { ifindex, .. } if *ifindex == self.ifindex)
        }
        fn broadcast(&self) -> Option<Link> {
            Some(Link::Eth { ifindex: self.ifindex, mac: [0xff; 6] })
        }
        fn mtu(&self) -> usize {
            1500
        }
    }

    // ------------------------------------------- a small internet with NAT

    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    struct Nat {
        public: Ipv4Addr,
        /// A new public port for every destination (defeats hole punching).
        symmetric: bool,
        out: HashMap<(SocketAddr, Option<SocketAddr>), u16>,
        inbound: HashMap<u16, SocketAddr>,
        /// (public port, remote) pairs the inside has sent to: only those get in.
        allowed: HashSet<(u16, SocketAddr)>,
        next: u16,
    }

    #[derive(Default)]
    pub struct World {
        hosts: HashMap<SocketAddr, VecDeque<(Vec<u8>, SocketAddr)>>,
        nats: HashMap<Ipv4Addr, Nat>, // keyed by the private address behind it
        pub dropped: usize,
    }
    pub type Internet = Arc<Mutex<World>>;

    pub fn internet() -> Internet {
        Arc::new(Mutex::new(World::default()))
    }

    /// A UDP socket on the simulated internet.
    pub struct MemUdp {
        net: Internet,
        addr: SocketAddr,
    }

    impl MemUdp {
        pub fn public(net: &Internet, addr: SocketAddr) -> Self {
            net.lock().unwrap().hosts.insert(addr, VecDeque::new());
            MemUdp { net: net.clone(), addr }
        }

        /// A machine at `private`, behind a home router whose public address
        /// is `public` (one router per machine here).
        pub fn behind_nat(net: &Internet, private: SocketAddr, public: Ipv4Addr, symmetric: bool) -> Self {
            let mut w = net.lock().unwrap();
            w.hosts.insert(private, VecDeque::new());
            let SocketAddr::V4(p) = private else { panic!("IPv4 only") };
            w.nats.insert(
                *p.ip(),
                Nat { public, symmetric, out: HashMap::new(), inbound: HashMap::new(), allowed: HashSet::new(), next: 40000 },
            );
            MemUdp { net: net.clone(), addr: private }
        }
    }

    impl World {
        fn route(&mut self, from: SocketAddr, to: SocketAddr, pkt: &[u8]) {
            // out through our own router, if we're behind one
            let mut src = from;
            if let SocketAddr::V4(f) = from
                && let Some(nat) = self.nats.get_mut(f.ip())
            {
                let key = (from, nat.symmetric.then_some(to));
                let port = match nat.out.get(&key) {
                    Some(p) => *p,
                    None => {
                        let p = nat.next;
                        nat.next += 1;
                        nat.out.insert(key, p);
                        nat.inbound.insert(p, from);
                        p
                    }
                };
                nat.allowed.insert((port, to));
                src = SocketAddr::new(nat.public.into(), port);
            }
            // in through the destination's router, if it has one
            let mut dst = to;
            if let Some(nat) = self.nats.values().find(|n| SocketAddr::new(n.public.into(), to.port()) == to) {
                match nat.inbound.get(&to.port()) {
                    Some(inside) if nat.allowed.contains(&(to.port(), src)) => dst = *inside,
                    _ => {
                        self.dropped += 1; // unsolicited: the router drops it
                        return;
                    }
                }
            }
            if let Some(q) = self.hosts.get_mut(&dst) {
                q.push_back((pkt.to_vec(), src));
            }
        }
    }

    impl Transport for MemUdp {
        fn send(&self, to: &Link, pkt: &[u8]) -> io::Result<()> {
            let Link::Udp(to) = to else { return Err(io::Error::from(ErrorKind::InvalidInput)) };
            self.net.lock().unwrap().route(self.addr, *to, pkt);
            Ok(())
        }
        fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, Link)>> {
            let mut w = self.net.lock().unwrap();
            Ok(w.hosts.get_mut(&self.addr).and_then(|q| q.pop_front()).map(|(p, from)| {
                buf[..p.len()].copy_from_slice(&p);
                (p.len(), Link::Udp(from))
            }))
        }
        fn local(&self) -> Link {
            Link::Udp(self.addr)
        }
        fn owns(&self, link: &Link) -> bool {
            matches!(link, Link::Udp(_))
        }
        fn mtu(&self) -> usize {
            1400
        }
    }
}
