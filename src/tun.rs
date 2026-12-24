//! The virtual network interface (Linux TUN device).
//!
//! `Tun::create("ek0")` makes an interface that ordinary programs can use.
//! Packets they send to `fdec::/16` addresses come out of `recv()`; packets
//! handed to `send()` appear on the interface as if they'd arrived from the
//! network. The node moves them over epochnet in between. Needs root (or
//! CAP_NET_ADMIN) and the `ip` command for addressing.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: libc::c_short,
    _pad: [u8; 22],
}

/// IPv6's minimum MTU; epochnet splits packets to carry it.
pub const TUN_MTU: u32 = 1280;

pub struct Tun {
    name: String,
    file: File,
    rx: Receiver<Vec<u8>>,
    /// False if the system has IPv6 turned off; IPv4 still works.
    pub ipv6: bool,
}

fn ip(args: &[&str]) -> io::Result<()> {
    let out = Command::new("ip").args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())))
    }
}

impl Tun {
    /// Create the interface, give it `v6`/16 and `v4`/10 (which also route
    /// all of fdec::/16 and 100.64.0.0/10 to it), set the MTU and bring it up.
    /// If the system has IPv6 turned off, it carries on with IPv4 only.
    pub fn create(name: &str, v6: Ipv6Addr, v4: Ipv4Addr) -> io::Result<Tun> {
        if name.is_empty() || name.len() > 15 {
            return Err(io::Error::other("interface names are 1 to 15 characters"));
        }
        let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
        let mut req = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        ip(&["link", "set", "dev", name, "mtu", &TUN_MTU.to_string()])?;
        let ipv6 = ip(&["-6", "addr", "add", &format!("{v6}/16"), "dev", name, "nodad"]).is_ok();
        ip(&["addr", "add", &format!("{v4}/10"), "dev", name])?;
        ip(&["link", "set", "dev", name, "up"])?;

        // reads block, so a thread hands packets over
        let mut reader = file.try_clone()?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = reader.read(&mut buf) {
                if n > 0 && tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Ok(Tun { name: name.to_string(), file, rx, ipv6 })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Next packet a program sent into the interface, if any (never blocks).
    pub fn recv(&self) -> Option<Vec<u8>> {
        self.rx.try_recv().ok()
    }

    /// Hand a packet to the programs on this machine.
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        (&self.file).write_all(packet)
    }
}

/// Destination of an IP packet (v4 or v6).
pub fn ip_dst(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        6 if packet.len() >= 40 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()))),
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()))),
        _ => None,
    }
}
