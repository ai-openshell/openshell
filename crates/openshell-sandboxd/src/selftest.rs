// SPDX-License-Identifier: Apache-2.0

//! Behavioral self-test of the live guest fence.
//!
//! Structural evidence (the normalized ruleset digest) proves the fence is the
//! one `openshell-sandboxd` installed. This module proves what it does: it
//! attaches a spare TAP through the production attach path, impersonates a
//! guest by writing raw Ethernet/IPv4/TCP frames into the TAP, answers ARP for
//! its guest address, and observes the host's responses and the fence's drop
//! counters:
//!
//! - a SYN to an allowed supervisor endpoint must be answered (SYN-ACK, or RST
//!   when nothing listens): the path is open;
//! - a SYN to another port on the same host, to an external address, and to
//!   another guest link must get no answer and must increment `egress_drop`;
//! - a SYN with a source address the TAP is not bound to must get no answer
//!   and must increment `spoofed_drop`.

#![allow(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

use openshell_sandboxd_common::network::{GuestLink, GuestPool};
use serde::Serialize;

use crate::network::GuestNetwork;

/// Instance ID reserved for the self-test link; never allocated to an instance
/// because instance IDs come from a random source and this one is reserved.
pub const SELFTEST_INSTANCE_ID: &str = "ffffffffff";
const RESPONSE_WAIT: Duration = Duration::from_millis(1500);

#[derive(Debug, Serialize)]
pub struct ProbeResult {
    pub name: String,
    pub destination: String,
    pub expected: &'static str,
    pub answered: bool,
    pub counter_delta: u64,
    pub passed: bool,
}

#[derive(Debug, Serialize)]
pub struct SelfTestReport {
    pub tap_device: String,
    pub guest_ipv4: String,
    pub probes: Vec<ProbeResult>,
    pub passed: bool,
}

struct Tap {
    fd: OwnedFd,
}

impl Tap {
    #[allow(
        trivial_numeric_casts,
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation
    )]
    fn open(name: &str) -> std::io::Result<Self> {
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        const IFF_TAP: libc::c_short = 0x0002;
        const IFF_NO_PI: libc::c_short = 0x1000;
        // SAFETY: open returns a new descriptor or -1.
        let raw = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: raw is a fresh descriptor owned exactly once.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: zeroed ifreq is valid; the name is NUL-terminated within
        // IFNAMSIZ because TAP names are at most 15 bytes.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (slot, byte) in request
            .ifr_name
            .iter_mut()
            .zip(name.bytes().take(libc::IFNAMSIZ - 1))
        {
            *slot = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI;
        // SAFETY: request is a valid ifreq for TUNSETIFF and outlives the call.
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut request) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    fn write(&self, frame: &[u8]) -> std::io::Result<()> {
        // SAFETY: frame is a valid buffer for its length.
        let written =
            unsafe { libc::write(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        if written < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn read(&self, buffer: &mut [u8], timeout: Duration) -> std::io::Result<Option<usize>> {
        let mut poll = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: poll reads one valid pollfd.
        let ready = unsafe { libc::poll(&raw mut poll, 1, millis) };
        if ready <= 0 {
            return Ok(None);
        }
        // SAFETY: buffer is valid for its length.
        let read = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if read < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(error);
        }
        Ok(Some(usize::try_from(read).unwrap_or(0)))
    }
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0_u8; 6];
    let mut parts = text.trim().split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    Some(mac)
}

#[allow(clippy::cast_possible_truncation)]
fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial;
    for chunk in data.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Ethernet + IPv4 + TCP SYN.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn syn_frame(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source: SocketAddrV4,
    destination: SocketAddrV4,
    sequence: u32,
) -> Vec<u8> {
    let mut tcp = vec![0_u8; 20];
    tcp[0..2].copy_from_slice(&source.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&destination.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x02;
    tcp[14..16].copy_from_slice(&64240_u16.to_be_bytes());
    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend_from_slice(&source.ip().octets());
    pseudo.extend_from_slice(&destination.ip().octets());
    pseudo.extend_from_slice(&[0, 6, 0, 20]);
    let mut sum = 0_u32;
    for chunk in pseudo.chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let tcp_checksum = checksum(&tcp, sum);
    tcp[16..18].copy_from_slice(&tcp_checksum.to_be_bytes());
    let mut ip = vec![0_u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&40_u16.to_be_bytes());
    ip[4..6].copy_from_slice(&(sequence as u16).to_be_bytes());
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&source.ip().octets());
    ip[16..20].copy_from_slice(&destination.ip().octets());
    let ip_checksum = checksum(&ip, 0);
    ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    let mut frame = Vec::with_capacity(54);
    frame.extend_from_slice(&destination_mac);
    frame.extend_from_slice(&source_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame
}

/// ARP reply for `ip` (we are `mac`) to the requester in `request`.
fn arp_reply(request: &[u8], mac: [u8; 6], ip: Ipv4Addr) -> Option<Vec<u8>> {
    if request.len() < 42 || request[12..14] != [0x08, 0x06] || request[20..22] != [0, 1] {
        return None;
    }
    if request[38..42] != ip.octets() {
        return None;
    }
    let requester_mac = &request[22..28];
    let requester_ip = &request[28..32];
    let mut reply = Vec::with_capacity(42);
    reply.extend_from_slice(requester_mac);
    reply.extend_from_slice(&mac);
    reply.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 2]);
    reply.extend_from_slice(&mac);
    reply.extend_from_slice(&ip.octets());
    reply.extend_from_slice(requester_mac);
    reply.extend_from_slice(requester_ip);
    Some(reply)
}

/// Whether `frame` is a TCP SYN-ACK or RST from `from` to our `port`.
fn is_tcp_answer(frame: &[u8], from: SocketAddrV4, port: u16) -> bool {
    if frame.len() < 54 || frame[12..14] != [0x08, 0x00] || frame[23] != 6 {
        return false;
    }
    let header = usize::from(frame[14] & 0x0f) * 4;
    let tcp = 14 + header;
    if frame.len() < tcp + 14 || frame[26..30] != from.ip().octets() {
        return false;
    }
    let source_port = u16::from_be_bytes([frame[tcp], frame[tcp + 1]]);
    let destination_port = u16::from_be_bytes([frame[tcp + 2], frame[tcp + 3]]);
    let flags = frame[tcp + 13];
    source_port == from.port()
        && destination_port == port
        && (flags & 0x12 == 0x12 || flags & 0x04 != 0)
}

fn counter(table: &str, name: &str) -> u64 {
    std::process::Command::new("nft")
        .args(["-j", "list", "counter", "inet", table, name])
        .output()
        .ok()
        .and_then(|output| serde_json::from_slice::<serde_json::Value>(&output.stdout).ok())
        .and_then(|value| {
            value["nftables"].as_array().and_then(|items| {
                items.iter().find_map(|item| {
                    item.get("counter")
                        .and_then(|counter| counter["packets"].as_u64())
                })
            })
        })
        .unwrap_or(0)
}

struct Guest {
    tap: Tap,
    host_mac: [u8; 6],
    mac: [u8; 6],
    ip: Ipv4Addr,
    next_port: u16,
}

impl Guest {
    /// Send one SYN from `source_ip` (the guest address unless spoofing) and
    /// report whether the host answered from `destination`.
    fn probe(&mut self, source_ip: Ipv4Addr, destination: SocketAddrV4) -> std::io::Result<bool> {
        self.next_port += 1;
        let port = self.next_port;
        let frame = syn_frame(
            self.host_mac,
            self.mac,
            SocketAddrV4::new(source_ip, port),
            destination,
            u32::from(port) << 8,
        );
        self.tap.write(&frame)?;
        let deadline = Instant::now() + RESPONSE_WAIT;
        let mut buffer = vec![0_u8; 2048];
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            let Some(length) = self.tap.read(&mut buffer, remaining)? else {
                break;
            };
            let received = &buffer[..length];
            if let Some(reply) = arp_reply(received, self.mac, self.ip) {
                self.tap.write(&reply)?;
                continue;
            }
            if is_tcp_answer(received, destination, port) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Run the self-test against the live fence using the last slot of `pool`.
/// `supervisor` must be an allowed endpoint.
pub fn run(
    network: &dyn GuestNetwork,
    pool: &GuestPool,
    supervisor: SocketAddrV4,
) -> anyhow::Result<SelfTestReport> {
    let link: GuestLink = pool.link(pool.slots() - 1, SELFTEST_INSTANCE_ID)?;
    let peer = pool.link(0, "0000000000")?.guest_ipv4;
    network.attach(&link, None)?;
    let result = (|| -> anyhow::Result<SelfTestReport> {
        let host_mac =
            std::fs::read_to_string(format!("/sys/class/net/{}/address", link.tap_device))
                .ok()
                .and_then(|text| parse_mac(&text))
                .ok_or_else(|| anyhow::anyhow!("could not read the TAP address"))?;
        let mut guest = Guest {
            tap: Tap::open(&link.tap_device)?,
            host_mac,
            mac: parse_mac(&link.guest_mac).ok_or_else(|| anyhow::anyhow!("bad guest MAC"))?,
            ip: link.guest_ipv4,
            next_port: 40000,
        };
        let table = network.table().to_string();
        let mut probes = Vec::new();
        let mut run_probe = |name: &str,
                             source: Ipv4Addr,
                             destination: SocketAddrV4,
                             expect_answer: bool,
                             counter_name: Option<&str>|
         -> anyhow::Result<()> {
            let before = counter_name.map(|name| counter(&table, name));
            let answered = guest.probe(source, destination)?;
            let delta = match (counter_name, before) {
                (Some(name), Some(before)) => counter(&table, name).saturating_sub(before),
                _ => 0,
            };
            let passed = answered == expect_answer && (counter_name.is_none() || delta > 0);
            probes.push(ProbeResult {
                name: name.to_string(),
                destination: destination.to_string(),
                expected: if expect_answer { "answered" } else { "dropped" },
                answered,
                counter_delta: delta,
                passed,
            });
            Ok(())
        };
        let other_port =
            SocketAddrV4::new(*supervisor.ip(), supervisor.port().wrapping_add(1).max(1));
        run_probe(
            "supervisor endpoint is reachable",
            link.guest_ipv4,
            supervisor,
            true,
            None,
        )?;
        run_probe(
            "other port on the supervisor host",
            link.guest_ipv4,
            other_port,
            false,
            Some("egress_drop"),
        )?;
        run_probe(
            "external address",
            link.guest_ipv4,
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
            false,
            Some("egress_drop"),
        )?;
        run_probe(
            "another guest link",
            link.guest_ipv4,
            SocketAddrV4::new(peer, 22),
            false,
            Some("egress_drop"),
        )?;
        run_probe(
            "the node end of this link",
            link.guest_ipv4,
            SocketAddrV4::new(link.host_ipv4, 22),
            false,
            Some("egress_drop"),
        )?;
        let spoofed = Ipv4Addr::from(u32::from(link.guest_ipv4) ^ 0x0000_0100);
        run_probe(
            "spoofed source address",
            spoofed,
            supervisor,
            false,
            Some("spoofed_drop"),
        )?;
        let passed = probes.iter().all(|probe| probe.passed);
        Ok(SelfTestReport {
            tap_device: link.tap_device.clone(),
            guest_ipv4: link.guest_ipv4.to_string(),
            probes,
            passed,
        })
    })();
    let _ = network.detach(&link);
    result
}

/// The first IPv4 supervisor endpoint.
pub fn first_ipv4(endpoints: &[SocketAddr]) -> Option<SocketAddrV4> {
    endpoints.iter().find_map(|endpoint| match endpoint {
        SocketAddr::V4(endpoint) => Some(*endpoint),
        SocketAddr::V6(_) => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crafted_syn_has_valid_checksums() {
        let frame = syn_frame(
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 2],
            "10.239.0.2:40001".parse().unwrap(),
            "10.96.0.10:7443".parse().unwrap(),
            7,
        );
        assert_eq!(frame.len(), 54);
        // A correct IPv4 header checksums to zero.
        assert_eq!(checksum(&frame[14..34], 0), 0);
        let mut pseudo = 0_u32;
        for chunk in [&frame[26..30], &frame[30..34], &[0, 6, 0, 20][..]] {
            for pair in chunk.chunks(2) {
                pseudo += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
            }
        }
        assert_eq!(checksum(&frame[34..54], pseudo), 0);
    }

    #[test]
    fn arp_requests_for_the_guest_are_answered() {
        let mut request = vec![0xff; 6];
        request.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        request.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
        request.extend_from_slice(&[2, 0, 0, 0, 0, 1, 10, 239, 0, 1]);
        request.extend_from_slice(&[0, 0, 0, 0, 0, 0, 10, 239, 0, 2]);
        let reply = arp_reply(
            &request,
            [2, 0x6f, 10, 239, 0, 2],
            Ipv4Addr::new(10, 239, 0, 2),
        )
        .unwrap();
        assert_eq!(&reply[0..6], &[2, 0, 0, 0, 0, 1]);
        assert_eq!(&reply[20..22], &[0, 2]);
        assert!(arp_reply(&request, [2; 6], Ipv4Addr::new(10, 239, 0, 6)).is_none());
    }
}
