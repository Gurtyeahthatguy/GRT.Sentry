//! Programs listening to the network's traffic rather than their own.
//!
//! A sniffer opens a packet socket for every protocol, and often puts the
//! interface in promiscuous mode to hear what is meant for other machines.
//! DHCP clients and Wi-Fi supplicants open packet sockets too, for one
//! protocol each, and bridges put their ports in promiscuous mode, so those
//! are told apart. Who holds a socket is only visible for one's own
//! processes, and for all of them as root.

use std::collections::HashMap;
use std::path::Path;

use crate::state::{Action, Finding, Issue, IssueKind, Severity};

/// One line of /proc/net/packet.
#[derive(Debug, Clone, PartialEq)]
pub struct PacketSocket {
    pub protocol: u16,
    /// 0 for every interface.
    pub interface: u32,
    pub uid: u32,
    pub inode: u64,
}

/// Every protocol, IPv4 and IPv6: what capturing all traffic asks for.
const CAPTURING: &[u16] = &[0x0003, 0x0800, 0x86dd];
/// Programs that open such a socket for their own protocol's sake.
const NETWORK_SERVICES: &[&str] = &[
    "dhclient", "dhcpcd", "NetworkManager", "systemd-network", "wpa_supplicant", "hostapd", "lldpd", "dnsmasq", "udhcpc",
    "connmand", "iwd", "keepalived", "arpwatch", "pppd",
];
/// Capture tools a person runs on purpose.
const CAPTURE_TOOLS: &[&str] = &["tcpdump", "dumpcap", "tshark", "wireshark", "termshark", "ngrep", "iftop", "nethogs", "bandwhich"];

pub fn parse_packet(text: &str) -> Vec<PacketSocket> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            Some(PacketSocket {
                protocol: u16::from_str_radix(f.get(3)?, 16).ok()?,
                interface: f.get(4)?.parse().ok()?,
                uid: f.get(7)?.parse().ok()?,
                inode: f.get(8)?.parse().ok()?,
            })
        })
        .collect()
}

/// Socket inodes to the processes holding them, as far as this user may look.
fn holders() -> HashMap<u64, (i32, String)> {
    let mut out = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return out };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else { continue };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
        let name = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default().trim().to_string();
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else { continue };
            let link = link.to_string_lossy();
            if let Some(inode) = link.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse().ok()) {
                out.insert(inode, (pid, name.clone()));
            }
        }
    }
    out
}

/// Interfaces in promiscuous mode that are not a bridge's or a bond's port.
fn promiscuous() -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else { return out };
    for entry in entries.flatten() {
        let dir = entry.path();
        let flags = std::fs::read_to_string(dir.join("flags")).unwrap_or_default();
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        if flags & 0x100 == 0 || dir.join("brport").exists() || dir.join("master").exists() {
            continue;
        }
        let index = std::fs::read_to_string(dir.join("ifindex")).ok().and_then(|i| i.trim().parse().ok()).unwrap_or(0);
        out.push((entry.file_name().to_string_lossy().into_owned(), index));
    }
    out
}

fn note(severity: Severity, title: String, location: String, detail: String) -> Finding {
    Finding::note(Issue {
        kind: IssueKind::HiddenActivity,
        severity,
        title,
        location,
        detail: Some(detail),
        actions: vec![Action::ignore()],
        ..Default::default()
    })
}

/// What listens: decided from the sockets, the interfaces and who holds what.
pub fn judge(sockets: &[PacketSocket], interfaces: &[(String, u32)], holders: &HashMap<u64, (i32, String)>, mine: i32) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut named: Vec<String> = Vec::new();
    for socket in sockets.iter().filter(|s| CAPTURING.contains(&s.protocol)) {
        let Some((pid, name)) = holders.get(&socket.inode) else { continue };
        if *pid == mine || NETWORK_SERVICES.iter().any(|s| name.starts_with(s)) {
            continue;
        }
        let who = format!("{name} (pid {pid})");
        named.push(who.clone());
        let (severity, title, why) = if CAPTURE_TOOLS.iter().any(|t| name.starts_with(t)) {
            (Severity::Info, format!("{who} is capturing network traffic"), "It is a capture tool, which a person usually starts on purpose.")
        } else {
            (
                Severity::Warning,
                format!("{who} is listening to every packet on the network"),
                "It opened a packet socket for every protocol, which is what a sniffer does to read other programs' traffic, passwords sent in clear included.",
            )
        };
        out.push(note(
            severity,
            title,
            format!("/proc/{pid}"),
            format!("{why} If you did not start it, find where it runs from in the process list and stop it."),
        ));
    }
    for (interface, index) in interfaces {
        let listeners: Vec<String> = sockets
            .iter()
            .filter(|s| CAPTURING.contains(&s.protocol) && (s.interface == 0 || s.interface == *index))
            .filter_map(|s| holders.get(&s.inode).map(|(pid, name)| format!("{name} (pid {pid})")))
            .collect();
        let who = if listeners.is_empty() {
            "Which program asked for it is not visible to this user; a scan as root names it.".to_string()
        } else {
            format!("Listening on it: {}.", listeners.join(", "))
        };
        out.push(note(
            Severity::Warning,
            format!("{interface} hears traffic meant for other machines"),
            format!("/sys/class/net/{interface}"),
            format!(
                "The interface is in promiscuous mode: it passes on every packet it sees on the network, not only those for this computer. Capture tools and virtual machines set it; so do sniffers. {who}"
            ),
        ));
    }
    out
}

pub fn findings() -> Vec<Finding> {
    if !Path::new("/proc/net/packet").exists() {
        return Vec::new();
    }
    let sockets = parse_packet(&std::fs::read_to_string("/proc/net/packet").unwrap_or_default());
    judge(&sockets, &promiscuous(), &holders(), std::process::id() as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n\
        0000000000000000 3      2    888e   0     1 0      0      18352 \n\
        0000000000000000 3      3    0003   0     1 0      1000   555 \n\
        0000000000000000 3      3    0003   2     1 0      0      600 \n\
        0000000000000000 3      3    0003   0     1 0      0      700 \n";

    #[test]
    fn the_table_is_read() {
        let sockets = parse_packet(TABLE);
        assert_eq!(sockets.len(), 4);
        assert_eq!(sockets[0], PacketSocket { protocol: 0x888e, interface: 0, uid: 0, inode: 18352 });
        assert_eq!(sockets[1].protocol, 3);
    }

    #[test]
    fn a_sniffer_is_named_and_services_and_tools_are_not_alarms() {
        let sockets = parse_packet(TABLE);
        let holders: HashMap<u64, (i32, String)> = [
            (18352, (10, "wpa_supplicant".to_string())),
            (555, (20, ".sysupd".to_string())),
            (600, (30, "dhclient".to_string())),
            (700, (40, "tcpdump".to_string())),
        ]
        .into();
        let found = judge(&sockets, &[("eth0".to_string(), 2)], &holders, 1);
        let titles: Vec<(&str, Severity)> = found.iter().map(|f| (f.issue.title.as_str(), f.issue.severity)).collect();
        assert_eq!(
            titles,
            vec![
                (".sysupd (pid 20) is listening to every packet on the network", Severity::Warning),
                ("tcpdump (pid 40) is capturing network traffic", Severity::Info),
                ("eth0 hears traffic meant for other machines", Severity::Warning),
            ]
        );
        assert!(found[2].issue.detail.as_deref().unwrap().contains(".sysupd (pid 20), dhclient (pid 30), tcpdump (pid 40)"));
    }

    /// Depends on the machine, so run by hand: --ignored.
    #[test]
    #[ignore]
    fn this_machine_raises_no_alarm() {
        assert!(findings().iter().all(|f| f.issue.severity < Severity::Warning), "{:?}", findings().iter().map(|f| &f.issue.title).collect::<Vec<_>>());
    }
}
