//! The Linux answers.

use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use procfs::process::{all_processes, FDTarget};

use super::{
    Account, AutostartEntry, BrowserKind, FirewallChange, FirewallStatus, HiddenProcess, KernelModules, LogAccess,
    PathEntry, ProcessInfo, RawSocket, ScheduleStatus, SpecialFile, TargetSocket,
};

pub const SYSTEM_NAME: &str = "Linux";

// --- where things live ----------------------------------------------------

/// `HOME`, or the account's home from the user database when a service
/// started this without one; never a path relative to wherever it runs.
pub fn home_dir() -> PathBuf {
    home()
}

fn home() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute()) {
        return home;
    }
    // SAFETY: getpwuid returns a pointer into static storage or null, read at once.
    let from_passwd = unsafe {
        let entry = libc::getpwuid(libc::getuid());
        (!entry.is_null() && !(*entry).pw_dir.is_null())
            .then(|| std::ffi::CStr::from_ptr((*entry).pw_dir).to_string_lossy().into_owned())
    };
    from_passwd.map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| PathBuf::from("/tmp"))
}

/// An XDG directory, ignored when it is not absolute, as the specification says.
fn xdg(var: &str, fallback: &str) -> PathBuf {
    match std::env::var_os(var).map(PathBuf::from) {
        Some(value) if value.is_absolute() => value,
        _ => home().join(fallback),
    }
}

pub fn data_dir() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share")
}

pub fn config_dir() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config")
}

/// Resolves an XDG user directory, which is localised on most desktops.
///
/// The real name is in `~/.config/user-dirs.dirs`. The English name is only
/// the fallback.
pub fn user_dir(kind: &str, fallback: &str) -> PathBuf {
    let key = format!("XDG_{kind}_DIR");

    if let Some(value) = std::env::var_os(&key) {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }

    if let Ok(text) = fs::read_to_string(config_dir().join("user-dirs.dirs")) {
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((name, value)) = line.split_once('=') else { continue };
            if name.trim() != key {
                continue;
            }
            let value = value.trim().trim_matches('"');
            // The file writes home-relative paths as `$HOME/Name`.
            let expanded = match value.strip_prefix("$HOME/") {
                Some(rest) => home().join(rest),
                None if value == "$HOME" => home(),
                None => PathBuf::from(value),
            };
            if !expanded.as_os_str().is_empty() {
                return expanded;
            }
        }
    }

    home().join(fallback)
}

pub fn default_scan_paths() -> Vec<String> {
    [
        user_dir("DOWNLOAD", "Downloads"),
        user_dir("DESKTOP", "Desktop"),
        PathBuf::from("/tmp"),
        home().join(".local/share/applications"),
    ]
    .iter()
    .map(|p| p.to_string_lossy().into_owned())
    .collect()
}

/// The system files watched by default.
///
/// `/etc/shadow` is listed, and unreadable files are dropped in silence, so an
/// unprivileged run never sees it.
pub fn default_integrity_paths() -> Vec<String> {
    [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/hosts",
        "/etc/sudoers",
        "/etc/crontab",
        "/etc/resolv.conf",
        "/etc/ld.so.preload",
        "/usr/bin/sudo",
        "/bin/bash",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub fn default_auth_log() -> String {
    "/var/log/auth.log".to_string()
}

// --- files ----------------------------------------------------------------

/// The executable bit counts as interesting on its own, since a downloaded
/// binary often has no extension.
pub fn is_executable(metadata: &Metadata) -> bool {
    metadata.mode() & 0o111 != 0
}

/// When the inode last changed, which unlike the modification time cannot be
/// set back from user space.
pub fn change_time(metadata: &Metadata) -> i64 {
    metadata.ctime()
}

pub fn permission_bits(metadata: &Metadata) -> u32 {
    metadata.permissions().mode() & 0o7777
}

/// Makes a quarantined file inert: no read, write or execute for anybody.
///
/// Restoring still works, because a rename depends on the directory's
/// permissions rather than the file's.
pub fn seal(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o000))
}

/// Makes it readable again, for the copy fallback and the hash check.
pub fn unseal(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

pub fn restore_permissions(path: &Path, bits: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(bits))
}

pub fn restrict_directory(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

pub fn restrict_file(file: &fs::File) -> io::Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

// --- sockets --------------------------------------------------------------

/// Maps inode to process, in a single pass over `/proc`.
///
/// Other users' processes cannot be read, so their sockets end up with no
/// name, which the interface shows as unidentified.
fn inode_map() -> HashMap<u64, (i32, String)> {
    let mut map = HashMap::new();
    let Ok(processes) = all_processes() else {
        return map;
    };

    for process in processes.flatten() {
        let pid = process.pid();
        let name = process.stat().map(|s| s.comm).unwrap_or_default();
        let Ok(fds) = process.fd() else { continue };
        for fd in fds.flatten() {
            if let FDTarget::Socket(inode) = fd.target {
                map.insert(inode, (pid, name.clone()));
            }
        }
    }
    map
}

/// Every socket with a peer, read from `/proc/net`.
pub fn sockets() -> Result<Vec<RawSocket>, String> {
    let map = inode_map();
    let mut out = Vec::new();

    let mut push = |protocol: &'static str, local: SocketAddr, remote: SocketAddr, state: String, inode: u64| {
        // A socket with no peer is a listener, not a conversation.
        if remote.ip().is_unspecified() || remote.port() == 0 {
            return;
        }
        let (pid, process) = match map.get(&inode) {
            Some((pid, name)) => (Some(*pid), Some(name.clone())),
            None => (None, None),
        };
        out.push(RawSocket {
            protocol,
            local_addr: local.ip(),
            local_port: local.port(),
            remote_addr: remote.ip(),
            remote_port: remote.port(),
            state,
            pid,
            process,
        });
    };

    // Each file is optional: a kernel without IPv6 has no /proc/net/tcp6.
    if let Ok(entries) = procfs::net::tcp() {
        for e in entries {
            push("tcp", e.local_address, e.remote_address, format!("{:?}", e.state), e.inode);
        }
    }
    if let Ok(entries) = procfs::net::tcp6() {
        for e in entries {
            push("tcp6", e.local_address, e.remote_address, format!("{:?}", e.state), e.inode);
        }
    }
    if let Ok(entries) = procfs::net::udp() {
        for e in entries {
            push("udp", e.local_address, e.remote_address, format!("{:?}", e.state), e.inode);
        }
    }
    if let Ok(entries) = procfs::net::udp6() {
        for e in entries {
            push("udp6", e.local_address, e.remote_address, format!("{:?}", e.state), e.inode);
        }
    }

    Ok(out)
}

/// Whether a socket with exactly these endpoints is still open.
///
/// Both address families are searched, since a socket in `/proc/net/tcp6` can
/// hold an IPv4-mapped address.
pub fn socket_exists(target: &TargetSocket) -> bool {
    let matches = |local: SocketAddr, remote: SocketAddr| {
        local.port() == target.local_port
            && remote.port() == target.remote_port
            && normalise(local.ip()) == target.local
            && normalise(remote.ip()) == target.remote
    };

    if target.tcp {
        let tcp = procfs::net::tcp().into_iter().flatten();
        let tcp6 = procfs::net::tcp6().into_iter().flatten();
        tcp.chain(tcp6).any(|e| matches(e.local_address, e.remote_address))
    } else {
        let udp = procfs::net::udp().into_iter().flatten();
        let udp6 = procfs::net::udp6().into_iter().flatten();
        udp.chain(udp6).any(|e| matches(e.local_address, e.remote_address))
    }
}

/// Strips the IPv4-mapped IPv6 wrapper, so an address has one spelling.
pub fn normalise(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Asks the kernel to destroy these sockets, through `ss --kill`.
///
/// Returns whatever `ss` complained about, which is empty when it is happy.
/// The exit status says nothing: `ss` returns 0 whether or not it destroyed
/// anything, which is why the caller checks `/proc` afterwards.
pub fn close_sockets(targets: &[TargetSocket]) -> Result<String, String> {
    let mut complaints = Vec::new();

    // At most two calls, and so at most two prompts: TCP, then UDP.
    for (flag, tcp) in [("-t", true), ("-u", false)] {
        let group: Vec<&TargetSocket> = targets.iter().filter(|t| t.tcp == tcp).collect();
        if group.is_empty() {
            continue;
        }

        // Addresses are always bracketed: IPv6 requires it, IPv4 accepts it.
        let filter = group
            .iter()
            .map(|t| {
                format!(
                    "( dst [{}] and dport = {} and src [{}] and sport = {} )",
                    t.remote, t.remote_port, t.local, t.local_port
                )
            })
            .collect::<Vec<_>>()
            .join(" or ");

        let output = run_privileged_capture("ss", &["-K", flag, &filter])?;
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !stderr.is_empty() {
            complaints.push(stderr);
        }
    }

    Ok(complaints.join(" "))
}

/// Turns what the kernel refused into something worth reading.
pub fn explain_close_failure(complaint: &str) -> String {
    if complaint.contains("not supported") {
        return "This kernel cannot destroy a socket on request (it was built without CONFIG_INET_DIAG_DESTROY). Stopping the process, or blocking the address, will still work.".to_string();
    }
    if complaint.contains("not permitted") {
        return "The kernel refused the request even with administrator rights. Stopping the process, or blocking the address, will still work.".to_string();
    }
    if complaint.is_empty() {
        return "The connection ended on its own before it could be closed.".to_string();
    }
    format!("The connection is still open. ss said: {complaint}")
}

// --- the firewall ---------------------------------------------------------

/// The nftables table every block goes into.
const TABLE: &str = "grtsentry";

/// What the packages install: the program, run as root to change the
/// firewall, and the service that puts the blocks back at startup.
const INSTALLED: &str = "/usr/bin/grt-sentry";
const FIREWALL_SERVICE: &str = "/usr/lib/systemd/system/grt-sentry-firewall.service";
/// The blocks the service puts back, one per line: an address, then when it lifts or "-".
const KEPT: &str = "/var/lib/grt-sentry/blocked";
/// The boot the table was last made in, so a scan can tell a restart emptied it.
const RESTORED: &str = "/run/grt-sentry/firewall";

/// Every set holds one family, so an address goes to the set of its own.
fn permanent_set(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() { "blacklist" } else { "blacklist6" }
}

/// The set for one address family, IPv4 or IPv6, whose elements time out.
fn timed_set(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() { "autoblock" } else { "autoblock6" }
}

/// The table, its sets and rules, then the changes, as one nft transaction.
///
/// Every part may run again on a table that exists, so after a restart the
/// first change brings the table back. Letting go adds before deleting, so an
/// address a restart already dropped is not an error.
fn nft_script(changes: &[FirewallChange], now: i64) -> String {
    let mut parts = vec![format!("add table inet {TABLE}")];
    for (set, kind, flags, comment) in [
        ("blacklist", "ipv4_addr", "flags interval", "addresses blocked from GRT Sentry"),
        ("blacklist6", "ipv6_addr", "flags interval", "addresses blocked from GRT Sentry"),
        ("autoblock", "ipv4_addr", "flags timeout; timeout 24h", "blocked for a day by GRT Sentry"),
        ("autoblock6", "ipv6_addr", "flags timeout; timeout 24h", "blocked for a day by GRT Sentry"),
    ] {
        parts.push(format!("add set inet {TABLE} {set} {{ type {kind}; {flags}; comment \"{comment}\"; }}"));
    }
    for (chain, direction) in [("output", "daddr"), ("input", "saddr")] {
        parts.push(format!("add chain inet {TABLE} {chain} {{ type filter hook {chain} priority 0; policy accept; }}"));
        parts.push(format!("flush chain inet {TABLE} {chain}"));
        for (family, set) in [("ip", "blacklist"), ("ip6", "blacklist6"), ("ip", "autoblock"), ("ip6", "autoblock6")] {
            parts.push(format!("add rule inet {TABLE} {chain} {family} {direction} @{set} drop"));
        }
    }
    for change in changes {
        match change {
            FirewallChange::Block(ip, None) => {
                parts.push(format!("add element inet {TABLE} {} {{ {ip} }}", permanent_set(ip)));
            }
            FirewallChange::Block(ip, Some(until)) if *until > now => {
                parts.push(format!("add element inet {TABLE} {} {{ {ip} timeout {}s }}", timed_set(ip), until - now));
            }
            FirewallChange::Block(..) => {}
            FirewallChange::Unblock(ip) => {
                parts.push(format!("add element inet {TABLE} {} {{ {ip} }}", permanent_set(ip)));
                parts.push(format!("delete element inet {TABLE} {} {{ {ip} }}", permanent_set(ip)));
                parts.push(format!("add element inet {TABLE} {} {{ {ip} timeout 1s }}", timed_set(ip)));
                parts.push(format!("delete element inet {TABLE} {} {{ {ip} }}", timed_set(ip)));
            }
        }
    }
    parts.join(" ; ")
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Where the packages are installed, blocks go through the installed program
/// so that they are kept for the next startup.
fn managed() -> bool {
    Path::new(FIREWALL_SERVICE).is_file() && Path::new(INSTALLED).is_file()
}

/// Makes the changes: as root directly, otherwise with one password.
pub fn change_firewall(changes: &[FirewallChange]) -> Result<(), String> {
    if is_elevated() {
        return apply_as_root(changes);
    }
    if managed() {
        let mut args = vec!["--firewall".to_string()];
        args.extend(changes.iter().map(firewall_arg));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        return run_privileged(INSTALLED, &refs).map(|_| ()).map_err(explain_nft);
    }
    run_privileged("nft", &[&nft_script(changes, unix_now())]).map(|_| ()).map_err(explain_nft)
}

/// Re-adding is harmless, so a list of every block may be sent again.
pub const REASSERT_BLOCKS: bool = true;

/// "+addr", "+addr@until" or "-addr", for `--firewall`.
fn firewall_arg(change: &FirewallChange) -> String {
    match change {
        FirewallChange::Block(ip, None) => format!("+{ip}"),
        FirewallChange::Block(ip, Some(until)) => format!("+{ip}@{until}"),
        FirewallChange::Unblock(ip) => format!("-{ip}"),
    }
}

fn parse_firewall_arg(arg: &str) -> Result<FirewallChange, String> {
    let bad = || format!("{arg} is not +address, +address@time or -address.");
    if let Some(rest) = arg.strip_prefix('-') {
        return rest.parse().map(FirewallChange::Unblock).map_err(|_| bad());
    }
    let rest = arg.strip_prefix('+').ok_or_else(bad)?;
    let (ip, until) = match rest.split_once('@') {
        Some((ip, until)) => (ip, Some(until.parse::<i64>().map_err(|_| bad())?)),
        None => (rest, None),
    };
    Ok(FirewallChange::Block(ip.parse().map_err(|_| bad())?, until))
}

/// `grt-sentry --firewall restore`, or a list of changes, run as root by the
/// service at startup or through pkexec.
pub fn firewall_command(args: &[String]) -> Result<String, String> {
    if !is_elevated() {
        return Err("--firewall changes the firewall, so it runs only as root.".to_string());
    }
    if args.len() == 1 && args[0] == "restore" {
        let changes: Vec<FirewallChange> =
            read_kept().into_iter().map(|(ip, until)| FirewallChange::Block(ip, until)).collect();
        apply_as_root(&changes)?;
        return Ok(format!("The firewall table is in place, with {} kept {}.", changes.len(), if changes.len() == 1 { "block" } else { "blocks" }));
    }
    let changes = args.iter().map(|a| parse_firewall_arg(a)).collect::<Result<Vec<_>, _>>()?;
    if changes.is_empty() {
        return Err("--firewall needs restore, or changes such as +203.0.113.9 or -203.0.113.9.".to_string());
    }
    apply_as_root(&changes)?;
    Ok(format!("{} {} made.", changes.len(), if changes.len() == 1 { "change" } else { "changes" }))
}

fn apply_as_root(changes: &[FirewallChange]) -> Result<(), String> {
    if cfg!(test) {
        return Err("a test asked to change the firewall".to_string());
    }
    let now = unix_now();
    run_plain("nft", &[&nft_script(changes, now)]).map_err(explain_nft)?;
    if Path::new(FIREWALL_SERVICE).is_file() {
        keep(changes, now)?;
    }
    if let Some(boot) = boot_id() {
        let _ = fs::create_dir_all(Path::new(RESTORED).parent().unwrap());
        let _ = fs::write(RESTORED, format!("{boot}\n"));
    }
    Ok(())
}

/// The kept blocks that have not lifted yet.
fn read_kept() -> Vec<(IpAddr, Option<i64>)> {
    read_kept_at(Path::new(KEPT), unix_now())
}

fn read_kept_at(file: &Path, now: i64) -> Vec<(IpAddr, Option<i64>)> {
    fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (ip, until) = line.split_once(' ')?;
            let until = if until == "-" { None } else { Some(until.parse::<i64>().ok()?) };
            Some((ip.parse().ok()?, until))
        })
        .filter(|(_, until)| until.is_none_or(|t| t > now))
        .collect()
}

/// Writes the kept blocks with the changes applied, whole or not at all.
fn keep(changes: &[FirewallChange], now: i64) -> Result<(), String> {
    keep_at(Path::new(KEPT), changes, now)
}

fn keep_at(file: &Path, changes: &[FirewallChange], now: i64) -> Result<(), String> {
    let mut kept: std::collections::BTreeMap<IpAddr, Option<i64>> = read_kept_at(file, now).into_iter().collect();
    for change in changes {
        match change {
            FirewallChange::Block(ip, until) if until.is_none_or(|t| t > now) => {
                kept.insert(*ip, *until);
            }
            FirewallChange::Block(..) => {}
            FirewallChange::Unblock(ip) => {
                kept.remove(ip);
            }
        }
    }
    let text: String = kept
        .iter()
        .map(|(ip, until)| match until {
            Some(t) => format!("{ip} {t}\n"),
            None => format!("{ip} -\n"),
        })
        .collect();
    let dir = file.parent().unwrap();
    fs::create_dir_all(dir).map_err(|e| format!("Cannot make {}: {e}", dir.display()))?;
    let partial = dir.join("blocked.partial");
    fs::write(&partial, text).map_err(|e| format!("Cannot write {}: {e}", partial.display()))?;
    let _ = fs::set_permissions(&partial, fs::Permissions::from_mode(0o644));
    fs::rename(&partial, file).map_err(|e| format!("Cannot write {}: {e}", file.display()))
}

/// The addresses the service will put back at the next startup.
pub fn kept_blocks() -> Option<Vec<String>> {
    managed().then(|| read_kept().into_iter().map(|(ip, _)| ip.to_string()).collect())
}

/// This boot's identity: it changes at every startup.
pub fn boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn firewall_status() -> FirewallStatus {
    if !firewall_ready() {
        return FirewallStatus::Unavailable;
    }
    if !managed() {
        return FirewallStatus::Volatile;
    }
    match (fs::read_to_string(RESTORED), boot_id()) {
        (Ok(seen), Some(boot)) if seen.trim() == boot => FirewallStatus::Kept,
        _ => FirewallStatus::NotRestored,
    }
}

/// nftables drops an element by itself when its timeout runs out.
pub const BLOCKS_EXPIRE: bool = true;

pub fn unblock_for(ip: &IpAddr) -> Result<(), String> {
    change_firewall(&[FirewallChange::Unblock(*ip)])
}

fn explain_nft(error: String) -> String {
    if error.contains("File exists") {
        return "That address is already in the blocked set.".to_string();
    }
    format!("The firewall did not take the change: {error}")
}

pub fn firewall_ready() -> bool {
    run_plain("nft", &["--version"]).is_ok()
}

pub fn firewall_note() -> &'static str {
    "nftables"
}

// --- processes ------------------------------------------------------------

/// The name the system currently gives this pid, for the check against a pid
/// that was reused between the scan and the button.
pub fn process_name(pid: i32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|s| s.trim().to_string())
}

/// The program a process runs, readable even after its file was deleted.
pub fn process_executable(pid: i32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/exe"))
}

pub fn process_exists(pid: i32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// SIGTERM, so a program told to stop can close its files first.
pub fn stop_process(pid: i32) -> Result<(), String> {
    let target = pid.to_string();
    if run_plain("kill", &["-TERM", &target]).is_ok() {
        return Ok(());
    }
    // Another user's process needs root to signal.
    run_privileged("kill", &["-TERM", &target]).map(|_| ())
}

// --- elevation ------------------------------------------------------------

pub fn elevation_available() -> bool {
    which("pkexec").is_some()
}

pub fn elevation_note() -> &'static str {
    "pkexec"
}

/// Linux does not need the program itself to be privileged: the two
/// operations that do ask for it when they run.
/// USB devices, from sysfs.
pub fn usb_devices() -> Vec<super::UsbDevice> {
    let read = |dir: &Path, name: &str| fs::read_to_string(dir.join(name)).map(|s| s.trim().to_string()).unwrap_or_default();
    let hex = |dir: &Path, name: &str| u8::from_str_radix(&read(dir, name), 16).unwrap_or(0);
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/bus/usb/devices") else { return out };
    for entry in entries.flatten() {
        let dir = entry.path();
        let (vendor, product) = (read(&dir, "idVendor"), read(&dir, "idProduct"));
        if vendor.is_empty() {
            continue;
        }
        let mut kinds = Vec::new();
        let mut keyboard = false;
        if let Ok(interfaces) = fs::read_dir(&dir) {
            for interface in interfaces.flatten().map(|i| i.path()).filter(|p| p.join("bInterfaceClass").exists()) {
                let (class, sub, protocol) = (hex(&interface, "bInterfaceClass"), hex(&interface, "bInterfaceSubClass"), hex(&interface, "bInterfaceProtocol"));
                keyboard |= class == 3 && protocol == 1;
                let kind = crate::usb::class_name(class, sub, protocol).to_string();
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
        }
        let id = format!("{vendor}:{product}");
        out.push(super::UsbDevice {
            key: format!("{id}:{}", read(&dir, "serial")),
            id,
            maker: read(&dir, "manufacturer"),
            product: read(&dir, "product"),
            kinds,
            keyboard,
        });
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out.dedup_by(|a, b| a.key == b.key);
    out
}

/// The mappings of a process, from `/proc/<pid>/maps`.
pub fn regions(pid: i32) -> Option<Vec<super::Region>> {
    let text = fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    Some(parse_maps(&text))
}

pub fn parse_maps(text: &str) -> Vec<super::Region> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.splitn(6, ' ');
            let (range, perms) = (fields.next()?, fields.next()?);
            let path = fields.nth(3).unwrap_or("").trim_start().to_string();
            let (start, end) = range.split_once('-')?;
            Some(super::Region {
                start: u64::from_str_radix(start, 16).ok()?,
                end: u64::from_str_radix(end, 16).ok()?,
                executable: perms.contains('x'),
                path,
            })
        })
        .collect()
}

/// Reads another process's memory, which takes root and the right to trace.
pub fn read_memory(pid: i32, start: u64, len: usize) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let file = fs::File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut buffer = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut buffer[filled..], start + filled as u64) {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    buffer.truncate(filled);
    (filled > 0).then_some(buffer)
}

/// The libraries `LD_PRELOAD` puts into one process, from its environment.
pub fn preloads(pid: i32) -> Vec<String> {
    let Ok(environ) = fs::read(format!("/proc/{pid}/environ")) else { return Vec::new() };
    environ
        .split(|&b| b == 0)
        .filter_map(|entry| entry.strip_prefix(b"LD_PRELOAD="))
        .flat_map(|value| String::from_utf8_lossy(value).split([':', ' ']).map(str::to_string).collect::<Vec<_>>())
        .filter(|library| !library.is_empty())
        .collect()
}

pub fn is_elevated() -> bool {
    unsafe_getuid() == 0
}

fn unsafe_getuid() -> u32 {
    fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(1000)
}

fn which(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|dir| dir.join(program)).find(|c| c.is_file())
}

pub fn run_plain(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Cannot run {program}: {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() { format!("{program} failed") } else { stderr })
    }
}

/// Runs a program as root and hands back everything it produced.
///
/// `pkexec` exits 126 when the dialog is cancelled and 127 when no polkit
/// agent is running, and both are translated into a sentence.
pub fn run_privileged_capture(program: &str, args: &[&str]) -> Result<std::process::Output, String> {
    // A test must never ask for a password or change the machine it runs on.
    if cfg!(test) {
        return Err(format!("a test asked to run {program} as root"));
    }
    if !elevation_available() {
        return Err(
            "This needs administrator rights, and pkexec is not installed. Install the policykit-1 package, or run the equivalent command yourself in a terminal."
                .to_string(),
        );
    }

    let mut full = vec![program];
    full.extend_from_slice(args);

    let output = Command::new("pkexec")
        .args(&full)
        .output()
        .map_err(|e| format!("Cannot run pkexec: {e}"))?;

    match output.status.code() {
        Some(126) => Err("Authentication was cancelled, so nothing was changed.".to_string()),
        Some(127) => Err(
            "Authentication is not available. This usually means no polkit agent is running, which is normal outside a desktop session."
                .to_string(),
        ),
        _ => Ok(output),
    }
}

pub fn run_privileged(program: &str, args: &[&str]) -> Result<String, String> {
    let output = run_privileged_capture(program, args)?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(if stderr.is_empty() { format!("{program} failed") } else { stderr })
}

// --- pending updates ------------------------------------------------------

pub fn updates_tool_available() -> bool {
    run_plain("apt", &["--version"]).is_ok()
}

pub fn update_tool_name() -> &'static str {
    "apt"
}

pub fn update_command() -> &'static str {
    "sudo apt update && sudo apt upgrade"
}

/// Packages upgradable from a security pocket.
///
/// `apt list --upgradable` prints `name/pocket version arch [upgradable from:
/// old]`, and the pocket is what marks a security fix. Pocket names are never
/// translated, but the surrounding text is, so the command runs under
/// `LC_ALL=C` and nothing else is parsed.
pub fn security_updates() -> Result<Vec<String>, String> {
    let output = Command::new("apt")
        .args(["list", "--upgradable"])
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .output()
        .map_err(|e| format!("Cannot run apt: {e}"))?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    Ok(parse_upgradable(&String::from_utf8_lossy(&output.stdout)))
}

pub fn parse_upgradable(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once('/')?;
            let pocket = rest.split_whitespace().next()?;
            // Both Debian and Ubuntu name the pocket <suite>-security.
            if pocket.ends_with("-security") {
                Some(name.trim().to_string())
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn reboot_required() -> bool {
    Path::new("/var/run/reboot-required").exists() || Path::new("/run/reboot-required").exists()
}

/// Libraries the loader is told to insert into every process, from
/// `/etc/ld.so.preload`.
///
/// Almost nothing legitimate uses this on a desktop, and it is how a rootkit
/// hides files and connections from the tools used to look for them.
pub fn injected_libraries() -> Option<(String, Vec<String>)> {
    let contents = fs::read_to_string("/etc/ld.so.preload").ok()?;
    let listed = contents
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect();
    Some(("/etc/ld.so.preload".to_string(), listed))
}

/// What the list of pending updates is called here.
pub fn updates_heading() -> &'static str {
    "These packages have a fix published in the security repository"
}

// --- packaged files -------------------------------------------------------

/// What dpkg or rpm recorded about the files they installed, whichever this
/// system has. `None` when it has neither.
pub fn package_manifest() -> Option<Result<(crate::packages::Manager, Vec<crate::packages::PackagedFile>), String>> {
    use crate::packages::{dpkg_manifest, parse_rpm_query, Manager, RPM_QUERY_FORMAT};

    let info = Path::new("/var/lib/dpkg/info");
    if info.is_dir() {
        return Some(dpkg_manifest(info, Path::new("/")).map(|files| (Manager::Dpkg, files)));
    }
    which("rpm")?;
    Some(run_plain("rpm", &["-qa", "--qf", RPM_QUERY_FORMAT]).map(|text| (Manager::Rpm, parse_rpm_query(&text))))
}

pub fn package_check_note() -> &'static str {
    "Neither dpkg nor rpm keeps records on this system, so there is nothing to compare its programs against."
}

// --- what runs, and what hides --------------------------------------------

fn listed_pids() -> Option<Vec<i32>> {
    let entries = fs::read_dir("/proc").ok()?;
    Some(entries.flatten().filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok()).collect())
}

/// Every process in the list, with the link to its executable when this user
/// may read it.
pub fn processes() -> Vec<ProcessInfo> {
    listed_pids()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|pid| {
            let name = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?.trim().to_string();
            let exe = fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned());
            Some(ProcessInfo { pid, name, exe })
        })
        .collect()
}

/// Processes that answer at /proc/PID but are missing from the listing of
/// /proc, which is what a rootkit that filters directory reads leaves behind.
///
/// Threads answer at /proc/TID too and are never listed, so they are excluded
/// by their thread group.
pub fn hidden_processes() -> Option<Vec<HiddenProcess>> {
    let listed = listed_pids()?;
    let mut known: std::collections::HashSet<i32> = listed.iter().copied().collect();
    for pid in &listed {
        if let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) {
            known.extend(tasks.flatten().filter_map(|t| t.file_name().to_str()?.parse::<i32>().ok()));
        }
    }

    let pid_max = fs::read_to_string("/proc/sys/kernel/pid_max")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(32_768);
    let highest = listed.iter().copied().max().unwrap_or(0);
    let limit = highest.saturating_add(10_000).max(32_768).min(pid_max);

    let candidates: Vec<i32> =
        (1..=limit).filter(|pid| !known.contains(pid) && Path::new(&format!("/proc/{pid}")).exists()).collect();

    // A process that started during the pass is in the listing by now.
    let relisted: std::collections::HashSet<i32> = listed_pids()?.into_iter().collect();
    Some(
        candidates
            .into_iter()
            .filter(|pid| !relisted.contains(pid))
            .filter_map(|pid| {
                let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
                let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).map(|v| v.trim().to_string());
                let tgid: i32 = field("Tgid:")?.parse().ok()?;
                if tgid != pid {
                    return None;
                }
                Some(HiddenProcess { pid, name: field("Name:").unwrap_or_default() })
            })
            .collect(),
    )
}

fn tcp_local_ports() -> std::collections::HashSet<u16> {
    let mut ports = std::collections::HashSet::new();
    if let Ok(entries) = procfs::net::tcp() {
        ports.extend(entries.iter().map(|e| e.local_address.port()));
    }
    if let Ok(entries) = procfs::net::tcp6() {
        ports.extend(entries.iter().map(|e| e.local_address.port()));
    }
    ports
}

/// Whether binding this address fails because something holds the port.
///
/// The socket is bound and closed, never listening, so nothing outside can
/// reach it in between.
fn port_taken(address: SocketAddr) -> bool {
    use socket2::{Domain, Socket, Type};
    let domain = if address.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let Ok(socket) = Socket::new(domain, Type::STREAM, None) else { return false };
    let _ = socket.set_reuse_address(true);
    if address.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    matches!(socket.bind(&address.into()), Err(e) if e.kind() == io::ErrorKind::AddrInUse)
}

fn port_in_use(port: u16) -> bool {
    port_taken(SocketAddr::from(([0, 0, 0, 0], port))) || port_taken(SocketAddr::from(([0u16; 8], port)))
}

/// TCP ports that something holds but the socket table does not show.
///
/// Ports below the unprivileged limit cannot be bound by an ordinary user, so
/// they are probed only with administrator rights.
pub fn hidden_ports() -> Option<Vec<u16>> {
    socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).ok()?;
    let first = if is_elevated() {
        1
    } else {
        fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(1024)
            .max(1)
    };

    let known = tcp_local_ports();
    let unexplained: Vec<u16> = (first..=u16::MAX).filter(|p| !known.contains(p) && port_in_use(*p)).collect();

    // A connection that opened during the pass explains its port by now.
    let known = tcp_local_ports();
    Some(unexplained.into_iter().filter(|p| !known.contains(p) && port_in_use(*p)).collect())
}

/// The ports below which an ordinary user cannot look.
#[cfg(test)]
pub fn hidden_port_floor() -> u16 {
    if is_elevated() {
        return 1;
    }
    fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(1024)
}

/// Whether something listens on this TCP port on an address other machines
/// can reach.
pub fn listens_beyond_loopback(port: u16) -> bool {
    let listening = |local: SocketAddr, state: &procfs::net::TcpState| {
        *state == procfs::net::TcpState::Listen && local.port() == port && !local.ip().is_loopback()
    };
    procfs::net::tcp().map(|e| e.iter().any(|e| listening(e.local_address, &e.state))).unwrap_or(false)
        || procfs::net::tcp6().map(|e| e.iter().any(|e| listening(e.local_address, &e.state))).unwrap_or(false)
}

pub fn kernel_modules() -> Option<KernelModules> {
    let listed = fs::read_to_string("/proc/modules")
        .ok()?
        .lines()
        .filter_map(|line| line.split_whitespace().next().map(String::from))
        .collect();

    let mut sysfs = Vec::new();
    for entry in fs::read_dir("/sys/module").ok()?.flatten() {
        let dir = entry.path();
        // Built-in modules have a directory here but no initstate.
        if !dir.join("initstate").exists() {
            continue;
        }
        let taint = fs::read_to_string(dir.join("taint")).unwrap_or_default().trim().to_string();
        sysfs.push((entry.file_name().to_string_lossy().into_owned(), taint));
    }
    Some(KernelModules { listed, sysfs })
}

/// Mode, owner and extended attributes of a file, in one comparable line.
/// Attribute values are hashed, since a capability or a label is binary.
pub fn file_attributes(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).ok()?;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut names = vec![0u8; 4096];
    // SAFETY: the path is NUL-terminated and the buffer length is passed.
    let listed = unsafe { libc::llistxattr(c_path.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    let mut attributes = Vec::new();
    for name in names[..listed.max(0) as usize].split(|&b| b == 0).filter(|n| !n.is_empty()) {
        let Ok(c_name) = std::ffi::CString::new(name) else { continue };
        let mut value = vec![0u8; 4096];
        // SAFETY: as above, for one attribute's value.
        let read = unsafe { libc::lgetxattr(c_path.as_ptr(), c_name.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
        let digest = format!("{:x}", Sha256::digest(&value[..read.max(0) as usize]));
        attributes.push(format!("{}={}", String::from_utf8_lossy(name), &digest[..12]));
    }
    attributes.sort();
    let mut line = format!("mode {:04o}, owner {}:{}", meta.mode() & 0o7777, meta.uid(), meta.gid());
    if !attributes.is_empty() {
        line.push_str(&format!(", attributes {}", attributes.join(" ")));
    }
    Some(line)
}

/// Permitted capabilities from a file's security.capability attribute.
fn file_capabilities(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = c"security.capability";
    let mut buffer = [0u8; 24];
    // SAFETY: both strings are NUL-terminated and the buffer length is passed.
    let read = unsafe {
        libc::getxattr(c_path.as_ptr(), name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len())
    };
    if read < 8 {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes([buffer[at], buffer[at + 1], buffer[at + 2], buffer[at + 3]]) as u64;
    let low = word(4);
    // Version 2 and 3 carry the upper 32 capabilities after the lower ones.
    let high = if read >= 20 { word(12) } else { 0 };
    let permitted = low | (high << 32);
    (permitted != 0).then_some(permitted)
}

/// Files under a root with set-user-ID, set-group-ID or capabilities, without
/// leaving its filesystem.
pub fn special_files(root: &Path, max_depth: usize, skip: &[String]) -> Vec<SpecialFile> {
    let keep = |e: &walkdir::DirEntry| {
        !(e.depth() > 0
            && e.file_type().is_dir()
            && e.file_name().to_str().is_some_and(|name| skip.iter().any(|s| s == name)))
    };

    walkdir::WalkDir::new(root)
        .max_depth(max_depth)
        .follow_links(false)
        .same_file_system(true)
        .into_iter()
        .filter_entry(keep)
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| {
            let metadata = e.metadata().ok()?;
            let mode = metadata.mode();
            let capabilities = if mode & 0o111 != 0 { file_capabilities(e.path()) } else { None };
            if mode & 0o6000 == 0 && capabilities.is_none() {
                return None;
            }
            Some(SpecialFile {
                path: e.path().to_string_lossy().into_owned(),
                mode,
                uid: metadata.uid(),
                gid: metadata.gid(),
                capabilities,
            })
        })
        .collect()
}

// --- packages, beyond their hashes -----------------------------------------

/// Which of these paths some installed package owns.
pub fn packaged(paths: &[String]) -> Option<std::collections::HashSet<String>> {
    use crate::packages::path_key;

    let info = Path::new("/var/lib/dpkg/info");
    if info.is_dir() {
        let wanted: HashMap<String, &String> = paths.iter().map(|p| (path_key(p).to_string(), p)).collect();
        let mut owned = std::collections::HashSet::new();
        // dpkg-divert moves a packaged file aside under a new name, which no
        // package list mentions.
        if let Ok(text) = fs::read_to_string("/var/lib/dpkg/diversions") {
            for (_, (moved_to, _)) in crate::packages::parse_diversions(&text) {
                if let Some(path) = wanted.get(path_key(&moved_to)) {
                    owned.insert((*path).clone());
                }
            }
        }
        for entry in fs::read_dir(info).ok()?.flatten() {
            if entry.path().extension().and_then(|e| e.to_str()) != Some("list") {
                continue;
            }
            let Ok(text) = fs::read_to_string(entry.path()) else { continue };
            for line in text.lines() {
                if let Some(path) = wanted.get(path_key(line)) {
                    owned.insert((*path).clone());
                }
            }
        }
        return Some(owned);
    }

    which("rpm")?;
    if paths.is_empty() {
        return Some(Default::default());
    }
    let mut owned = std::collections::HashSet::new();
    for chunk in paths.chunks(500) {
        let mut args = vec!["-qf", "--qf", "%{NAME}\\n"];
        args.extend(chunk.iter().map(|s| s.as_str()));
        // rpm exits non-zero when any one path is unowned, so stdout is read
        // either way: one line per path, in order.
        let Ok(output) = Command::new("rpm").args(&args).env("LC_ALL", "C").output() else { return None };
        let text = String::from_utf8_lossy(&output.stdout);
        for (path, line) in chunk.iter().zip(text.lines()) {
            if !line.contains("is not owned by any package") {
                owned.insert(path.clone());
            }
        }
    }
    Some(owned)
}

/// Configuration files as their packages shipped them, path to digest.
pub fn package_conffiles() -> HashMap<String, String> {
    if let Ok(text) = fs::read_to_string("/var/lib/dpkg/status") {
        return crate::packages::parse_conffiles(&text);
    }
    if which("rpm").is_some() {
        if let Ok(text) = run_plain("rpm", &["-qa", "--qf", crate::packages::RPM_QUERY_FORMAT]) {
            return crate::packages::parse_rpm_conffiles(&text);
        }
    }
    HashMap::new()
}

// --- browsers -------------------------------------------------------------

/// Where each browser keeps its profiles, packaged the usual way, as a snap
/// or as a flatpak.
pub fn browser_roots() -> Vec<(String, BrowserKind, PathBuf)> {
    let home = home();
    let config = config_dir();
    let firefox = [
        ("Firefox", home.join(".mozilla/firefox")),
        ("Firefox", home.join("snap/firefox/common/.mozilla/firefox")),
        ("Firefox", home.join(".var/app/org.mozilla.firefox/.mozilla/firefox")),
        ("LibreWolf", home.join(".librewolf")),
        ("LibreWolf", home.join(".var/app/io.gitlab.librewolf-community/.librewolf")),
    ];
    let chromium = [
        ("Chrome", config.join("google-chrome")),
        ("Chrome", home.join(".var/app/com.google.Chrome/config/google-chrome")),
        ("Chromium", config.join("chromium")),
        ("Chromium", home.join("snap/chromium/common/chromium")),
        ("Chromium", home.join(".var/app/org.chromium.Chromium/config/chromium")),
        ("Brave", config.join("BraveSoftware/Brave-Browser")),
        ("Brave", home.join(".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser")),
        ("Edge", config.join("microsoft-edge")),
        ("Vivaldi", config.join("vivaldi")),
    ];
    firefox
        .into_iter()
        .map(|(name, dir)| (name.to_string(), BrowserKind::Firefox, dir))
        .chain(chromium.into_iter().map(|(name, dir)| (name.to_string(), BrowserKind::Chromium, dir)))
        .filter(|(_, _, dir)| dir.is_dir())
        .collect()
}

// --- accounts and configuration -------------------------------------------

pub fn accounts() -> Option<Vec<Account>> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    Some(
        text.lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() < 7 {
                    return None;
                }
                Some(Account { name: fields[0].to_string(), uid: fields[2].parse().ok()?, shell: fields[6].to_string() })
            })
            .collect(),
    )
}

/// Accounts for the record of the machine, name to user ID and shell.
pub fn account_list() -> Option<std::collections::BTreeMap<String, String>> {
    Some(accounts()?.into_iter().map(|a| (a.name, format!("uid {}, {}", a.uid, a.shell))).collect())
}

/// Installed packages, name to version, from dpkg or rpm.
pub fn installed_packages() -> Option<std::collections::BTreeMap<String, String>> {
    if let Ok(text) = fs::read_to_string("/var/lib/dpkg/status") {
        return Some(crate::timeline::parse_dpkg_status(&text));
    }
    if which("rpm").is_some() {
        let text = run_plain("rpm", &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]).ok()?;
        return Some(crate::timeline::parse_rpm_list(&text));
    }
    None
}

/// Linux programs carry no signature to check.
pub fn signed(_path: &Path) -> Option<bool> {
    None
}

pub fn in_user_profile(_path: &str) -> bool {
    false
}

/// There is no Defender here.
pub fn defender_status() -> Option<Result<String, String>> {
    None
}

/// AppArmor does it from outside, when the profile is loaded.
pub fn harden_process() {}

/// What confines this process, in one line for the settings page.
pub fn confinement() -> String {
    let clean = |s: String| s.trim_end_matches(['\0', '\n']).trim().to_string();
    // On SELinux systems attr/current holds a context, not an AppArmor label.
    if Path::new("/sys/fs/selinux/enforce").exists() {
        let context = clean(fs::read_to_string("/proc/self/attr/current").unwrap_or_default());
        return if context.is_empty() || context.contains("unconfined_t") {
            "not confined: this system uses SELinux, and there is no SELinux policy for GRT Sentry, so it runs with the account's own rights".to_string()
        } else {
            format!("SELinux, {context}")
        };
    }
    let label = clean(fs::read_to_string("/proc/self/attr/apparmor/current").or_else(|_| fs::read_to_string("/proc/self/attr/current")).unwrap_or_default());
    if label.is_empty() || label == "unconfined" {
        "not confined: the AppArmor profile is not loaded for this copy, which is the case for a build run from its folder".to_string()
    } else {
        format!("AppArmor, {label}")
    }
}

/// Whether the process runs under a profile of its own.
pub fn confined() -> bool {
    !confinement().starts_with("not confined")
}

/// The SSH server's configuration with its includes spliced in, when an SSH
/// server is installed.
pub fn sshd_config() -> Option<String> {
    if !Path::new("/usr/sbin/sshd").exists() {
        return None;
    }
    fn read_with_includes(path: &Path, depth: u32, out: &mut String) {
        let Ok(text) = fs::read_to_string(path) else { return };
        for line in text.lines() {
            let trimmed = line.trim();
            let mut words = trimmed.split_whitespace();
            if depth < 4 && words.next().is_some_and(|w| w.eq_ignore_ascii_case("include")) {
                for pattern in words {
                    let pattern = if pattern.starts_with('/') { pattern.to_string() } else { format!("/etc/ssh/{pattern}") };
                    for file in expand_glob(&pattern) {
                        read_with_includes(&file, depth + 1, out);
                    }
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    let mut out = String::new();
    read_with_includes(Path::new("/etc/ssh/sshd_config"), 0, &mut out);
    Some(out)
}

/// A `dir/*.suffix` pattern, which is the only shape sshd's includes take in
/// practice.
pub fn expand_glob(pattern: &str) -> Vec<PathBuf> {
    let Some((dir, file)) = pattern.rsplit_once('/') else { return vec![] };
    let Some((prefix, suffix)) = file.split_once('*') else { return vec![PathBuf::from(pattern)] };
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(prefix) && n.ends_with(suffix))
                })
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// The sudo rules, which only root may normally read.
pub fn sudoers() -> LogAccess {
    let main = Path::new("/etc/sudoers");
    let mut text = match fs::read_to_string(main) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return LogAccess::Denied,
        Err(_) => return LogAccess::Missing,
    };
    match fs::read_dir("/etc/sudoers.d") {
        Ok(entries) => {
            let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            files.sort();
            for file in files {
                match fs::read_to_string(&file) {
                    Ok(more) => text.push_str(&more),
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return LogAccess::Denied,
                    Err(_) => {}
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return LogAccess::Denied,
        Err(_) => {}
    }
    LogAccess::Ok(text)
}

pub fn sudoers_privileged() -> Result<String, String> {
    run_privileged("sh", &["-c", "cat /etc/sudoers; cat /etc/sudoers.d/* 2>/dev/null; true"])
}

/// Every directory programs are looked up in, from this process's PATH and
/// the system default.
pub fn path_entries() -> Vec<PathEntry> {
    let from_env = std::env::var("PATH").unwrap_or_default();
    let mut dirs: Vec<String> = from_env.split(':').map(String::from).collect();
    for standard in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        dirs.push(standard.to_string());
    }
    let mut seen = std::collections::HashSet::new();
    dirs.retain(|d| seen.insert(d.clone()));

    dirs.into_iter()
        .filter_map(|dir| {
            // An empty entry or a relative one means the current directory.
            if dir.is_empty() || !dir.starts_with('/') {
                return Some(PathEntry { dir, ..Default::default() });
            }
            let metadata = fs::metadata(&dir).ok()?;
            if !metadata.is_dir() {
                return None;
            }
            let mode = metadata.mode();
            let writable_files = fs::read_dir(&dir)
                .map(|entries| {
                    entries
                        .flatten()
                        .filter_map(|e| {
                            let m = fs::symlink_metadata(e.path()).ok()?;
                            (m.is_file() && m.mode() & 0o002 != 0).then(|| e.path().to_string_lossy().into_owned())
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(PathEntry { dir, world_writable: mode & 0o002 != 0, sticky: mode & 0o1000 != 0, writable_files })
        })
        .collect()
}

/// The last day of authentication messages from the journal, for systems
/// that no longer write /var/log/auth.log.
pub fn journal_auth() -> LogAccess {
    if which("journalctl").is_none() {
        return LogAccess::Missing;
    }
    let Ok(output) = Command::new("journalctl")
        .args(["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "--since=-24h", "-o", "short-iso", "-q", "--no-pager"])
        .env("LC_ALL", "C")
        .output()
    else {
        return LogAccess::Missing;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("insufficient permissions") || stderr.contains("not seeing messages from other users") {
        return LogAccess::Denied;
    }
    if !output.status.success() {
        return LogAccess::Missing;
    }
    LogAccess::Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

// --- what starts by itself ------------------------------------------------

pub fn autostart_entries() -> Vec<AutostartEntry> {
    let mut entries = Vec::new();
    entries.extend(desktop_entries(&config_dir().join("autostart"), "user desktop entry"));
    entries.extend(desktop_entries(Path::new("/etc/xdg/autostart"), "system desktop entry"));
    entries.extend(user_services());
    entries.extend(user_crontab());
    entries.extend(system_services());
    entries.extend(system_cron());
    entries.extend(shell_startup());
    entries.extend(boot_modules());
    entries
}

/// Every source the list above reads, so one that is empty today still
/// counts as watched.
pub const AUTOSTART_SOURCES: &[&str] = &[
    "user desktop entry",
    "system desktop entry",
    "user service",
    "cron",
    "system service",
    "system cron",
    "cron script",
    "shell startup",
    "boot module",
];

/// System units enabled to start, read from the links systemctl enable
/// leaves rather than from systemctl, which would need the system bus.
fn system_services() -> Vec<AutostartEntry> {
    let mut units = Vec::new();
    for base in ["/etc/systemd/system", "/usr/lib/systemd/system"] {
        let Ok(entries) = fs::read_dir(base) else { continue };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.ends_with(".wants") || name.ends_with(".requires")) {
                continue;
            }
            let Ok(links) = fs::read_dir(entry.path()) else { continue };
            units.extend(links.flatten().map(|l| l.file_name().to_string_lossy().into_owned()));
        }
    }
    units.sort();
    units.dedup();
    units
        .into_iter()
        .map(|unit| AutostartEntry {
            key: format!("system service:{unit}"),
            source: "system service".to_string(),
            name: unit.clone(),
            command: format!("systemctl status {unit}"),
        })
        .collect()
}

/// The meaningful lines of a configuration file: no blanks, no comments.
fn lines_of(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn files_in(dir: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
        .unwrap_or_default();
    files.sort();
    files
}

fn system_cron() -> Vec<AutostartEntry> {
    let mut out = Vec::new();
    let mut tables = vec![PathBuf::from("/etc/crontab")];
    tables.extend(files_in("/etc/cron.d"));
    for table in tables {
        let file = table.to_string_lossy().into_owned();
        for line in lines_of(&table) {
            // SHELL=, PATH= and MAILTO= set the environment and schedule nothing.
            let first = line.split_whitespace().next().unwrap_or("");
            if first.contains('=') {
                continue;
            }
            out.push(AutostartEntry {
                key: format!("system cron:{file}|{line}"),
                source: "system cron".to_string(),
                name: format!("Scheduled in {file}"),
                command: line,
            });
        }
    }
    for period in ["hourly", "daily", "weekly", "monthly"] {
        for script in files_in(&format!("/etc/cron.{period}")) {
            let path = script.to_string_lossy().into_owned();
            if path.ends_with("/.placeholder") {
                continue;
            }
            out.push(AutostartEntry {
                key: format!("cron script:{path}"),
                source: "cron script".to_string(),
                name: format!("Runs {period}"),
                command: path,
            });
        }
    }
    out
}

/// Each line of the files a shell reads when it starts, because one line is
/// all it takes to run something at every login.
fn shell_startup() -> Vec<AutostartEntry> {
    let home = home();
    let mut files: Vec<PathBuf> = [
        ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish/config.fish",
    ]
    .iter()
    .map(|f| home.join(f))
    .collect();
    files.extend(["/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc", "/etc/zsh/zprofile"].iter().map(PathBuf::from));
    files.extend(files_in("/etc/profile.d"));

    let mut out = Vec::new();
    for file in files {
        let path = file.to_string_lossy().into_owned();
        for line in lines_of(&file) {
            out.push(AutostartEntry {
                key: format!("shell startup:{path}|{line}"),
                source: "shell startup".to_string(),
                name: format!("A line in {path}"),
                command: line,
            });
        }
    }
    out
}

fn boot_modules() -> Vec<AutostartEntry> {
    let mut files = vec![PathBuf::from("/etc/modules")];
    files.extend(files_in("/etc/modules-load.d"));
    let mut out = Vec::new();
    for file in files {
        let path = file.to_string_lossy().into_owned();
        for line in lines_of(&file) {
            let module = line.split_whitespace().next().unwrap_or(&line).to_string();
            out.push(AutostartEntry {
                key: format!("boot module:{module}"),
                source: "boot module".to_string(),
                name: format!("Kernel module {module}"),
                command: format!("loaded at boot, from {path}"),
            });
        }
    }
    out
}

fn desktop_entries(dir: &Path, source: &str) -> Vec<AutostartEntry> {
    let Ok(read) = fs::read_dir(dir) else {
        return vec![]; // No user autostart directory is normal.
    };

    let mut out = Vec::new();
    for entry in read.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let Some((name, command)) = parse_desktop(&text) else { continue };

        let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        out.push(AutostartEntry {
            key: format!("{source}:{file}"),
            source: source.to_string(),
            name: if name.is_empty() { file } else { name },
            command,
        });
    }
    out
}

/// `(Name, Exec)` from a desktop file, unless it is switched off.
pub fn parse_desktop(text: &str) -> Option<(String, String)> {
    let mut fields: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            fields.entry(key.trim()).or_insert(value.trim());
        }
    }

    if fields.get("Hidden").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false) {
        return None;
    }
    // The other way a desktop switches an entry off.
    if fields.get("X-GNOME-Autostart-enabled").map(|v| v.eq_ignore_ascii_case("false")).unwrap_or(false) {
        return None;
    }

    Some((
        fields.get("Name").unwrap_or(&"").to_string(),
        fields.get("Exec").unwrap_or(&"").to_string(),
    ))
}

fn user_services() -> Vec<AutostartEntry> {
    let Ok(output) = Command::new("systemctl")
        .args(["--user", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager", "--plain"])
        .env("LC_ALL", "C")
        .output()
    else {
        return vec![];
    };
    if !output.status.success() {
        return vec![];
    }

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let unit = line.split_whitespace().next()?;
            if unit.is_empty() {
                return None;
            }
            Some(AutostartEntry {
                key: format!("user service:{unit}"),
                source: "user service".to_string(),
                name: unit.to_string(),
                command: format!("systemctl --user status {unit}"),
            })
        })
        .collect()
}

fn user_crontab() -> Vec<AutostartEntry> {
    let Ok(output) = Command::new("crontab").args(["-l"]).env("LC_ALL", "C").output() else {
        return vec![];
    };
    if !output.status.success() {
        return vec![]; // "no crontab for user" is the usual case.
    }

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| AutostartEntry {
            // The line itself is the identity, so an edited job reads as new.
            key: format!("cron:{line}"),
            source: "cron".to_string(),
            name: "Scheduled command".to_string(),
            command: line.to_string(),
        })
        .collect()
}

pub fn entry_path_for(source: &str, file: &str) -> Option<PathBuf> {
    match source {
        "user desktop entry" => Some(config_dir().join("autostart").join(file)),
        "system desktop entry" => Some(PathBuf::from("/etc/xdg/autostart").join(file)),
        "system cron" | "shell startup" => file.split_once('|').map(|(path, _)| PathBuf::from(path)),
        "cron script" => Some(PathBuf::from(file)),
        _ => None,
    }
}

// --- failed logins --------------------------------------------------------

/// How much of the end of the log to read, which is some thousands of lines.
const TAIL_BYTES: u64 = 512 * 1024;

/// The end of the log, with the end of the one before it when the log was
/// rotated within the last day.
pub fn read_auth_log(path: &str) -> LogAccess {
    let text = match read_log_tail(path) {
        LogAccess::Ok(text) => text,
        other => return other,
    };
    let whole = fs::metadata(path).is_ok_and(|m| m.len() <= TAIL_BYTES);
    let before = whole.then(|| rotated(Path::new(path))).flatten().map(|p| read_log_tail(&p.to_string_lossy()));
    match before {
        Some(LogAccess::Ok(older)) => LogAccess::Ok(format!("{older}\n{text}")),
        _ => LogAccess::Ok(text),
    }
}

/// The newest rotated copy written in the last day: `auth.log.1`, or
/// `secure-20261227` where logrotate names them by date.
fn rotated(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let day = std::time::Duration::from_secs(24 * 3600);
    fs::read_dir(path.parent()?)
        .ok()?
        .flatten()
        .filter(|e| {
            let other = e.file_name();
            let rest = other.to_str().and_then(|n| n.strip_prefix(name)).unwrap_or("");
            rest == ".1" || rest.strip_prefix('-').is_some_and(|d| d.len() >= 8 && d.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|e| Some((e.metadata().ok().filter(|m| m.is_file())?.modified().ok()?, e.path())))
        .filter(|(at, _)| at.elapsed().map_or(true, |age| age < day))
        .max()
        .map(|(_, path)| path)
}

fn read_log_tail(path: &str) -> LogAccess {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) => {
            return match e.kind() {
                io::ErrorKind::PermissionDenied => LogAccess::Denied,
                _ => LogAccess::Missing,
            }
        }
    };

    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = size.saturating_sub(TAIL_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return LogAccess::Missing;
    }

    let mut buffer = Vec::new();
    if file.read_to_end(&mut buffer).is_err() {
        return LogAccess::Missing;
    }

    let text = String::from_utf8_lossy(&buffer).into_owned();
    // The first line is almost certainly cut in half by the seek.
    let text = match (start > 0, text.find('\n')) {
        (true, Some(first)) => text[first + 1..].to_string(),
        _ => text,
    };
    LogAccess::Ok(text)
}

pub fn read_auth_log_privileged(path: &str) -> Result<String, String> {
    if !path.starts_with('/') {
        return Err("The log path must be absolute.".to_string());
    }
    run_privileged("tail", &["-n", "5000", path])
}

pub fn auth_log_denied_detail(path: &str) -> String {
    format!(
        "{path} belongs to root and is readable by the adm group, which this user is not in.\n\n\
         The button below reads it once with administrator rights. To stop the prompt coming back, join the group:\n\n    sudo usermod -aG adm $USER\n\nthen log out and back in."
    )
}

pub fn auth_log_missing_detail(path: &str) -> String {
    format!(
        "Nothing at {path}, and the systemd journal could not be read either. Reading the journal's authentication messages needs membership of the adm or systemd-journal group."
    )
}

// --- the scheduled scan ---------------------------------------------------

const SERVICE: &str = "grt-sentry-scan.service";
const TIMER: &str = "grt-sentry-scan.timer";

fn unit_dir() -> PathBuf {
    config_dir().join("systemd/user")
}

fn systemctl(args: &[&str]) -> Result<String, String> {
    let mut full = vec!["--user"];
    full.extend_from_slice(args);
    run_plain("systemctl", &full)
}

pub fn scheduling_supported() -> bool {
    let uid = unsafe_getuid();
    Path::new(&format!("/run/user/{uid}/systemd")).exists() || systemctl(&["is-system-running"]).is_ok()
}

/// `Persistent=true` matters on a laptop: a scan missed because the machine
/// was off runs shortly after it comes back.
/// A path as one word of an `ExecStart=` line, whatever spaces or signs it holds.
fn unit_quoted(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%");
    format!("\"{text}\"")
}

pub fn schedule_install(frequency: &str, executable: &Path) -> Result<(), String> {
    let dir = unit_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;

    let service = format!(
        "[Unit]\n\
         Description=GRT Sentry scheduled scan\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={} --scan\n\
         SuccessExitStatus=1\n\
         Nice=10\n\
         IOSchedulingClass=idle\n",
        unit_quoted(executable)
    );

    let timer = format!(
        "[Unit]\n\
         Description=Run the GRT Sentry scan {frequency}\n\
         \n\
         [Timer]\n\
         OnCalendar={frequency}\n\
         Persistent=true\n\
         RandomizedDelaySec=15m\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    );

    fs::write(dir.join(SERVICE), service).map_err(|e| format!("Cannot write the service unit: {e}"))?;
    fs::write(dir.join(TIMER), timer).map_err(|e| format!("Cannot write the timer unit: {e}"))?;

    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", TIMER])?;
    Ok(())
}

const WATCH_SERVICE: &str = "grt-sentry-watch.service";

/// The background watch as a user service, started now and at every login.
pub fn watch_install(executable: &Path) -> Result<(), String> {
    let dir = unit_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    let service = format!(
        "[Unit]\n\
         Description=GRT Sentry background watch\n\
         \n\
         [Service]\n\
         ExecStart={} --watch\n\
         Restart=on-failure\n\
         RestartSec=30\n\
         Nice=10\n\
         IOSchedulingClass=idle\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        unit_quoted(executable)
    );
    fs::write(dir.join(WATCH_SERVICE), service).map_err(|e| format!("Cannot write the service unit: {e}"))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", WATCH_SERVICE])?;
    // A restart, so a running watch picks up new settings.
    systemctl(&["restart", WATCH_SERVICE])?;
    Ok(())
}

pub fn watch_remove() -> Result<(), String> {
    let _ = systemctl(&["disable", "--now", WATCH_SERVICE]);
    let _ = fs::remove_file(unit_dir().join(WATCH_SERVICE));
    let _ = systemctl(&["daemon-reload"]);
    Ok(())
}

/// Whether the watch is set to start, and whether it runs now.
pub fn watch_status() -> (bool, bool) {
    let installed = unit_dir().join(WATCH_SERVICE).is_file();
    let running = installed && systemctl(&["is-active", WATCH_SERVICE]).is_ok_and(|s| s.trim() == "active");
    (installed, running)
}

pub fn schedule_remove() -> Result<(), String> {
    // Errors are ignored: an absent timer should still leave a clean state.
    let _ = systemctl(&["disable", "--now", TIMER]);
    let dir = unit_dir();
    let _ = fs::remove_file(dir.join(TIMER));
    let _ = fs::remove_file(dir.join(SERVICE));
    let _ = systemctl(&["daemon-reload"]);
    Ok(())
}

pub fn schedule_status() -> ScheduleStatus {
    let dir = unit_dir();
    let installed = dir.join(TIMER).is_file();

    let frequency = fs::read_to_string(dir.join(TIMER)).ok().and_then(|text| {
        text.lines()
            .find_map(|line| line.trim().strip_prefix("OnCalendar=").map(|v| v.trim().to_string()))
    });

    let enabled = systemctl(&["is-enabled", TIMER]).map(|s| s.trim() == "enabled").unwrap_or(false);

    let next_run = systemctl(&["list-timers", "--no-legend", "--no-pager", TIMER])
        .ok()
        .and_then(|text| text.lines().next().map(|l| l.trim().to_string()))
        .filter(|l| !l.is_empty());

    let other_program = fs::read_to_string(dir.join(SERVICE))
        .ok()
        .and_then(|text| unit_program(&text))
        .filter(|program| crate::schedule::own_executable().is_ok_and(|own| !same_file(Path::new(program), &own)));

    ScheduleStatus { installed, enabled, frequency, next_run, other_program, supported: scheduling_supported() }
}

/// The program a unit of ours starts, its quoting undone.
fn unit_program(unit: &str) -> Option<String> {
    let line = unit.lines().find_map(|l| l.trim().strip_prefix("ExecStart="))?;
    let program = line.strip_suffix(" --scan").unwrap_or(line).trim();
    let bare = program.strip_prefix('"').and_then(|p| p.strip_suffix('"')).unwrap_or(program);
    Some(bare.replace("%%", "%").replace("\\\"", "\"").replace("\\\\", "\\"))
}

fn same_file(a: &Path, b: &Path) -> bool {
    a == b || matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

// --- notification ---------------------------------------------------------

/// `notify-send` is how a desktop notification is sent on Linux, and its
/// absence is not an error.
pub fn notify(title: &str, body: &str, urgent: bool) {
    let urgency = if urgent { "critical" } else { "normal" };
    let _ = Command::new("notify-send")
        .args([
            "--app-name=GRT Sentry",
            &format!("--urgency={urgency}"),
            "--icon=grt-sentry",
            title,
            body,
        ])
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_of_a_unit_is_read_back_as_it_was_written() {
        let path = Path::new("/home/u/My \"100%\" tools/grt-sentry");
        assert_eq!(unit_program(&format!("[Service]\nExecStart={} --scan\n", unit_quoted(path))).as_deref(), path.to_str());
        assert_eq!(unit_program("[Service]\nExecStart=/home/u/.local/bin/grt-sentry --scan\n").as_deref(), Some("/home/u/.local/bin/grt-sentry"));
        assert_eq!(unit_program("[Service]\n"), None);
    }

    #[test]
    fn every_change_brings_the_whole_table_with_it() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let six: IpAddr = "2001:db8::9".parse().unwrap();
        let script = nft_script(
            &[FirewallChange::Block(ip, None), FirewallChange::Block(six, Some(1_000 + 3_600)), FirewallChange::Block(ip, Some(10))],
            1_000,
        );
        assert!(script.starts_with("add table inet grtsentry ; add set inet grtsentry blacklist "));
        assert_eq!(script.matches("flush chain").count(), 2);
        assert_eq!(script.matches("add rule").count(), 8);
        assert!(script.ends_with(
            "add element inet grtsentry blacklist { 203.0.113.9 } ; add element inet grtsentry autoblock6 { 2001:db8::9 timeout 3600s }"
        ));
        let gone = nft_script(&[FirewallChange::Unblock(ip)], 0);
        assert!(gone.ends_with(
            "add element inet grtsentry blacklist { 203.0.113.9 } ; delete element inet grtsentry blacklist { 203.0.113.9 } ; \
             add element inet grtsentry autoblock { 203.0.113.9 timeout 1s } ; delete element inet grtsentry autoblock { 203.0.113.9 }"
        ));
    }

    #[test]
    fn firewall_arguments_go_back_and_forth_and_nothing_else_passes() {
        for change in [
            FirewallChange::Block("203.0.113.9".parse().unwrap(), None),
            FirewallChange::Block("2001:db8::9".parse().unwrap(), Some(1_798_000_000)),
            FirewallChange::Unblock("203.0.113.9".parse().unwrap()),
        ] {
            assert_eq!(parse_firewall_arg(&firewall_arg(&change)).unwrap(), change);
        }
        for bad in ["203.0.113.9", "+203.0.113.9 } ; flush ruleset", "+example.com", "+1.2.3.4@soon", "-", "restore"] {
            assert!(parse_firewall_arg(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn kept_blocks_follow_the_changes_and_drop_what_lifted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("grt-sentry").join("blocked");
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        let b: IpAddr = "198.51.100.4".parse().unwrap();
        let c: IpAddr = "2001:db8::9".parse().unwrap();
        keep_at(&file, &[FirewallChange::Block(a, None), FirewallChange::Block(b, Some(2_000)), FirewallChange::Block(c, Some(500))], 1_000)
            .unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "198.51.100.4 2000\n203.0.113.9 -\n");
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o644);
        keep_at(&file, &[FirewallChange::Unblock(a)], 1_500).unwrap();
        assert_eq!(read_kept_at(&file, 1_500), vec![(b, Some(2_000))]);
        assert!(read_kept_at(&file, 2_000).is_empty());
    }

    #[test]
    fn firewall_command_refuses_anyone_but_root() {
        if !is_elevated() {
            assert!(firewall_command(&["restore".to_string()]).is_err());
        }
    }

    fn target(tcp: bool, remote: &str, remote_port: u16, local_port: u16) -> TargetSocket {
        TargetSocket {
            tcp,
            local: "192.168.1.20".parse().unwrap(),
            local_port,
            remote: remote.parse().unwrap(),
            remote_port,
        }
    }

    #[test]
    fn a_path_with_spaces_stays_one_word_in_the_unit() {
        let quoted = unit_quoted(Path::new("/home/me/GRT Sentry/50% \"done\"/grt-sentry"));
        assert_eq!(quoted, "\"/home/me/GRT Sentry/50%% \\\"done\\\"/grt-sentry\"");
    }

    /// The filter is built here rather than by the caller, so this is where it
    /// is checked that it names one socket and no other.
    fn filter_for(targets: &[TargetSocket]) -> String {
        targets
            .iter()
            .map(|t| {
                format!(
                    "( dst [{}] and dport = {} and src [{}] and sport = {} )",
                    t.remote, t.remote_port, t.local, t.local_port
                )
            })
            .collect::<Vec<_>>()
            .join(" or ")
    }

    #[test]
    fn the_filter_names_one_socket_and_only_that_socket() {
        assert_eq!(
            filter_for(&[target(true, "185.220.101.7", 443, 44321)]),
            "( dst [185.220.101.7] and dport = 443 and src [192.168.1.20] and sport = 44321 )"
        );
    }

    #[test]
    fn several_sockets_become_one_filter_and_so_one_authentication() {
        let filter = filter_for(&[
            target(true, "185.220.101.7", 443, 1),
            target(true, "185.220.101.7", 80, 2),
        ]);
        assert!(filter.contains(" or "));
        assert_eq!(filter.matches("dst [185.220.101.7]").count(), 2);
    }

    #[test]
    fn an_ipv6_address_is_bracketed_because_ss_refuses_it_bare() {
        let mut ipv6 = target(true, "2606:4700:4700::1111", 443, 44321);
        ipv6.local = "2a00:1450::1".parse().unwrap();
        let filter = filter_for(&[ipv6]);

        assert!(filter.contains("dst [2606:4700:4700::1111]"), "got: {filter}");
        assert!(filter.contains("src [2a00:1450::1]"), "got: {filter}");
    }

    #[test]
    fn only_the_security_pocket_counts_as_a_security_update() {
        let output = "Listing...\n\
            grub-common/resolute-updates 2.14 amd64 [upgradable from: 2.13]\n\
            openssl/resolute-security 3.0.2 amd64 [upgradable from: 3.0.1]\n\
            libc6/jammy-security 2.35 amd64 [upgradable from: 2.34]\n";
        assert_eq!(parse_upgradable(output), vec!["libc6", "openssl"]);
    }

    #[test]
    fn a_package_listed_twice_is_named_once() {
        let output = "openssl/jammy-security 1 amd64 [upgradable from: 0]\n\
                      openssl/jammy-security 1 i386 [upgradable from: 0]\n";
        assert_eq!(parse_upgradable(output), vec!["openssl"]);
    }

    #[test]
    fn noise_and_headers_are_ignored() {
        assert!(parse_upgradable("Listing...\n\nWARNING: apt has no stable CLI.\n").is_empty());
        assert!(parse_upgradable("").is_empty());
    }

    #[test]
    fn a_pocket_that_merely_mentions_security_is_not_the_security_pocket() {
        assert!(parse_upgradable("thing/security-testing 1 amd64 [upgradable from: 0]\n").is_empty());
    }

    #[test]
    fn a_desktop_file_yields_its_name_and_command() {
        let text = "[Desktop Entry]\nType=Application\nName=Steam\nExec=/usr/bin/steam -silent\n";
        assert_eq!(parse_desktop(text), Some(("Steam".into(), "/usr/bin/steam -silent".into())));
    }

    #[test]
    fn a_disabled_entry_is_not_an_entry() {
        assert!(parse_desktop("[Desktop Entry]\nName=Thing\nExec=/bin/thing\nHidden=true\n").is_none());
        assert!(parse_desktop(
            "[Desktop Entry]\nName=Thing\nExec=/bin/thing\nX-GNOME-Autostart-enabled=false\n"
        )
        .is_none());
    }

    #[test]
    fn comments_and_repeated_keys_do_not_confuse_the_parser() {
        let text = "# a comment\n[Desktop Entry]\nName=First\nName=Second\nExec=/bin/x\n";
        // The first value wins, as the desktop entry specification says.
        assert_eq!(parse_desktop(text).unwrap().0, "First");
    }

    #[test]
    fn a_localised_user_directory_is_read_from_the_xdg_file() {
        // The variable takes priority, which also keeps the test off the
        // host's own folders.
        let _env = crate::testenv::lock();
        std::env::set_var("XDG_DOWNLOAD_DIR", "/tmp/grt-sentry-download-test");
        assert_eq!(user_dir("DOWNLOAD", "Downloads"), PathBuf::from("/tmp/grt-sentry-download-test"));
        std::env::remove_var("XDG_DOWNLOAD_DIR");
    }

    #[test]
    fn a_real_socket_list_from_this_machine_is_readable() {
        // No assertion about the contents, since a quiet machine is a
        // legitimate outcome. The walk itself must work.
        let list = sockets().expect("reading the socket table must not fail");
        for socket in list {
            assert_ne!(socket.remote_port, 0);
        }
    }
}
