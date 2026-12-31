//! The Windows answers.
//!
//! The socket table, the elevation check and the process list come from the
//! Win32 API, because there is no file to read and no command whose output is
//! stable enough to parse. Everything else drives a program Windows ships with:
//! `netsh` for the firewall, `reg` and `schtasks` for what starts by itself,
//! `wevtutil` for the security log, `winget` for updates.
//!
//! Two operations need an elevated process: blocking an address and closing a
//! connection. Windows has no equivalent of a per-command authentication
//! dialog, so instead of asking each time the program reports whether it is
//! elevated and says what to do about it.

use std::fs::{self, Metadata};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_LH, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{
    Account, AutostartEntry, BrowserKind, FirewallChange, FirewallStatus, HiddenProcess, KernelModules, LogAccess,
    PathEntry, ProcessInfo, RawSocket, ScheduleStatus, SpecialFile, TargetSocket,
};

pub const SYSTEM_NAME: &str = "Windows";

// --- where things live ----------------------------------------------------

fn env_dir(name: &str, fallback: &str) -> PathBuf {
    match std::env::var_os(name) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(fallback),
    }
}

fn profile() -> PathBuf {
    env_dir("USERPROFILE", "C:\\Users\\Default")
}

pub fn home_dir() -> PathBuf {
    profile()
}

/// `%LOCALAPPDATA%`, which is where data that should not roam belongs.
pub fn data_dir() -> PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => profile().join("AppData\\Local"),
    }
}

/// `%APPDATA%`.
pub fn config_dir() -> PathBuf {
    match std::env::var_os("APPDATA") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => profile().join("AppData\\Roaming"),
    }
}

/// Windows keeps the shell folders under the profile, and does not localise
/// the path the way a Linux desktop does.
pub fn user_dir(kind: &str, fallback: &str) -> PathBuf {
    let _ = kind;
    profile().join(fallback)
}

pub fn default_scan_paths() -> Vec<String> {
    [
        profile().join("Downloads"),
        profile().join("Desktop"),
        env_dir("TEMP", "C:\\Windows\\Temp"),
    ]
    .iter()
    .map(|p| p.to_string_lossy().into_owned())
    .collect()
}

/// The Windows files worth a hash. Short, and all small.
pub fn default_integrity_paths() -> Vec<String> {
    let root = env_dir("SystemRoot", "C:\\Windows");
    [
        root.join("System32\\drivers\\etc\\hosts"),
        root.join("System32\\drivers\\etc\\services"),
        root.join("System32\\cmd.exe"),
        root.join("System32\\svchost.exe"),
        root.join("System32\\userinit.exe"),
    ]
    .iter()
    .map(|p| p.to_string_lossy().into_owned())
    .collect()
}

/// There is no file to read: failed logons are in the event log, and the
/// reader below ignores this path.
pub fn default_auth_log() -> String {
    "Security event log".to_string()
}

// --- files ----------------------------------------------------------------

/// Windows has no executable bit, so the extension is the only signal, and
/// the caller already checks that.
pub fn is_executable(_metadata: &Metadata) -> bool {
    false
}

/// Windows has no change time a program cannot set, so the modification time
/// stands in.
pub fn change_time(metadata: &Metadata) -> i64 {
    crate::scanner::modified_at(metadata)
}

/// 1 when the file was read-only, 0 otherwise. Restoring reads it back.
pub fn permission_bits(metadata: &Metadata) -> u32 {
    u32::from(metadata.permissions().readonly())
}

/// Makes a quarantined file inert as far as Windows allows without rewriting
/// its ACL: read-only, and named so nothing associates it with a program.
pub fn seal(path: &Path) -> io::Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms)
}

pub fn unseal(path: &Path) -> io::Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(false);
    fs::set_permissions(path, perms)
}

pub fn restore_permissions(path: &Path, bits: u32) -> io::Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(bits != 0);
    fs::set_permissions(path, perms)
}

/// The user profile is already private to the user on Windows, and setting an
/// ACL by hand would be a step backwards from what the system inherits.
pub fn restrict_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

pub fn restrict_file(_file: &fs::File) -> io::Result<()> {
    Ok(())
}

// --- sockets --------------------------------------------------------------

/// `dwState` as the TCP table reports it, spelled as the interface shows it.
fn tcp_state(state: u32) -> String {
    match state {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => "Unknown",
    }
    .to_string()
}

/// The table stores ports in network order in the low two bytes.
fn port_of(raw: u32) -> u16 {
    u16::from_be_bytes([(raw & 0xff) as u8, ((raw >> 8) & 0xff) as u8])
}

/// Asks for the table's size, then its contents, again if it grew in between.
fn tcp_table(family: u32) -> Result<Vec<u8>, String> {
    let mut size: u32 = 0;
    // The first call is expected to fail, and only sets the size.
    unsafe {
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0);
    }
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut result = NO_ERROR;
    for _ in 0..4 {
        // Room for connections opened since the size was asked.
        size += 4096;
        let mut buffer = vec![0u8; size as usize];
        result = unsafe {
            GetExtendedTcpTable(buffer.as_mut_ptr() as *mut _, &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if result == NO_ERROR {
            buffer.truncate(size as usize);
            return Ok(buffer);
        }
        // 122 is ERROR_INSUFFICIENT_BUFFER, with `size` set to what is needed now.
        if result != 122 {
            break;
        }
    }
    Err(format!("the TCP table could not be read (error {result})"))
}

/// Every TCP connection with a peer, from the Win32 socket table.
///
/// UDP is not listed. The Windows UDP table carries the local endpoint and the
/// owning process but no remote address, so there is no conversation to show.
pub fn sockets() -> Result<Vec<RawSocket>, String> {
    let names = process_names();
    let mut out = Vec::new();

    let buffer = tcp_table(AF_INET as u32)?;
    if !buffer.is_empty() {
        let table = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let count = unsafe { (*table).dwNumEntries } as usize;
        let rows = unsafe { std::ptr::addr_of!((*table).table) } as *const MIB_TCPROW_OWNER_PID;
        for index in 0..count {
            let row = unsafe { &*rows.add(index) };
            let remote = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            let remote_port = port_of(row.dwRemotePort);
            if remote.is_unspecified() || remote_port == 0 {
                continue;
            }
            let pid = row.dwOwningPid as i32;
            out.push(RawSocket {
                protocol: "tcp",
                local_addr: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                local_port: port_of(row.dwLocalPort),
                remote_addr: IpAddr::V4(remote),
                remote_port,
                state: tcp_state(row.dwState),
                pid: Some(pid),
                process: names.get(&pid).cloned(),
            });
        }
    }

    let buffer = tcp_table(AF_INET6 as u32)?;
    if !buffer.is_empty() {
        let table = buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
        let count = unsafe { (*table).dwNumEntries } as usize;
        let rows = unsafe { std::ptr::addr_of!((*table).table) } as *const MIB_TCP6ROW_OWNER_PID;
        for index in 0..count {
            let row = unsafe { &*rows.add(index) };
            let remote = Ipv6Addr::from(row.ucRemoteAddr);
            let remote_port = port_of(row.dwRemotePort);
            if remote.is_unspecified() || remote_port == 0 {
                continue;
            }
            let pid = row.dwOwningPid as i32;
            out.push(RawSocket {
                protocol: "tcp6",
                local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: port_of(row.dwLocalPort),
                remote_addr: IpAddr::V6(remote),
                remote_port,
                state: tcp_state(row.dwState),
                pid: Some(pid),
                process: names.get(&pid).cloned(),
            });
        }
    }

    Ok(out)
}

pub fn socket_exists(target: &TargetSocket) -> bool {
    let Ok(open) = sockets() else { return false };
    open.iter().any(|s| {
        s.local_port == target.local_port
            && s.remote_port == target.remote_port
            && normalise(s.local_addr) == target.local
            && normalise(s.remote_addr) == target.remote
    })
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

/// Sets each connection to DELETE_TCB, which is how Windows closes one.
///
/// It needs an elevated process, and it exists for IPv4 TCP only: there is no
/// public call that ends an IPv6 connection or a UDP association.
pub fn close_sockets(targets: &[TargetSocket]) -> Result<String, String> {
    if !is_elevated() {
        return Err(
            "Closing a connection needs administrator rights. Start GRT Sentry as administrator, or stop the process instead."
                .to_string(),
        );
    }

    let mut complaints = Vec::new();

    for target in targets {
        let (IpAddr::V4(local), IpAddr::V4(remote)) = (target.local, target.remote) else {
            complaints.push("Windows cannot close an IPv6 connection on request.".to_string());
            continue;
        };
        if !target.tcp {
            complaints.push("Windows cannot close a UDP association on request.".to_string());
            continue;
        }

        let mut row: MIB_TCPROW_LH = unsafe { std::mem::zeroed() };
        // 12 is MIB_TCP_STATE_DELETE_TCB: the state that ends the connection.
        row.Anonymous.dwState = 12;
        row.dwLocalAddr = u32::from_ne_bytes(local.octets());
        row.dwLocalPort = u32::from(target.local_port.to_be());
        row.dwRemoteAddr = u32::from_ne_bytes(remote.octets());
        row.dwRemotePort = u32::from(target.remote_port.to_be());

        let result = unsafe { SetTcpEntry(&row) };
        if result != NO_ERROR {
            complaints.push(format!("the connection to {remote} was refused (error {result})"));
        }
    }

    Ok(complaints.join(" "))
}

pub fn explain_close_failure(complaint: &str) -> String {
    if complaint.is_empty() {
        return "The connection ended on its own before it could be closed.".to_string();
    }
    format!("The connection is still open: {complaint}")
}

// --- the firewall ---------------------------------------------------------

/// Every rule this program adds carries this prefix, so they can be found and
/// removed without touching anything else in the firewall.
fn rule_name(ip: &IpAddr) -> String {
    format!("GRT Sentry block {ip}")
}

/// Two rules under one name, out and in: deleting by name removes both.
pub fn block_address(ip: &IpAddr) -> Result<(), String> {
    require_elevation()?;
    let name = format!("name={}", rule_name(ip));
    let remote = format!("remoteip={ip}");
    for dir in ["dir=out", "dir=in"] {
        run_plain("netsh", &["advfirewall", "firewall", "add", "rule", &name, dir, "action=block", &remote])?;
    }
    Ok(())
}

pub fn unblock_address(ip: &IpAddr) -> Result<(), String> {
    require_elevation()?;
    let name = format!("name={}", rule_name(ip));
    run_plain("netsh", &["advfirewall", "firewall", "delete", "rule", &name]).map(|_| ())
}

/// A firewall rule has no timeout, so the scan removes it when its day is over.
pub const BLOCKS_EXPIRE: bool = false;

pub fn unblock_for(ip: &IpAddr) -> Result<(), String> {
    unblock_address(ip)
}

pub fn firewall_ready() -> bool {
    run_plain("netsh", &["advfirewall", "show", "allprofiles", "state"]).is_ok()
}

pub fn firewall_note() -> &'static str {
    "Windows Defender Firewall, through netsh"
}

pub fn change_firewall(changes: &[FirewallChange]) -> Result<(), String> {
    if cfg!(test) {
        return Err("a test asked to change the firewall".to_string());
    }
    for change in changes {
        match change {
            FirewallChange::Block(ip, _) => block_address(ip)?,
            FirewallChange::Unblock(ip) => unblock_address(ip)?,
        }
    }
    Ok(())
}

/// A second rule with the same name would be a duplicate, so only new blocks are sent.
pub const REASSERT_BLOCKS: bool = false;

/// Firewall rules are kept across restarts by Windows itself.
pub fn firewall_status() -> FirewallStatus {
    if firewall_ready() { FirewallStatus::Kept } else { FirewallStatus::Unavailable }
}

/// Windows keeps no list apart from its rules, so there is nothing to compare.
pub fn kept_blocks() -> Option<Vec<String>> {
    None
}

pub fn boot_id() -> Option<String> {
    None
}

pub fn firewall_command(_args: &[String]) -> Result<String, String> {
    Err("--firewall is for Linux: Windows keeps its firewall rules across restarts.".to_string())
}

// --- processes ------------------------------------------------------------

/// pid to executable name, from one snapshot of the process list.
fn process_names() -> std::collections::HashMap<i32, String> {
    let mut map = std::collections::HashMap::new();
    let snapshot: HANDLE = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return map;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
    while ok != 0 {
        let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        map.insert(entry.th32ProcessID as i32, name);
        ok = unsafe { Process32NextW(snapshot, &mut entry) };
    }

    unsafe { CloseHandle(snapshot) };
    map
}

pub fn process_name(pid: i32) -> Option<String> {
    process_names().get(&pid).cloned()
}

/// The program a process runs, as the system names it.
pub fn process_executable(pid: i32) -> PathBuf {
    image_path(pid as u32).map(PathBuf::from).unwrap_or_default()
}

pub fn process_exists(pid: i32) -> bool {
    process_names().contains_key(&pid)
}

/// `taskkill` without `/f`, which asks the program to close rather than
/// ending it outright.
pub fn stop_process(pid: i32) -> Result<(), String> {
    run_plain("taskkill", &["/pid", &pid.to_string()]).map(|_| ())
}

// --- elevation ------------------------------------------------------------

/// Windows has no per-command authentication dialog, so the answer is about
/// the process itself.
pub fn elevation_available() -> bool {
    is_elevated()
}

pub fn elevation_note() -> &'static str {
    "the process runs elevated"
}

/// Whether this process holds an elevated token.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size: u32 = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size,
            &mut size,
        );
        CloseHandle(token);

        ok != 0 && elevation.TokenIsElevated != 0
    }
}

fn require_elevation() -> Result<(), String> {
    if is_elevated() {
        Ok(())
    } else {
        Err("This needs administrator rights. Close GRT Sentry, right-click it and choose Run as administrator.".to_string())
    }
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
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let message = if stderr.is_empty() { stdout } else { stderr };
        Err(if message.is_empty() { format!("{program} failed") } else { message })
    }
}

// --- pending updates ------------------------------------------------------

pub fn updates_tool_available() -> bool {
    run_plain("winget", &["--version"]).is_ok()
}

pub fn update_tool_name() -> &'static str {
    "winget"
}

pub fn update_command() -> &'static str {
    "winget upgrade --all"
}

/// Packages winget has a newer version for.
///
/// Windows does not mark an update as a security fix the way a Debian pocket
/// does, so this is every pending upgrade rather than a filtered set, and the
/// interface says so.
pub fn security_updates() -> Result<Vec<String>, String> {
    let text = run_plain("winget", &["upgrade", "--include-unknown"])?;
    Ok(parse_winget(&text))
}

pub fn parse_winget(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut header_seen = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // The table starts after a row of dashes.
        if trimmed.starts_with("---") {
            header_seen = true;
            continue;
        }
        if !header_seen {
            continue;
        }
        // The last lines are a count, not a package.
        if trimmed.starts_with(char::is_numeric) && trimmed.contains("upgrade") {
            break;
        }
        if let Some(name) = trimmed.split("  ").next() {
            let name = name.trim();
            if !name.is_empty() {
                out.push(name.to_string());
            }
        }
    }

    out.sort();
    out.dedup();
    out
}

/// Windows asks for a restart through the servicing stack, which is not
/// readable without the update API. Left to the system's own notice.
pub fn reboot_required() -> bool {
    false
}

/// Libraries Windows is told to insert into every process, from the
/// `AppInit_DLLs` value.
///
/// It is the counterpart of ld.so.preload, and is read only when
/// `LoadAppInit_DLLs` says the loader is honouring it.
pub fn injected_libraries() -> Option<(String, Vec<String>)> {
    let key = "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
    let text = run_plain("reg", &["query", key, "/v", "LoadAppInit_DLLs"]).ok()?;
    let enabled = text
        .split_whitespace()
        .last()
        .map(|value| value != "0x0")
        .unwrap_or(false);
    if !enabled {
        return None;
    }

    let text = run_plain("reg", &["query", key, "/v", "AppInit_DLLs"]).ok()?;
    let value = text.lines().find_map(|line| {
        let rest = line.split("REG_SZ").nth(1)?;
        Some(rest.trim().to_string())
    })?;

    let listed = value
        .split([',', ' '])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect();
    Some((format!("{key}\\AppInit_DLLs"), listed))
}

/// What the list of pending updates is called here.
///
/// Windows does not mark an update as a security fix, so the heading does not
/// claim these are security fixes.
pub fn updates_heading() -> &'static str {
    "These packages have a newer version available"
}

// --- packaged files -------------------------------------------------------

/// Windows installers keep no hash of what they put on the disk.
pub fn package_manifest() -> Option<Result<(crate::packages::Manager, Vec<crate::packages::PackagedFile>), String>> {
    None
}

pub fn package_check_note() -> &'static str {
    "Windows keeps no record of what its installers put on the disk, so there is nothing to compare system programs against. Checking their signatures instead is not done yet."
}

// --- what runs, and what hides --------------------------------------------

/// The full path of a process's executable, when this user may open it.
fn image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = [0u16; 1024];
    let mut size = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut size) };
    unsafe { CloseHandle(handle) };
    (ok != 0).then(|| String::from_utf16_lossy(&buffer[..size as usize]))
}

/// The committed memory of a process, from VirtualQueryEx.
pub fn regions(pid: i32) -> Option<Vec<super::Region>> {
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid as u32) };
    if handle.is_null() {
        return None;
    }
    let mut out = Vec::new();
    let mut address = 0usize;
    loop {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        if unsafe { VirtualQueryEx(handle, address as *const _, &mut info, size) } != size {
            break;
        }
        let start = info.BaseAddress as usize;
        let end = start.saturating_add(info.RegionSize);
        if info.State == MEM_COMMIT {
            let executable = info.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) != 0;
            let path = match info.Type {
                MEM_IMAGE => "[image]",
                MEM_MAPPED => "[mapped]",
                _ => "",
            };
            out.push(super::Region { start: start as u64, end: end as u64, executable, path: path.to_string() });
        }
        if end <= address || out.len() > 100_000 {
            break;
        }
        address = end;
    }
    unsafe { CloseHandle(handle) };
    Some(out)
}

pub fn read_memory(pid: i32, start: u64, len: usize) -> Option<Vec<u8>> {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_VM_READ};
    let handle = unsafe { OpenProcess(PROCESS_VM_READ, 0, pid as u32) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = vec![0u8; len];
    let mut read = 0usize;
    unsafe { ReadProcessMemory(handle, start as usize as *const _, buffer.as_mut_ptr() as *mut _, len, &mut read) };
    unsafe { CloseHandle(handle) };
    buffer.truncate(read);
    (read > 0).then_some(buffer)
}

/// USB devices Windows has met, from the Enum keys of the registry; a
/// device whose HID child is served by kbdhid is a keyboard.
pub fn usb_devices() -> Vec<super::UsbDevice> {
    let query = |key: &str, value: &str| {
        Command::new("reg")
            .args(["query", key, "/s", "/v", value])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    let ids = |path: &str| -> Option<(String, String)> {
        let upper = path.to_ascii_uppercase();
        let vid = upper.split("VID_").nth(1)?.get(..4)?.to_ascii_lowercase();
        let pid = upper.split("PID_").nth(1)?.get(..4)?.to_ascii_lowercase();
        Some((vid, pid))
    };
    let keyboards: Vec<(String, String)> = {
        let text = query("HKLM\\SYSTEM\\CurrentControlSet\\Enum\\HID", "Service");
        let mut current = String::new();
        let mut out = Vec::new();
        for line in text.lines() {
            if line.starts_with("HKEY_") {
                current = line.to_string();
            } else if line.to_ascii_lowercase().contains("kbdhid") {
                out.extend(ids(&current));
            }
        }
        out
    };
    let text = query("HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB", "DeviceDesc");
    let mut out = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        if line.starts_with("HKEY_") {
            current = line.trim().to_string();
            continue;
        }
        let Some((_, description)) = line.split_once("REG_SZ") else { continue };
        let Some((vendor, product)) = ids(&current) else { continue };
        // Interfaces of one device carry &MI_ in their key; the device itself does not.
        if current.to_ascii_uppercase().contains("&MI_") {
            continue;
        }
        let serial = current.rsplit('\\').next().unwrap_or("").to_string();
        let product_name = description.trim().rsplit(';').next().unwrap_or("").to_string();
        let keyboard = keyboards.contains(&(vendor.clone(), product.clone()));
        let id = format!("{vendor}:{product}");
        out.push(super::UsbDevice {
            key: format!("{id}:{serial}"),
            id,
            maker: String::new(),
            kinds: vec![if keyboard { "keyboard".to_string() } else { product_name.clone() }],
            product: product_name,
            keyboard,
        });
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out.dedup_by(|a, b| a.key == b.key);
    out
}

/// Only the read-only flag means much on Windows; owners live in ACLs.
pub fn file_attributes(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some(if meta.permissions().readonly() { "read-only".to_string() } else { "writable".to_string() })
}

/// Windows has no `LD_PRELOAD`; injected libraries show up as private code.
pub fn preloads(_pid: i32) -> Vec<String> {
    Vec::new()
}

// --- signatures, Defender, and this process -------------------------------

/// Whether a file carries a valid Authenticode signature of its own.
///
/// Revocation is not checked, since that would go to the network. A file
/// signed through a system catalog rather than in itself reads as unsigned,
/// which is why only programs under the user's profile are asked about.
pub fn signed(path: &Path) -> Option<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut file: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
    file.pcwszFilePath = wide.as_ptr();

    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut _) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut _) };

    // Anything but zero is no signature or a bad one.
    Some(result == 0)
}

/// Folders under the profile, where anyone logged in as the user can put a program.
pub fn in_user_profile(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["LOCALAPPDATA", "APPDATA", "USERPROFILE", "PUBLIC"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .filter(|base| !base.is_empty())
        .any(|base| lower.starts_with(&base.to_ascii_lowercase()))
}

/// Defender's state, as JSON from PowerShell.
pub fn defender_status() -> Option<Result<String, String>> {
    Some(run_plain(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,IsTamperProtected | ConvertTo-Json -Compress",
        ],
    ))
}

/// Narrows what this process will load, where it cannot break the window.
///
/// No libraries from network shares or from low-integrity files, and System32
/// before the program's own folder. Nothing stricter: an AppContainer cannot
/// host a WebView2 desktop window, and blocking injected libraries would
/// also block screen readers.
pub fn harden_process() {
    use windows_sys::Win32::System::Threading::{ProcessImageLoadPolicy, SetProcessMitigationPolicy};
    // NoRemoteImages, NoLowMandatoryLabelImages and PreferSystem32Images.
    let flags: u32 = 0b111;
    unsafe {
        SetProcessMitigationPolicy(ProcessImageLoadPolicy, &flags as *const u32 as *const _, std::mem::size_of::<u32>());
    }
}

/// What confines this process, in one line for the settings page.
/// No profile exists to be confined by on Windows.
pub fn confined() -> bool {
    false
}

pub fn confinement() -> String {
    "Libraries load only from this machine and System32 first. Windows offers no profile like AppArmor for a desktop program, so the rest of the confinement is the account's own rights."
        .to_string()
}

/// Every process, with its executable's path when it can be opened. A path
/// that no longer exists is marked the way Linux marks it.
pub fn processes() -> Vec<ProcessInfo> {
    process_names()
        .into_iter()
        .map(|(pid, name)| {
            let exe = image_path(pid as u32).map(|path| {
                if Path::new(&path).exists() {
                    path
                } else {
                    format!("{path} (deleted)")
                }
            });
            ProcessInfo { pid, name, exe }
        })
        .collect()
}

/// Windows offers no second listing to compare the first against.
pub fn hidden_processes() -> Option<Vec<HiddenProcess>> {
    None
}

pub fn hidden_ports() -> Option<Vec<u16>> {
    None
}

pub fn kernel_modules() -> Option<KernelModules> {
    None
}

/// Windows has no OpenSSH configuration this program reads, so the question
/// never comes up.
pub fn listens_beyond_loopback(_port: u16) -> bool {
    false
}

/// Windows has no set-user-ID bit and no file capabilities.
pub fn special_files(_root: &Path, _max_depth: usize, _skip: &[String]) -> Vec<SpecialFile> {
    Vec::new()
}

pub fn packaged(_paths: &[String]) -> Option<std::collections::HashSet<String>> {
    None
}

pub fn package_conffiles() -> std::collections::HashMap<String, String> {
    std::collections::HashMap::new()
}

pub fn browser_roots() -> Vec<(String, BrowserKind, PathBuf)> {
    let local = data_dir();
    let roaming = config_dir();
    [
        ("Firefox", BrowserKind::Firefox, roaming.join("Mozilla\\Firefox\\Profiles")),
        ("LibreWolf", BrowserKind::Firefox, roaming.join("librewolf\\Profiles")),
        ("Chrome", BrowserKind::Chromium, local.join("Google\\Chrome\\User Data")),
        ("Edge", BrowserKind::Chromium, local.join("Microsoft\\Edge\\User Data")),
        ("Brave", BrowserKind::Chromium, local.join("BraveSoftware\\Brave-Browser\\User Data")),
        ("Vivaldi", BrowserKind::Chromium, local.join("Vivaldi\\User Data")),
    ]
    .into_iter()
    .filter(|(_, _, dir)| dir.is_dir())
    .map(|(name, kind, dir)| (name.to_string(), kind, dir))
    .collect()
}

/// New accounts on Windows come from the security log, not from a file.
pub fn accounts() -> Option<Vec<Account>> {
    None
}

/// Local accounts for the record of the machine, from PowerShell.
pub fn account_list() -> Option<std::collections::BTreeMap<String, String>> {
    let json = run_plain(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-LocalUser | Select-Object Name,Enabled,@{n='Sid';e={$_.SID.Value}} | ConvertTo-Json -Compress",
        ],
    )
    .ok()?;
    let value: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let users = match value {
        serde_json::Value::Array(list) => list,
        single => vec![single],
    };
    Some(
        users
            .iter()
            .filter_map(|u| {
                let name = u.get("Name")?.as_str()?.to_string();
                let enabled = if u.get("Enabled").and_then(|e| e.as_bool()).unwrap_or(false) { "enabled" } else { "disabled" };
                let sid = u.get("Sid").and_then(|s| s.as_str()).unwrap_or("");
                Some((name, format!("{enabled}, {sid}")))
            })
            .collect(),
    )
}

/// Installed programs, display name to version, from the uninstall keys.
pub fn installed_packages() -> Option<std::collections::BTreeMap<String, String>> {
    let mut all = std::collections::BTreeMap::new();
    for key in [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ] {
        if let Ok(text) = run_plain("reg", &["query", key, "/s"]) {
            all.extend(crate::timeline::parse_uninstall_keys(&text.replace("\r\n", "\n")));
        }
    }
    (!all.is_empty()).then_some(all)
}

pub fn sshd_config() -> Option<String> {
    None
}

pub fn sudoers() -> LogAccess {
    LogAccess::Missing
}

pub fn sudoers_privileged() -> Result<String, String> {
    Err("Windows has no sudo configuration.".to_string())
}

/// Windows decides who may write a folder through ACLs, which this does not
/// read yet.
pub fn path_entries() -> Vec<PathEntry> {
    Vec::new()
}

pub fn journal_auth() -> LogAccess {
    LogAccess::Missing
}

// --- what starts by itself ------------------------------------------------

/// Every source the list below reads.
/// The places added after 0.5 are sources of their own, so their first look
/// records rather than reports.
pub const AUTOSTART_SOURCES: &[&str] = &[
    "user registry",
    "system registry",
    "startup folder",
    "scheduled task",
    "run once",
    "system registry, 32-bit",
    "common startup folder",
];

const RUN: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

pub fn autostart_entries() -> Vec<AutostartEntry> {
    let mut entries = Vec::new();
    entries.extend(run_keys(&format!("HKCU\\{RUN}"), "user registry"));
    entries.extend(run_keys(&format!("HKLM\\{RUN}"), "system registry"));
    entries.extend(run_keys(&format!("HKCU\\{RUN}Once"), "run once"));
    entries.extend(run_keys(&format!("HKLM\\{RUN}Once"), "run once"));
    entries.extend(run_keys(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "system registry, 32-bit"));
    entries.extend(startup_folder(&config_dir().join(STARTUP), "startup folder"));
    entries.extend(startup_folder(&env_dir("ProgramData", "C:\\ProgramData").join(STARTUP), "common startup folder"));
    entries.extend(scheduled_tasks());
    entries
}

const STARTUP: &str = "Microsoft\\Windows\\Start Menu\\Programs\\Startup";

/// One registry key's values, read by `crate::autostart::parse_reg_values`.
fn run_keys(key: &str, source: &str) -> Vec<AutostartEntry> {
    let Ok(text) = run_plain("reg", &["query", key]) else {
        return vec![];
    };
    // The key's own path says which hive, so two keys feeding one source differ.
    let hive = key.split('\\').next().unwrap_or("");
    crate::autostart::parse_reg_values(&text)
        .into_iter()
        .map(|(name, command)| AutostartEntry {
            key: if source == "run once" { format!("{source}:{hive}:{name}") } else { format!("{source}:{name}") },
            source: source.to_string(),
            name,
            command,
        })
        .collect()
}

fn startup_folder(dir: &Path, source: &str) -> Vec<AutostartEntry> {
    let Ok(read) = fs::read_dir(dir) else {
        return vec![];
    };

    read.flatten()
        .filter(|entry| entry.path().is_file())
        // Explorer keeps a hidden desktop.ini in the folder.
        .filter(|entry| !entry.file_name().eq_ignore_ascii_case("desktop.ini"))
        .map(|entry| {
            let file = entry.file_name().to_string_lossy().into_owned();
            AutostartEntry {
                key: format!("{source}:{file}"),
                source: source.to_string(),
                name: file.clone(),
                command: entry.path().to_string_lossy().into_owned(),
            }
        })
        .collect()
}

/// Scheduled tasks, as CSV so the fields survive a locale.
fn scheduled_tasks() -> Vec<AutostartEntry> {
    let Ok(text) = run_plain("schtasks", &["/query", "/fo", "csv", "/nh"]) else {
        return vec![];
    };

    text.lines()
        .filter_map(|line| {
            let name = line.split(',').next()?.trim().trim_matches('"');
            if name.is_empty() || name == "TaskName" {
                return None;
            }
            Some(AutostartEntry {
                key: format!("scheduled task:{name}"),
                source: "scheduled task".to_string(),
                name: name.to_string(),
                command: format!("schtasks /query /tn \"{name}\" /v"),
            })
        })
        .collect()
}

pub fn entry_path_for(source: &str, file: &str) -> Option<PathBuf> {
    match source {
        "startup folder" => Some(config_dir().join(STARTUP).join(file)),
        "common startup folder" => Some(env_dir("ProgramData", "C:\\ProgramData").join(STARTUP).join(file)),
        _ => None,
    }
}

// --- failed logons --------------------------------------------------------

/// Events 4625, 4720 and 4732, as XML. Reading the Security log needs an
/// elevated process, which is why this reports Denied rather than failing.
pub fn read_auth_log(_path: &str) -> LogAccess {
    if !is_elevated() {
        return LogAccess::Denied;
    }
    match read_security_log() {
        Ok(text) => LogAccess::Ok(text),
        Err(_) => LogAccess::Missing,
    }
}

fn read_security_log() -> Result<String, String> {
    run_plain(
        "wevtutil",
        &[
            "qe",
            "Security",
            "/q:*[System[(EventID=4625 or EventID=4720 or EventID=4732)]]",
            "/rd:true",
            "/c:600",
            "/f:xml",
        ],
    )
}

pub fn read_auth_log_privileged(_path: &str) -> Result<String, String> {
    require_elevation()?;
    read_security_log()
}

pub fn auth_log_denied_detail(_path: &str) -> String {
    "Failed logons are in the Security event log, which only an elevated process may read. Start GRT Sentry as administrator to include this check.".to_string()
}

pub fn auth_log_missing_detail(_path: &str) -> String {
    "The Security event log could not be read on this system, so failed logons are not part of this scan.".to_string()
}

// --- the scheduled scan ---------------------------------------------------

const TASK_NAME: &str = "GRT Sentry scan";

pub fn scheduling_supported() -> bool {
    run_plain("schtasks", &["/query", "/tn", TASK_NAME]).is_ok()
        || run_plain("schtasks", &["/?"]).is_ok()
}

pub fn schedule_install(frequency: &str, executable: &Path) -> Result<(), String> {
    let schedule = match frequency {
        "hourly" => "HOURLY",
        "weekly" => "WEEKLY",
        _ => "DAILY",
    };

    let command = format!("\"{}\" --scan", executable.display());
    run_plain(
        "schtasks",
        &["/create", "/f", "/tn", TASK_NAME, "/tr", &command, "/sc", schedule, "/st", "03:00"],
    )
    .map(|_| ())
}

/// A Run entry of the user's own, which needs no administrator rights.
const WATCH_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const WATCH_VALUE: &str = "GRT Sentry watch";

/// The background watch, started now and at every logon.
pub fn watch_install(executable: &Path) -> Result<(), String> {
    let command = format!("\"{}\" --watch", executable.display());
    run_plain("reg", &["add", WATCH_RUN_KEY, "/v", WATCH_VALUE, "/t", "REG_SZ", "/d", &command, "/f"])?;
    // A watch already running holds the lock, and the new one leaves at once.
    std::process::Command::new(executable)
        .arg("--watch")
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("The watch is set to start at logon, but did not start now: {e}"))
}

pub fn watch_remove() -> Result<(), String> {
    let _ = run_plain("reg", &["delete", WATCH_RUN_KEY, "/v", WATCH_VALUE, "/f"]);
    Ok(())
}

/// Whether the watch is set to start. Whether it runs now is not known here.
pub fn watch_status() -> (bool, bool) {
    let installed = run_plain("reg", &["query", WATCH_RUN_KEY, "/v", WATCH_VALUE]).is_ok();
    (installed, installed)
}

pub fn schedule_remove() -> Result<(), String> {
    let _ = run_plain("schtasks", &["/delete", "/f", "/tn", TASK_NAME]);
    Ok(())
}

pub fn schedule_status() -> ScheduleStatus {
    let Ok(text) = run_plain("schtasks", &["/query", "/tn", TASK_NAME, "/fo", "list"]) else {
        return ScheduleStatus {
            installed: false,
            enabled: false,
            frequency: None,
            next_run: None,
            other_program: None,
            supported: scheduling_supported(),
        };
    };

    let field = |label: &str| {
        text.lines()
            .find(|line| line.trim_start().starts_with(label))
            .and_then(|line| line.split_once(':'))
            .map(|(_, value)| value.trim().to_string())
            .filter(|v| !v.is_empty())
    };

    let status = field("Status").unwrap_or_default();

    ScheduleStatus {
        installed: true,
        enabled: !status.eq_ignore_ascii_case("Disabled"),
        frequency: field("Schedule Type"),
        next_run: field("Next Run Time"),
        other_program: None,
        supported: true,
    }
}

// --- notification ---------------------------------------------------------

/// Windows ships no command that raises a notification, so this goes through
/// the balloon PowerShell can build from the forms assembly. The text is
/// generated here and holds no file name, which keeps the quoting safe.
/// Every Windows has it, so a toast sent under it always shows.
const POWERSHELL_APP_ID: &str = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe";

/// The installer gives its Start menu shortcut the bundle identifier, which
/// is what lets a toast carry GRT Sentry's name. The portable copy has none.
fn toast_app_id() -> &'static str {
    let installed = ["APPDATA", "ProgramData"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|base| PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs"))
        .any(|programs| programs.join("GRT Sentry.lnk").exists() || programs.join(r"GRT Sentry\GRT Sentry.lnk").exists());
    if installed { "org.grt.sentry" } else { POWERSHELL_APP_ID }
}

fn xml_text(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A toast in the notification centre, through the system's own API.
pub fn notify(title: &str, body: &str, urgent: bool) {
    use windows::core::HSTRING;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};

    let xml = format!(
        r#"<toast duration="{}"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>"#,
        if urgent { "long" } else { "short" },
        xml_text(title),
        xml_text(body)
    );
    let shown = (|| -> windows::core::Result<()> {
        let document = XmlDocument::new()?;
        document.LoadXml(&HSTRING::from(xml))?;
        let toast = ToastNotification::CreateToastNotification(&document)?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(toast_app_id()))?.Show(&toast)
    })();
    if let Err(e) = shown {
        eprintln!("grt-sentry: the notification could not be shown: {e}");
    }
}

/// What only a real Windows can answer, run by the CI's Windows job as
/// administrator: `cargo test --release --lib -- --ignored windows_live`.
#[cfg(test)]
mod windows_live {
    use super::*;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};

    #[test]
    #[ignore]
    fn a_local_connection_is_closed_with_set_tcp_entry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
        let target = TargetSocket { tcp: true, local: local.ip(), local_port: local.port(), remote: remote.ip(), remote_port: remote.port() };
        assert_eq!(close_sockets(&[target]).unwrap(), "");
        client.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let mut byte = [0u8; 1];
        let ended = matches!(client.read(&mut byte), Ok(0) | Err(_));
        assert!(ended, "the connection is still open");
    }

    #[test]
    #[ignore]
    fn an_address_is_blocked_in_and_out_and_unblocked() {
        let ip: IpAddr = "203.0.113.250".parse().unwrap();
        block_address(&ip).unwrap();
        let rules = run_plain("netsh", &["advfirewall", "firewall", "show", "rule", &format!("name={}", rule_name(&ip))]).unwrap();
        unblock_address(&ip).unwrap();
        assert!(rules.contains("In") && rules.contains("Out"), "{rules}");
        assert!(run_plain("netsh", &["advfirewall", "firewall", "show", "rule", &format!("name={}", rule_name(&ip))]).is_err());
    }

    #[test]
    #[ignore]
    fn a_run_value_with_spaces_and_a_scheduled_task_are_listed() {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        run_plain("reg", &["add", key, "/v", "GRT Test Entry", "/t", "REG_SZ", "/d", r"C:\Users\Public\x y\z.exe -q", "/f"]).unwrap();
        run_plain("schtasks", &["/create", "/f", "/tn", "GRT Test Task", "/tr", r"C:\Users\Public\t.exe", "/sc", "onlogon"]).unwrap();
        let entries = autostart_entries();
        let _ = run_plain("reg", &["delete", key, "/v", "GRT Test Entry", "/f"]);
        let _ = run_plain("schtasks", &["/delete", "/f", "/tn", "GRT Test Task"]);
        let run = entries.iter().find(|e| e.name == "GRT Test Entry").expect("the Run value");
        assert_eq!(run.command, r"C:\Users\Public\x y\z.exe -q");
        assert!(entries.iter().any(|e| e.source == "scheduled task" && e.name.contains("GRT Test Task")));
    }

    #[test]
    #[ignore]
    fn signatures_and_defender_answer() {
        // This test binary is unsigned; PowerShell 7 is signed in itself.
        assert_eq!(signed(&std::env::current_exe().unwrap()), Some(false));
        let pwsh = Path::new(r"C:\Program Files\PowerShell\7\pwsh.exe");
        if pwsh.exists() {
            assert_eq!(signed(pwsh), Some(true));
        }
        assert!(matches!(defender_status(), Some(Ok(_))), "{:?}", defender_status());
    }

    #[test]
    #[ignore]
    fn a_failed_logon_reaches_the_security_log() {
        let _ = run_plain("auditpol", &["/set", "/subcategory:Logon", "/failure:enable"]);
        let _ = Command::new("net").args(["use", r"\\127.0.0.1\IPC$", "/user:grt-nobody", "wrong-password"]).output();
        let LogAccess::Ok(text) = read_auth_log("") else { panic!("the Security log was not read") };
        assert!(text.contains("<EventID>4625</EventID>"), "no failed logon among {} bytes", text.len());
    }

    #[test]
    #[ignore]
    fn the_background_watch_is_switched_on_and_off() {
        let harmless = Path::new(r"C:\Windows\System32\whoami.exe");
        watch_install(harmless).unwrap();
        assert!(watch_status().0);
        watch_remove().unwrap();
        assert!(!watch_status().0);
    }

    #[test]
    #[ignore]
    fn memory_and_usb_can_be_read() {
        let own = std::process::id() as i32;
        let regions = regions(own).expect("own memory map");
        assert!(regions.iter().any(|r| r.executable && r.path == "[image]"));
        let first = regions.iter().find(|r| r.path == "[image]").unwrap();
        assert_eq!(read_memory(own, first.start, 2).as_deref(), Some(&b"MZ"[..]));
        // A runner has no USB devices, but the query must not fail.
        let _ = usb_devices();
    }
}
