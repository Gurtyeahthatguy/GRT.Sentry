//! Settings that leave a door open, beyond SSH, sudo and the search path.
//!
//! Each check answers one question: does this setting let someone do
//! something they should not, or hide something they did? The functions that
//! judge take text and permissions, so the tests feed them examples; the
//! reading is done once per scan, at the bottom, apart for Linux and Windows.

// Each system reads with half of the judging functions; the tests use all.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::audit::weak;
use crate::state::{Finding, Severity};

/// What the checks need to know about a file.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Mode {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dir: bool,
}

impl Mode {
    fn others_write(&self) -> bool {
        self.mode & 0o002 != 0
    }
    fn sticky(&self) -> bool {
        self.mode & 0o1000 != 0
    }
}

fn lines_of(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
}

// --- the kernel -----------------------------------------------------------

/// Kernel settings, by their sysctl name; `uevent_helper` is read from /sys.
pub fn kernel_findings(get: &dyn Fn(&str) -> Option<String>) -> Vec<Finding> {
    let mut out = Vec::new();
    let number = |key: &str| get(key).and_then(|v| v.trim().parse::<i64>().ok());
    let at = |key: &str| format!("/proc/sys/{}", key.replace('.', "/"));

    match number("kernel.randomize_va_space") {
        Some(0) => out.push(weak(
            Severity::Warning,
            "Address randomisation is off",
            &at("kernel.randomize_va_space"),
            "kernel.randomize_va_space is 0, so every program loads at the same addresses each time, and an exploit written for one machine works on all of them. The default is 2.",
        )),
        Some(1) => out.push(weak(
            Severity::Info,
            "Address randomisation is partial",
            &at("kernel.randomize_va_space"),
            "kernel.randomize_va_space is 1, which leaves the heap at a predictable place. The default is 2.",
        )),
        _ => {}
    }
    for (key, what) in [("fs.protected_symlinks", "symbolic links"), ("fs.protected_hardlinks", "hard links")] {
        if number(key) == Some(0) {
            out.push(weak(
                Severity::Warning,
                &format!("The protection on {what} in shared folders is off"),
                &at(key),
                &format!("{key} is 0, so a link left in /tmp by one user can make a program run by another, root included, write where the first one chose. The default is 1."),
            ));
        }
    }
    if number("fs.protected_regular") == Some(0) || number("fs.protected_fifos") == Some(0) {
        out.push(weak(
            Severity::Info,
            "Files in shared folders are not protected from other users",
            &at("fs.protected_regular"),
            "fs.protected_regular or fs.protected_fifos is 0, so a program that opens a file in /tmp may open one another user put there first. systemd's default is 1.",
        ));
    }
    if number("fs.suid_dumpable") == Some(1) {
        out.push(weak(
            Severity::Warning,
            "Privileged programs leave readable memory dumps",
            &at("fs.suid_dumpable"),
            "fs.suid_dumpable is 1, so a set-user-ID program that crashes writes its memory, passwords and keys included, to a file the user who ran it can read. The default is 0.",
        ));
    }
    if number("kernel.unprivileged_bpf_disabled") == Some(0) {
        out.push(weak(
            Severity::Info,
            "Every user may load programs into the kernel",
            &at("kernel.unprivileged_bpf_disabled"),
            "kernel.unprivileged_bpf_disabled is 0, so any user can load BPF programs, the way several kernel exploits begin. Debian and Ubuntu set 2.",
        ));
    }
    if number("kernel.sysrq") == Some(1) {
        out.push(weak(
            Severity::Info,
            "The magic SysRq key does everything",
            &at("kernel.sysrq"),
            "kernel.sysrq is 1, so anyone at the keyboard can kill every process or reboot without logging in. Distributions allow only a few of its functions.",
        ));
    }
    if let Some(pattern) = get("kernel.core_pattern").map(|p| p.trim().to_string()) {
        if let Some(program) = pattern.strip_prefix('|').and_then(|p| p.split_whitespace().next()) {
            if !system_path(program) {
                let severity = if temporary_path(program) { Severity::Critical } else { Severity::Warning };
                out.push(weak(
                    severity,
                    &format!("Every crash runs {program} as root"),
                    &at("kernel.core_pattern"),
                    &format!("kernel.core_pattern hands each crashing program to {program}, which the kernel starts as root. A program outside the system folders there is a known way to stay on a machine. The setting: {pattern}"),
                ));
            }
        }
    }
    if let Some(modprobe) = get("kernel.modprobe").map(|p| p.trim().to_string()) {
        let known = ["/sbin/modprobe", "/usr/sbin/modprobe", "/bin/modprobe", "/usr/bin/modprobe", "/bin/kmod", "/usr/bin/kmod"];
        if !modprobe.is_empty() && !known.contains(&modprobe.as_str()) {
            out.push(weak(
                Severity::Critical,
                &format!("The kernel runs {modprobe} as root to load modules"),
                &at("kernel.modprobe"),
                &format!("kernel.modprobe names the program the kernel starts as root whenever it needs a module, and it is normally /sbin/modprobe. Changing it is a rootkit's way back in: {modprobe}"),
            ));
        }
    }
    if let Some(helper) = get("uevent_helper").map(|p| p.trim().to_string()).filter(|h| !h.is_empty()) {
        out.push(weak(
            Severity::Critical,
            &format!("Every device event runs {helper} as root"),
            "/sys/kernel/uevent_helper",
            &format!("The kernel starts {helper} as root each time a device appears or changes. systemd leaves this empty; something set it."),
        ));
    }
    out
}

fn system_path(path: &str) -> bool {
    ["/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/"].iter().any(|p| path.starts_with(p))
}

fn temporary_path(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/run/user/"].iter().any(|p| path.starts_with(p))
}

// --- permissions ----------------------------------------------------------

/// Account files, sudo rules, shared folders, /root and the Docker socket.
pub fn permission_findings(stat: &dyn Fn(&str) -> Option<Mode>, sudoers_d: &[String], owner: &dyn Fn(u32) -> String) -> Vec<Finding> {
    let mut out = Vec::new();
    for path in ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"] {
        if stat(path).is_some_and(|m| m.mode & 0o004 != 0) {
            out.push(weak(
                Severity::Critical,
                &format!("Every user can read {path}"),
                path,
                &format!("{path} holds the password hashes, and every user may read it, so each password can be guessed offline at leisure. As root: chmod o-r {path}"),
            ));
        }
    }
    let mut owned: Vec<String> = ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers"].iter().map(|s| s.to_string()).collect();
    owned.extend(sudoers_d.iter().cloned());
    for path in &owned {
        let Some(m) = stat(path) else { continue };
        if m.uid != 0 || (m.mode & 0o020 != 0 && m.gid != 0) {
            let who = if m.uid != 0 { owner(m.uid) } else { format!("the group {}", m.gid) };
            out.push(weak(
                Severity::Critical,
                &format!("{path} can be rewritten by {who}"),
                path,
                &format!("{path} decides who is who and who may become root. Anyone who can change it can give themselves root. As root: chown root:root {path} and chmod g-w,o-w {path}"),
            ));
        }
    }
    for dir in ["/tmp", "/var/tmp", "/dev/shm"] {
        if stat(dir).is_some_and(|m| m.others_write() && !m.sticky()) {
            out.push(weak(
                Severity::Critical,
                &format!("Anyone can delete or replace other users' files in {dir}"),
                dir,
                &format!("{dir} is shared by every user and has lost its sticky bit, so anyone may remove or swap a file another user, root included, left there. As root: chmod +t {dir}"),
            ));
        }
    }
    if stat("/root").is_some_and(|m| m.mode & 0o005 != 0) {
        out.push(weak(
            Severity::Warning,
            "Every user can look into /root",
            "/root",
            "root's home folder is open to other users, and whatever root saves there, scripts and keys included, can be read. As root: chmod 700 /root",
        ));
    }
    for socket in ["/run/docker.sock", "/var/run/docker.sock"] {
        if stat(socket).is_some_and(|m| m.others_write()) {
            out.push(weak(
                Severity::Critical,
                "Every user can control Docker, and so become root",
                socket,
                &format!("{socket} accepts commands from any user, and Docker can start a container with the whole disk inside it. As root: chmod 660 {socket}"),
            ));
            break;
        }
    }
    out
}

/// World-writable files and folders under /etc, from a walk.
pub fn etc_findings(entries: &[(String, Mode)]) -> Vec<Finding> {
    entries
        .iter()
        .filter(|(_, m)| m.others_write() && !(m.dir && m.sticky()))
        .take(20)
        .map(|(path, m)| {
            let what = if m.dir { "a folder" } else { "a file" };
            weak(
                Severity::Critical,
                &format!("Anyone can change {path}"),
                path,
                &format!("{path} is {what} of the system's settings that every user may write to. What the system reads from there, at boot or as root, is then up to anyone. As root: chmod o-w {path}"),
            )
        })
        .collect()
}

/// Why a file root runs could be changed by someone else, if it could.
pub fn changeable_reason(file: Option<Mode>, folder: Option<Mode>, folder_path: &str, owner: &dyn Fn(u32) -> String) -> Option<String> {
    let file = file?;
    if file.others_write() {
        return Some("every user may write to it".to_string());
    }
    if file.uid != 0 {
        return Some(format!("it belongs to {}", owner(file.uid)));
    }
    let folder = folder?;
    if folder.others_write() && !folder.sticky() {
        return Some(format!("every user may write to its folder {folder_path}"));
    }
    if folder.uid != 0 {
        return Some(format!("its folder {folder_path} belongs to {}", owner(folder.uid)));
    }
    None
}

/// The first program a systemd Exec line starts, without its prefixes.
fn exec_program(value: &str) -> Option<&str> {
    let value = value.trim().trim_start_matches(['@', '-', ':', '+', '!', '|']);
    value.split_whitespace().next().filter(|p| p.starts_with('/'))
}

/// Services and cron jobs that run as root a file someone else can change.
pub fn root_job_findings(
    units: &[(String, String)],
    crontabs: &[(String, String)],
    run_parts: &[String],
    changeable: &dyn Fn(&str) -> Option<String>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut flag = |out: &mut Vec<Finding>, program: &str, from: &str| {
        if !seen.insert(program.to_string()) {
            return;
        }
        if let Some(why) = changeable(program) {
            out.push(weak(
                Severity::Critical,
                &format!("Root runs {program}, and others can change it"),
                program,
                &format!("{from} runs {program} as root, and {why}. Whoever can change it runs anything as root at the next start. As root, give it and its folder to root and take away the others' write permission."),
            ));
        }
    };

    for (path, text) in units {
        let mut as_root = true;
        let mut programs = Vec::new();
        for line in lines_of(text) {
            let Some((key, value)) = line.split_once('=') else { continue };
            match key.trim() {
                "User" => as_root = matches!(value.trim(), "root" | "0" | ""),
                "DynamicUser" => as_root &= !matches!(value.trim(), "yes" | "true" | "1"),
                k if k.starts_with("Exec") => programs.extend(exec_program(value).map(str::to_string)),
                _ => {}
            }
        }
        if as_root {
            let unit = path.rsplit('/').next().unwrap_or(path);
            for program in programs {
                flag(&mut out, &program, &format!("The service {unit}"));
            }
        }
    }
    for (path, text) in crontabs {
        for line in lines_of(text) {
            let first = line.split_whitespace().next().unwrap_or("");
            if first.contains('=') {
                continue;
            }
            let words: Vec<&str> = line.split_whitespace().collect();
            let skip = if first.starts_with('@') { 1 } else { 5 };
            let (Some(user), Some(program)) = (words.get(skip), words.get(skip + 1)) else { continue };
            if *user == "root" && program.starts_with('/') {
                flag(&mut out, program, &format!("A cron job in {path}"));
            }
        }
    }
    for file in run_parts {
        let folder = file.rsplit_once('/').map(|(d, _)| d).unwrap_or("/etc");
        flag(&mut out, file, &format!("cron, from {folder},"));
    }
    out
}

/// The folders ld.so.conf names, and the files it includes.
pub fn ld_conf_lines(text: &str) -> (Vec<String>, Vec<String>) {
    let mut dirs = Vec::new();
    let mut includes = Vec::new();
    for line in lines_of(text) {
        if let Some(pattern) = line.strip_prefix("include") {
            includes.extend(pattern.split_whitespace().map(str::to_string));
        } else if line.starts_with('/') {
            dirs.push(line.split_whitespace().next().unwrap_or(line).to_string());
        }
    }
    (dirs, includes)
}

/// Library folders anyone but root can put a library in.
pub fn library_dir_findings(dirs: &[(String, Mode)], owner: &dyn Fn(u32) -> String) -> Vec<Finding> {
    dirs.iter()
        .filter_map(|(dir, m)| {
            let why = if m.others_write() {
                "every user may write to it".to_string()
            } else if m.uid != 0 {
                format!("it belongs to {}", owner(m.uid))
            } else {
                return None;
            };
            Some(weak(
                Severity::Critical,
                &format!("Others can put libraries in {dir}"),
                dir,
                &format!("{dir} is where every program, root's included, looks for its libraries, and {why}. A library dropped there runs inside them. As root: chown root:root {dir} and chmod 755 {dir}"),
            ))
        })
        .collect()
}

// --- what files say -------------------------------------------------------

/// A line that sets `name`, in shell, environment.d or pam_env form.
fn sets(line: &str, name: &str) -> bool {
    let line = line.trim_start_matches("export").trim();
    let Some(rest) = line.strip_prefix(name) else { return false };
    let rest = rest.trim_start();
    rest.starts_with('=') || rest.starts_with("DEFAULT=") || rest.starts_with("OVERRIDE=")
}

/// Startup and environment files that load a library into every program.
pub fn environment_findings(files: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, text) in files {
        for variable in ["LD_PRELOAD", "LD_AUDIT"] {
            if let Some(line) = lines_of(text).find(|l| sets(l, variable)) {
                out.push(weak(
                    Severity::Warning,
                    &format!("{path} loads a library into every program"),
                    path,
                    &format!("This line sets {variable}, so the library it names is loaded into each program started from there, before the program's own code: {line}\n\nThat is how a rootkit hides from the user without root."),
                ));
                break;
            }
        }
    }
    out
}

/// A umask or UMASK that lets every user change new files.
pub fn umask_findings(files: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, text) in files {
        for line in lines_of(text) {
            let mut words = line.split_whitespace();
            let key = words.next().unwrap_or("");
            if key != "umask" && key != "UMASK" {
                continue;
            }
            let Some(value) = words.next().and_then(|v| u32::from_str_radix(v, 8).ok()) else { continue };
            if value & 0o002 == 0 {
                out.push(weak(
                    Severity::Warning,
                    "New files can be changed by every user",
                    path,
                    &format!("{path} sets the file mask to {value:03o}, so the files and folders users create are writable by everyone else. 022 is usual."),
                ));
                break;
            }
        }
    }
    out
}

/// The hash login.defs and PAM store new passwords with.
pub fn password_hash_findings(login_defs: Option<&str>, pam: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let title = "New passwords are stored with a weak hash";
    if let Some(text) = login_defs {
        for line in lines_of(text) {
            let mut words = line.split_whitespace();
            if words.next() == Some("ENCRYPT_METHOD") {
                if let Some(method) = words.next().filter(|m| m.eq_ignore_ascii_case("DES") || m.eq_ignore_ascii_case("MD5")) {
                    out.push(weak(
                        Severity::Warning,
                        title,
                        "/etc/login.defs",
                        &format!("ENCRYPT_METHOD is {method}, which a graphics card breaks in minutes. yescrypt or SHA512 is usual."),
                    ));
                }
            }
        }
    }
    for (path, text) in pam {
        for line in lines_of(text) {
            let Some(rule) = pam_rule(line) else { continue };
            if rule.kind == "password" && rule.module.ends_with("pam_unix.so") && rule.args.iter().any(|a| *a == "md5" || *a == "bigcrypt") {
                out.push(weak(
                    Severity::Warning,
                    title,
                    path,
                    &format!("pam_unix is told to hash new passwords with MD5 or crypt: {line}\n\nyescrypt or sha512 is usual."),
                ));
            }
        }
    }
    out
}

/// One PAM rule: its type, control, module and arguments.
struct PamRule<'a> {
    kind: &'a str,
    control: String,
    module: &'a str,
    args: Vec<&'a str>,
}

fn pam_rule(line: &str) -> Option<PamRule<'_>> {
    if line.starts_with('@') {
        return None;
    }
    let (kind, rest) = line.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    let (control, rest) = if let Some(inner) = rest.strip_prefix('[') {
        let (inside, after) = inner.split_once(']')?;
        (format!("[{inside}]"), after)
    } else {
        let (control, after) = rest.split_once(char::is_whitespace)?;
        (control.to_string(), after)
    };
    let mut words = rest.split_whitespace();
    let module = words.next()?;
    Some(PamRule { kind: kind.trim_start_matches('-'), control, module, args: words.collect() })
}

/// The PAM services people log in through, and the files they all include.
/// An installer's own service, such as Fedora's anaconda, may accept anyone.
const LOGIN_SERVICES: &[&str] = &[
    "common-auth", "system-auth", "password-auth", "smartcard-auth", "fingerprint-auth", "postlogin", "other", "login", "remote",
    "sshd", "su", "su-l", "sudo", "sudo-i", "polkit-1", "passwd", "chsh", "chfn", "gdm-password", "gdm-fingerprint", "lightdm",
    "sddm", "kde", "xscreensaver", "cockpit", "xrdp-sesman", "vsftpd", "dovecot", "samba",
];

/// Login rules that let anyone in, hand out typed passwords, or load a
/// module from outside the system's library folders.
pub fn pam_findings(files: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, text) in files {
        let service = path.rsplit('/').next().unwrap_or(path);
        for line in lines_of(text) {
            let Some(rule) = pam_rule(line) else { continue };
            let name = rule.module.rsplit('/').next().unwrap_or(rule.module);
            let login = LOGIN_SERVICES.contains(&service);
            if login && rule.kind == "auth" && name == "pam_permit.so" && (rule.control == "sufficient" || rule.control.contains("success=done")) {
                out.push(weak(
                    Severity::Critical,
                    &format!("Anyone can log in through {service}"),
                    path,
                    &format!("This rule accepts every login before any password is checked: {line}\n\nIt is how a backdoor in PAM looks."),
                ));
            }
            if name == "pam_exec.so" && rule.args.contains(&"expose_authtok") {
                let program = rule.args.iter().find(|a| a.starts_with('/')).copied().unwrap_or("a program");
                out.push(weak(
                    Severity::Warning,
                    &format!("{service} hands typed passwords to {program}"),
                    path,
                    &format!("With expose_authtok, pam_exec gives {program} the password each user types: {line}"),
                ));
            }
            if rule.module.starts_with('/') && !system_path(rule.module) {
                out.push(weak(
                    Severity::Warning,
                    &format!("{service} loads a login module from {}", rule.module),
                    path,
                    &format!("PAM modules come from the system's library folders. This one does not, and it sees every password typed at {service}: {line}"),
                ));
            }
        }
    }
    out
}

fn login_shell(shell: &str) -> bool {
    !(shell.is_empty() || shell.ends_with("nologin") || shell.ends_with("/false") || shell == "/bin/sync")
}

/// Accounts with no password, hashes readable by all, and shared IDs.
pub fn account_file_findings(passwd: &str, shadow: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut shells = HashMap::new();
    let mut by_uid: HashMap<&str, Vec<&str>> = HashMap::new();
    for line in lines_of(passwd) {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 || line.starts_with('+') || line.starts_with('-') {
            continue;
        }
        let (name, password, uid, shell) = (fields[0], fields[1], fields[2], fields[6]);
        shells.insert(name, shell);
        by_uid.entry(uid).or_default().push(name);
        if password.is_empty() && login_shell(shell) {
            out.push(weak(
                Severity::Critical,
                &format!("{name} can log in with no password"),
                "/etc/passwd",
                &format!("The password field of {name} in /etc/passwd is empty, so the account opens to anyone who types its name. As root: passwd {name}"),
            ));
        } else if !["x", "*", "!", "!!", ""].contains(&password) && !password.starts_with('!') && !password.starts_with('*') {
            out.push(weak(
                Severity::Warning,
                &format!("The password hash of {name} is readable by every user"),
                "/etc/passwd",
                &format!("{name}'s password hash is in /etc/passwd, which everyone can read, instead of /etc/shadow. As root: pwconv"),
            ));
        }
    }
    let mut shared: Vec<(&str, Vec<&str>)> = by_uid.into_iter().filter(|(uid, names)| *uid != "0" && names.len() > 1).collect();
    shared.sort();
    for (uid, names) in shared {
        out.push(weak(
            Severity::Warning,
            &format!("{} share the user ID {uid}", names.join(" and ")),
            "/etc/passwd",
            &format!("{} are one user to the system: whatever one owns, the other owns too.", names.join(" and ")),
        ));
    }
    let Some(shadow) = shadow else { return out };
    for line in lines_of(shadow) {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 2 {
            continue;
        }
        let (name, hash) = (fields[0], fields[1]);
        if hash.is_empty() && shells.get(name).is_some_and(|s| login_shell(s)) {
            out.push(weak(
                Severity::Warning,
                &format!("{name} has no password"),
                "/etc/shadow",
                &format!("{name} has an empty password, so anyone at this machine, or su from any account, gets in as {name}. As root: passwd {name}, or passwd -l {name} to lock it."),
            ));
        } else if hash.starts_with("$1$") || (hash.len() == 13 && hash.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '/')) {
            out.push(weak(
                Severity::Warning,
                &format!("The password of {name} is stored with a weak hash"),
                "/etc/shadow",
                &format!("{name}'s password is hashed with MD5 or the old crypt, which a graphics card breaks in minutes. Setting the password again stores it with the current method."),
            ));
        }
    }
    out
}

/// Members of the groups that amount to root.
pub fn group_findings(group: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for line in lines_of(group) {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 {
            continue;
        }
        let members: Vec<&str> = fields[3].split(',').map(str::trim).filter(|m| !m.is_empty() && *m != "root").collect();
        let (severity, what) = match fields[0] {
            "docker" => (Severity::Info, "can start a Docker container with the whole disk inside it"),
            "lxd" | "incus-admin" => (Severity::Info, "can start a container with the whole disk inside it"),
            "disk" => (Severity::Warning, "can read and write the disks directly, past every permission"),
            "shadow" => (Severity::Warning, "can read every password hash"),
            _ => continue,
        };
        for member in members {
            out.push(weak(
                severity,
                &format!("{member} is in the {} group", fields[0]),
                "/etc/group",
                &format!("{member} {what}, which is as good as root. That may be meant; if it is not, as root: gpasswd -d {member} {}", fields[0]),
            ));
        }
    }
    out
}

/// A display manager that logs a user in with no password.
pub fn autologin_findings(files: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, text) in files {
        let mut section = String::new();
        let mut enabled = false;
        let mut user = None;
        for line in lines_of(text) {
            if line.starts_with('[') {
                section = line.trim_matches(['[', ']']).to_ascii_lowercase();
                continue;
            }
            let Some((key, value)) = line.split_once('=') else { continue };
            let (key, value) = (key.trim(), value.trim());
            let yes = value.eq_ignore_ascii_case("true") || value == "1";
            match key {
                "AutomaticLoginEnable" | "TimedLoginEnable" if yes => enabled = true,
                "AutomaticLogin" | "TimedLogin" if !value.is_empty() => user = Some(value.to_string()),
                "autologin-user" if !value.is_empty() => {
                    enabled = true;
                    user = Some(value.to_string());
                }
                "User" if section == "autologin" && !value.is_empty() => {
                    enabled = true;
                    user = Some(value.to_string());
                }
                _ => {}
            }
        }
        if enabled {
            let who = user.unwrap_or_else(|| "a user".to_string());
            out.push(weak(
                Severity::Info,
                &format!("The computer logs {who} in by itself"),
                path,
                &format!("Whoever switches the computer on is {who}, with every file and saved password, without typing anything. On a laptop that leaves the house, that is the thief too."),
            ));
        }
    }
    out
}

/// hosts.equiv and .rhosts: logins trusted from other machines.
pub fn trust_file_findings(files: &[(String, String)]) -> Vec<Finding> {
    files
        .iter()
        .filter_map(|(path, text)| {
            let first = lines_of(text).next()?;
            let everyone = first.split_whitespace().next() == Some("+");
            Some(weak(
                if everyone { Severity::Critical } else { Severity::Warning },
                &format!("{path} trusts logins from other machines"),
                path,
                &format!("{path} lets the machines and users it names log in here without a password, through rsh, rlogin or host-based SSH. Its first line: {first}"),
            ))
        })
        .collect()
}

/// Keys and saved passwords in the home folder others can read.
pub fn home_findings(home: &str, home_mode: Option<Mode>, entries: &[(String, Mode)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let others_enter = home_mode.is_some_and(|m| m.mode & 0o001 != 0);
    for (path, m) in entries {
        let name = path.strip_prefix(home).unwrap_or(path).trim_start_matches('/');
        if name == ".ssh" || name == ".ssh/authorized_keys" {
            if m.mode & 0o022 != 0 {
                out.push(weak(
                    Severity::Warning,
                    &format!("Others can add SSH keys to {path}"),
                    path,
                    &format!("{path} may be written by other users, who can add a key of theirs and log in as you. sshd usually refuses such a file, which also locks you out. chmod go-w {path}"),
                ));
            }
        } else if others_enter && m.mode & 0o004 != 0 {
            out.push(weak(
                Severity::Warning,
                &format!("Every user can read {path}"),
                path,
                &format!("{path} holds a key or a saved password, and other users can read it. chmod 600 {path}"),
            ));
        }
    }
    out
}

/// Domains a hosts file has no business redirecting.
const WATCHED_DOMAINS: &[&str] = &[
    "debian.org", "ubuntu.com", "canonical.com", "fedoraproject.org", "microsoft.com", "windowsupdate.com", "windows.com",
    "live.com", "virustotal.com", "mozilla.org", "mozilla.net", "google.com", "gstatic.com", "apple.com", "github.com",
    "paypal.com", "flathub.org", "snapcraft.io",
];

/// Names a hosts file sends to a public address of its choosing.
pub fn hosts_findings(text: &str, location: &str, hostname: &str) -> Vec<Finding> {
    let mut watched = Vec::new();
    let mut other = Vec::new();
    for line in lines_of(text) {
        let mut words = line.split_whitespace();
        let Some(ip) = words.next().and_then(|a| a.parse::<IpAddr>().ok()) else { continue };
        // Debian's stock ip6-localnet and ip6-mcastprefix sit in fe00::/7 and ff00::/8.
        let reserved = matches!(ip, IpAddr::V6(v6) if v6.segments()[0] >= 0xfe00);
        if crate::geoip::is_private(&ip) || reserved {
            continue;
        }
        for name in words.take_while(|w| !w.starts_with('#')) {
            let lower = name.to_ascii_lowercase();
            if lower == hostname.to_ascii_lowercase() || lower.starts_with("localhost") {
                continue;
            }
            let entry = format!("{name} to {ip}");
            if lower.contains("update") || WATCHED_DOMAINS.iter().any(|d| lower == *d || lower.ends_with(&format!(".{d}"))) {
                watched.push(entry);
            } else {
                other.push(entry);
            }
        }
    }
    let mut out = Vec::new();
    if !watched.is_empty() {
        out.push(weak(
            Severity::Warning,
            "The hosts file redirects update or security sites",
            location,
            &format!("These names are sent to an address the hosts file chose, not the one their owners publish:\n  {}\n\nMalware does this to stop updates or to serve its own.", watched.join("\n  ")),
        ));
    }
    if !other.is_empty() {
        out.push(weak(
            Severity::Info,
            "The hosts file pins names to addresses",
            location,
            &format!("These names go to a fixed public address:\n  {}\n\nUsual for a server of your own; worth a look if you did not add them.", other.join("\n  ")),
        ));
    }
    out
}

/// Package sources that install without checking signatures.
pub fn package_source_findings(files: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let unsigned = |path: &str, how: &str| {
        weak(
            Severity::Critical,
            &format!("Packages from {path} are installed without a signature check"),
            path,
            &format!("{how}\n\nWhoever sits between this machine and the server, or controls the server, can then hand it any package, and installing it runs its scripts as root."),
        )
    };
    let yes = |v: &str| matches!(v.trim().trim_matches(['"', ';']).to_ascii_lowercase().as_str(), "yes" | "true" | "1");
    for (path, text) in files {
        if path.ends_with(".repo") || path.ends_with("dnf.conf") || path.ends_with("yum.conf") {
            let mut section = String::new();
            let mut values: HashMap<String, (bool, bool)> = HashMap::new();
            for line in lines_of(text) {
                if line.starts_with('[') {
                    section = line.trim_matches(['[', ']']).to_string();
                    continue;
                }
                let Some((key, value)) = line.split_once('=') else { continue };
                let entry = values.entry(section.clone()).or_insert((true, true));
                match key.trim() {
                    "gpgcheck" => entry.1 = yes(value),
                    "enabled" => entry.0 = yes(value),
                    _ => {}
                }
            }
            let mut off: Vec<&String> = values.iter().filter(|(_, (enabled, check))| *enabled && !*check).map(|(s, _)| s).collect();
            off.sort();
            if !off.is_empty() {
                let names: Vec<&str> = off.iter().map(|s| s.as_str()).collect();
                out.push(unsigned(path, &format!("gpgcheck is off for {}.", names.join(", "))));
            }
            continue;
        }
        // A source on this machine's own disk cannot be tampered with on the way.
        let remote = |text: &str| ["http://", "https://", "ftp://", "tor+"].iter().any(|u| text.contains(u));
        if path.ends_with(".sources") {
            for stanza in text.split("\n\n") {
                let lower = stanza.to_ascii_lowercase();
                let off = lines_of(&lower).find(|l| ["trusted:", "allow-insecure:", "allow-weak:"].iter().any(|k| l.starts_with(k) && yes(&l[k.len()..])));
                if let Some(line) = off.filter(|_| remote(&lower)) {
                    out.push(unsigned(path, &format!("This line switches the check off: {line}")));
                    break;
                }
            }
            continue;
        }
        for line in lines_of(text) {
            let lower = line.to_ascii_lowercase();
            let options = lower.split_once('[').and_then(|(_, rest)| rest.split_once(']')).map(|(o, _)| o).unwrap_or("");
            let one_line = lower.starts_with("deb") && remote(&lower) && ["trusted=yes", "allow-insecure=yes", "allow-weak=yes"].iter().any(|o| options.contains(o));
            let conf = ["allowunauthenticated", "allowinsecurerepositories", "allowdowngradetoinsecurerepositories"]
                .iter()
                .any(|k| lower.contains(k) && lower.split_whitespace().last().is_some_and(yes));
            if one_line || conf {
                out.push(unsigned(path, &format!("This line switches the check off: {line}")));
                break;
            }
        }
    }
    out
}

/// NFS exports and Samba shares open to anyone.
pub fn share_findings(exports: Option<&str>, smb: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    for line in exports.map(lines_of).into_iter().flatten() {
        let mut words = line.split_whitespace();
        let Some(path) = words.next() else { continue };
        for client in words {
            let (host, options) = client.split_once('(').map(|(h, o)| (h, o.trim_end_matches(')'))).unwrap_or((client, ""));
            let options: Vec<&str> = options.split(',').collect();
            if options.contains(&"no_root_squash") {
                out.push(weak(
                    Severity::Warning,
                    &format!("The NFS export {path} keeps root as root"),
                    "/etc/exports",
                    &format!("With no_root_squash, root on a client machine is root on {path} here too, and can leave a set-user-ID program for local users: {line}"),
                ));
            } else if (host.is_empty() || host == "*") && options.contains(&"rw") {
                out.push(weak(
                    Severity::Warning,
                    &format!("Any machine can write to the NFS export {path}"),
                    "/etc/exports",
                    &format!("{path} is exported for writing to every machine that can reach this one: {line}"),
                ));
            }
        }
    }
    if let Some(text) = smb {
        let mut sections: Vec<(String, HashMap<String, String>)> = Vec::new();
        for line in lines_of(text) {
            if line.starts_with('[') {
                sections.push((line.trim_matches(['[', ']']).to_string(), HashMap::new()));
                continue;
            }
            let Some((key, value)) = line.split_once('=') else { continue };
            if let Some((_, values)) = sections.last_mut() {
                values.insert(key.trim().to_ascii_lowercase().replace(' ', ""), value.trim().to_ascii_lowercase());
            }
        }
        for (name, values) in sections.iter().filter(|(n, _)| n != "global") {
            let is = |k: &str, v: &str| values.get(k).is_some_and(|x| x == v);
            let guest = is("guestok", "yes") || is("public", "yes");
            let writable = is("writable", "yes") || is("writeable", "yes") || is("writeok", "yes") || is("readonly", "no");
            if guest && writable {
                out.push(weak(
                    Severity::Warning,
                    &format!("Anyone on the network can write to the share {name}"),
                    "/etc/samba/smb.conf",
                    &format!("The Samba share [{name}] takes guests without a password and lets them write. A share like that is where ransomware on another computer finds its way in."),
                ));
            }
        }
    }
    out
}

/// polkit rules that say yes to everyone for everything.
pub fn polkit_findings(files: &[(String, String)]) -> Vec<Finding> {
    files
        .iter()
        .filter(|(_, text)| text.contains("polkit.Result.YES") && !text.contains("subject.") && !text.contains("action."))
        .map(|(path, _)| {
            weak(
                Severity::Critical,
                "polkit lets every user do anything as root",
                path,
                &format!("{path} answers yes to every request from every user without asking, so any program can install software, change settings or reach root."),
            )
        })
        .collect()
}

// --- Windows --------------------------------------------------------------

/// The values `reg query KEY` lists directly under the key, by name in
/// lower case. A DWORD comes back in decimal, a list joined with `\0`.
pub fn parse_reg_values(text: &str) -> HashMap<String, String> {
    let mut values = HashMap::new();
    let mut keys = 0;
    for line in text.lines() {
        if line.starts_with("HKEY_") {
            keys += 1;
            if keys > 1 {
                break;
            }
            continue;
        }
        if let Some((name, value)) = reg_value(line) {
            values.insert(name.to_ascii_lowercase(), value);
        }
    }
    values
}

/// One value line: four spaces, name, type, data.
fn reg_value(line: &str) -> Option<(String, String)> {
    let line = line.strip_prefix("    ")?;
    let mut parts = line.splitn(3, "    ");
    let name = parts.next()?.trim().to_string();
    let kind = parts.next()?.trim();
    let data = parts.next().unwrap_or("").trim().to_string();
    if !kind.starts_with("REG_") {
        return None;
    }
    let data = match kind {
        "REG_DWORD" | "REG_QWORD" => data.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).map(|n| n.to_string()).unwrap_or(data),
        _ => data,
    };
    Some((name, data))
}

/// Registry settings that switch a protection off or start something.
pub fn registry_findings(get: &dyn Fn(&str, &str) -> Option<String>) -> Vec<Finding> {
    let mut out = Vec::new();
    let is = |key: &str, name: &str, value: &str| get(key, name).is_some_and(|v| v.eq_ignore_ascii_case(value));
    let policies = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let winlogon = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let lsa = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";

    if is(policies, "EnableLUA", "0") {
        out.push(weak(Severity::Critical, "User Account Control is off", policies,
            "EnableLUA is 0, so every program an administrator starts has full rights at once, malware included, and nothing asks first."));
    } else if is(policies, "ConsentPromptBehaviorAdmin", "0") {
        out.push(weak(Severity::Warning, "Administrators are never asked before a change", policies,
            "ConsentPromptBehaviorAdmin is 0, so a program that asks for administrator rights gets them without the prompt. The default is 5."));
    }
    let installer = r"SOFTWARE\Policies\Microsoft\Windows\Installer";
    if is(&format!(r"HKLM\{installer}"), "AlwaysInstallElevated", "1") && is(&format!(r"HKCU\{installer}"), "AlwaysInstallElevated", "1") {
        out.push(weak(Severity::Critical, "Every installer runs with full rights", &format!(r"HKLM\{installer}"),
            "AlwaysInstallElevated is on for the machine and the user, so any .msi file a user opens installs as SYSTEM. It is the shortest way from a user to SYSTEM."));
    }
    if get(winlogon, "DefaultPassword").is_some_and(|p| !p.is_empty()) {
        out.push(weak(Severity::Critical, "A password is stored in clear for the automatic login", winlogon,
            "DefaultPassword holds the password of the account that logs in by itself, readable by every program with administrator rights. Netplwiz or Sysinternals Autologon keep it encrypted instead."));
    } else if is(winlogon, "AutoAdminLogon", "1") {
        out.push(weak(Severity::Info, "Windows logs a user in by itself", winlogon,
            "Whoever switches the computer on is that user, with every file and saved password."));
    }
    if let Some(shell) = get(winlogon, "Shell").filter(|s| !s.trim().eq_ignore_ascii_case("explorer.exe")) {
        out.push(weak(Severity::Critical, &format!("Windows starts {shell} as the desktop"), winlogon,
            &format!("Winlogon's Shell is normally explorer.exe. Here it is {shell}, which runs at every login, a known way to stay on a machine.")));
    }
    if let Some(init) = get(winlogon, "Userinit") {
        let extra: Vec<&str> = init.split(',').map(str::trim).filter(|p| !p.is_empty() && !p.to_ascii_lowercase().ends_with(r"system32\userinit.exe")).collect();
        if !extra.is_empty() {
            out.push(weak(Severity::Critical, &format!("Windows starts {} at every login", extra.join(", ")), winlogon,
                &format!("Winlogon's Userinit should name only userinit.exe. It also starts: {}", extra.join(", "))));
        }
    }
    if is(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", "1") {
        out.push(weak(Severity::Critical, "Passwords are kept in memory in clear", r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
            "UseLogonCredential is 1, so Windows keeps each logged-in user's password readable in memory, where credential stealers look first."));
    }
    let known: [(&str, &[&str]); 3] = [
        ("Notification Packages", &["scecli", "rassfm"]),
        ("Authentication Packages", &["msv1_0"]),
        ("Security Packages", &["kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "livessp", "\"\""]),
    ];
    for (name, expected) in known {
        let Some(list) = get(lsa, name) else { continue };
        for package in list.split("\\0").map(str::trim).filter(|p| !p.is_empty()) {
            if !expected.iter().any(|e| e.eq_ignore_ascii_case(package)) {
                out.push(weak(Severity::Warning, &format!("The login system loads {package}"), lsa,
                    &format!("{package} is listed in the LSA's {name}, so it runs inside the process that handles every password. Password filters and credential stealers sit there.")));
            }
        }
    }
    if is(lsa, "NoLMHash", "0") {
        out.push(weak(Severity::Warning, "Windows keeps the weak LM form of passwords", lsa,
            "NoLMHash is 0, so new passwords are also stored as LM hashes, which are broken in seconds."));
    }
    if get(lsa, "LmCompatibilityLevel").and_then(|v| v.parse::<u32>().ok()).is_some_and(|n| n < 3) {
        out.push(weak(Severity::Warning, "Windows still answers with the old NTLM", lsa,
            "LmCompatibilityLevel is below 3, so this machine sends LM or NTLMv1 answers that can be cracked from a capture. The default is 3."));
    }
    if is(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", "1") {
        out.push(weak(Severity::Warning, "The old SMB1 file sharing is on", r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "SMB1 is the protocol WannaCry spread through. Nothing current needs it."));
    }
    let terminal = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";
    if is(terminal, "fDenyTSConnections", "0") {
        if is(&format!(r"{terminal}\WinStations\RDP-Tcp"), "UserAuthentication", "0") {
            out.push(weak(Severity::Warning, "Remote Desktop is on and asks for no login first", terminal,
                "Remote Desktop accepts connections and shows the login screen before checking who is asking, which leaves the screen itself open to attacks. Network Level Authentication closes that."));
        } else {
            out.push(weak(Severity::Info, "Remote Desktop is on", terminal, "This computer accepts Remote Desktop connections."));
        }
    }
    let firewall = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    for (profile, label) in [("DomainProfile", "domain"), ("StandardProfile", "private"), ("PublicProfile", "public")] {
        if is(&format!(r"{firewall}\{profile}"), "EnableFirewall", "0") {
            out.push(weak(Severity::Warning, &format!("The firewall is off on {label} networks"), &format!(r"{firewall}\{profile}"),
                &format!("Windows Firewall is switched off for {label} networks, so every service listening here is reachable from them.")));
        }
    }
    if is(r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", "1") {
        out.push(weak(Severity::Critical, "Defender is switched off by policy", r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware is set by policy. On a machine no company manages, malware is the usual reason."));
    }
    if is(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", "1") {
        out.push(weak(Severity::Warning, "Windows Update is switched off by policy", r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoUpdate is 1, so security fixes are not installed."));
    }
    if is(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen", "0") {
        out.push(weak(Severity::Warning, "SmartScreen is switched off by policy", r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System",
            "Downloaded programs that no one has seen before start without a warning."));
    }
    out
}

/// Programs started in place of another, from `reg query ... /s /v Debugger`
/// on Image File Execution Options.
pub fn ifeo_findings(text: &str) -> Vec<Finding> {
    const LOGIN_SCREEN: &[&str] = &["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"];
    let mut out = Vec::new();
    let mut key = "";
    for line in text.lines() {
        if line.starts_with("HKEY_") {
            key = line.trim();
            continue;
        }
        let Some((name, debugger)) = reg_value(line) else { continue };
        if !name.eq_ignore_ascii_case("Debugger") || debugger.is_empty() {
            continue;
        }
        let exe = key.rsplit('\\').next().unwrap_or(key).to_ascii_lowercase();
        if exe == "taskmgr.exe" && debugger.to_ascii_lowercase().contains("procexp") {
            continue;
        }
        let login = LOGIN_SCREEN.contains(&exe.as_str());
        out.push(weak(
            if login { Severity::Critical } else { Severity::Warning },
            &format!("{exe} starts {debugger} instead"),
            key,
            &if login {
                format!("{exe} can be started from the login screen, before anyone logs in, and it now starts {debugger} as SYSTEM. It is the oldest backdoor on Windows.")
            } else {
                format!("Every time {exe} is started, Windows starts {debugger} in its place.")
            },
        ));
    }
    out
}

// --- reading the system ---------------------------------------------------

pub fn findings() -> Vec<Finding> {
    #[cfg(target_os = "linux")]
    return linux::findings();
    #[cfg(windows)]
    return windows::findings();
    #[allow(unreachable_code)]
    Vec::new()
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    fn mode_of(meta: &fs::Metadata) -> Mode {
        Mode { mode: meta.mode() & 0o7777, uid: meta.uid(), gid: meta.gid(), dir: meta.is_dir() }
    }

    pub fn stat(path: &str) -> Option<Mode> {
        fs::metadata(path).ok().map(|m| mode_of(&m))
    }

    fn owner(uid: u32) -> String {
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        passwd
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() > 2 && f[2] == uid.to_string()).then(|| f[0].to_string())
            })
            .unwrap_or_else(|| format!("the user {uid}"))
    }

    fn read(path: &str) -> Option<(String, String)> {
        fs::read_to_string(path).ok().map(|t| (path.to_string(), t))
    }

    /// The regular files in a folder whose names end in one of `ends`.
    fn files_in(dir: &str, ends: &[&str]) -> Vec<String> {
        let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
        let mut out: Vec<String> = entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path().to_string_lossy().into_owned())
            .filter(|p| ends.is_empty() || ends.iter().any(|e| p.ends_with(e)))
            .collect();
        out.sort();
        out
    }

    fn read_all(paths: impl IntoIterator<Item = String>) -> Vec<(String, String)> {
        paths.into_iter().filter_map(|p| read(&p)).collect()
    }

    pub fn changeable(path: &str) -> Option<String> {
        let folder = Path::new(path).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        changeable_reason(stat(path), stat(&folder), &folder, &owner)
    }

    fn walk(dir: &Path, depth: u32, out: &mut Vec<(String, Mode)>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let Ok(meta) = entry.path().symlink_metadata() else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            let path = entry.path();
            out.push((path.to_string_lossy().into_owned(), mode_of(&meta)));
            if meta.is_dir() && depth < 5 && out.len() < 20_000 {
                walk(&path, depth + 1, out);
            }
        }
    }

    fn library_dirs() -> Vec<String> {
        let mut dirs = Vec::new();
        let mut queue = vec!["/etc/ld.so.conf".to_string()];
        let mut seen = HashSet::new();
        while let Some(file) = queue.pop() {
            if !seen.insert(file.clone()) || seen.len() > 200 {
                continue;
            }
            let Ok(text) = fs::read_to_string(&file) else { continue };
            let (found, includes) = ld_conf_lines(&text);
            dirs.extend(found);
            for pattern in includes {
                let pattern = if pattern.starts_with('/') { pattern } else { format!("/etc/{pattern}") };
                queue.extend(crate::platform::expand_glob(&pattern).into_iter().map(|p| p.to_string_lossy().into_owned()));
            }
        }
        dirs.sort();
        dirs.dedup();
        dirs
    }

    pub fn findings() -> Vec<Finding> {
        let mut out = Vec::new();

        out.extend(kernel_findings(&|key| {
            let path = if key == "uevent_helper" { "/sys/kernel/uevent_helper".to_string() } else { format!("/proc/sys/{}", key.replace('.', "/")) };
            fs::read_to_string(path).ok()
        }));

        let sudoers_d = files_in("/etc/sudoers.d", &[]);
        out.extend(permission_findings(&stat, &sudoers_d, &owner));
        let mut etc = Vec::new();
        walk(Path::new("/etc"), 0, &mut etc);
        out.extend(etc_findings(&etc));

        let mut units = Vec::new();
        let mut seen = HashSet::new();
        for dir in ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"] {
            let Ok(real) = fs::canonicalize(dir) else { continue };
            if !seen.insert(real) {
                continue;
            }
            units.extend(read_all(files_in(dir, &[".service"])));
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".service.d") {
                        units.extend(read_all(files_in(&entry.path().to_string_lossy(), &[".conf"])));
                    }
                }
            }
        }
        let mut crontabs = read_all(["/etc/crontab".to_string()]);
        crontabs.extend(read_all(files_in("/etc/cron.d", &[])));
        let run_parts: Vec<String> =
            ["hourly", "daily", "weekly", "monthly", "yearly"].iter().flat_map(|p| files_in(&format!("/etc/cron.{p}"), &[])).collect();
        out.extend(root_job_findings(&units, &crontabs, &run_parts, &changeable));

        let dirs: Vec<(String, Mode)> = library_dirs().into_iter().filter_map(|d| stat(&d).map(|m| (d, m))).collect();
        out.extend(library_dir_findings(&dirs, &owner));

        let home = crate::platform::home_dir().to_string_lossy().into_owned();
        let mut environment: Vec<String> =
            ["/etc/environment", "/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/security/pam_env.conf"].iter().map(|s| s.to_string()).collect();
        environment.extend(files_in("/etc/profile.d", &[".sh"]));
        environment.extend(files_in("/etc/environment.d", &[".conf"]));
        environment.extend([".bashrc", ".profile", ".bash_profile", ".zshrc", ".pam_environment"].iter().map(|f| format!("{home}/{f}")));
        environment.extend(files_in(&format!("{home}/.config/environment.d"), &[".conf"]));
        let environment = read_all(environment);
        out.extend(environment_findings(&environment));
        let mut masks = read_all(["/etc/login.defs".to_string()]);
        masks.extend(environment.iter().filter(|(p, _)| p.starts_with("/etc/")).cloned());
        out.extend(umask_findings(&masks));

        let pam = read_all(files_in("/etc/pam.d", &[]));
        out.extend(password_hash_findings(fs::read_to_string("/etc/login.defs").ok().as_deref(), &pam));
        out.extend(pam_findings(&pam));

        if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
            out.extend(account_file_findings(&passwd, fs::read_to_string("/etc/shadow").ok().as_deref()));
        }
        if let Ok(group) = fs::read_to_string("/etc/group") {
            out.extend(group_findings(&group));
        }

        let mut display = Vec::new();
        for file in ["/etc/gdm3/custom.conf", "/etc/gdm3/daemon.conf", "/etc/gdm/custom.conf", "/etc/lightdm/lightdm.conf", "/etc/sddm.conf"] {
            display.push(file.to_string());
        }
        display.extend(files_in("/etc/lightdm/lightdm.conf.d", &[".conf"]));
        display.extend(files_in("/etc/sddm.conf.d", &[".conf"]));
        out.extend(autologin_findings(&read_all(display)));

        let trust = ["/etc/hosts.equiv".to_string(), "/etc/shosts.equiv".to_string(), format!("{home}/.rhosts"), format!("{home}/.shosts")];
        out.extend(trust_file_findings(&read_all(trust)));

        let secrets = [
            ".ssh", ".ssh/authorized_keys", ".ssh/id_rsa", ".ssh/id_ecdsa", ".ssh/id_ed25519", ".ssh/id_dsa", ".netrc", ".pgpass",
            ".git-credentials", ".aws/credentials", ".docker/config.json", ".kube/config", ".config/gh/hosts.yml", ".my.cnf",
        ];
        let entries: Vec<(String, Mode)> = secrets.iter().map(|s| format!("{home}/{s}")).filter_map(|p| stat(&p).map(|m| (p, m))).collect();
        out.extend(home_findings(&home, stat(&home), &entries));

        if let Ok(hosts) = fs::read_to_string("/etc/hosts") {
            let hostname = fs::read_to_string("/etc/hostname").unwrap_or_default();
            out.extend(hosts_findings(&hosts, "/etc/hosts", hostname.trim()));
        }

        let mut sources = vec!["/etc/apt/sources.list".to_string(), "/etc/dnf/dnf.conf".to_string(), "/etc/yum.conf".to_string()];
        sources.extend(files_in("/etc/apt/sources.list.d", &[".list", ".sources"]));
        sources.extend(files_in("/etc/apt/apt.conf.d", &[]));
        sources.extend(files_in("/etc/yum.repos.d", &[".repo"]));
        out.extend(package_source_findings(&read_all(sources)));

        out.extend(share_findings(fs::read_to_string("/etc/exports").ok().as_deref(), fs::read_to_string("/etc/samba/smb.conf").ok().as_deref()));

        let mut rules = files_in("/etc/polkit-1/rules.d", &[".rules"]);
        rules.extend(files_in("/usr/share/polkit-1/rules.d", &[".rules"]));
        out.extend(polkit_findings(&read_all(rules)));
        out
    }
}

#[cfg(target_os = "linux")]
pub use linux::changeable;

/// Nothing to change outside Linux, where sudo rules are not read.
#[cfg(not(target_os = "linux"))]
pub fn changeable(_path: &str) -> Option<String> {
    None
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::platform::run_plain;

    pub fn findings() -> Vec<Finding> {
        let cache: std::cell::RefCell<HashMap<String, HashMap<String, String>>> = Default::default();
        let get = |key: &str, name: &str| -> Option<String> {
            let mut cache = cache.borrow_mut();
            let values = cache
                .entry(key.to_string())
                .or_insert_with(|| run_plain("reg", &["query", key]).map(|t| parse_reg_values(&t)).unwrap_or_default());
            values.get(&name.to_ascii_lowercase()).cloned()
        };
        let mut out = registry_findings(&get);
        let ifeo = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        if let Ok(text) = run_plain("reg", &["query", ifeo, "/s", "/v", "Debugger"]) {
            out.extend(ifeo_findings(&text));
        }
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let hosts = format!(r"{root}\System32\drivers\etc\hosts");
        if let Ok(text) = std::fs::read_to_string(&hosts) {
            let name = std::env::var("COMPUTERNAME").unwrap_or_default();
            out.extend(hosts_findings(&text, &hosts, &name));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(found: &[Finding]) -> Vec<String> {
        found.iter().map(|f| f.issue.title.clone()).collect()
    }

    fn m(mode: u32, uid: u32) -> Mode {
        Mode { mode, uid, gid: 0, dir: false }
    }

    fn named(uid: u32) -> String {
        format!("user{uid}")
    }

    #[test]
    fn kernel_settings_are_judged_against_their_defaults() {
        let stock: HashMap<&str, &str> = [
            ("kernel.randomize_va_space", "2"),
            ("fs.protected_symlinks", "1"),
            ("fs.protected_hardlinks", "1"),
            ("fs.protected_regular", "2"),
            ("fs.protected_fifos", "1"),
            ("fs.suid_dumpable", "0"),
            ("kernel.unprivileged_bpf_disabled", "2"),
            ("kernel.sysrq", "176"),
            ("kernel.core_pattern", "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E"),
            ("kernel.modprobe", "/sbin/modprobe"),
            ("uevent_helper", "\n"),
        ]
        .into_iter()
        .collect();
        assert!(kernel_findings(&|k| stock.get(k).map(|v| v.to_string())).is_empty(), "a stock Ubuntu says nothing");

        let bad: HashMap<&str, &str> = [
            ("kernel.randomize_va_space", "0"),
            ("fs.protected_symlinks", "0"),
            ("fs.protected_hardlinks", "0"),
            ("fs.protected_regular", "0"),
            ("fs.suid_dumpable", "1"),
            ("kernel.unprivileged_bpf_disabled", "0"),
            ("kernel.sysrq", "1"),
            ("kernel.core_pattern", "|/tmp/.x %p"),
            ("kernel.modprobe", "/var/tmp/.m"),
            ("uevent_helper", "/dev/shm/.h\n"),
        ]
        .into_iter()
        .collect();
        let found = kernel_findings(&|k| bad.get(k).map(|v| v.to_string()));
        let t = titles(&found);
        assert_eq!(found.len(), 10, "{t:?}");
        assert!(t.contains(&"Every crash runs /tmp/.x as root".to_string()));
        assert!(found.iter().filter(|f| f.issue.severity == Severity::Critical).count() == 3, "{t:?}");
    }

    #[test]
    fn permissions_on_account_files_shared_folders_and_docker() {
        let modes: HashMap<&str, Mode> = [
            ("/etc/shadow", m(0o644, 0)),
            ("/etc/passwd", m(0o644, 1000)),
            ("/etc/group", Mode { mode: 0o664, uid: 0, gid: 50, dir: false }),
            ("/etc/sudoers", m(0o440, 0)),
            ("/etc/sudoers.d/ok", m(0o440, 0)),
            ("/tmp", m(0o777, 0)),
            ("/var/tmp", m(0o1777, 0)),
            ("/root", m(0o755, 0)),
            ("/run/docker.sock", m(0o666, 0)),
        ]
        .into_iter()
        .collect();
        let found = permission_findings(&|p| modes.get(p).copied(), &["/etc/sudoers.d/ok".into()], &named);
        let t = titles(&found);
        assert_eq!(found.len(), 6, "{t:?}");
        assert!(t.contains(&"Every user can read /etc/shadow".to_string()));
        assert!(t.contains(&"/etc/passwd can be rewritten by user1000".to_string()));
        assert!(t.contains(&"/etc/group can be rewritten by the group 50".to_string()));
        assert!(t.contains(&"Anyone can delete or replace other users' files in /tmp".to_string()));
        assert!(t.contains(&"Every user can look into /root".to_string()));

        let stock: HashMap<&str, Mode> =
            [("/etc/shadow", m(0o640, 0)), ("/tmp", m(0o1777, 0)), ("/root", m(0o700, 0)), ("/run/docker.sock", m(0o660, 0))].into_iter().collect();
        assert!(permission_findings(&|p| stock.get(p).copied(), &[], &named).is_empty());
    }

    #[test]
    fn a_world_writable_entry_in_etc_is_named_and_a_sticky_folder_is_not() {
        let entries = vec![
            ("/etc/cron.d/job".to_string(), m(0o666, 0)),
            ("/etc/profile.d".to_string(), Mode { mode: 0o777, uid: 0, gid: 0, dir: true }),
            ("/etc/shared".to_string(), Mode { mode: 0o1777, uid: 0, gid: 0, dir: true }),
            ("/etc/hostname".to_string(), m(0o644, 0)),
        ];
        assert_eq!(titles(&etc_findings(&entries)), vec!["Anyone can change /etc/cron.d/job", "Anyone can change /etc/profile.d"]);
    }

    #[test]
    fn root_jobs_that_run_a_changeable_file_are_named_once() {
        let units = vec![
            ("/etc/systemd/system/backup.service".to_string(), "[Service]\nExecStartPre=-/home/u/prep.sh\nExecStart=/home/u/backup.sh --all\n".to_string()),
            ("/etc/systemd/system/web.service".to_string(), "[Service]\nUser=www\nExecStart=/home/u/serve\n".to_string()),
            ("/usr/lib/systemd/system/cron.service".to_string(), "[Service]\nExecStart=/usr/sbin/cron -f\n".to_string()),
        ];
        let crontabs = vec![(
            "/etc/crontab".to_string(),
            "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n*/5 * * * * root /home/u/backup.sh\n@reboot root /opt/t/start\n".to_string(),
        )];
        let run_parts = vec!["/etc/cron.daily/cleanup".to_string()];
        let changeable = |p: &str| (p.starts_with("/home/") || p.starts_with("/opt/") || p.ends_with("cleanup")).then(|| "it belongs to u".to_string());
        let found = root_job_findings(&units, &crontabs, &run_parts, &changeable);
        let t = titles(&found);
        assert_eq!(found.len(), 4, "{t:?}");
        assert!(t.contains(&"Root runs /home/u/backup.sh, and others can change it".to_string()));
        assert!(!t.iter().any(|t| t.contains("serve")), "a service run as another user is not root's");
    }

    #[test]
    fn a_changeable_file_is_one_others_can_write_or_own_or_replace() {
        let root_file = Some(m(0o755, 0));
        assert_eq!(changeable_reason(root_file, Some(Mode { mode: 0o755, uid: 0, gid: 0, dir: true }), "/usr/bin", &named), None);
        assert!(changeable_reason(Some(m(0o757, 0)), None, "/x", &named).unwrap().contains("every user"));
        assert!(changeable_reason(Some(m(0o755, 1000)), None, "/x", &named).unwrap().contains("user1000"));
        assert!(changeable_reason(root_file, Some(Mode { mode: 0o777, uid: 0, gid: 0, dir: true }), "/srv", &named).unwrap().contains("/srv"));
        assert_eq!(changeable_reason(root_file, Some(Mode { mode: 0o1777, uid: 0, gid: 0, dir: true }), "/tmp", &named), None);
    }

    #[test]
    fn library_folders_from_ld_so_conf() {
        let (dirs, includes) = ld_conf_lines("# comment\ninclude /etc/ld.so.conf.d/*.conf\n/usr/local/lib\n/opt/evil/lib\n");
        assert_eq!(dirs, vec!["/usr/local/lib", "/opt/evil/lib"]);
        assert_eq!(includes, vec!["/etc/ld.so.conf.d/*.conf"]);
        let found = library_dir_findings(&[("/usr/local/lib".into(), m(0o755, 0)), ("/opt/evil/lib".into(), m(0o777, 0))], &named);
        assert_eq!(titles(&found), vec!["Others can put libraries in /opt/evil/lib"]);
    }

    #[test]
    fn preload_lines_umasks_and_hash_methods() {
        let env = vec![
            ("/etc/environment".to_string(), "PATH=\"/usr/bin\"\nLD_PRELOAD=/lib/x.so\n".to_string()),
            ("/home/u/.bashrc".to_string(), "# LD_PRELOAD=/no\nif [ -n \"$LD_PRELOAD\" ]; then :; fi\nexport LD_LIBRARY_PATH=/usr/local/cuda/lib64\n".to_string()),
            ("/home/u/.pam_environment".to_string(), "LD_AUDIT DEFAULT=/tmp/a.so\n".to_string()),
        ];
        assert_eq!(titles(&environment_findings(&env)), vec!["/etc/environment loads a library into every program", "/home/u/.pam_environment loads a library into every program"]);

        let masks = vec![
            ("/etc/login.defs".to_string(), "UMASK\t\t022\n".to_string()),
            ("/etc/bashrc".to_string(), "if [ $UID -gt 199 ]; then\n    umask 002\nelse\n    umask 022\nfi\n".to_string()),
            ("/etc/profile".to_string(), "umask 000\n".to_string()),
        ];
        let found = umask_findings(&masks);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.location, "/etc/profile");

        let pam = vec![("/etc/pam.d/common-password".to_string(), "password [success=1 default=ignore] pam_unix.so obscure md5\n".to_string())];
        assert_eq!(password_hash_findings(Some("ENCRYPT_METHOD MD5\n"), &pam).len(), 2);
        assert!(password_hash_findings(Some("ENCRYPT_METHOD YESCRYPT\n"), &[("/etc/pam.d/x".into(), "password requisite pam_unix.so yescrypt\n".into())]).is_empty());
    }

    #[test]
    fn pam_backdoors_are_told_from_the_stock_rules() {
        let stock = vec![
            (
                "/etc/pam.d/common-auth".to_string(),
                "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n".to_string(),
            ),
            ("/etc/pam.d/gdm-autologin".to_string(), "auth required pam_permit.so\n@include common-account\n".to_string()),
            ("/etc/pam.d/anaconda".to_string(), "auth sufficient pam_permit.so\n".to_string()),
        ];
        assert!(pam_findings(&stock).is_empty());
        let bad = vec![(
            "/etc/pam.d/sshd".to_string(),
            "auth sufficient pam_permit.so\nauth optional pam_exec.so expose_authtok /usr/local/bin/log\nauth required /tmp/pam_x.so\n".to_string(),
        )];
        let t = titles(&pam_findings(&bad));
        assert_eq!(t, vec!["Anyone can log in through sshd", "sshd hands typed passwords to /usr/local/bin/log", "sshd loads a login module from /tmp/pam_x.so"]);
    }

    #[test]
    fn account_files_name_empty_passwords_visible_hashes_and_shared_ids() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nopen::1001:1001::/home/open:/bin/bash\nsvc::998:998::/:/usr/sbin/nologin\n\
                      old:$1$ab$cd:1002:1002::/home/old:/bin/bash\ntwin:x:1003:1003::/home/twin:/bin/bash\ntwin2:x:1003:1003::/home/t:/bin/bash\n\
                      grt:x:1000:1000::/home/grt:/bin/bash\n";
        let shadow = "root:*:19000:0:99999:7:::\ngrt::19000:0:99999:7:::\ntwin:abcdefghijklm:19000::::::\n";
        let t = titles(&account_file_findings(passwd, Some(shadow)));
        assert_eq!(
            t,
            vec![
                "open can log in with no password",
                "The password hash of old is readable by every user",
                "twin and twin2 share the user ID 1003",
                "grt has no password",
                "The password of twin is stored with a weak hash",
            ]
        );
    }

    #[test]
    fn the_groups_that_amount_to_root() {
        let group = "root:x:0:\nsudo:x:27:grt\ndocker:x:999:grt\ndisk:x:6:root,eve\nshadow:x:42:\n";
        let found = group_findings(group);
        assert_eq!(titles(&found), vec!["grt is in the docker group", "eve is in the disk group"]);
        assert_eq!(found[0].issue.severity, Severity::Info);
        assert_eq!(found[1].issue.severity, Severity::Warning);
    }

    #[test]
    fn automatic_login_in_each_display_manager() {
        let files = vec![
            ("/etc/gdm3/custom.conf".to_string(), "[daemon]\n# AutomaticLoginEnable = true\nAutomaticLoginEnable=True\nAutomaticLogin=grt\n".to_string()),
            ("/etc/lightdm/lightdm.conf".to_string(), "[Seat:*]\n#autologin-user=\n".to_string()),
            ("/etc/sddm.conf.d/a.conf".to_string(), "[Autologin]\nUser=kde\nSession=plasma\n".to_string()),
        ];
        assert_eq!(titles(&autologin_findings(&files)), vec!["The computer logs grt in by itself", "The computer logs kde in by itself"]);
    }

    #[test]
    fn trust_files_and_secrets_in_the_home_folder() {
        let trust = vec![("/etc/hosts.equiv".to_string(), "# none\n".to_string()), ("/home/u/.rhosts".to_string(), "+ +\n".to_string())];
        let found = trust_file_findings(&trust);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.severity, Severity::Critical);

        let entries = vec![
            ("/home/u/.ssh".to_string(), Mode { mode: 0o777, uid: 1000, gid: 1000, dir: true }),
            ("/home/u/.ssh/authorized_keys".to_string(), m(0o644, 1000)),
            ("/home/u/.netrc".to_string(), m(0o644, 1000)),
            ("/home/u/.ssh/id_ed25519".to_string(), m(0o600, 1000)),
        ];
        let open = titles(&home_findings("/home/u", Some(m(0o755, 1000)), &entries));
        assert_eq!(open, vec!["Others can add SSH keys to /home/u/.ssh", "Every user can read /home/u/.netrc"]);
        let closed = home_findings("/home/u", Some(m(0o750, 1000)), &entries);
        assert_eq!(closed.len(), 1, "a home others cannot enter hides what is in it");
    }

    #[test]
    fn the_hosts_file_is_read_on_both_systems() {
        let ubuntu = "127.0.0.1 localhost\n127.0.1.1 pc\n::1 ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\n0.0.0.0 ads.example.com\n";
        assert!(hosts_findings(ubuntu, "/etc/hosts", "pc").is_empty());
        let bad = "185.220.101.9 security.debian.org deb.debian.org\n185.220.101.4 www.virustotal.com\n185.220.101.20 build.example\r\n";
        let found = hosts_findings(bad, r"C:\Windows\System32\drivers\etc\hosts", "PC");
        assert_eq!(titles(&found), vec!["The hosts file redirects update or security sites", "The hosts file pins names to addresses"]);
        assert!(found[0].issue.detail.as_ref().unwrap().contains("www.virustotal.com to 185.220.101.4"));
    }

    #[test]
    fn package_sources_without_signature_checks() {
        let files = vec![
            ("/etc/apt/sources.list.d/ok.list".to_string(), "deb [signed-by=/usr/share/keyrings/x.gpg] https://x/ stable main\n".to_string()),
            ("/etc/apt/sources.list.d/bad.list".to_string(), "deb [trusted=yes] http://x/ ./\n".to_string()),
            ("/etc/apt/sources.list.d/bad.sources".to_string(), "Types: deb\nURIs: http://y/\nTrusted: yes\n".to_string()),
            ("/etc/apt/sources.list.d/local.list".to_string(), "deb [trusted=yes] file:/run/live/repo ./\n".to_string()),
            ("/etc/apt/sources.list.d/local.sources".to_string(), "Types: deb\nURIs: file:/srv/repo\nTrusted: yes\n\nTypes: deb\nURIs: https://z/\nSigned-By: /k.gpg\n".to_string()),
            ("/etc/apt/apt.conf.d/99x".to_string(), "APT::Get::AllowUnauthenticated \"true\";\n".to_string()),
            ("/etc/apt/apt.conf.d/50ok".to_string(), "Acquire::AllowInsecureRepositories \"false\";\n".to_string()),
            ("/etc/yum.repos.d/fedora.repo".to_string(), "[fedora]\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\n[fedora-debuginfo]\nenabled=0\ngpgcheck=0\n".to_string()),
            ("/etc/yum.repos.d/x.repo".to_string(), "[x]\nbaseurl=http://x/\ngpgcheck=0\n".to_string()),
        ];
        let found = package_source_findings(&files);
        let locations: Vec<&str> = found.iter().map(|f| f.issue.location.as_str()).collect();
        assert_eq!(
            locations,
            vec!["/etc/apt/sources.list.d/bad.list", "/etc/apt/sources.list.d/bad.sources", "/etc/apt/apt.conf.d/99x", "/etc/yum.repos.d/x.repo"]
        );
    }

    #[test]
    fn shares_open_to_anyone() {
        let exports = "/srv/home 192.168.1.0/24(rw,sync,no_subtree_check)\n/srv/all *(rw,sync)\n/srv/root 10.0.0.2(rw,no_root_squash)\n";
        let smb = "[global]\n   map to guest = bad user\n[printers]\n   guest ok = no\n[drop]\n   path = /srv/drop\n   guest ok = yes\n   read only = no\n";
        let t = titles(&share_findings(Some(exports), Some(smb)));
        assert_eq!(t, vec!["Any machine can write to the NFS export /srv/all", "The NFS export /srv/root keeps root as root", "Anyone on the network can write to the share drop"]);
    }

    #[test]
    fn a_polkit_rule_that_says_yes_to_everything() {
        let files = vec![
            ("/etc/polkit-1/rules.d/50-default.rules".to_string(), "polkit.addAdminRule(function(action, subject) { return [\"unix-group:wheel\"]; });".to_string()),
            ("/etc/polkit-1/rules.d/10-admin.rules".to_string(), "polkit.addRule(function(a, s) { if (s.isInGroup(\"wheel\")) return polkit.Result.YES; });".to_string()),
            ("/etc/polkit-1/rules.d/00-all.rules".to_string(), "polkit.addRule(function() { return polkit.Result.YES; });".to_string()),
        ];
        let found = polkit_findings(&files);
        assert_eq!(found.len(), 2, "a rule that names neither action nor subject is a blanket yes, however its arguments are called");
        assert!(found.iter().all(|f| f.issue.severity == Severity::Critical));
    }

    const REG_POLICIES: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    ConsentPromptBehaviorAdmin    REG_DWORD    0x5\r\n    EnableLUA    REG_DWORD    0x0\r\n    legalnoticecaption    REG_SZ    \r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit\r\n";

    #[test]
    fn registry_values_are_parsed_from_reg_query() {
        let values = parse_reg_values(REG_POLICIES);
        assert_eq!(values.get("enablelua").map(String::as_str), Some("0"));
        assert_eq!(values.get("consentpromptbehavioradmin").map(String::as_str), Some("5"));
        assert_eq!(values.get("legalnoticecaption").map(String::as_str), Some(""));
        assert_eq!(values.len(), 3, "values of the subkey are not the key's");
        let lsa = parse_reg_values("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\n    Notification Packages    REG_MULTI_SZ    scecli\\0evilfilter\n");
        assert_eq!(lsa.get("notification packages").map(String::as_str), Some("scecli\\0evilfilter"));
    }

    #[test]
    fn registry_settings_on_a_stock_and_a_tampered_windows() {
        let stock: HashMap<(&str, &str), &str> = [
            ((r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"), "1"),
            ((r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin"), "5"),
            ((r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell"), "explorer.exe"),
            ((r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit"), r"C:\Windows\system32\userinit.exe,"),
            ((r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages"), "scecli"),
            ((r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Authentication Packages"), "msv1_0"),
            ((r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages"), "\"\""),
            ((r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"), "1"),
        ]
        .into_iter()
        .collect();
        assert!(registry_findings(&|k, n| stock.get(&(k, n)).map(|v| v.to_string())).is_empty());

        let mut bad = stock.clone();
        bad.insert((r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"), "0");
        bad.insert((r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit"), r"C:\Windows\system32\userinit.exe, C:\Users\Public\u.exe");
        bad.insert((r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultPassword"), "hunter2");
        bad.insert((r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages"), "scecli\\0evilfilter");
        bad.insert((r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"), "1");
        bad.insert((r"HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"), "1");
        bad.insert((r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"), "0");
        bad.insert((r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"), "0");
        bad.insert((r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", "EnableFirewall"), "0");
        let t = titles(&registry_findings(&|k, n| bad.get(&(k, n)).map(|v| v.to_string())));
        assert_eq!(
            t,
            vec![
                "User Account Control is off",
                "Every installer runs with full rights",
                "A password is stored in clear for the automatic login",
                r"Windows starts C:\Users\Public\u.exe at every login",
                "The login system loads evilfilter",
                "Remote Desktop is on and asks for no login first",
                "The firewall is off on public networks",
            ]
        );
    }

    #[test]
    fn a_debugger_on_a_login_screen_program_is_the_sticky_keys_backdoor() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\r\n    Debugger    REG_SZ    C:\\Windows\\System32\\cmd.exe\r\n\r\n\
                    HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe\r\n    Debugger    REG_SZ    C:\\Tools\\procexp64.exe\r\n\r\n\
                    HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\msmpeng.exe\r\n    Debugger    REG_SZ    svchost.exe\r\n\r\nEnd of search: 3 match(es) found.\r\n";
        let found = ifeo_findings(text);
        assert_eq!(titles(&found), vec![r"sethc.exe starts C:\Windows\System32\cmd.exe instead", "msmpeng.exe starts svchost.exe instead"]);
        assert_eq!(found[0].issue.severity, Severity::Critical);
        assert_eq!(found[1].issue.severity, Severity::Warning);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_machine_reads_back_without_a_panic() {
        let _ = findings();
        assert!(linux::stat("/etc/passwd").is_some_and(|m| m.uid == 0));
    }
}
