//! Code put into running programs from outside their own files.
//!
//! What any user may read about their own processes: libraries mapped from a
//! deleted file, from memory only or from a temporary folder, `LD_PRELOAD` in
//! one process's environment, and the rules run over a program whose file is
//! gone. What only root may read: the memory itself. Executable memory that no
//! file backs is normal for every JIT, from browsers to GNOME Shell, so it is
//! only reported when a whole program sits in it or when a rule matches it.
//!
//! On Linux root reads memory through a child process, `grt-sentry --memory`,
//! which AppArmor runs under a profile of its own: the right to trace other
//! processes, which reading their memory takes, never reaches the main one.

use std::collections::BTreeMap;
use std::path::Path;

use crate::content::{self, Limits};
use crate::platform::{self, ProcessInfo, Region};
use crate::state::{Action, Finding, Issue, IssueKind, Severity};

/// Most bytes read from one region, one process and one scan.
const REGION_CAP: u64 = 32 * 1024 * 1024;
const PROCESS_CAP: u64 = 128 * 1024 * 1024;
const TOTAL_CAP: u64 = 1024 * 1024 * 1024;
/// How long the child that reads memory may take.
const CHILD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

const TEMPORARY: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];
/// Where the libraries of installed programs live.
const SYSTEM: &[&str] = &["/usr/", "/lib", "/opt/", "/snap/", "/nix/store/", "/var/lib/flatpak/", "/app/"];

/// What is unusual about one mapping.
#[derive(Debug, Clone, PartialEq)]
pub enum Oddity {
    /// A library whose file was deleted and has no newer copy beside it.
    DeletedLibrary { path: String },
    /// Code mapped from a file that only ever existed in memory.
    MemoryLibrary { label: String },
    TemporaryLibrary { path: String },
}

/// Whether a deleted library was only replaced: the same file is back, or a
/// newer version of it sits in the same folder, as after an upgrade.
fn replaced(path: &str) -> bool {
    let path = Path::new(path);
    if path.exists() {
        return true;
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else { return false };
    let stem = name.split(".so").next().unwrap_or(name);
    if stem.is_empty() || stem == name {
        return false;
    }
    std::fs::read_dir(dir)
        .map(|entries| entries.flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(stem) && n.contains(".so"))))
        .unwrap_or(false)
}

/// The odd executable mappings of one process, its own program left out.
pub fn classify(exe: Option<&str>, regions: &[Region], replaced: &dyn Fn(&str) -> bool) -> Vec<Oddity> {
    let mut out = Vec::new();
    for region in regions.iter().filter(|r| r.executable && !r.path.is_empty()) {
        let path = region.path.as_str();
        if Some(path) == exe || path.starts_with('[') {
            continue;
        }
        let oddity = if path.starts_with("/memfd:") {
            // .NET and some JITs map their code twice through a memfd, and so
            // does libglvnd for its OpenGL stubs where memory cannot be both
            // writable and executable, under a name it never fills in.
            let lower = path.to_ascii_lowercase();
            if lower.contains("doublemapper") || lower.contains("jit") || path.starts_with("/memfd:/.glXXXXXX") {
                continue;
            }
            Oddity::MemoryLibrary { label: path.trim_end_matches(" (deleted)").to_string() }
        } else if let Some(file) = path.strip_suffix(" (deleted)") {
            if file.starts_with("/dev/shm/") || file.starts_with("/SYSV") || replaced(file) {
                continue;
            }
            Oddity::DeletedLibrary { path: file.to_string() }
        } else if TEMPORARY.iter().any(|t| path.starts_with(t)) {
            // AppImages and PyInstaller programs unpack themselves there.
            if path.starts_with("/tmp/.mount_") || path.starts_with("/tmp/_MEI") {
                continue;
            }
            Oddity::TemporaryLibrary { path: path.to_string() }
        } else {
            continue;
        };
        if !out.contains(&oddity) {
            out.push(oddity);
        }
    }
    out
}

/// A preloaded library worth a word: one outside the system's folders.
pub fn odd_preload(library: &str) -> bool {
    library.contains('/') && !SYSTEM.iter().any(|s| library.starts_with(s))
}

fn who(process: &ProcessInfo) -> String {
    format!("{} (pid {})", process.name, process.pid)
}

fn oddity_finding(process: &ProcessInfo, oddity: &Oddity) -> Finding {
    let who = who(process);
    let (severity, title, detail) = match oddity {
        Oddity::DeletedLibrary { path } => (
            Severity::Warning,
            format!("{who} runs code from a library that was deleted"),
            format!(
                "{path} is loaded into it, and the file is gone with no newer copy beside it. An update leaves a newer version behind; code that deletes itself after loading leaves nothing to scan."
            ),
        ),
        Oddity::MemoryLibrary { label } => (
            Severity::Warning,
            format!("{who} runs code that never existed as a file"),
            format!(
                "Part of its code comes from {label}, a file kept only in memory. Some programs do this on purpose, and malware does it to leave nothing on the disk."
            ),
        ),
        Oddity::TemporaryLibrary { path } => (
            Severity::Warning,
            format!("{who} loaded a library from a temporary folder"),
            format!("{path} is loaded into it. Anyone can write to that folder, and installed programs keep their libraries elsewhere."),
        ),
    };
    finding(severity, title, process, detail)
}

fn finding(severity: Severity, title: String, process: &ProcessInfo, detail: String) -> Finding {
    Finding::note(Issue {
        kind: IssueKind::SuspiciousProcess,
        severity,
        title,
        location: process.exe.clone().unwrap_or_else(|| process.name.clone()),
        detail: Some(format!(
            "{detail}\n\nGRT Sentry does not stop the process. If you do not know it, close the program, and the next scan says whether it came back."
        )),
        actions: vec![Action::ignore()],
        ..Default::default()
    })
}

/// What can be read without root: mappings, preloads, and the file of a
/// program whose file is gone.
pub fn findings(limits: &Limits) -> Vec<Finding> {
    let mine = std::process::id() as i32;
    let mut out = Vec::new();
    let mut preloads: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for process in platform::processes() {
        if process.pid == mine {
            continue;
        }
        if let Some(regions) = platform::regions(process.pid) {
            for oddity in classify(process.exe.as_deref(), &regions, &replaced) {
                out.push(oddity_finding(&process, &oddity));
            }
        }
        for library in platform::preloads(process.pid) {
            if odd_preload(&library) {
                preloads.entry(library).or_default().push(who(&process));
            }
        }
        if let Some(found) = gone_program(&process, limits) {
            out.push(found);
        }
    }
    for (library, processes) in preloads {
        out.push(Finding::note(Issue {
            kind: IssueKind::SuspiciousProcess,
            severity: Severity::Warning,
            title: format!("{} {} told to load {library} first", processes.len(), if processes.len() == 1 { "process is" } else { "processes are" }),
            location: library.clone(),
            detail: Some(format!(
                "LD_PRELOAD in their environment puts this library into them before anything else, where it can see and change what they do. It lives outside the system's folders. Processes:\n\n{}\n\nIf you did not set it, look in ~/.profile, ~/.bashrc and ~/.config/environment.d for the line that does.",
                processes.iter().take(30).cloned().collect::<Vec<_>>().join("\n")
            )),
            actions: vec![Action::ignore()],
            ..Default::default()
        }));
    }
    if platform::is_elevated() {
        out.extend(memory_findings());
    }
    out
}

/// The rules over a program whose file was deleted or never existed, read
/// back through `/proc/<pid>/exe`, which keeps it while it runs.
fn gone_program(process: &ProcessInfo, limits: &Limits) -> Option<Finding> {
    let exe = process.exe.as_deref()?;
    let gone = exe.starts_with("/memfd:") || (exe.ends_with(" (deleted)") && !Path::new(exe.trim_end_matches(" (deleted)")).exists());
    if !gone || cfg!(windows) {
        return None;
    }
    let file = std::fs::File::open(format!("/proc/{}/exe", process.pid)).ok()?;
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, limits.member_bytes), &mut data).ok()?;
    let report = content::inspect_data(&data, limits);
    let worst = report.hits.iter().filter(|h| h.severity > Severity::Info).max_by_key(|h| h.severity)?;
    Some(finding(
        Severity::Critical,
        format!("{}: {}", who(process), worst.title),
        process,
        format!("Its program is no longer on the disk, and the copy it runs from was read back from memory. {}", worst.detail),
    ))
}

// --- memory, for root ---------------------------------------------------

/// What the memory reading found, for one process.
fn read_process(process: &ProcessInfo, budget: &mut u64) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(regions) = platform::regions(process.pid) else { return out };
    let mut used = 0u64;
    let mut whole_program = false;
    let mut matched: Vec<String> = Vec::new();
    for region in regions.iter().filter(|r| r.executable && (r.path.is_empty() || r.path.starts_with("[anon"))) {
        if used >= PROCESS_CAP || *budget == 0 {
            break;
        }
        let len = (region.end - region.start).min(REGION_CAP).min(PROCESS_CAP - used).min(*budget);
        let Some(data) = platform::read_memory(process.pid, region.start, len as usize) else { continue };
        used += data.len() as u64;
        *budget = budget.saturating_sub(data.len() as u64);
        if data.starts_with(b"\x7fELF") || pe_header(&data) {
            whole_program = true;
        }
        if let Ok(hits) = crate::rules::scan_bytes(&data) {
            for hit in hits.into_iter().filter(|h| h.severity > Severity::Info) {
                if !matched.contains(&hit.title) {
                    matched.push(hit.title);
                }
            }
        }
    }
    if whole_program {
        out.push(finding(
            Severity::Critical,
            format!("{} holds a program in memory that no file backs", who(process)),
            process,
            "A whole executable sits in its memory, in a place no file maps. That is how injected and in-memory malware runs; programs loading their own plugins use files.".to_string(),
        ));
    }
    for title in matched {
        out.push(finding(
            Severity::Critical,
            format!("{}: {title}, in its memory", who(process)),
            process,
            "One of GRT Sentry's rules matched code in its memory that no file backs.".to_string(),
        ));
    }
    out
}

fn pe_header(data: &[u8]) -> bool {
    if !data.starts_with(b"MZ") || data.len() < 0x40 {
        return false;
    }
    let at = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    data.get(at..at + 4) == Some(b"PE\0\0")
}

/// Reads the memory of every other process, within the budget.
pub fn read_all() -> Vec<Finding> {
    let mine = std::process::id() as i32;
    let parent = parent_pid();
    let mut budget = TOTAL_CAP;
    let mut out = Vec::new();
    for process in platform::processes() {
        if process.pid == mine || Some(process.pid) == parent || process.pid <= 2 {
            continue;
        }
        out.extend(read_process(&process, &mut budget));
    }
    out
}

fn parent_pid() -> Option<i32> {
    #[cfg(not(windows))]
    {
        Some(std::os::unix::process::parent_id() as i32)
    }
    #[cfg(windows)]
    {
        None
    }
}

/// On Linux through the child under its own profile, on Windows here.
fn memory_findings() -> Vec<Finding> {
    if cfg!(windows) {
        return read_all();
    }
    match child() {
        Ok(found) => found,
        Err(reason) => vec![Finding::note(Issue {
            kind: IssueKind::ModuleUnavailable,
            severity: Severity::Info,
            title: "The memory of running programs could not be read".to_string(),
            location: "Processes".to_string(),
            detail: Some(format!("{reason}. The rest of the scan is complete.")),
            actions: vec![Action::ignore()],
            ..Default::default()
        })],
    }
}

fn child() -> Result<Vec<Finding>, String> {
    use std::io::Read;
    let exe = std::env::current_exe().map_err(|e| format!("This program's own path is unknown: {e}"))?;
    let mut child = std::process::Command::new(exe)
        .arg("--memory")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("The reader could not start: {e}"))?;
    let mut stdout = child.stdout.take().ok_or("The reader gave no output")?;
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() > CHILD_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("The reader took longer than ten minutes and was stopped".to_string());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(200)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let text = reader.join().unwrap_or_default();
    let issues: Vec<Issue> = serde_json::from_str(&text).map_err(|_| "The reader's answer could not be read".to_string())?;
    Ok(issues.into_iter().map(Finding::note).collect())
}

/// `grt-sentry --memory`: prints what the memory holds, as JSON.
pub fn run_child() -> i32 {
    if !platform::is_elevated() {
        eprintln!("Reading other programs' memory takes root.");
        return 2;
    }
    let issues: Vec<Issue> = read_all().into_iter().map(|f| f.issue).collect();
    match serde_json::to_string(&issues) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(_) => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(perms: &str, path: &str) -> Region {
        Region { start: 0x1000, end: 0x2000, executable: perms.contains('x'), path: path.to_string() }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn maps_are_parsed() {
        let text = "55d0c0a00000-55d0c0a21000 r-xp 00000000 08:02 1234   /usr/bin/cat\n7f00-7f10 rwxp 00000000 00:00 0 \n7f20-7f30 r-xp 00000000 00:01 77   /memfd:x (deleted)\n";
        let regions = platform::parse_maps(text);
        assert_eq!(regions.len(), 3);
        assert_eq!(regions[0].path, "/usr/bin/cat");
        assert!(regions[1].executable && regions[1].path.is_empty());
        assert_eq!(regions[2].path, "/memfd:x (deleted)");
    }

    #[test]
    fn odd_mappings_are_told_from_ordinary_ones() {
        let exe = "/usr/bin/app";
        let regions = vec![
            region("r-xp", exe),
            region("r-xp", "/usr/lib/libc.so.6"),
            region("r-xp", "[vdso]"),
            region("rwxp", ""),
            region("r-xp", "/memfd:payload (deleted)"),
            region("r-xp", "/memfd:doublemapper (deleted)"),
            region("r-xp", "/memfd:/.glXXXXXX (deleted)"),
            region("r--p", "/memfd:data (deleted)"),
            region("r-xp", "/usr/lib/libold.so.1 (deleted)"),
            region("r-xp", "/usr/lib/libupdated.so.2 (deleted)"),
            region("r-xp", "/tmp/.x/libhook.so"),
            region("r-xp", "/tmp/.mount_AppXYZ/usr/lib/libgtk.so"),
            region("r-xp", "/tmp/_MEI12345/libpython3.so"),
        ];
        let found = classify(Some(exe), &regions, &|p: &str| p.contains("libupdated"));
        assert_eq!(
            found,
            vec![
                Oddity::MemoryLibrary { label: "/memfd:payload".into() },
                Oddity::DeletedLibrary { path: "/usr/lib/libold.so.1".into() },
                Oddity::TemporaryLibrary { path: "/tmp/.x/libhook.so".into() },
            ]
        );
    }

    #[test]
    fn a_library_upgraded_in_place_counts_as_replaced() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("libfoo.so.1.2.4"), b"").unwrap();
        assert!(replaced(&dir.path().join("libfoo.so.1.2.3").to_string_lossy()));
        assert!(!replaced(&dir.path().join("libbar.so.1").to_string_lossy()));
        assert!(!replaced(&dir.path().join("payload").to_string_lossy()));
    }

    #[test]
    fn only_preloads_outside_the_system_are_odd() {
        assert!(!odd_preload("/snap/snapd-desktop-integration/391/gnome-platform/$LIB/bindtextdomain.so"));
        assert!(!odd_preload("libgtk3-nocsd.so.0"));
        assert!(!odd_preload("/usr/lib/x86_64-linux-gnu/libfakeroot/libfakeroot-sysv.so"));
        assert!(odd_preload("/home/user/.cache/.x/libhide.so"));
        assert!(odd_preload("/tmp/l.so"));
    }

    #[test]
    fn a_pe_header_needs_its_signature() {
        let mut pe = vec![0u8; 0x100];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(pe_header(&pe));
        pe[0x80] = b'X';
        assert!(!pe_header(&pe));
        assert!(!pe_header(b"MZ"));
    }

    /// A process of this user that loads a library from /tmp is named.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_child_with_a_library_from_a_temporary_folder_is_found() {
        let dir = tempfile::Builder::new().prefix("grt-mem").tempdir_in("/tmp").unwrap();
        let library = dir.path().join("libplanted.so");
        let source = dir.path().join("l.c");
        std::fs::write(&source, "int planted(void) { return 1; }\n").unwrap();
        let built = std::process::Command::new("cc").args(["-shared", "-fPIC", "-o"]).arg(&library).arg(&source).status();
        if !built.is_ok_and(|s| s.success()) {
            return;
        }
        let mut child = std::process::Command::new("sleep").arg("30").env("LD_PRELOAD", &library).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let process = ProcessInfo { pid: child.id() as i32, name: "sleep".into(), exe: Some("/usr/bin/sleep".into()) };
        let regions = platform::regions(process.pid).unwrap();
        let found = classify(process.exe.as_deref(), &regions, &replaced);
        let preloads = platform::preloads(process.pid);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(found, vec![Oddity::TemporaryLibrary { path: library.to_string_lossy().into_owned() }]);
        assert_eq!(preloads, vec![library.to_string_lossy().into_owned()]);
    }
}
