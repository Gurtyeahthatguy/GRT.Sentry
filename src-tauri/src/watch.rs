//! The background watch: files as they arrive, connections as they open.
//!
//! Off unless the user turns it on, as decision 4 of the plan allows. `grt-sentry
//! --watch` runs as that user, from a systemd user unit or a Run entry at
//! logon. Each new file in the scan folders goes through the rules, the known
//! hashes and the indicators, never VirusTotal, whose budget an unpacked
//! archive would spend in seconds. The connections are looked at every few
//! seconds: an address among the indicators, or a program that never used the
//! network before, is worth a notification; an address merely new is not,
//! since a browser meets hundreds a day. It warns and blocks nothing. What it
//! saw is kept, and the next scan lists it.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use rusqlite::Connection;

use crate::db::{self, WatchEvent};
use crate::rules::RuleHit;
use crate::state::{Action, Finding, Issue, IssueKind, IssueTarget, Severity};
use crate::{config, content, geoip, indicators, knownhashes, platform, scanner, schedule};

/// How often the connections are looked at.
const CONNECTIONS_EVERY: Duration = Duration::from_secs(5);
/// A file is checked once its size has not moved for this long.
const SETTLED: Duration = Duration::from_secs(2);
/// Shorter than SETTLED, so a change made just after a check is never dropped as a repeat of an old one.
const REPEATS: Duration = Duration::from_millis(500);
/// A file still growing after this long is checked as it is.
const GIVE_UP: Duration = Duration::from_secs(120);
/// At most one notification in this long; the rest are summed up after.
const QUIET: Duration = Duration::from_secs(30);
/// How far back a scan lists what the watch saw.
const WINDOW: i64 = 24 * 60 * 60;

pub const FILE: &str = "file";
pub const CONNECTION: &str = "connection";
pub const PROGRAM: &str = "program";

// --- judging --------------------------------------------------------------

/// What a file that just arrived matched, if anything.
pub fn file_event(path: &str, hits: &[RuleHit], at: i64) -> Option<WatchEvent> {
    let worst = hits.iter().max_by_key(|h| h.severity)?;
    if worst.severity == Severity::Info {
        return None;
    }
    let mut detail = format!("Checked as it arrived, at {}.", crate::report::local_time(at));
    for hit in hits {
        detail.push_str(&format!("\n\n{}: {}", hit.title, hit.detail));
    }
    Some(WatchEvent {
        at,
        kind: FILE.to_string(),
        subject: path.to_string(),
        title: worst.title.clone(),
        detail,
        severity: worst.severity,
    })
}

/// One socket, as the watch needs it.
#[derive(Debug, Clone)]
pub struct Seen {
    /// What identifies the program: its path, or its name when the path is
    /// another user's to read.
    pub program: String,
    /// What the notification calls it.
    pub name: String,
    pub remote: IpAddr,
    pub port: u16,
}

/// What a look at the connections turned up. `programs` holds every program
/// seen on the network so far and grows here; `alerted` keeps one indicator
/// alert per program and address for the life of the watch.
pub fn connection_events(
    sockets: &[Seen],
    programs: &mut HashSet<String>,
    alerted: &mut HashSet<(String, IpAddr)>,
    indicators: &indicators::Indicators,
    at: i64,
) -> Vec<WatchEvent> {
    let mut out = Vec::new();
    for socket in sockets {
        if geoip::is_private(&socket.remote) {
            continue;
        }
        if let Some(note) = indicators.match_ip(&socket.remote) {
            if alerted.insert((socket.program.clone(), socket.remote)) {
                out.push(WatchEvent {
                    at,
                    kind: CONNECTION.to_string(),
                    subject: socket.remote.to_string(),
                    title: format!("{} talks to {}, one of your indicators", socket.name, socket.remote),
                    detail: format!(
                        "{} ({}) connected to {}:{} at {}. The address is in your indicators: {note}",
                        socket.name,
                        socket.program,
                        socket.remote,
                        socket.port,
                        crate::report::local_time(at)
                    ),
                    severity: Severity::Critical,
                });
            }
        }
        if programs.insert(socket.program.clone()) {
            out.push(WatchEvent {
                at,
                kind: PROGRAM.to_string(),
                subject: socket.program.clone(),
                title: format!("{} used the network for the first time", socket.name),
                detail: format!(
                    "{} connected to {}:{} at {}, the first time the watch saw it use the network. New software does that \
                     once; a program that should have no business online does not.",
                    socket.program,
                    socket.remote,
                    socket.port,
                    crate::report::local_time(at)
                ),
                severity: Severity::Info,
            });
        }
    }
    out
}

/// Holds notifications back so a burst becomes one.
#[derive(Default)]
pub struct Notifier {
    last: Option<Instant>,
    held: Vec<String>,
    urgent: bool,
}

impl Notifier {
    /// A line to show now, or nothing if it waits for the next one.
    pub fn push(&mut self, now: Instant, line: String, urgent: bool) -> Option<(String, bool)> {
        self.held.push(line);
        self.urgent |= urgent;
        self.flush(now)
    }

    /// What has waited long enough, summed up.
    pub fn flush(&mut self, now: Instant) -> Option<(String, bool)> {
        if self.held.is_empty() || self.last.is_some_and(|t| now.duration_since(t) < QUIET) {
            return None;
        }
        self.last = Some(now);
        let urgent = std::mem::take(&mut self.urgent);
        let held = std::mem::take(&mut self.held);
        let text = match held.len() {
            1 => held[0].clone(),
            n => format!("{}\nand {} more. Open GRT Sentry to see them.", held[0], n - 1),
        };
        Some((text, urgent))
    }
}

/// Watch events of the last day, as issues for the next scan.
pub fn findings(conn: &Connection, now: i64) -> Vec<Finding> {
    let Ok(events) = db::watch_events_since(conn, now - WINDOW) else { return Vec::new() };
    events
        .into_iter()
        .filter(|e| !e.kind.starts_with(crate::logrules::EVENT))
        .filter(|e| e.kind != CONNECTION || !db::ip_trusted(conn, &e.subject))
        .map(|e| {
            let when = crate::report::local_time(e.at);
            match e.kind.as_str() {
                CONNECTION => Finding::new(
                    Issue {
                        kind: IssueKind::SuspiciousConnection,
                        severity: e.severity,
                        title: e.title,
                        location: e.subject.clone(),
                        detail: Some(e.detail),
                        actions: vec![Action::new("block_ip", "Block address", true), Action::new("trust", "Expected", false), Action::ignore()],
                        ..Default::default()
                    },
                    IssueTarget::Connection { ip: e.subject, pid: None, process: None },
                ),
                // A file still there is found again by the scan, with its buttons;
                // this says when it came, and stays as a note if it is gone.
                FILE => Finding::note(Issue {
                    kind: IssueKind::RuleMatch,
                    severity: if Path::new(&e.subject).exists() { Severity::Info } else { e.severity },
                    title: format!("Seen as it arrived: {}", e.title),
                    location: e.subject,
                    detail: Some(e.detail),
                    actions: vec![Action::ignore()],
                    ..Default::default()
                }),
                _ => Finding::note(Issue {
                    kind: IssueKind::SuspiciousConnection,
                    severity: Severity::Info,
                    title: e.title,
                    location: e.subject,
                    detail: Some(format!("{}\n\nSeen at {when}.", e.detail)),
                    actions: vec![Action::ignore()],
                    ..Default::default()
                }),
            }
        })
        .collect()
}

// --- running --------------------------------------------------------------

/// Turns the watch on: a user service, started now and at every login.
pub fn enable() -> Result<(), String> {
    platform::watch_install(&schedule::own_executable()?)
}

pub fn disable() -> Result<(), String> {
    platform::watch_remove()
}

/// Whether the watch is set to start, and whether it runs now.
pub fn status() -> (bool, bool) {
    platform::watch_status()
}

/// The program behind a socket, by path when it can be read.
fn program_of(pid: Option<i32>, name: Option<&str>) -> Option<(String, String)> {
    let pid = pid?;
    let link = platform::process_executable(pid);
    let path = std::fs::read_link(&link).ok().or_else(|| (!link.starts_with("/proc")).then_some(link));
    let name = name.map(str::to_string).or_else(|| path.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()))?;
    let program = path.map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| format!("{name} (path not readable)"));
    Some((program, name))
}

fn look() -> Vec<Seen> {
    platform::sockets()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|raw| {
            let (program, name) = program_of(raw.pid, raw.process.as_deref())?;
            Some(Seen { program, name, remote: platform::normalise(raw.remote_addr), port: raw.remote_port })
        })
        .collect()
}

/// Everything a check of one file needs, loaded once per configuration.
struct Checker {
    limits: content::Limits,
    indicators: indicators::Indicators,
    known: knownhashes::Known,
}

impl Checker {
    fn load(config: &config::Config) -> Self {
        let mut limits = content::Limits::for_config(config);
        limits.own_rules = indicators::load_rules().rules;
        let indicators = indicators::Indicators::load();
        limits.indicators = std::sync::Arc::new(indicators.clone());
        let known = knownhashes::Known::open();
        limits.known = known.clone();
        Self { limits, indicators, known }
    }

    /// What a file matches, or nothing if the user trusts it, as in a scan.
    fn check(&self, conn: &Connection, path: &Path) -> Vec<RuleHit> {
        let sha256 = scanner::hash_file(path);
        if sha256.as_ref().is_ok_and(|hash| crate::allowlist::contains(conn, hash)) {
            return Vec::new();
        }
        let mut hits = content::inspect(path, &self.limits).hits;
        let text = path.to_string_lossy();
        if let Ok(sha256) = sha256 {
            if let Some(note) = self.indicators.match_file(&text, &sha256) {
                hits.push(crate::rules::indicator_hit(&note));
            }
            if let Some(list) = self.known.lookup(&sha256) {
                hits.push(knownhashes::hit(&list));
            }
        }
        hits
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The latest change to a folder or to a file in it, since editing a file leaves the folder's own time alone.
fn newest_in(dir: &Path) -> Option<SystemTime> {
    let files = std::fs::read_dir(dir).ok()?.flatten().filter_map(|e| modified(&e.path()));
    files.chain(modified(dir)).max()
}

/// Runs until stopped. One watch at a time: a second one leaves at once.
pub fn run() -> i32 {
    let dir = crate::paths::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let lock = match std::fs::File::create(dir.join("watch.lock")) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("grt-sentry: the watch cannot start: {e}");
            return 2;
        }
    };
    if lock.try_lock().is_err() {
        eprintln!("grt-sentry: a watch is already running.");
        return 0;
    }
    let conn = match db::open() {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("grt-sentry: the watch cannot open its database: {e}");
            return 2;
        }
    };
    let mut programs = db::net_programs(&conn).unwrap_or_default();
    let mut alerted = HashSet::new();
    let mut notifier = Notifier::default();

    // What runs when the watch starts is not news.
    for seen in look() {
        if programs.insert(seen.program.clone()) {
            let _ = db::add_net_program(&conn, &seen.program);
        }
    }

    loop {
        // A change of settings, rules or indicators is picked up by starting over.
        let config = config::Config::load();
        let stamp = stamps();
        let checker = Checker::load(&config);
        let (tx, rx) = mpsc::channel::<String>();
        let watcher = crate::watcher::start(&config.scan_paths, config.deep_scan, REPEATS, move |path| {
            let _ = tx.send(path);
        });
        match &watcher {
            Ok(w) => eprintln!("grt-sentry: watching {}", w.watching.join(", ")),
            Err(e) => eprintln!("grt-sentry: no folder to watch ({e}); connections only."),
        }

        let mut pending: HashMap<PathBuf, (u64, Instant, Instant)> = HashMap::new();
        // A file touched again without changing is not checked twice.
        let mut checked: HashMap<PathBuf, (u64, Option<SystemTime>)> = HashMap::new();
        let mut last_look = Instant::now() - CONNECTIONS_EVERY;
        let mut last_config = Instant::now();
        loop {
            if let Ok(path) = rx.recv_timeout(Duration::from_millis(500)) {
                let path = PathBuf::from(path);
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let now = Instant::now();
                let since = pending.get(&path).map(|p| p.2).unwrap_or(now);
                pending.insert(path, (size, now, since));
            }
            let now = Instant::now();
            let mut ready = Vec::new();
            for (path, (size, changed, since)) in pending.iter_mut() {
                let current = std::fs::metadata(path.as_path()).map(|m| m.len()).ok();
                match current {
                    None => ready.push((path.clone(), false)),
                    Some(s) if s != *size => {
                        *size = s;
                        *changed = now;
                        if now.duration_since(*since) > GIVE_UP {
                            ready.push((path.clone(), true));
                        }
                    }
                    Some(_) if now.duration_since(*changed) >= SETTLED => ready.push((path.clone(), true)),
                    Some(_) => {}
                }
            }
            let mut events = Vec::new();
            for (path, exists) in ready {
                pending.remove(&path);
                let Some(stamp) = std::fs::metadata(&path).ok().filter(|_| exists).map(|m| (m.len(), m.modified().ok())) else { continue };
                if checked.get(&path) != Some(&stamp) {
                    if checked.len() > 4096 {
                        checked.clear();
                    }
                    checked.insert(path.clone(), stamp);
                    let shown = path.to_string_lossy().into_owned();
                    events.extend(file_event(&shown, &checker.check(&conn, &path), db::now()));
                }
            }
            if now.duration_since(last_look) >= CONNECTIONS_EVERY {
                last_look = now;
                let before: HashSet<String> = programs.clone();
                events.extend(connection_events(&look(), &mut programs, &mut alerted, &checker.indicators, db::now()));
                for program in programs.difference(&before) {
                    let _ = db::add_net_program(&conn, program);
                }
            }
            for event in events {
                let _ = db::record_watch_event(&conn, &event);
                eprintln!("grt-sentry: {}: {}", event.title, event.subject);
                let line = match event.kind.as_str() {
                    FILE => format!("{} in {}", event.title, event.subject),
                    _ => event.title.clone(),
                };
                if let Some((text, urgent)) = notifier.push(Instant::now(), line, event.severity == Severity::Critical) {
                    platform::notify("GRT Sentry", &text, urgent);
                }
            }
            if let Some((text, urgent)) = notifier.flush(Instant::now()) {
                platform::notify("GRT Sentry", &text, urgent);
            }
            if last_config.elapsed() >= Duration::from_secs(30) {
                last_config = Instant::now();
                // On Windows nothing stops the watch when it is turned off but this.
                if cfg!(windows) && !status().0 {
                    return 0;
                }
                if stamps() != stamp {
                    eprintln!("grt-sentry: settings changed, starting over.");
                    break;
                }
            }
        }
        drop(watcher);
    }
}

/// What the watch loaded its settings from: when it changes, it starts over.
fn stamps() -> (Option<SystemTime>, Option<SystemTime>, Option<SystemTime>, String) {
    (
        modified(&crate::paths::config_path()),
        modified(&indicators::indicators_path()),
        newest_in(&indicators::rules_dir()),
        knownhashes::Known::open().version,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(severity: Severity, title: &str) -> RuleHit {
        RuleHit { rule: "r".into(), severity, title: title.into(), detail: "d".into(), member: None, member_sha256: None }
    }

    #[test]
    fn a_file_is_an_event_only_when_something_above_information_matched() {
        assert!(file_event("/d/a.txt", &[], 1).is_none());
        assert!(file_event("/d/a.txt", &[hit(Severity::Info, "note")], 1).is_none());
        let event = file_event("/d/eicar.com", &[hit(Severity::Warning, "Odd"), hit(Severity::Critical, "Antivirus test file (EICAR)")], 1).unwrap();
        assert_eq!(event.title, "Antivirus test file (EICAR)");
        assert_eq!(event.severity, Severity::Critical);
        assert!(event.detail.contains("Odd: d"));
    }

    #[test]
    fn an_indicator_alerts_once_and_a_program_is_new_only_the_first_time() {
        let indicators = indicators::Indicators::parse("185.220.101.66 test command server\n");
        let seen = |program: &str, ip: &str| Seen { program: program.into(), name: program.rsplit('/').next().unwrap().into(), remote: ip.parse().unwrap(), port: 443 };
        let mut programs: HashSet<String> = ["/usr/bin/firefox".to_string()].into_iter().collect();
        let mut alerted = HashSet::new();

        let first = connection_events(
            &[seen("/usr/bin/firefox", "1.1.1.1"), seen("/tmp/x", "185.220.101.66"), seen("/tmp/x", "192.168.1.1")],
            &mut programs,
            &mut alerted,
            &indicators,
            1,
        );
        let titles: Vec<&str> = first.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, vec!["x talks to 185.220.101.66, one of your indicators", "x used the network for the first time"]);
        assert_eq!(first[0].severity, Severity::Critical);

        let again = connection_events(&[seen("/tmp/x", "185.220.101.66")], &mut programs, &mut alerted, &indicators, 2);
        assert!(again.is_empty(), "the same program and address are not news twice");
        let local = connection_events(&[seen("/opt/new", "10.0.0.5")], &mut programs, &mut alerted, &indicators, 3);
        assert!(local.is_empty(), "a program talking to the own network only is not counted");
    }

    #[test]
    fn a_burst_of_notifications_becomes_one() {
        let mut notifier = Notifier::default();
        let start = Instant::now();
        assert_eq!(notifier.push(start, "one".into(), false), Some(("one".to_string(), false)));
        assert_eq!(notifier.push(start + Duration::from_secs(1), "two".into(), true), None);
        assert_eq!(notifier.push(start + Duration::from_secs(2), "three".into(), false), None);
        assert_eq!(notifier.flush(start + Duration::from_secs(10)), None);
        let (text, urgent) = notifier.flush(start + QUIET).unwrap();
        assert!(text.starts_with("two\nand 1 more"));
        assert!(urgent, "one urgent line makes the summary urgent");
        assert_eq!(notifier.flush(start + QUIET * 3), None);
    }

    #[test]
    fn what_the_watch_saw_reaches_the_next_scan() {
        let conn = db::open_memory();
        let now = 100_000;
        let gone = WatchEvent {
            at: now - 60,
            kind: FILE.into(),
            subject: "/nowhere/eicar.com".into(),
            title: "Antivirus test file (EICAR)".into(),
            detail: "d".into(),
            severity: Severity::Critical,
        };
        let indicator = WatchEvent {
            at: now - 30,
            kind: CONNECTION.into(),
            subject: "185.220.101.66".into(),
            title: "x talks to 185.220.101.66, one of your indicators".into(),
            detail: "d".into(),
            severity: Severity::Critical,
        };
        let old = WatchEvent { at: now - WINDOW - 1, kind: PROGRAM.into(), subject: "/tmp/old".into(), title: "old".into(), detail: "d".into(), severity: Severity::Info };
        for event in [&gone, &indicator, &indicator, &old] {
            db::record_watch_event(&conn, event).unwrap();
        }
        let found = findings(&conn, now);
        let titles: Vec<&str> = found.iter().map(|f| f.issue.title.as_str()).collect();
        assert_eq!(titles, vec!["x talks to 185.220.101.66, one of your indicators", "Seen as it arrived: Antivirus test file (EICAR)"]);
        assert_eq!(found[1].issue.severity, Severity::Critical, "a file gone since is only known from the watch");

        db::set_ip_trust(&conn, "185.220.101.66", true, None).unwrap();
        assert_eq!(findings(&conn, now).len(), 1, "an address marked expected is not listed");
    }

    #[test]
    fn editing_a_rule_in_place_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let rule = dir.path().join("own.yar");
        std::fs::write(&rule, "rule a { condition: false }").unwrap();
        let before = newest_in(dir.path()).unwrap();
        let later = before + Duration::from_secs(60);
        std::fs::File::options().write(true).open(&rule).unwrap().set_modified(later).unwrap();
        assert_eq!(newest_in(dir.path()), Some(later));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_dropped_file_is_checked_with_the_rules() {
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::testenv::isolated_data_dir(&dir.path().join("data"));
        let eicar: String = r"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X".chars().rev().collect();
        let file = dir.path().join("eicar.com");
        std::fs::write(&file, eicar).unwrap();
        let checker = Checker::load(&config::Config::default());
        let conn = db::open_memory();
        let event = file_event(&file.to_string_lossy(), &checker.check(&conn, &file), 1).expect("EICAR matches");
        assert_eq!(event.title, "Antivirus test file (EICAR)");
        crate::allowlist::add(&conn, &scanner::hash_file(&file).unwrap(), None).unwrap();
        assert!(checker.check(&conn, &file).is_empty(), "a trusted file is no news");
    }
}
