//! Rules over the system's log lines, written as data in `rules/logs.rules`.
//!
//! Each scan reads the lines written since the previous one, from the
//! journal or from the classic files under /var/log, and runs every rule
//! over them. A person may add rules of their own in `log-rules.txt` in the
//! rules folder, in the same format.

use std::collections::HashMap;

use regex::Regex;
use rusqlite::Connection;

use crate::db;
use crate::state::{Action, Finding, Issue, IssueKind, IssueTarget, Severity};

/// The built-in rules, XORed by `build.rs` like the YARA ones.
static PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logs.bin"));
const KEY: u8 = 0xA5;
const CURSOR: &str = "log-rules";
const SEEN: &str = "log-rule-seen";
/// The first scan, and one after a long gap, look back this far.
const LOOK_BACK: i64 = 24 * 3600;
/// How long a finding stays listed after the scan that made it.
const KEPT: i64 = 7 * 24 * 3600;
/// How the findings are marked among the watch events, with their key after it.
pub const EVENT: &str = "log:";
const FILES: &[&str] = &["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages", "/var/log/kern.log"];

#[derive(Debug, Clone)]
pub struct LogRule {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub pattern: Regex,
    pub count: usize,
    pub new: Option<usize>,
    /// Lines the tests hold the rule to.
    #[cfg_attr(not(test), allow(dead_code))]
    pub samples: Vec<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub lookalikes: Vec<String>,
}

pub fn parse(text: &str) -> Result<Vec<LogRule>, String> {
    let mut rules = Vec::new();
    let mut current: Option<(String, HashMap<String, Vec<String>>)> = None;
    let mut finish = |current: Option<(String, HashMap<String, Vec<String>>)>| -> Result<(), String> {
        let Some((id, fields)) = current else { return Ok(()) };
        let one = |key: &str| fields.get(key).and_then(|v| v.first()).cloned();
        let pattern = one("pattern").ok_or(format!("{id}: no pattern"))?;
        let pattern = Regex::new(&pattern).map_err(|e| format!("{id}: {e}"))?;
        let severity = match one("severity").as_deref() {
            Some("critical") => Severity::Critical,
            Some("info") => Severity::Info,
            Some("warning") | None => Severity::Warning,
            Some(other) => return Err(format!("{id}: unknown severity {other}")),
        };
        rules.push(LogRule {
            title: one("title").unwrap_or_else(|| id.replace('_', " ")),
            detail: one("detail").unwrap_or_default(),
            count: one("count").map(|c| c.parse().map_err(|_| format!("{id}: count is not a number"))).transpose()?.unwrap_or(1).max(1),
            new: one("new").map(|n| n.parse().map_err(|_| format!("{id}: new is not a group number"))).transpose()?,
            samples: fields.get("sample").cloned().unwrap_or_default(),
            lookalikes: fields.get("lookalike").cloned().unwrap_or_default(),
            id,
            severity,
            pattern,
        });
        Ok(())
    };
    for line in text.lines() {
        if let Some(id) = line.strip_prefix("### ") {
            finish(current.take())?;
            current = Some((id.trim().to_string(), HashMap::new()));
        } else if line.starts_with('#') || line.trim().is_empty() {
            continue;
        } else if let (Some((_, fields)), Some((key, value))) = (current.as_mut(), line.split_once(':')) {
            fields.entry(key.trim().to_string()).or_default().push(value.trim().to_string());
        }
    }
    finish(current)?;
    Ok(rules)
}

pub fn builtin() -> Vec<LogRule> {
    let text: String = PACKED.iter().map(|b| (b ^ KEY) as char).collect();
    parse(&text).expect("the built-in log rules parse; a test checks it")
}

fn own() -> (Vec<LogRule>, Option<String>) {
    let path = crate::indicators::rules_dir().join("log-rules.txt");
    let parsed = match std::fs::read(&path) {
        Ok(bytes) => crate::indicators::text_of(&bytes).ok_or("it is not UTF-8 text".to_string()).and_then(|text| parse(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), None),
        Err(e) => Err(e.to_string()),
    };
    match parsed {
        Ok(rules) => (rules, None),
        Err(e) => (Vec::new(), Some(format!("{}: {e}", path.display()))),
    }
}

fn fill(template: &str, captures: &regex::Captures, count: usize) -> String {
    let mut out = template.replace("$count", &count.to_string());
    for i in (1..captures.len()).rev() {
        out = out.replace(&format!("${i}"), captures.get(i).map(|m| m.as_str()).unwrap_or(""));
    }
    out
}

fn title_key(rule: &LogRule, title: &str, count: usize) -> String {
    if rule.title.contains("$count") { title.replacen(&count.to_string(), "", 1) } else { title.to_string() }
}

/// What the rules found before, which stays listed as long as a file would.
fn kept(conn: &Connection, now: i64) -> Vec<Finding> {
    let mut seen = std::collections::HashSet::new();
    db::watch_events_since(conn, now - KEPT)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|e| {
            let key = e.kind.strip_prefix(EVENT)?.to_string();
            // Newest first, so of the same thing with another count only the last one stays.
            if !seen.insert((e.subject.clone(), key.clone())) {
                return None;
            }
            let issue = Issue {
                kind: IssueKind::AccountActivity,
                severity: e.severity,
                title: e.title,
                location: e.subject,
                detail: Some(e.detail),
                actions: vec![Action::ignore()],
                ..Default::default()
            };
            Some(Finding::keyed(issue, key))
        })
        .collect()
}

/// Runs the rules over lines. `recording` takes every new value as given,
/// for the first scan.
pub fn evaluate(conn: &Connection, rules: &[LogRule], lines: &[String], recording: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for rule in rules {
        let matches: Vec<(regex::Captures, &String)> = lines.iter().filter_map(|l| rule.pattern.captures(l).map(|c| (c, l))).collect();
        if matches.len() < rule.count || matches.is_empty() {
            continue;
        }
        let mut report: Vec<(&regex::Captures, &String)> = Vec::new();
        if let Some(group) = rule.new {
            for (captures, line) in &matches {
                let Some(value) = captures.get(group).map(|m| m.as_str()) else { continue };
                let key = format!("{}|{value}", rule.id);
                if db::baseline_value(conn, SEEN, &key).is_some() {
                    continue;
                }
                let _ = db::set_baseline_value(conn, SEEN, &key, "seen");
                if !recording {
                    report.push((captures, line));
                }
            }
        } else if rule.count > 1 {
            report.push((&matches[0].0, matches[0].1));
        } else {
            report.extend(matches.iter().map(|(c, l)| (c, *l)));
        }
        // One finding per distinct title, with every line behind it.
        let mut grouped: Vec<(String, String, Vec<&String>)> = Vec::new();
        for (captures, line) in report {
            let title = fill(&rule.title, captures, matches.len());
            match grouped.iter_mut().find(|(t, _, _)| *t == title) {
                Some((_, _, lines)) => lines.push(line),
                None => grouped.push((title, fill(&rule.detail, captures, matches.len()), vec![line])),
            }
        }
        if rule.count > 1 {
            if let Some((_, _, lines)) = grouped.first_mut() {
                *lines = matches.iter().map(|(_, l)| *l).collect();
            }
        }
        for (title, detail, lines) in grouped {
            // The count changes from scan to scan, everything else tells two events apart.
            let key = title_key(rule, &title, matches.len());
            out.push(Finding::keyed(Issue {
                kind: IssueKind::AccountActivity,
                severity: rule.severity,
                title,
                location: format!("System log, rule {}", rule.id),
                detail: Some(format!(
                    "{detail}\n\n{}:\n\n{}",
                    if lines.len() == 1 { "The line" } else { "The lines" },
                    lines.iter().take(10).map(|l| l.as_str()).collect::<Vec<_>>().join("\n")
                )),
                actions: vec![Action::ignore()],
                ..Default::default()
            }, key));
        }
    }
    out
}

/// Lines written since a moment: the journal when it can be read, the files otherwise.
fn lines_since(since: i64, now: i64) -> Vec<String> {
    if let Ok(output) = std::process::Command::new("journalctl")
        .args([&format!("--since=@{since}"), "-o", "short-iso", "-q", "--no-pager"])
        .env("LC_ALL", "C")
        .output()
    {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let partial = stderr.contains("insufficient permissions") || stderr.contains("not seeing messages");
        if output.status.success() && !partial {
            return String::from_utf8_lossy(&output.stdout).lines().map(str::to_string).collect();
        }
    }
    let mut out = Vec::new();
    for path in FILES {
        let crate::platform::LogAccess::Ok(text) = crate::platform::read_auth_log(path) else { continue };
        out.extend(text.lines().filter(|l| crate::authlog::timestamp_of(l, now).is_some_and(|t| t >= since)).map(str::to_string));
    }
    out
}

pub fn findings(conn: &Connection, now: i64) -> Vec<Finding> {
    if cfg!(windows) {
        return Vec::new();
    }
    let cursor = db::baseline_value(conn, CURSOR, "since").and_then(|s| s.parse::<i64>().ok());
    let since = cursor.unwrap_or(now - LOOK_BACK).max(now - LOOK_BACK);
    let lines = lines_since(since, now);
    let (mine, error) = own();
    let mut rules = builtin();
    rules.extend(mine);
    for finding in evaluate(conn, &rules, &lines, cursor.is_none()) {
        let IssueTarget::Noted { key } = &finding.target else { continue };
        let issue = finding.issue;
        let event = db::WatchEvent {
            at: now,
            kind: format!("{EVENT}{key}"),
            subject: issue.location,
            title: issue.title,
            detail: issue.detail.unwrap_or_default(),
            severity: issue.severity,
        };
        let _ = db::record_watch_event(conn, &event);
    }
    let mut out = kept(conn, now);
    if let Some(error) = error {
        out.push(Finding::note(Issue {
            kind: IssueKind::ModuleUnavailable,
            severity: Severity::Info,
            title: "Your log rules could not be read".to_string(),
            location: "log-rules.txt".to_string(),
            detail: Some(format!("{error}. The built-in rules ran.")),
            actions: vec![Action::ignore()],
            ..Default::default()
        }));
    }
    let _ = db::set_baseline_value(conn, CURSOR, "since", &now.to_string());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_rule_matches_its_sample_and_not_its_lookalike() {
        let rules = builtin();
        assert!(rules.len() >= 10);
        for rule in &rules {
            assert!(!rule.samples.is_empty() && !rule.lookalikes.is_empty(), "{} needs a sample and a lookalike", rule.id);
            for sample in &rule.samples {
                assert!(rule.pattern.is_match(sample), "{} misses its sample", rule.id);
            }
            for lookalike in &rule.lookalikes {
                for other in &rules {
                    assert!(!other.pattern.is_match(lookalike), "{} matches the lookalike of {}", other.id, rule.id);
                }
            }
        }
    }

    #[test]
    fn titles_take_the_groups_and_the_count() {
        let conn = db::open_memory();
        let rules = builtin();
        let sudo = rules.iter().find(|r| r.id == "sudo_to_root_shell").unwrap();
        let found = evaluate(&conn, std::slice::from_ref(sudo), &sudo.samples, false);
        assert_eq!(found[0].issue.title, "alice opened a root shell with sudo");

        let crash = rules.iter().find(|r| r.id == "program_crashes_in_a_burst").unwrap();
        let few = vec![crash.samples[0].clone(); 5];
        assert!(evaluate(&conn, std::slice::from_ref(crash), &few, false).is_empty());
        let many = vec![crash.samples[0].clone(); 25];
        let found = evaluate(&conn, std::slice::from_ref(crash), &many, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.title, "Programs crashed 25 times since the last scan");
    }

    #[test]
    fn a_new_value_is_reported_once_and_the_first_scan_reports_none() {
        let conn = db::open_memory();
        let rules = builtin();
        let key = rules.iter().find(|r| r.id == "ssh_login_with_a_new_key").unwrap();
        let known = key.samples[0].clone();
        assert!(evaluate(&conn, std::slice::from_ref(key), std::slice::from_ref(&known), true).is_empty());
        assert!(evaluate(&conn, std::slice::from_ref(key), std::slice::from_ref(&known), false).is_empty());
        let other = known.replace("Zq0dWm3", "Xx9aaaa");
        let found = evaluate(&conn, std::slice::from_ref(key), &[other.clone(), other], false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.title, "root logged in over SSH with a key not seen before");
        assert!(found[0].issue.detail.as_deref().unwrap().contains("SHA256:Xx9aaaa"));
    }

    #[test]
    fn a_finding_stays_a_week_and_is_listed_once_whatever_its_count() {
        let conn = db::open_memory();
        let now = 1_800_000_000;
        let record = |at: i64, times: u32| {
            let event = db::WatchEvent {
                at,
                kind: format!("{EVENT}Programs crashed  times since the last scan"),
                subject: "The system log".into(),
                title: format!("Programs crashed {times} times since the last scan"),
                detail: String::new(),
                severity: Severity::Warning,
            };
            db::record_watch_event(&conn, &event).unwrap();
        };
        record(now - 2 * 24 * 3600, 25);
        record(now - 3600, 31);
        let titles = |at: i64| kept(&conn, at).into_iter().map(|f| f.issue.title).collect::<Vec<_>>();
        assert_eq!(titles(now), ["Programs crashed 31 times since the last scan"]);
        assert!(titles(now + KEPT).is_empty());
    }

    #[test]
    fn a_broken_rule_says_where() {
        assert!(parse("### x\npattern: (\n").unwrap_err().starts_with("x:"));
        assert!(parse("### x\ntitle: no pattern\n").unwrap_err().contains("no pattern"));
        assert_eq!(parse("### mine\npattern: hello\n").unwrap()[0].title, "mine");
    }
}
