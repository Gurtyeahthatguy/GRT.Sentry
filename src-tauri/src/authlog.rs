//! Failed logins, read from the authentication log.
//!
//! On a desktop with no SSH server this module finds nothing, which is the
//! correct answer. On a reachable machine, repeated failures from one address
//! are the clearest sign that somebody is trying the door.
//!
//! Only the tail of the record is read, since everything older than a day is
//! irrelevant to what is happening now. Where that record lives is the
//! system's business: a log file on Linux, the Security event log on Windows.

use std::collections::HashMap;

use chrono::{Datelike, NaiveDateTime, TimeZone};
use rusqlite::Connection;

use crate::platform::{self, LogAccess};
use crate::state::{Action, Finding, Issue, IssueKind, IssueTarget, Severity};

/// How far back a count reaches.
const WINDOW: i64 = 24 * 60 * 60;

/// Reads the record with administrator rights.
///
/// Never called by a scan, only by the button on the issue that says it could
/// not be read.
pub fn read_privileged(path: &str) -> Result<String, String> {
    platform::read_auth_log_privileged(path)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub timestamp: i64,
    /// `None` for a local failure, such as a mistyped sudo password.
    pub address: Option<String>,
    pub user: Option<String>,
}

/// Which of the lines a failed attempt leaves this is. One attempt can leave one of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Wording {
    /// `Invalid user bob from ...`
    UnknownUser,
    /// `pam_unix(sshd:auth): authentication failure; ... rhost=...`
    Pam,
    /// `Failed password for bob from ...`
    Refused,
}

/// More repeats than this in one line add nothing to the count.
const MAX_REPEATS: usize = 1000;

/// What a line says once the time, the host and the program are off it, and
/// how many times rsyslog says it was repeated.
///
/// The start of the message is what counts, since the name a stranger typed
/// comes later and can spell anything.
fn message(line: &str) -> Option<(Wording, usize, &str)> {
    if let Some(wording) = wording(line) {
        return Some((wording, 1, line));
    }
    let text = line.split_once(": ")?.1.trim_start();
    if let Some((times, inner)) = text.strip_prefix("message repeated ").and_then(|t| t.split_once(" times: [ ")) {
        let inner = inner.trim_end().strip_suffix(']').unwrap_or(inner);
        return Some((wording(inner)?, times.parse::<usize>().ok()?.clamp(1, MAX_REPEATS), inner));
    }
    Some((wording(text)?, 1, text))
}

/// The phrasings that mean a login did not succeed.
fn wording(text: &str) -> Option<Wording> {
    if ["Failed password", "Failed publickey", "Failed keyboard-interactive"].iter().any(|p| text.starts_with(p)) {
        Some(Wording::Refused)
    } else if text.starts_with("Invalid user") {
        Some(Wording::UnknownUser)
    } else if (text.starts_with("pam_") || text.starts_with("PAM ")) && text.contains("authentication failure") {
        Some(Wording::Pam)
    } else {
        None
    }
}

/// Reads one line into a failure, when it is one.
fn parse_line(line: &str, now: i64) -> Option<(Wording, usize, Failure)> {
    let (wording, times, text) = message(line)?;
    let timestamp = parse_timestamp(line, now).unwrap_or(now);
    Some((wording, times, Failure { timestamp, address: extract_address(wording, text), user: extract_user(wording, text) }))
}

/// When a line of the record was written.
pub fn timestamp_of(line: &str, now: i64) -> Option<i64> {
    parse_timestamp(line, now)
}

/// Handles both timestamp styles found in the wild.
///
/// Modern rsyslog writes RFC 3339. Traditional syslog carries no year, so the
/// current one is assumed and a date in the future is read as last year's.
fn parse_timestamp(line: &str, now: i64) -> Option<i64> {
    let first = line.split_whitespace().next()?;

    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(first) {
        return Some(parsed.timestamp());
    }

    let mut parts = line.split_whitespace();
    let month = parts.next()?;
    let day = parts.next()?;
    let time = parts.next()?;

    let reference = chrono::Local.timestamp_opt(now, 0).single()?;
    let year = reference.year();
    let text = format!("{year} {month} {day} {time}");
    let naive = NaiveDateTime::parse_from_str(&text, "%Y %b %e %H:%M:%S").ok()?;
    let local = chrono::Local.from_local_datetime(&naive).single()?;

    // A line dated later than now belongs to the previous year.
    if local.timestamp() > now + 86_400 {
        let text = format!("{} {month} {day} {time}", year - 1);
        let naive = NaiveDateTime::parse_from_str(&text, "%Y %b %e %H:%M:%S").ok()?;
        return chrono::Local.from_local_datetime(&naive).single().map(|d| d.timestamp());
    }

    Some(local.timestamp())
}

/// The remote address, written as `from 1.2.3.4` or `rhost=1.2.3.4`.
///
/// sshd writes the name first and the address after it, so the last `from` is
/// its own; PAM writes the address first, so there it is the first `rhost`. The
/// other one could be part of a name such as `x from 1.2.3.4`, typed to have
/// somebody else blocked.
fn extract_address(wording: Wording, text: &str) -> Option<String> {
    let rest = match wording {
        Wording::Pam => text.split_once(" rhost=")?.1,
        _ => text.rsplit_once(" from ")?.1,
    };
    // Parsed rather than pattern-matched, since it goes on to the firewall.
    rest.split_whitespace().next()?.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

fn extract_user(wording: Wording, text: &str) -> Option<String> {
    let name = match wording {
        Wording::Pam => text.split_once(" user=")?.1,
        Wording::UnknownUser => text.strip_prefix("Invalid user ")?.rsplit_once(" from ")?.0,
        Wording::Refused => {
            let rest = text.split_once(" for ")?.1;
            let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
            rest.rsplit_once(" from ")?.0
        }
    };
    let name: String = name.trim().chars().take(64).collect();
    (!name.is_empty()).then_some(name)
}

/// Counts failures per address inside the window.
///
/// An attempt with a name that does not exist leaves three lines, so what is
/// counted is the wording an address left most often, not every line.
pub fn summarise(text: &str, now: i64) -> (HashMap<String, Vec<Failure>>, usize) {
    let mut by_address: HashMap<String, HashMap<Wording, Vec<Failure>>> = HashMap::new();
    let mut local = 0usize;

    let failures: Vec<(Wording, usize, Failure)> = if crate::winevents::is_event_xml(text) {
        let events = crate::winevents::failures(&crate::winevents::parse(text, now));
        events.into_iter().map(|failure| (Wording::Refused, 1, failure)).collect()
    } else {
        text.lines().filter_map(|line| parse_line(line, now)).collect()
    };
    for (wording, times, failure) in failures {
        if now - failure.timestamp > WINDOW {
            continue;
        }
        match &failure.address {
            Some(address) => {
                let same = by_address.entry(address.clone()).or_default().entry(wording).or_default();
                same.extend(std::iter::repeat_n(failure, times));
            }
            None => local += times,
        }
    }

    let most = |kinds: HashMap<Wording, Vec<Failure>>| kinds.into_iter().max_by_key(|(wording, f)| (f.len(), *wording)).map(|(_, f)| f);
    (by_address.into_iter().filter_map(|(address, kinds)| Some((address, most(kinds)?))).collect(), local)
}

/// Issues for the addresses that went over the threshold.
pub fn findings(conn: &Connection, log_path: &str, threshold: u32) -> Vec<Finding> {
    // Systems that no longer write the file keep the same lines in the journal.
    let access = match platform::read_auth_log(log_path) {
        LogAccess::Ok(text) => LogAccess::Ok(text),
        other => match platform::journal_auth() {
            LogAccess::Ok(text) => LogAccess::Ok(text),
            _ => other,
        },
    };
    let text = match access {
        LogAccess::Ok(text) => text,
        LogAccess::Denied => {
            return vec![Finding::new(
                Issue {
                    kind: IssueKind::ModuleUnavailable,
                    severity: Severity::Info,
                    title: "The record of failed logins cannot be read".to_string(),
                    location: log_path.to_string(),
                    detail: Some(platform::auth_log_denied_detail(log_path)),
                    actions: vec![Action::new("read_authlog", "Read with administrator rights", false), Action::ignore()],
                    ..Default::default()
                },
                IssueTarget::Informational,
            )];
        }
        LogAccess::Missing => {
            return vec![Finding::note(Issue {
                kind: IssueKind::ModuleUnavailable,
                severity: Severity::Info,
                title: "No record of failed logins on this system".to_string(),
                location: log_path.to_string(),
                detail: Some(platform::auth_log_missing_detail(log_path)),
                actions: vec![Action::ignore()],
                ..Default::default()
            })];
        }
    };

    let now = crate::db::now();
    let mut found = findings_from_text(&text, threshold, now);
    if crate::winevents::is_event_xml(&text) {
        found.extend(crate::winevents::account_findings(conn, &crate::winevents::parse(&text, now), now));
    }
    // "Expected" on an address means it is not reported again.
    found.retain(|f| !matches!(&f.target, IssueTarget::LoginAttempts { ip, .. } if crate::db::ip_trusted(conn, ip)));
    found.extend(crate::accounts::login_findings(conn, &text, now));
    found
}

/// The part that does not touch the filesystem, so it can be tested.
pub fn findings_from_text(text: &str, threshold: u32, now: i64) -> Vec<Finding> {
    let (by_address, local) = summarise(text, now);
    let mut findings = Vec::new();

    let mut addresses: Vec<_> = by_address.into_iter().collect();
    addresses.sort_by_key(|(_, failures)| std::cmp::Reverse(failures.len()));

    for (address, failures) in addresses {
        let count = failures.len() as u32;
        if count < threshold {
            continue;
        }

        // A handful is a fumbled password. Fifty is a program.
        let severity = if count >= 50 { Severity::Critical } else { Severity::Warning };

        let mut users: Vec<String> = failures.iter().filter_map(|f| f.user.clone()).collect();
        users.sort();
        users.dedup();
        let users_line = if users.is_empty() {
            String::new()
        } else {
            format!("\n\nAccounts tried: {}", users.iter().take(8).cloned().collect::<Vec<_>>().join(", "))
        };

        findings.push(Finding::new(
            Issue {
                kind: IssueKind::FailedLoginAttempts,
                severity,
                title: format!("{count} failed login attempts from {address}"),
                location: address.clone(),
                detail: Some(format!(
                    "In the last 24 hours, {count} authentication failures came from {address}.{users_line}\n\n\
                     With no SSH server running, or no reason to expect that address, blocking it costs nothing."
                )),
                actions: vec![
                    Action::new("block_ip", "Block address", true),
                    Action::new("trust", "Expected", false),
                    Action::ignore(),
                ],
                ..Default::default()
            },
            IssueTarget::LoginAttempts { ip: address, failures: count },
        ));
    }

    // Local failures are usually a mistyped sudo password.
    if local >= 10 {
        findings.push(Finding::note(Issue {
            kind: IssueKind::FailedLoginAttempts,
            severity: Severity::Info,
            title: format!("{local} failed authentications at this machine"),
            location: "Local".to_string(),
            detail: Some(
                "These have no remote address, so they were typed at this computer, most often as a mistyped sudo or screen-lock password."
                    .to_string(),
            ),
            actions: vec![Action::ignore()],
            ..Default::default()
        }));
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_787_000_000; // a fixed point in time

    fn read(line: &str) -> Option<Failure> {
        parse_line(line, NOW).map(|(_, _, failure)| failure)
    }

    fn address(line: &str) -> Option<String> {
        read(line)?.address
    }

    fn user(line: &str) -> Option<String> {
        read(line)?.user
    }

    #[test]
    fn the_three_wordings_of_failure_are_all_recognised() {
        assert!(read("Failed password for root from 1.2.3.4 port 22 ssh2").is_some());
        assert!(read("Dec 27 10:00:00 h sshd[1]: pam_unix(sshd:auth): authentication failure; rhost=1.2.3.4").is_some());
        assert!(read("Dec 27 10:00:00 h sshd-session[1]: Invalid user admin from 1.2.3.4").is_some());
        assert!(read("Accepted password for user from 192.168.1.5 port 22 ssh2").is_none());
        assert!(read("session opened for user root").is_none());
    }

    #[test]
    fn an_address_is_found_in_either_spelling_and_validated() {
        assert_eq!(address("Failed password for root from 185.220.101.7 port 22 ssh2").as_deref(), Some("185.220.101.7"));
        assert_eq!(
            address("pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=10.0.0.9 user=root").as_deref(),
            Some("10.0.0.9")
        );
        // A hostname where an address was expected is not passed on.
        assert_eq!(address("Failed password for root from evil.example.com port 22"), None);
        assert_eq!(address("Failed password for root"), None);
    }

    #[test]
    fn a_name_that_spells_an_address_does_not_have_that_address_blamed() {
        for line in [
            "Dec 27 10:00:00 h sshd[1]: Invalid user x from 198.51.100.9 from 203.0.113.7 port 22",
            "Dec 27 10:00:00 h sshd[1]: Invalid user x rhost=198.51.100.9 from 203.0.113.7 port 22",
            "Dec 27 10:00:00 h sshd[1]: Failed password for invalid user x from 198.51.100.9 port 22 ssh2 from 203.0.113.7 port 22 ssh2",
            "Dec 27 10:00:00 h sshd[1]: Failed password for invalid user a: Failed password for b from 198.51.100.9 from 203.0.113.7 port 22 ssh2",
            "Dec 27 10:00:00 h sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=x rhost=198.51.100.9 from 198.51.100.9",
        ] {
            assert_eq!(address(line).as_deref(), Some("203.0.113.7"), "{line}");
        }
        // Another message, with a failure in the name.
        for line in [
            "Dec 27 10:00:00 h sshd[1]: Connection closed by invalid user Failed password for x from 198.51.100.9 203.0.113.7 port 22 [preauth]",
            "Dec 27 10:00:00 h sshd[1]: Connection closed by invalid user pam_ authentication failure rhost=198.51.100.9 203.0.113.7 port 22 [preauth]",
        ] {
            assert_eq!(read(line), None, "{line}");
        }
    }

    #[test]
    fn the_account_being_tried_is_extracted() {
        assert_eq!(user("Invalid user admin from 1.2.3.4").as_deref(), Some("admin"));
        assert_eq!(user("Failed password for root from 1.2.3.4 port 22 ssh2").as_deref(), Some("root"));
        assert_eq!(user("Failed password for invalid user bob from 1.2.3.4 port 22 ssh2").as_deref(), Some("bob"));
        assert_eq!(
            user("pam_unix(sshd:auth): authentication failure; logname= uid=0 ruser= rhost=1.2.3.4  user=admin").as_deref(),
            Some("admin")
        );
        assert_eq!(user("pam_unix(sshd:auth): authentication failure; logname= uid=0 ruser= rhost=1.2.3.4"), None);
    }

    #[test]
    fn one_attempt_is_counted_once_and_a_repeated_line_as_often_as_it_says() {
        let stamp = chrono::Utc.timestamp_opt(NOW - 60, 0).unwrap().to_rfc3339();
        let attempt = format!(
            "{stamp} h sshd[1]: Invalid user bob from 1.2.3.4 port 22\n\
             {stamp} h sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4\n\
             {stamp} h sshd[1]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2\n"
        );
        let counted = |text: &str| summarise(text, NOW).0["1.2.3.4"].clone();
        assert_eq!(counted(&attempt).len(), 1);
        assert_eq!(counted(&attempt)[0].user.as_deref(), Some("bob"));
        assert_eq!(counted(&attempt.repeat(4)).len(), 4);

        let repeated = format!("{stamp} h sshd[1]: message repeated 3 times: [ Failed password for root from 1.2.3.4 port 22 ssh2]\n");
        assert_eq!(counted(&repeated).len(), 3);
        // With keys only, sshd writes nothing but the unknown name.
        assert_eq!(counted(&format!("{stamp} h sshd[1]: Invalid user bob from 1.2.3.4 port 22\n")).len(), 1);
    }

    #[test]
    fn both_timestamp_formats_are_understood() {
        let rfc = "2026-08-25T05:31:48.147017+02:00 host sshd[1]: Failed password for root from 1.2.3.4";
        assert_eq!(parse_timestamp(rfc, NOW), Some(1_787_628_708));

        // No year in this format, so the result depends on the reference.
        let syslog = "Aug 25 05:31:48 host sshd[1]: Failed password for root from 1.2.3.4";
        let parsed = parse_timestamp(syslog, NOW).expect("syslog format must parse");
        assert!((parsed - NOW).abs() < 400 * 86_400);
    }

    #[test]
    fn only_the_last_day_is_counted() {
        let recent = format!(
            "{} host sshd[1]: Failed password for root from 1.2.3.4 port 22\n",
            chrono::Utc.timestamp_opt(NOW - 60, 0).unwrap().to_rfc3339()
        );
        let old = format!(
            "{} host sshd[1]: Failed password for root from 1.2.3.4 port 22\n",
            chrono::Utc.timestamp_opt(NOW - 3 * 86_400, 0).unwrap().to_rfc3339()
        );

        let (by_address, _) = summarise(&format!("{recent}{old}"), NOW);
        assert_eq!(by_address["1.2.3.4"].len(), 1);
    }

    #[test]
    fn an_address_over_the_threshold_becomes_an_issue_that_offers_the_firewall() {
        let stamp = chrono::Utc.timestamp_opt(NOW - 300, 0).unwrap().to_rfc3339();
        let text: String = (0..6)
            .map(|_| format!("{stamp} host sshd[1]: Failed password for root from 185.220.101.7 port 22 ssh2\n"))
            .collect();

        let found = findings_from_text(&text, 5, NOW);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.severity, Severity::Warning);
        assert!(found[0].issue.title.contains("6 failed login attempts"));
        assert!(found[0].issue.actions.iter().any(|a| a.id == "block_ip"));
    }

    #[test]
    fn a_sustained_run_of_attempts_is_treated_as_more_than_a_warning() {
        let stamp = chrono::Utc.timestamp_opt(NOW - 300, 0).unwrap().to_rfc3339();
        let text: String = (0..60)
            .map(|_| format!("{stamp} host sshd[1]: Failed password for root from 185.220.101.7 port 22\n"))
            .collect();

        assert_eq!(findings_from_text(&text, 5, NOW)[0].issue.severity, Severity::Critical);
    }

    #[test]
    fn staying_under_the_threshold_says_nothing() {
        let stamp = chrono::Utc.timestamp_opt(NOW - 300, 0).unwrap().to_rfc3339();
        let text = format!("{stamp} host sshd[1]: Failed password for root from 1.2.3.4 port 22\n");
        assert!(findings_from_text(&text, 5, NOW).is_empty());
    }

    #[test]
    fn mistyped_local_passwords_are_never_an_alarm() {
        let stamp = chrono::Utc.timestamp_opt(NOW - 300, 0).unwrap().to_rfc3339();
        let text: String = (0..12)
            .map(|_| format!("{stamp} host sudo: pam_unix(sudo:auth): authentication failure; logname=user uid=1000\n"))
            .collect();

        let found = findings_from_text(&text, 5, NOW);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.severity, Severity::Info);
    }

    // Windows reads the event log and ignores the path, so a missing file is
    // a question that only means something here.
    #[cfg(not(windows))]
    #[test]
    fn a_log_that_is_not_there_is_reported_as_a_fact_not_a_failure() {
        // Where the journal is readable it stands in for the file, so the
        // claim is only that a missing file never becomes an alarm.
        let conn = crate::db::open_memory();
        let found = findings(&conn, "/nonexistent/auth.log", 5);
        for finding in found.iter().filter(|f| f.issue.kind == IssueKind::ModuleUnavailable) {
            assert_eq!(finding.issue.severity, Severity::Info);
        }
    }
}
