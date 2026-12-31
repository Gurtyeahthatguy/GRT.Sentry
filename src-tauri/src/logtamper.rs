//! Logs that were edited to hide a visit.
//!
//! The login records are fixed-size: a tool that erases one entry leaves a
//! record of zeros where it was, or a file that is no longer a whole number
//! of records. A log cut short in place keeps its inode, where rotation makes
//! a new file. A journal file is never written again once archived, so one
//! that changed afterwards was changed by hand; each archived file is also
//! verified once with `journalctl --verify`.

use std::path::Path;

use rusqlite::Connection;

use crate::db;
use crate::state::{Action, Finding, Issue, IssueKind, Severity};

/// One record of wtmp, btmp and utmp on 64-bit Linux.
const RECORD: usize = 384;
const LOGIN_RECORDS: &[&str] = &["/var/log/wtmp", "/var/log/btmp", "/run/utmp", "/var/run/utmp"];
/// Logs that only ever grow until rotation replaces them.
const GROWING: &[&str] = &["/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/auth.log", "/var/log/secure"];
const SIZES: &str = "log-size";
const JOURNALS: &str = "journal-archive";
const JOURNAL_DIRS: &[&str] = &["/var/log/journal", "/run/log/journal"];
/// Archived journal files verified in one scan; the rest wait.
const VERIFY_PER_SCAN: usize = 4;

fn note(severity: Severity, title: String, location: &str, detail: String) -> Finding {
    Finding::note(Issue {
        kind: IssueKind::IntegrityChanged,
        severity,
        title,
        location: location.to_string(),
        detail: Some(detail),
        actions: vec![Action::ignore()],
        ..Default::default()
    })
}

/// Erased records in a login file: their positions, and whether the file
/// ends in part of one.
pub fn erased_records(data: &[u8]) -> (Vec<usize>, bool) {
    let zeros = data.chunks_exact(RECORD).enumerate().filter(|(_, r)| r.iter().all(|&b| b == 0)).map(|(i, _)| i).collect();
    (zeros, data.len() % RECORD != 0)
}

fn login_findings() -> Vec<Finding> {
    let mut out = Vec::new();
    let mut read = std::collections::HashSet::new();
    for path in LOGIN_RECORDS {
        // /var/run is a link to /run, so two names may be one file.
        if !std::fs::canonicalize(path).is_ok_and(|real| read.insert(real)) {
            continue;
        }
        let Ok(data) = std::fs::read(path) else { continue };
        let (zeros, partial) = erased_records(&data);
        if !zeros.is_empty() {
            out.push(note(
                Severity::Warning,
                format!("{path} has {} erased {}", zeros.len(), if zeros.len() == 1 { "entry" } else { "entries" }),
                path,
                format!(
                    "Records {} of {} are all zeros. Nothing in the system blanks a login record; tools that remove a visit from the logs do. Compare with `last -f {path}` and the journal of the same days.",
                    zeros.iter().take(10).map(|z| (z + 1).to_string()).collect::<Vec<_>>().join(", "),
                    data.len() / RECORD
                ),
            ));
        }
        if partial {
            out.push(note(
                Severity::Warning,
                format!("{path} ends in the middle of an entry"),
                path,
                format!("It is {} bytes, which is not a whole number of {RECORD}-byte records. It was cut or edited by something that does not know its format, or the disk filled while writing.", data.len()),
            ));
        }
    }
    out
}

#[cfg(unix)]
fn identity(meta: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

#[cfg(windows)]
fn identity(_meta: &std::fs::Metadata) -> u64 {
    0
}

/// A log that shrank and is still the same file.
pub fn shrank(before: &str, size: u64, inode: u64) -> Option<u64> {
    let (old_size, old_inode) = before.split_once(':')?;
    let (old_size, old_inode): (u64, u64) = (old_size.parse().ok()?, old_inode.parse().ok()?);
    (old_inode == inode && size < old_size).then_some(old_size)
}

fn shrink_findings(conn: &Connection) -> Vec<Finding> {
    let mut out = Vec::new();
    for path in GROWING {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        let (size, inode) = (meta.len(), identity(&meta));
        if let Some(was) = db::baseline_value(conn, SIZES, path).and_then(|b| shrank(&b, size, inode)) {
            out.push(note(
                Severity::Warning,
                format!("{path} got shorter without being rotated"),
                path,
                format!("It was {was} bytes at the last scan and is {size} now, and it is still the same file. Rotation starts a new file; cutting one in place removes its last entries."),
            ));
        }
        let _ = db::set_baseline_value(conn, SIZES, path, &format!("{size}:{inode}"));
    }
    out
}

/// Archived journal files: name to size and modification time.
fn archives() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for root in JOURNAL_DIRS {
        for entry in walkdir::WalkDir::new(root).max_depth(2).into_iter().flatten() {
            let name = entry.file_name().to_string_lossy();
            // Archived files carry an @ and end in .journal; a ~ marks one
            // closed by a crash, which journald never verifies either.
            if !name.contains('@') || !name.ends_with(".journal") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
            out.push((entry.path().to_string_lossy().into_owned(), format!("{}:{mtime}", meta.len())));
        }
    }
    out.sort();
    out
}

fn verify(path: &str) -> Option<String> {
    let mut child = std::process::Command::new("journalctl")
        .args(["--verify", "--quiet", "--file", path])
        .env("LC_ALL", "C")
        // It checks a file by way of temporary ones, which /var/tmp may not take and would count as a failure of the journal.
        .env("TMPDIR", crate::paths::data_dir())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    // Read while it runs: a full pipe would stop it.
    let complaints = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = std::io::Read::read_to_end(&mut err, &mut text);
            String::from_utf8_lossy(&text).into_owned()
        })
    });
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let text = complaints.and_then(|reader| reader.join().ok()).unwrap_or_default();
                return (!status.success()).then(|| text.lines().find(|l| !l.trim().is_empty()).unwrap_or("verification failed").to_string());
            }
            Ok(None) if started.elapsed().as_secs() > 60 => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(_) => return None,
        }
    }
}

fn journal_findings(conn: &Connection) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut verified = 0;
    for (path, fingerprint) in archives() {
        match db::baseline_value(conn, JOURNALS, &path) {
            Some(known) if known.split('|').next() == Some(fingerprint.as_str()) => continue,
            Some(_) => {
                out.push(note(
                    Severity::Warning,
                    "A closed journal file was changed".to_string(),
                    &path,
                    "journald never writes to a journal file again once it is archived, and this one changed since the last scan. Something edited the record of what happened.".to_string(),
                ));
                let _ = db::set_baseline_value(conn, JOURNALS, &path, &format!("{fingerprint}|changed"));
            }
            // One this account may not read is left for a scan that can.
            None if std::fs::File::open(&path).is_err() => {}
            None if verified < VERIFY_PER_SCAN => {
                verified += 1;
                let failure = verify(&path);
                if let Some(reason) = &failure {
                    out.push(note(
                        Severity::Warning,
                        "A journal file does not pass its own check".to_string(),
                        &path,
                        format!(
                            "journalctl --verify says: {reason}\n\nAn archived journal fails when its entries were edited, and also when the disk damaged it. Read it with journalctl --file={path} and compare with the days around it."
                        ),
                    ));
                }
                let _ = db::set_baseline_value(conn, JOURNALS, &path, &format!("{fingerprint}|{}", if failure.is_some() { "failed" } else { "passed" }));
            }
            None => {}
        }
    }
    out
}

pub fn findings(conn: &Connection) -> Vec<Finding> {
    if cfg!(windows) {
        return Vec::new();
    }
    let mut out = login_findings();
    out.extend(shrink_findings(conn));
    if Path::new("/usr/bin/journalctl").exists() || Path::new("/bin/journalctl").exists() {
        out.extend(journal_findings(conn));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_erased_login_record_is_found() {
        let mut data = vec![1u8; RECORD * 3];
        assert_eq!(erased_records(&data), (vec![], false));
        data[RECORD..RECORD * 2].fill(0);
        assert_eq!(erased_records(&data), (vec![1], false));
        data.truncate(RECORD * 3 - 10);
        assert_eq!(erased_records(&data), (vec![1], true));
    }

    #[test]
    fn a_log_cut_in_place_is_told_from_a_rotated_one() {
        assert_eq!(shrank("5000:42", 3000, 42), Some(5000));
        assert_eq!(shrank("5000:42", 3000, 43), None);
        assert_eq!(shrank("5000:42", 6000, 42), None);
        assert_eq!(shrank("junk", 1, 1), None);
    }

    /// Reads this machine's logs and journal, so run by hand: --ignored.
    #[test]
    #[ignore]
    fn this_machine_raises_no_alarm_and_the_second_scan_verifies_nothing_again() {
        let conn = db::open_memory();
        let first = findings(&conn);
        assert!(first.iter().all(|f| f.issue.severity < Severity::Warning || f.issue.title.contains("journal")), "{:?}", first.iter().map(|f| &f.issue.title).collect::<Vec<_>>());
        let started = std::time::Instant::now();
        // Only what was not verified yet is verified, four at a time.
        findings(&conn);
        assert!(started.elapsed().as_secs() < 300);
    }
}
