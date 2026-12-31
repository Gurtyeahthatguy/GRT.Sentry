//! Known vulnerabilities in the installed packages, from a list the user
//! imported.
//!
//! GRT Sentry fetches nothing and ships no list. The user downloads advisories
//! in the OSV format, such as the Debian or Ubuntu export of osv.dev, reads
//! their licence, and imports the file. Only advisories with a fixed version
//! are kept: a package is reported when the fix exists and is not installed,
//! which is something an update can close. Packages are matched by source
//! name, the name the advisories use.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};
use serde::Serialize;

use crate::state::{Action, Finding, Issue, IssueKind, Severity};

/// A list older than this is said to be old.
const STALE_DAYS: i64 = 45;
/// How many advisory names the detail lists before counting the rest.
const NAMED: usize = 8;

pub fn database_path() -> PathBuf {
    crate::paths::data_dir().join("vulnerabilities.db")
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct List {
    pub id: i64,
    pub name: String,
    pub imported_at: i64,
    pub count: i64,
}

fn wrap(e: rusqlite::Error) -> String {
    e.to_string()
}

fn open_at(path: &Path) -> Result<Connection, String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    }
    let conn = Connection::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(wrap)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA temp_store = MEMORY;
         CREATE TABLE IF NOT EXISTS lists (
             id          INTEGER PRIMARY KEY AUTOINCREMENT,
             name        TEXT NOT NULL,
             imported_at INTEGER NOT NULL,
             count       INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS advisories (
             list       INTEGER NOT NULL,
             id         TEXT NOT NULL,
             aliases    TEXT NOT NULL,
             ecosystem  TEXT NOT NULL,
             package    TEXT NOT NULL,
             introduced TEXT NOT NULL,
             fixed      TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS advisories_package ON advisories (package, ecosystem);",
    )
    .map_err(wrap)?;
    Ok(conn)
}

// --- Debian version order ---------------------------------------------------

/// The order dpkg gives versions: epoch, then upstream, then revision, where
/// a tilde sorts before everything, even the end.
pub fn compare_debian(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_version(a);
    let (eb, ub, rb) = split_version(b);
    ea.cmp(&eb).then_with(|| compare_part(ua, ub)).then_with(|| compare_part(ra, rb))
}

fn split_version(v: &str) -> (u64, &str, &str) {
    let v = v.trim();
    let (epoch, rest) = match v.split_once(':') {
        Some((e, rest)) if e.chars().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), rest),
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((upstream, revision)) => (epoch, upstream, revision),
        None => (epoch, rest, ""),
    }
}

fn weight(c: Option<u8>) -> i32 {
    match c {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

fn compare_part(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        // The part before the next digit, character by character.
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let wa = weight(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let wb = weight(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if wa != wb {
                return wa.cmp(&wb);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        // Then the number, without its leading zeros.
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        let si = i;
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        let sj = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let (na, nb) = (&a[si..i], &b[sj..j]);
        let by_number = na.len().cmp(&nb.len()).then_with(|| na.cmp(nb));
        if by_number != Ordering::Equal {
            return by_number;
        }
    }
    Ordering::Equal
}

// --- Importing ----------------------------------------------------------------

/// One affected range that has a fix.
#[derive(Debug, Clone, PartialEq)]
pub struct Range {
    pub id: String,
    pub aliases: String,
    pub ecosystem: String,
    pub package: String,
    pub introduced: String,
    pub fixed: String,
}

/// Only the systems whose versions this file knows how to compare.
fn comparable(ecosystem: &str) -> bool {
    ecosystem.starts_with("Debian:") || ecosystem.starts_with("Ubuntu:")
}

/// The fixed ranges of one OSV advisory, for the systems that can be compared.
pub fn ranges_of(advisory: &serde_json::Value) -> Vec<Range> {
    // Its publisher took it back.
    if advisory["withdrawn"].is_string() {
        return Vec::new();
    }
    let id = advisory["id"].as_str().unwrap_or_default().to_string();
    let mut names: Vec<&str> = advisory["aliases"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
    names.extend(advisory["upstream"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()).unwrap_or_default());
    names.retain(|n| n.starts_with("CVE-"));
    names.sort_unstable();
    names.dedup();
    let aliases = names.join(" ");
    let mut out = Vec::new();
    for affected in advisory["affected"].as_array().into_iter().flatten() {
        let ecosystem = affected["package"]["ecosystem"].as_str().unwrap_or_default();
        let package = affected["package"]["name"].as_str().unwrap_or_default();
        if !comparable(ecosystem) || package.is_empty() {
            continue;
        }
        for range in affected["ranges"].as_array().into_iter().flatten() {
            if range["type"].as_str() != Some("ECOSYSTEM") {
                continue;
            }
            let mut introduced = String::from("0");
            for event in range["events"].as_array().into_iter().flatten() {
                if let Some(v) = event["introduced"].as_str() {
                    introduced = v.to_string();
                } else if let Some(fixed) = event["fixed"].as_str() {
                    out.push(Range {
                        id: id.clone(),
                        aliases: aliases.clone(),
                        ecosystem: ecosystem.to_string(),
                        package: package.to_string(),
                        introduced: introduced.clone(),
                        fixed: fixed.to_string(),
                    });
                }
            }
        }
    }
    out
}

/// Every advisory in a file: one OSV document, an array of them, or a zip of
/// them as osv.dev exports it.
fn advisories_in(file: &Path, mut each: impl FnMut(&serde_json::Value)) -> Result<usize, String> {
    let read_err = |e: std::io::Error| format!("Cannot read {}: {e}", file.display());
    let mut seen = 0;
    let mut take = |text: &[u8]| {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(text) {
            match value {
                serde_json::Value::Array(items) => {
                    for item in &items {
                        each(item);
                        seen += 1;
                    }
                }
                item => {
                    each(&item);
                    seen += 1;
                }
            }
        }
    };
    let mut head = [0u8; 4];
    let mut handle = std::fs::File::open(file).map_err(read_err)?;
    let n = handle.read(&mut head).map_err(read_err)?;
    if n == 4 && head == *b"PK\x03\x04" {
        let mut archive = zip::ZipArchive::new(std::fs::File::open(file).map_err(read_err)?)
            .map_err(|e| format!("{} is not a readable zip: {e}", file.display()))?;
        let mut buffer = Vec::new();
        for i in 0..archive.len() {
            let Ok(mut entry) = archive.by_index(i) else { continue };
            let json = entry.name().map(|n| n.ends_with(".json")).unwrap_or(false);
            if !json || entry.size() > 16 << 20 {
                continue;
            }
            buffer.clear();
            if entry.read_to_end(&mut buffer).is_ok() {
                take(&buffer);
            }
        }
    } else {
        take(&std::fs::read(file).map_err(read_err)?);
    }
    Ok(seen)
}

/// Imports advisories from a file and says how many fixed ranges it kept.
pub fn import(file: &Path, name: &str) -> Result<i64, String> {
    import_into(&database_path(), file, name)
}

fn import_into(db: &Path, file: &Path, name: &str) -> Result<i64, String> {
    let mut conn = open_at(db)?;
    let tx = conn.transaction().map_err(wrap)?;
    tx.execute("INSERT INTO lists (name, imported_at, count) VALUES (?1, ?2, 0)", params![name, crate::db::now()])
        .map_err(wrap)?;
    let list = tx.last_insert_rowid();
    let mut count = 0i64;
    let mut failed = None;
    let seen = {
        let mut insert = tx
            .prepare("INSERT INTO advisories (list, id, aliases, ecosystem, package, introduced, fixed) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
            .map_err(wrap)?;
        advisories_in(file, |advisory| {
            for r in ranges_of(advisory) {
                match insert.execute(params![list, r.id, r.aliases, r.ecosystem, r.package, r.introduced, r.fixed]) {
                    Ok(_) => count += 1,
                    Err(e) => failed = Some(wrap(e)),
                }
            }
        })?
    };
    if let Some(e) = failed {
        return Err(e);
    }
    if count == 0 {
        return Err(format!(
            "{} holds {seen} advisories, none with a fixed version for Debian or Ubuntu. Advisories in the OSV format are what this reads.",
            file.display()
        ));
    }
    tx.execute("UPDATE lists SET count = ?2 WHERE id = ?1", params![list, count]).map_err(wrap)?;
    tx.commit().map_err(wrap)?;
    Ok(count)
}

pub fn lists() -> Result<Vec<List>, String> {
    lists_at(&database_path())
}

fn lists_at(path: &Path) -> Result<Vec<List>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let conn = open_at(path)?;
    let mut stmt = conn.prepare("SELECT id, name, imported_at, count FROM lists ORDER BY id").map_err(wrap)?;
    let rows = stmt
        .query_map([], |r| Ok(List { id: r.get(0)?, name: r.get(1)?, imported_at: r.get(2)?, count: r.get(3)? }))
        .map_err(wrap)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(wrap)
}

/// Why the imported advisories cannot be used, when they are there and cannot.
pub fn trouble() -> Option<String> {
    let path = database_path();
    if !path.exists() {
        return None;
    }
    let sound = open_at(&path).and_then(|conn| conn.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0)).map_err(wrap));
    match sound {
        Ok(answer) if answer == "ok" => None,
        Ok(answer) | Err(answer) => Some(answer),
    }
}

pub fn remove(id: i64) -> Result<(), String> {
    let conn = open_at(&database_path())?;
    conn.execute("DELETE FROM advisories WHERE list = ?1", params![id]).map_err(wrap)?;
    conn.execute("DELETE FROM lists WHERE id = ?1", params![id]).map_err(wrap)?;
    Ok(())
}

// --- The machine ----------------------------------------------------------------

/// The ecosystems of this system as the advisories name them, most exact first.
pub fn ecosystems_for(os_release: &str, debian_version: Option<&str>) -> Vec<String> {
    let field = |key: &str| {
        os_release
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(|v| v.trim().trim_matches('"').to_string())
            .unwrap_or_default()
    };
    let (id, version, like) = (field("ID"), field("VERSION_ID"), field("ID_LIKE"));
    if id == "ubuntu" && !version.is_empty() {
        return vec![format!("Ubuntu:{version}"), format!("Ubuntu:{version}:LTS")];
    }
    if id == "debian" || like.split_whitespace().any(|l| l == "debian") {
        // Derivatives carry the Debian release they follow in debian_version.
        let major = debian_version
            .and_then(|v| v.trim().split('.').next().map(str::to_string))
            .filter(|m| m.chars().all(|c| c.is_ascii_digit()) && !m.is_empty())
            .or_else(|| (id == "debian" && version.chars().all(|c| c.is_ascii_digit()) && !version.is_empty()).then_some(version));
        if let Some(major) = major {
            return vec![format!("Debian:{major}")];
        }
    }
    Vec::new()
}

/// Source package and version of every installed package, from dpkg's status.
pub fn installed_sources(status: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for stanza in status.split("\n\n") {
        let mut package = None;
        let mut version = None;
        let mut source = None;
        let mut installed = false;
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("Package: ") {
                package = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Version: ") {
                version = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Source: ") {
                source = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Status: ") {
                installed = v.trim().ends_with(" installed");
            }
        }
        let (Some(package), Some(version), true) = (package, version, installed) else { continue };
        // "Source: name (version)" when the source version differs.
        let (name, source_version) = match source {
            Some(s) => match s.split_once(' ') {
                Some((name, rest)) => (name.to_string(), rest.trim().trim_start_matches('(').trim_end_matches(')').to_string()),
                None => (s, version),
            },
            None => (package, version),
        };
        out.entry(name)
            .and_modify(|v: &mut String| {
                if compare_debian(&source_version, v) == Ordering::Less {
                    *v = source_version.clone();
                }
            })
            .or_insert(source_version);
    }
    out
}

/// The advisories a package at this version is still open to.
pub fn open_advisories(ranges: &[Range], installed: &str) -> Vec<Range> {
    ranges
        .iter()
        .filter(|r| r.introduced == "0" || compare_debian(installed, &r.introduced) != Ordering::Less)
        .filter(|r| compare_debian(installed, &r.fixed) == Ordering::Less)
        .cloned()
        .collect()
}

fn finding_for(package: &str, installed: &str, open: &[Range]) -> Finding {
    let mut names: Vec<String> = open
        .iter()
        .flat_map(|r| {
            if r.aliases.is_empty() { vec![r.id.clone()] } else { r.aliases.split_whitespace().map(str::to_string).collect() }
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    let fixed = open.iter().map(|r| r.fixed.as_str()).max_by(|a, b| compare_debian(a, b)).unwrap_or_default();
    let listed = names.iter().take(NAMED).cloned().collect::<Vec<_>>().join(", ");
    let more = names.len().saturating_sub(NAMED);
    let tail = if more > 0 { format!(", and {more} more") } else { String::new() };
    let key = names.join(" ");
    let issue = Issue {
        kind: IssueKind::OutdatedSecurityPackage,
        severity: Severity::Warning,
        title: format!("Known vulnerabilities in {package}"),
        location: format!("{package} {installed}"),
        detail: Some(format!(
            "The imported advisories say {} fixed in a version that is not installed: {listed}{tail}. Version {fixed} closes {}. Updating the system installs it when the distribution has published it.",
            if names.len() == 1 { "one vulnerability is".to_string() } else { format!("{} vulnerabilities are", names.len()) },
            if names.len() == 1 { "it" } else { "them all" }
        )),
        actions: vec![Action::ignore()],
        ..Default::default()
    };
    Finding::keyed(issue, key)
}

/// What the imported lists say about this machine; nothing when none is imported.
pub fn findings() -> Vec<Finding> {
    let path = database_path();
    if !path.exists() {
        return Vec::new();
    }
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let debian_version = std::fs::read_to_string("/etc/debian_version").ok();
    let status = std::fs::read_to_string("/var/lib/dpkg/status").unwrap_or_default();
    judge(&path, &ecosystems_for(&os_release, debian_version.as_deref()), &installed_sources(&status), crate::db::now())
}

pub fn judge(db: &Path, ecosystems: &[String], installed: &BTreeMap<String, String>, now: i64) -> Vec<Finding> {
    let Ok(lists) = lists_at(db) else { return Vec::new() };
    if lists.is_empty() || ecosystems.is_empty() || installed.is_empty() {
        return Vec::new();
    }
    let Ok(conn) = open_at(db) else { return Vec::new() };
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, aliases, ecosystem, package, introduced, fixed FROM advisories WHERE package = ?1 AND ecosystem = ?2",
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (package, version) in installed {
        let mut ranges = Vec::new();
        for ecosystem in ecosystems {
            let rows = stmt.query_map(params![package, ecosystem], |r| {
                Ok(Range {
                    id: r.get(0)?,
                    aliases: r.get(1)?,
                    ecosystem: r.get(2)?,
                    package: r.get(3)?,
                    introduced: r.get(4)?,
                    fixed: r.get(5)?,
                })
            });
            if let Ok(rows) = rows {
                ranges.extend(rows.flatten());
            }
        }
        let open = open_advisories(&ranges, version);
        if !open.is_empty() {
            out.push(finding_for(package, version, &open));
        }
    }
    let newest = lists.iter().map(|l| l.imported_at).max().unwrap_or(now);
    let days = (now - newest) / 86_400;
    if days > STALE_DAYS {
        out.push(Finding::note(Issue {
            kind: IssueKind::ModuleUnavailable,
            severity: Severity::Info,
            title: format!("The vulnerability list is {days} days old"),
            location: db.display().to_string(),
            detail: Some("Vulnerabilities found since it was exported are not in it. Importing a newer export in Settings brings it up to date.".to_string()),
            actions: vec![Action::ignore()],
            ..Default::default()
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_versions_are_ordered_as_dpkg_orders_them() {
        let less = [
            ("1.0", "1.1"),
            ("1.0~rc1", "1.0"),
            ("1.0", "1.0-1"),
            ("1:0.9", "2:0.1"),
            ("0.9", "1:0.1"),
            ("3.0.11-1~deb12u2", "3.0.11-1~deb12u3"),
            ("3.0.11-1~deb12u2", "3.0.11-1"),
            ("1.2.3a", "1.2.3b"),
            ("1.2.3", "1.2.3a"),
            ("1.9", "1.10"),
            ("2.36-9+deb12u4", "2.36-9+deb12u10"),
            ("1.0~~", "1.0~"),
        ];
        for (a, b) in less {
            assert_eq!(compare_debian(a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(compare_debian(b, a), Ordering::Greater, "{b} > {a}");
        }
        assert_eq!(compare_debian("1.0", "1.00"), Ordering::Equal);
        assert_eq!(compare_debian("0:1.0-1", "1.0-1"), Ordering::Equal);
    }

    fn advisory() -> serde_json::Value {
        serde_json::json!({
            "id": "DSA-5000-1",
            "aliases": ["CVE-2026-0001"],
            "upstream": ["CVE-2026-0002"],
            "affected": [
                {"package": {"ecosystem": "Debian:12", "name": "openssl"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u3"}]}]},
                {"package": {"ecosystem": "Debian:13", "name": "openssl"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
                {"package": {"ecosystem": "PyPI", "name": "openssl"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1"}]}]}
            ]
        })
    }

    #[test]
    fn only_fixed_ranges_of_comparable_systems_are_kept() {
        let ranges = ranges_of(&advisory());
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].ecosystem, "Debian:12");
        assert_eq!(ranges[0].aliases, "CVE-2026-0001 CVE-2026-0002");
        assert_eq!(ranges[0].fixed, "3.0.11-1~deb12u3");
    }

    #[test]
    fn the_release_is_read_from_os_release_and_debian_version() {
        assert_eq!(ecosystems_for("ID=debian\nVERSION_ID=\"12\"\n", Some("12.8\n")), vec!["Debian:12"]);
        assert_eq!(ecosystems_for("ID=snek\nID_LIKE=debian\n", Some("13.2")), vec!["Debian:13"]);
        assert_eq!(ecosystems_for("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n", Some("trixie/sid")), vec!["Ubuntu:24.04", "Ubuntu:24.04:LTS"]);
        assert!(ecosystems_for("ID=debian\n", Some("trixie/sid")).is_empty(), "testing has no release to match");
        assert!(ecosystems_for("ID=fedora\nVERSION_ID=45\n", None).is_empty());
    }

    #[test]
    fn installed_packages_are_counted_under_their_source() {
        let status = "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n\n\
                      Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n\
                      Package: libfoo1\nStatus: install ok installed\nSource: foo (1.2-3)\nVersion: 1.2-3+b1\n\n\
                      Package: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n";
        let found = installed_sources(status);
        assert_eq!(found.get("openssl").map(String::as_str), Some("3.0.11-1~deb12u2"));
        assert_eq!(found.get("foo").map(String::as_str), Some("1.2-3"));
        assert!(!found.contains_key("gone"));
        assert!(!found.contains_key("libssl3"));
    }

    #[test]
    fn a_package_older_than_the_fix_is_reported_and_a_fixed_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let export = dir.path().join("all.zip");
        {
            let mut zipped = zip::ZipWriter::new(std::fs::File::create(&export).unwrap());
            zipped.start_file("DSA-5000-1.json", zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut zipped, advisory().to_string().as_bytes()).unwrap();
            zipped.finish().unwrap();
        }
        let db = dir.path().join("vulnerabilities.db");
        assert_eq!(import_into(&db, &export, "Debian").unwrap(), 1);

        let ecosystems = vec!["Debian:12".to_string()];
        let old: BTreeMap<_, _> = [("openssl".to_string(), "3.0.11-1~deb12u2".to_string())].into();
        let found = judge(&db, &ecosystems, &old, crate::db::now());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.title, "Known vulnerabilities in openssl");
        let detail = found[0].issue.detail.as_ref().unwrap();
        assert!(detail.contains("CVE-2026-0001") && detail.contains("3.0.11-1~deb12u3"), "{detail}");

        let current: BTreeMap<_, _> = [("openssl".to_string(), "3.0.11-1~deb12u3".to_string())].into();
        assert!(judge(&db, &ecosystems, &current, crate::db::now()).is_empty());
        assert!(judge(&db, &["Debian:13".to_string()], &old, crate::db::now()).is_empty(), "another release");

        let later = crate::db::now() + 90 * 86_400;
        let stale = judge(&db, &ecosystems, &current, later);
        assert!(stale.iter().any(|f| f.issue.title.contains("days old")));
    }

    #[test]
    fn a_file_with_nothing_usable_is_refused_and_leaves_no_list() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pypi.json");
        std::fs::write(&file, r#"{"id":"PYSEC-1","affected":[{"package":{"ecosystem":"PyPI","name":"x"}}]}"#).unwrap();
        let db = dir.path().join("vulnerabilities.db");
        assert!(import_into(&db, &file, "PyPI").is_err());
        assert!(lists_at(&db).unwrap().is_empty());
    }

    /// A real export against a real package list, by hand:
    /// GRT_OSV_EXPORT=<all.zip> GRT_OSV_ROOT=<a system's root> cargo test --release --lib -- --ignored --nocapture real_export
    #[test]
    #[ignore]
    fn real_export() {
        let export = PathBuf::from(std::env::var("GRT_OSV_EXPORT").expect("GRT_OSV_EXPORT"));
        let root = PathBuf::from(std::env::var("GRT_OSV_ROOT").expect("GRT_OSV_ROOT"));
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("vulnerabilities.db");
        let started = std::time::Instant::now();
        let count = import_into(&db, &export, "export").unwrap();
        let imported = started.elapsed();
        let os_release = std::fs::read_to_string(root.join("usr/lib/os-release")).unwrap_or_default();
        let debian_version = std::fs::read_to_string(root.join("etc/debian_version")).ok();
        let ecosystems = ecosystems_for(&os_release, debian_version.as_deref());
        let installed = installed_sources(&std::fs::read_to_string(root.join("var/lib/dpkg/status")).unwrap());
        let started = std::time::Instant::now();
        let found = judge(&db, &ecosystems, &installed, crate::db::now());
        let peak = std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("VmHWM"))
            .map(str::to_string)
            .unwrap_or_default();
        println!(
            "{count} ranges in {:.1} s, database {} MB; {ecosystems:?}, {} source packages, {} findings in {:.2} s; {peak}",
            imported.as_secs_f64(),
            std::fs::metadata(&db).map(|m| m.len() >> 20).unwrap_or(0),
            installed.len(),
            found.len(),
            started.elapsed().as_secs_f64()
        );
        for f in &found {
            println!("- {} | {} | {}", f.issue.title, f.issue.location, f.issue.detail.as_deref().unwrap_or("").chars().take(220).collect::<String>());
        }
    }
}
