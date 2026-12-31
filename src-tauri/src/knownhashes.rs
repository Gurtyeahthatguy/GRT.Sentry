//! Hashes of known malware, imported by hand from lists the user chose.
//!
//! GRT Sentry fetches nothing: a list such as MalwareBazaar's SHA-256 export
//! is downloaded by the user and imported from the file. The hashes go into a
//! database of their own, kept apart from the main one because a list can
//! hold millions of them, and each file a scan reads, inside archives too, is
//! looked up there. Nothing is held in memory but the open database.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

/// The most of one line held in memory, for a file that is no list at all.
const LINE_CAP: u64 = 1024 * 1024;

pub fn database_path() -> PathBuf {
    crate::paths::data_dir().join("known-hashes.db")
}

/// One imported list.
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
         -- 32 bytes a hash and no row id, so a million take tens of megabytes.
         CREATE TABLE IF NOT EXISTS known (
             sha  BLOB NOT NULL,
             list INTEGER NOT NULL,
             PRIMARY KEY (sha, list)
         ) WITHOUT ROWID;",
    )
    .map_err(wrap)?;
    keep_every_list(&conn)?;
    Ok(conn)
}

/// Rebuilds a table from before a hash could be in more than one list.
fn keep_every_list(conn: &Connection) -> Result<(), String> {
    let keys = || conn.query_row("SELECT COUNT(*) FROM pragma_table_info('known') WHERE pk > 0", [], |r| r.get::<_, i64>(0)).map_err(wrap);
    if keys()? != 1 {
        return Ok(());
    }
    conn.execute_batch("BEGIN IMMEDIATE").map_err(wrap)?;
    // Another process may have done it while this one waited for the lock.
    let done = keys().and_then(|n| {
        if n != 1 {
            return Ok(());
        }
        conn.execute_batch(
            "ALTER TABLE known RENAME TO known_before;
             CREATE TABLE known (sha BLOB NOT NULL, list INTEGER NOT NULL, PRIMARY KEY (sha, list)) WITHOUT ROWID;
             INSERT INTO known (sha, list) SELECT sha, list FROM known_before;
             DROP TABLE known_before;",
        )
        .map_err(wrap)
    });
    conn.execute_batch(if done.is_ok() { "COMMIT" } else { "ROLLBACK" }).map_err(wrap)?;
    done
}

/// The first SHA-256 on a line, wherever the list puts it: a bare hash, a
/// CSV column, a `hash  name` pair.
fn hash_in(line: &str) -> Option<[u8; 32]> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    line.split(|c: char| !c.is_ascii_hexdigit()).find(|word| word.len() == 64).and_then(decode)
}

fn decode(hex: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

/// Imports a list from a file and says how many hashes it held.
pub fn import(file: &Path, name: &str) -> Result<i64, String> {
    import_into(&database_path(), file, name)
}

fn import_into(db: &Path, file: &Path, name: &str) -> Result<i64, String> {
    let mut reader = BufReader::new(File::open(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?);
    let mut conn = open_at(db)?;
    let tx = conn.transaction().map_err(wrap)?;
    tx.execute("INSERT INTO lists (name, imported_at, count) VALUES (?1, ?2, 0)", params![name, crate::db::now()])
        .map_err(wrap)?;
    let list = tx.last_insert_rowid();
    let mut count = 0i64;
    {
        let mut insert = tx.prepare("INSERT OR IGNORE INTO known (sha, list) VALUES (?1, ?2)").map_err(wrap)?;
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = (&mut reader).take(LINE_CAP).read_until(b'\n', &mut line).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
            if read == 0 {
                break;
            }
            if let Some(hash) = hash_in(&String::from_utf8_lossy(&line)) {
                count += insert.execute(params![&hash[..], list]).map_err(wrap)? as i64;
            }
        }
    }
    if count == 0 {
        return Err(format!("{} holds no SHA-256 hash.", file.display()));
    }
    tx.execute("UPDATE lists SET count = ?2 WHERE id = ?1", params![list, count]).map_err(wrap)?;
    tx.commit().map_err(wrap)?;
    Ok(count)
}

pub fn lists() -> Result<Vec<List>, String> {
    let path = database_path();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let conn = open_at(&path)?;
    let mut stmt = conn.prepare("SELECT id, name, imported_at, count FROM lists ORDER BY id").map_err(wrap)?;
    let rows = stmt
        .query_map([], |r| Ok(List { id: r.get(0)?, name: r.get(1)?, imported_at: r.get(2)?, count: r.get(3)? }))
        .map_err(wrap)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(wrap)
}

/// Why the imported lists cannot be used, when they are there and cannot.
pub fn trouble() -> Option<String> {
    trouble_at(&database_path())
}

fn trouble_at(path: &Path) -> Option<String> {
    if !path.exists() {
        return None;
    }
    let sound = open_at(path).and_then(|conn| conn.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0)).map_err(wrap));
    match sound {
        Ok(answer) if answer == "ok" => None,
        Ok(answer) | Err(answer) => Some(answer),
    }
}

/// Drops a list and every hash only it held.
pub fn remove(id: i64) -> Result<(), String> {
    remove_from(&database_path(), id)
}

fn remove_from(db: &Path, id: i64) -> Result<(), String> {
    let conn = open_at(db)?;
    conn.execute("DELETE FROM known WHERE list = ?1", params![id]).map_err(wrap)?;
    conn.execute("DELETE FROM lists WHERE id = ?1", params![id]).map_err(wrap)?;
    Ok(())
}

/// An open database for one scan, shared between the threads that read files.
#[derive(Clone, Default)]
pub struct Known {
    conn: Option<Arc<Mutex<Connection>>>,
    /// Changes with every import or removal, so cached results are redone.
    pub version: String,
}

impl std::fmt::Debug for Known {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Known({})", if self.conn.is_some() { self.version.as_str() } else { "none" })
    }
}

impl Known {
    /// Nothing to open when nothing was ever imported.
    pub fn open() -> Self {
        Self::open_at(&database_path())
    }

    fn open_at(path: &Path) -> Self {
        if !path.exists() {
            return Self::default();
        }
        let Ok(conn) = open_at(path) else { return Self::default() };
        let version: String = conn
            .query_row("SELECT COALESCE(GROUP_CONCAT(id || ':' || count), '') FROM lists", [], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
            .unwrap_or_default();
        Self { conn: Some(Arc::new(Mutex::new(conn))), version }
    }

    /// The list a hash is in, by name, if any.
    pub fn lookup(&self, sha256: &str) -> Option<String> {
        let conn = self.conn.as_ref()?.lock().ok()?;
        let hash = decode(sha256)?;
        conn.query_row(
            "SELECT lists.name FROM known JOIN lists ON lists.id = known.list WHERE known.sha = ?1 ORDER BY known.list LIMIT 1",
            params![&hash[..]],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    }
}

/// A match, in the shape of a rule hit.
pub fn hit(list: &str) -> crate::rules::RuleHit {
    crate::rules::RuleHit {
        rule: "known".to_string(),
        severity: crate::state::Severity::Critical,
        title: "Known malware".to_string(),
        detail: format!("Its SHA-256 is in the list of known malware \"{list}\" that you imported."),
        member: None,
        member_sha256: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    #[test]
    fn hashes_are_found_in_the_shapes_lists_come_in() {
        assert!(hash_in(EICAR).is_some());
        assert!(hash_in(&format!("\"2024-01-01 10:00:00\", \"{EICAR}\", \"44d88612fea8a8f36de82e1278abb02f\"")).is_some());
        assert!(hash_in(&format!("{EICAR}  eicar.com")).is_some());
        assert!(hash_in(&format!("# {EICAR}")).is_none(), "a comment is not a hash");
        assert!(hash_in("44d88612fea8a8f36de82e1278abb02f").is_none(), "an MD5 is not taken for a SHA-256");
    }

    #[test]
    fn an_imported_list_is_looked_up_and_can_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("known.db");
        let list = dir.path().join("full_sha256.txt");
        std::fs::write(&list, format!("# MalwareBazaar\n{EICAR}\n{EICAR}\nnot a hash\n")).unwrap();

        assert_eq!(import_into(&db, &list, "MalwareBazaar").unwrap(), 1, "a repeated hash counts once");
        let known = Known::open_at(&db);
        assert_eq!(known.lookup(EICAR).as_deref(), Some("MalwareBazaar"));
        assert!(known.lookup(&"0".repeat(64)).is_none());
        assert!(!known.version.is_empty());

        std::fs::write(&list, "nothing here\n").unwrap();
        assert!(import_into(&db, &list, "empty").unwrap_err().contains("no SHA-256"));
        assert!(!Known::default().lookup(EICAR).is_some(), "with nothing imported, nothing matches");
        assert!(import_into(&db, dir.path(), "folder").is_err(), "a folder is an error, not an endless read");
    }

    #[test]
    fn a_hash_in_two_lists_stays_known_when_one_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("known.db");
        let list = dir.path().join("list.txt");
        std::fs::write(&list, format!("{EICAR}\n")).unwrap();
        assert_eq!(import_into(&db, &list, "November").unwrap(), 1);
        assert_eq!(import_into(&db, &list, "December").unwrap(), 1);
        assert_eq!(Known::open_at(&db).lookup(EICAR).as_deref(), Some("November"));
        remove_from(&db, 1).unwrap();
        assert_eq!(Known::open_at(&db).lookup(EICAR).as_deref(), Some("December"));
        remove_from(&db, 2).unwrap();
        assert!(Known::open_at(&db).lookup(EICAR).is_none());
    }

    #[test]
    fn a_database_with_one_list_a_hash_is_rebuilt_with_its_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("known.db");
        let old = Connection::open(&db).unwrap();
        old.execute_batch(
            "CREATE TABLE lists (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, imported_at INTEGER NOT NULL, count INTEGER NOT NULL);
             CREATE TABLE known (sha BLOB PRIMARY KEY, list INTEGER NOT NULL) WITHOUT ROWID;
             INSERT INTO lists (name, imported_at, count) VALUES ('Old', 1, 1);",
        )
        .unwrap();
        old.execute("INSERT INTO known VALUES (?1, 1)", params![&decode(EICAR).unwrap()[..]]).unwrap();
        drop(old);
        let list = dir.path().join("list.txt");
        std::fs::write(&list, EICAR).unwrap();
        import_into(&db, &list, "New").unwrap();
        remove_from(&db, 1).unwrap();
        assert_eq!(Known::open_at(&db).lookup(EICAR).as_deref(), Some("New"));
    }
}
