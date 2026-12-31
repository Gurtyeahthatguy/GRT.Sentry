//! The actions: close, block, stop, delete, undo.
//!
//! Where GRT Sentry stops describing the machine and starts changing it. Every
//! function here is small and ends by writing to the action log.
//!
//! The firewall is the system's own: an nftables set on Linux, a Windows
//! Defender Firewall rule on Windows. There is no packet engine and no driver
//! here, so removing GRT Sentry leaves a firewall that still works.
//!
//! The actions that may wait for an administrator's password take the
//! database, not a connection: they lock it only to record, after the system
//! command returned, so a prompt left open stalls nothing else.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::Connection;

use crate::actionlog;
use crate::db;
use crate::geoip;
use crate::netmon::SocketRef;
use crate::platform;

/// Adds an address to the set the system firewall drops traffic to.
///
/// What reaches the firewall is the parsed address printed back out, never the
/// string that arrived.
pub fn block_ip(db: &Mutex<Connection>, raw: &str) -> Result<(), String> {
    let ip: IpAddr = raw.trim().parse().map_err(|_| format!("{raw} is not an IP address."))?;

    // Blocking the router or this machine itself would cut off its own user.
    if geoip::is_private(&ip) {
        return Err(format!(
            "{ip} is on your own network. Blocking it would cut off your own machines rather than a stranger."
        ));
    }

    // Where only root can list the firewall, something else may have emptied it, so a second block is sent rather than refused.
    {
        let conn = db.lock().unwrap();
        if !platform::REASSERT_BLOCKS && in_place(db::block_expiry(&conn, &ip.to_string()), || crate::firewall::is_lost(&conn, &ip, db::now())) {
            return Err(format!("{ip} is already blocked. It can be lifted from the action log in the Quarantine tab."));
        }
    }

    crate::firewall::change(db, &[platform::FirewallChange::Block(ip, None)])?;
    let conn = db.lock().unwrap();
    let _ = db::put_block(&conn, &ip.to_string(), None);
    actionlog::record(&conn, actionlog::kind::BLOCK_IP, &ip.to_string(), Some("blocked from the dashboard"), true);
    Ok(())
}

/// Whether a block needs no second one: it is for good, and no restart took it out of the firewall.
fn in_place(expiry: Option<Option<i64>>, lost: impl FnOnce() -> bool) -> bool {
    expiry == Some(None) && !lost()
}

/// Takes an address back out of the blocked set.
pub fn unblock_ip(db: &Mutex<Connection>, raw: &str) -> Result<(), String> {
    let ip: IpAddr = raw.trim().parse().map_err(|_| format!("{raw} is not an IP address."))?;
    crate::firewall::change(db, &[platform::FirewallChange::Unblock(ip)])?;
    let conn = &*db.lock().unwrap();
    let _ = db::remove_block(conn, &ip.to_string());
    // However many times it was blocked, nothing is left to undo.
    let _ = db::mark_blocks_reverted(conn, &ip.to_string());
    actionlog::record(conn, actionlog::kind::UNBLOCK_IP, &ip.to_string(), Some("unblocked"), false);
    Ok(())
}

/// Asks a process to stop, with SIGTERM rather than SIGKILL.
///
/// Pids are reused, so the pid must still exist and, when the scan recorded a
/// name, the process must still carry it.
pub fn kill_process(db: &Mutex<Connection>, pid: i32, expected_name: Option<&str>) -> Result<(), String> {
    if pid <= 1 {
        return Err("That is not a process this program will signal.".to_string());
    }

    if !platform::process_exists(pid) {
        return Err(format!("Process {pid} has already ended."));
    }

    if let Some(expected) = expected_name {
        if let Some(current) = platform::process_name(pid) {
            if !current.is_empty() && !names_match(&current, expected) {
                return Err(format!(
                    "Process {pid} is now {current}, not {expected}. It ended and the number was reused, so nothing was signalled."
                ));
            }
        }
    }

    platform::stop_process(pid)?;
    actionlog::record(
        &db.lock().unwrap(),
        actionlog::kind::KILL_PROCESS,
        &format!("{} (pid {pid})", expected_name.unwrap_or("process")),
        Some("stopped from the dashboard"),
        false,
    );
    Ok(())
}

/// Closes connections without touching the process that opened them.
///
/// The program stays running and can open another connection a second later,
/// which is what blocking the address is for.
///
/// The system does the work: `ss --kill` on Linux, `SetTcpEntry` on Windows.
/// Neither reliably says whether it succeeded, so the result is confirmed by
/// reading the socket table back.
pub fn close_connections(db: &Mutex<Connection>, sockets: &[SocketRef]) -> Result<usize, String> {
    if sockets.is_empty() {
        return Err("There is no connection to close.".to_string());
    }

    let validated: Vec<platform::TargetSocket> =
        sockets.iter().map(|s| s.validated()).collect::<Result<Vec<_>, _>>()?;

    // Checked first, so an authentication prompt only appears for a socket
    // that is still open.
    let open: Vec<&platform::TargetSocket> =
        validated.iter().filter(|target| platform::socket_exists(target)).collect();

    if open.is_empty() {
        return Err("Those connections have already ended.".to_string());
    }

    let targets: Vec<platform::TargetSocket> = open.into_iter().cloned().collect();
    let complaint = platform::close_sockets(&targets)?;

    let closed = targets.iter().filter(|target| !platform::socket_exists(target)).count();
    if closed == 0 {
        return Err(platform::explain_close_failure(&complaint));
    }

    let target = match sockets {
        [single] => single.endpoint(),
        many => format!("{} connections to {}", many.len(), many[0].remote_addr),
    };
    actionlog::record(&db.lock().unwrap(), actionlog::kind::CLOSE_CONNECTION, &target, Some("closed from the dashboard"), false);

    Ok(closed)
}

/// Whether two process names refer to the same program.
///
/// Windows reports `firefox.exe` where the scan recorded `firefox.exe` too,
/// but a name that arrives without its extension should still match.
fn names_match(current: &str, expected: &str) -> bool {
    let strip = |name: &str| {
        name.strip_suffix(".exe")
            .or_else(|| name.strip_suffix(".EXE"))
            .unwrap_or(name)
            .to_ascii_lowercase()
    };
    strip(current) == strip(expected)
}

/// Deletes a file only while it holds the contents a scan reported.
pub fn delete_scanned(conn: &Connection, path: &str, sha256: &str, reason: &str) -> Result<(), String> {
    crate::quarantine::still_as_scanned(path, sha256)?;
    delete_file(conn, path, reason)
}

/// Deletes a file outright, with no undo.
pub fn delete_file(conn: &Connection, path: &str, reason: &str) -> Result<(), String> {
    if !Path::new(path).is_file() {
        return Err(format!("{path} is not a file."));
    }
    // Through a link the file itself goes, as with quarantine.
    let real = crate::paths::through_link(path).map_err(|e| format!("Cannot follow {path}: {e}"))?;
    let target = real.as_path();

    std::fs::remove_file(target).map_err(|e| format!("Cannot delete {path}: {e}"))?;
    let _ = db::forget_file(conn, path);
    actionlog::record(conn, actionlog::kind::DELETE, path, Some(reason), false);
    Ok(())
}

/// Undoes a logged action, where that is possible.
///
/// A deleted file cannot come back, so that kind is refused rather than
/// reported as done.
pub fn revert(db: &Mutex<Connection>, action_id: i64) -> Result<String, String> {
    let record = db::get_action(&db.lock().unwrap(), action_id)?
        .ok_or_else(|| "That entry is not in the log.".to_string())?;

    if record.reverted {
        return Err("That action has already been undone.".to_string());
    }
    if !record.reversible {
        return Err("That action cannot be undone.".to_string());
    }

    let message = match record.action.as_str() {
        actionlog::kind::BLOCK_IP => {
            unblock_ip(db, &record.target)?;
            format!("{} is no longer blocked.", record.target)
        }
        actionlog::kind::AUTO_BLOCK => crate::response::lift(db, &record.target)?,
        actionlog::kind::QUARANTINE => {
            let conn = &*db.lock().unwrap();
            // An entry from before version 8 names only the path, which two files may share, so the time tells them apart.
            let entry = db::list_quarantine(conn)?
                .into_iter()
                .find(|e| match &record.quarantine_id {
                    Some(id) => e.id == *id,
                    None => e.original_path == record.target && (record.timestamp - e.quarantined_at).abs() <= 5,
                })
                .ok_or_else(|| "That file is no longer in quarantine.".to_string())?;
            let restored = crate::quarantine::restore(conn, &entry.id)?;
            format!("Restored to {restored}.")
        }
        actionlog::kind::TRUST_FILE => {
            crate::allowlist::remove(&db.lock().unwrap(), &record.target)?;
            "That file is no longer trusted.".to_string()
        }
        actionlog::kind::TRUST_IP => {
            db::set_ip_trust(&db.lock().unwrap(), &record.target, false, None)?;
            format!("{} is no longer trusted.", record.target)
        }
        other => return Err(format!("There is no way to undo {other}.")),
    };

    actionlog::mark_reverted(&db.lock().unwrap(), action_id)?;
    Ok(message)
}

/// Makes what a check found the new normal, so it stops being reported.
pub fn accept_baseline(conn: &Connection, kind: &str, key: &str, value: &str) -> Result<(), String> {
    db::set_baseline_value(conn, kind, key, value)?;
    actionlog::record(conn, actionlog::kind::ACCEPT, &format!("{kind} {key}"), Some("confirmed by the user"), false);
    Ok(())
}

/// Marks an address as expected, so it stops being reported.
pub fn trust_ip(conn: &Connection, raw: &str, label: Option<&str>) -> Result<(), String> {
    let ip: IpAddr = raw.trim().parse().map_err(|_| format!("{raw} is not an IP address."))?;
    db::set_ip_trust(conn, &ip.to_string(), true, label)?;
    actionlog::record(conn, actionlog::kind::TRUST_IP, &ip.to_string(), label, true);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn something_that_is_not_an_address_never_reaches_the_firewall() {
        let db = Mutex::new(crate::db::open_memory());
        // Without validation this string would be handed to nft.
        let error = block_ip(&db, "1.2.3.4; rm -rf /").unwrap_err();
        assert!(error.contains("not an IP address"));
        assert!(actionlog::list(&db.lock().unwrap(), 10).unwrap().is_empty());
    }

    #[test]
    fn an_address_already_blocked_is_blocked_again_only_after_a_restart_lost_it() {
        assert!(in_place(Some(None), || false));
        assert!(!in_place(Some(None), || true), "a restart emptied the firewall");
        assert!(!in_place(Some(Some(5)), || false), "a block for a day may become one for good");
        assert!(!in_place(None, || false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_block_already_listed_is_sent_to_the_firewall_again() {
        let db = Mutex::new(crate::db::open_memory());
        db::put_block(&db.lock().unwrap(), "185.220.101.7", None).unwrap();
        let error = block_ip(&db, "185.220.101.7").unwrap_err();
        assert!(error.contains("a test asked"), "{error}");
    }

    #[test]
    fn undo_brings_back_the_file_of_that_entry_and_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::testenv::isolated_data_dir(dir.path());
        let conn = crate::db::open_memory();
        let path = dir.path().join("setup.sh");
        for text in ["first", "second"] {
            std::fs::write(&path, text).unwrap();
            crate::quarantine::quarantine_file(&conn, path.to_str().unwrap(), "a test").unwrap();
        }
        let first = actionlog::list(&conn, 10).unwrap().iter().map(|a| a.id).min().unwrap();
        let db = Mutex::new(conn);
        revert(&db, first).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");

        // An old entry, whose file was quarantined at another time.
        let old = actionlog::record(&db.lock().unwrap(), actionlog::kind::QUARANTINE, path.to_str().unwrap(), None, true);
        db.lock().unwrap().execute("UPDATE action_log SET timestamp = timestamp - 3600 WHERE id = ?1", [old]).unwrap();
        assert!(revert(&db, old).unwrap_err().contains("no longer in quarantine"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
    }

    #[test]
    fn a_test_never_reaches_the_firewall_of_this_machine() {
        let db = Mutex::new(crate::db::open_memory());
        let error = block_ip(&db, "185.220.101.7").unwrap_err();
        assert!(error.contains("a test asked"), "{error}");
        assert!(actionlog::list(&db.lock().unwrap(), 10).unwrap().is_empty());
    }

    #[test]
    fn the_local_network_cannot_be_blocked_by_accident() {
        let db = Mutex::new(crate::db::open_memory());
        assert!(block_ip(&db, "192.168.1.1").unwrap_err().contains("your own network"));
        assert!(block_ip(&db, "127.0.0.1").is_err());
    }

    #[test]
    fn init_and_impossible_pids_are_refused_before_anything_is_signalled() {
        let db = Mutex::new(crate::db::open_memory());
        assert!(kill_process(&db, 1, None).is_err());
        assert!(kill_process(&db, 0, None).is_err());
        assert!(kill_process(&db, -5, None).is_err());
    }

    #[test]
    fn a_reused_pid_is_noticed_by_comparing_the_name() {
        let db = Mutex::new(crate::db::open_memory());
        // This test process exists, and is not called "node".
        let mine = std::process::id() as i32;
        let error = kill_process(&db, mine, Some("node")).unwrap_err();
        assert!(error.contains("not node"), "got: {error}");
    }

    #[test]
    fn a_process_that_already_ended_is_reported_rather_than_signalled() {
        let db = Mutex::new(crate::db::open_memory());
        // Above the usual maximum, so nothing is there.
        assert!(kill_process(&db, 4_194_303, None).unwrap_err().contains("already ended"));
    }

    fn socket(protocol: &str, remote: &str, remote_port: u16, local_port: u16) -> SocketRef {
        SocketRef {
            protocol: protocol.into(),
            local_addr: "192.168.1.20".into(),
            local_port,
            remote_addr: remote.into(),
            remote_port,
        }
    }

    #[test]
    fn nothing_that_is_not_an_address_or_a_protocol_becomes_a_target() {
        let mut bad_address = socket("tcp", "not-an-address", 443, 1);
        assert!(bad_address.validated().unwrap_err().contains("not an IP address"));

        bad_address.remote_addr = "1.2.3.4; ss -K".into();
        assert!(bad_address.validated().is_err());

        assert!(socket("carrier-pigeon", "1.2.3.4", 443, 1).validated().unwrap_err().contains("not a protocol"));
        assert!(socket("tcp", "1.2.3.4", 0, 1).validated().unwrap_err().contains("no port"));
    }

    #[test]
    fn a_valid_socket_keeps_its_four_values() {
        let target = socket("tcp", "185.220.101.7", 443, 44321).validated().unwrap();
        assert!(target.tcp);
        assert_eq!(target.remote.to_string(), "185.220.101.7");
        assert_eq!(target.remote_port, 443);
        assert_eq!(target.local_port, 44321);

        assert!(!socket("udp", "185.220.101.7", 53, 1).validated().unwrap().tcp);
    }

    #[test]
    fn closing_nothing_is_refused_rather_than_reported_as_success() {
        let db = Mutex::new(crate::db::open_memory());
        assert!(close_connections(&db, &[]).unwrap_err().contains("no connection"));
    }

    #[test]
    fn a_connection_that_has_already_ended_never_asks_for_a_password() {
        let db = Mutex::new(crate::db::open_memory());
        // A four-tuple that does not exist. Without the check for an open
        // socket, this test would hang on an authentication dialog.
        let gone = socket("tcp", "192.0.2.123", 9, 9);

        let error = close_connections(&db, &[gone]).unwrap_err();
        assert!(error.contains("already ended"), "got: {error}");
        assert!(actionlog::list(&db.lock().unwrap(), 10).unwrap().is_empty(), "nothing happened, so nothing is logged");
    }

    #[test]
    fn a_process_name_matches_with_or_without_the_windows_extension() {
        assert!(names_match("firefox", "firefox"));
        assert!(names_match("firefox.exe", "firefox"));
        assert!(names_match("firefox", "firefox.exe"));
        assert!(!names_match("firefox", "node"));
    }

    #[test]
    fn deleting_a_file_removes_it_and_leaves_a_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.sh");
        std::fs::write(&path, b"x").unwrap();

        let db = Mutex::new(crate::db::open_memory());
        delete_file(&db.lock().unwrap(), path.to_str().unwrap(), "confirmed malicious").unwrap();

        assert!(!path.exists());
        let log = actionlog::list(&db.lock().unwrap(), 10).unwrap();
        assert_eq!(log[0].action, actionlog::kind::DELETE);
        assert!(!log[0].reversible, "a deletion must not claim to be undoable");
    }

    #[test]
    fn trusting_an_address_is_recorded_and_can_be_undone() {
        let db = Mutex::new(crate::db::open_memory());
        trust_ip(&db.lock().unwrap(), "185.220.101.7", Some("my server")).unwrap();
        assert!(db::observe_ip(&db.lock().unwrap(), "185.220.101.7").unwrap().trusted);

        let id = actionlog::list(&db.lock().unwrap(), 10).unwrap()[0].id;
        revert(&db, id).unwrap();
        assert!(!db::observe_ip(&db.lock().unwrap(), "185.220.101.7").unwrap().trusted);
    }

    #[test]
    fn an_action_cannot_be_undone_twice() {
        let db = Mutex::new(crate::db::open_memory());
        trust_ip(&db.lock().unwrap(), "8.8.8.8", None).unwrap();
        let id = actionlog::list(&db.lock().unwrap(), 10).unwrap()[0].id;

        revert(&db, id).unwrap();
        assert!(revert(&db, id).unwrap_err().contains("already been undone"));
    }

    #[test]
    fn a_deletion_refuses_to_pretend_it_can_be_undone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gone.sh");
        std::fs::write(&path, b"x").unwrap();

        let db = Mutex::new(crate::db::open_memory());
        delete_file(&db.lock().unwrap(), path.to_str().unwrap(), "test").unwrap();
        let id = actionlog::list(&db.lock().unwrap(), 10).unwrap()[0].id;

        assert!(revert(&db, id).unwrap_err().contains("cannot be undone"));
    }

    #[test]
    fn undoing_a_quarantine_puts_the_file_back() {
        let tmp = tempfile::tempdir().unwrap();
        let _env = crate::testenv::isolated_data_dir(&tmp.path().join("data"));

        let victim = tmp.path().join("thing.run");
        std::fs::write(&victim, b"contents").unwrap();

        let db = Mutex::new(crate::db::open_memory());
        crate::quarantine::quarantine_file(&db.lock().unwrap(), victim.to_str().unwrap(), "test").unwrap();
        assert!(!victim.exists());

        let id = actionlog::list(&db.lock().unwrap(), 10).unwrap()[0].id;
        revert(&db, id).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"contents");
    }
}
