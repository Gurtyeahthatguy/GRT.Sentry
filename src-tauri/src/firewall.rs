//! Blocking addresses, and blocking them again when a restart emptied the firewall.

use std::net::IpAddr;
use std::sync::Mutex;

use rusqlite::Connection;

use crate::db;
use crate::platform::{self, FirewallChange, FirewallStatus};
use crate::state::{Action, Finding, Issue, IssueKind, IssueTarget, Severity};

/// The changes, after every block this database still holds where sending one
/// again is harmless, so a table a restart emptied comes back whole.
pub fn with_active(active: &[(String, Option<i64>)], changes: &[FirewallChange]) -> Vec<FirewallChange> {
    let mut all = Vec::new();
    if platform::REASSERT_BLOCKS {
        let letting_go: Vec<IpAddr> = changes
            .iter()
            .filter_map(|c| match c {
                FirewallChange::Unblock(ip) => Some(*ip),
                FirewallChange::Block(..) => None,
            })
            .collect();
        for (ip, until) in active {
            let Ok(parsed) = ip.parse::<IpAddr>() else { continue };
            if !letting_go.contains(&parsed) {
                all.push(FirewallChange::Block(parsed, *until));
            }
        }
    }
    all.extend_from_slice(changes);
    all
}

/// Sends the changes; the database is locked before and after, never while a password is awaited.
pub fn change(db: &Mutex<Connection>, changes: &[FirewallChange]) -> Result<(), String> {
    let active = db::active_blocks(&db.lock().unwrap(), db::now()).unwrap_or_default();
    platform::change_firewall(&with_active(&active, changes))?;
    note_boot(&db.lock().unwrap());
    Ok(())
}

/// The same for a scan run as root, which holds the database already.
pub fn change_held(conn: &Connection, changes: &[FirewallChange]) -> Result<(), String> {
    let active = db::active_blocks(conn, db::now()).unwrap_or_default();
    platform::change_firewall(&with_active(&active, changes))?;
    note_boot(conn);
    Ok(())
}

/// The boot the firewall was last changed in: a later one may have emptied it.
fn note_boot(conn: &Connection) {
    if let Some(boot) = platform::boot_id() {
        let _ = db::set_baseline_value(conn, "firewall", "boot", &boot);
    }
}

/// The blocks this database holds that the firewall may have lost, and why.
fn lost(conn: &Connection, at: i64) -> (Vec<String>, &'static str) {
    let Ok(active) = db::active_blocks(conn, at) else { return (Vec::new(), "") };
    let ips: Vec<String> = active.into_iter().map(|(ip, _)| ip).collect();
    if ips.is_empty() {
        return (ips, "");
    }
    match platform::firewall_status() {
        FirewallStatus::Unavailable => (Vec::new(), ""),
        FirewallStatus::Kept => match platform::kept_blocks() {
            Some(kept) => (
                ips.into_iter().filter(|ip| !kept.contains(ip)).collect(),
                "They are not among the blocks kept for the next startup, so a restart left them out.",
            ),
            None => (Vec::new(), ""),
        },
        FirewallStatus::NotRestored => (
            ips,
            "The service that puts blocks back at startup, grt-sentry-firewall, did not run in this boot. \
             sudo systemctl enable --now grt-sentry-firewall turns it back on.",
        ),
        FirewallStatus::Volatile => {
            let boot = platform::boot_id();
            if boot.is_some() && db::baseline_value(conn, "firewall", "boot") == boot {
                (Vec::new(), "")
            } else {
                (
                    ips,
                    "The computer restarted since they were blocked, and a restart empties the firewall. \
                     Installed from its .deb or .rpm, GRT Sentry keeps blocks across restarts.",
                )
            }
        }
    }
}

/// Whether a block this database holds may be gone from the firewall.
pub fn is_lost(conn: &Connection, ip: &IpAddr, at: i64) -> bool {
    lost(conn, at).0.contains(&ip.to_string())
}

/// An issue for the blocks a restart took away, with one button to put them back.
///
/// A scan run as root needs no password, so it puts them back by itself.
pub fn findings(conn: &Connection, at: i64) -> Vec<Finding> {
    let (ips, why) = lost(conn, at);
    if ips.is_empty() {
        return Vec::new();
    }
    if platform::is_elevated() && change_held(conn, &[]).is_ok() {
        return Vec::new();
    }
    let count = ips.len();
    let shown: Vec<String> = ips.iter().take(10).map(|ip| format!("  {ip}")).collect();
    let more = if count > 10 { format!("\n  and {} more", count - 10) } else { String::new() };
    vec![Finding::new(
        Issue {
            kind: IssueKind::BlocksLost,
            severity: Severity::Warning,
            title: if count == 1 {
                format!("{} is no longer blocked", ips[0])
            } else {
                format!("{count} addresses are no longer blocked")
            },
            location: "Firewall".to_string(),
            detail: Some(format!(
                "GRT Sentry blocked {} and the block has not lifted yet:\n{}{more}\n\n{why} \
                 One button blocks them again, with one password, each until it was due to lift.",
                if count == 1 { "this address" } else { "these addresses" },
                shown.join("\n")
            )),
            actions: vec![Action::new("block_again", "Block again", false), Action::ignore()],
            ..Default::default()
        },
        IssueTarget::BlockProposal { ips },
    )]
}

/// Puts back every block the database holds, for the button.
pub fn block_again(db: &Mutex<Connection>) -> Result<usize, String> {
    let count = db::active_blocks(&db.lock().unwrap(), db::now()).map(|a| a.len()).unwrap_or(0);
    change(db, &[])?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kept_block_is_sent_again_but_the_one_let_go() {
        let active = vec![("203.0.113.9".to_string(), None), ("198.51.100.4".to_string(), Some(2_000_000_000))];
        let gone: IpAddr = "203.0.113.9".parse().unwrap();
        let all = with_active(&active, &[FirewallChange::Unblock(gone)]);
        if platform::REASSERT_BLOCKS {
            assert_eq!(
                all,
                vec![
                    FirewallChange::Block("198.51.100.4".parse().unwrap(), Some(2_000_000_000)),
                    FirewallChange::Unblock(gone),
                ]
            );
        } else {
            assert_eq!(all, vec![FirewallChange::Unblock(gone)]);
        }
    }

    #[test]
    fn the_boot_of_the_last_change_is_remembered() {
        let conn = db::open_memory();
        note_boot(&conn);
        assert_eq!(db::baseline_value(&conn, "firewall", "boot"), platform::boot_id());
    }
}
