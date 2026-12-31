//! What protects this installation right now, one line each, for the
//! "Protections in place" section of Settings.

use serde::Serialize;

use crate::platform::FirewallStatus;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Protection {
    pub name: &'static str,
    pub on: bool,
    pub detail: String,
}

/// The facts the list is made from, gathered by the caller.
pub struct Facts {
    pub confinement: String,
    pub confined: bool,
    pub virustotal_key: bool,
    pub watch_enabled: bool,
    pub watch_running: bool,
    pub schedule_enabled: bool,
    pub firewall: crate::platform::FirewallStatus,
    pub elevated: bool,
    pub decoy: Option<u16>,
}

pub fn list(f: &Facts) -> Vec<Protection> {
    vec![
        Protection { name: "Confinement", on: f.confined, detail: f.confinement.clone() },
        Protection {
            name: "Network",
            on: !f.virustotal_key,
            detail: if f.virustotal_key {
                "Hashes of files nobody has judged yet go to VirusTotal; the files themselves leave only when you send one.".to_string()
            } else {
                "Nothing leaves this computer: files are judged by the rules, the indicators and the hash lists, offline.".to_string()
            },
        },
        Protection {
            name: "VirusTotal key",
            on: f.virustotal_key,
            detail: if f.virustotal_key { "Set: unknown files get the engines' verdicts too." } else { "Not set: the offline checks are all there is." }.to_string(),
        },
        Protection {
            name: "Background watch",
            on: f.watch_enabled && f.watch_running,
            detail: match (f.watch_enabled, f.watch_running) {
                (true, true) => "On: new files are checked as they arrive, and new connections as they open.",
                (true, false) => "Set to start, but not running now. It starts at the next login.",
                _ => "Off: nothing is checked between scans.",
            }
            .to_string(),
        },
        Protection {
            name: "Scheduled scan",
            on: f.schedule_enabled,
            detail: if f.schedule_enabled { "On: a scan runs on its own and notifies only about what is new." } else { "Off: scans run when you start one." }.to_string(),
        },
        Protection {
            name: "Firewall",
            on: matches!(f.firewall, FirewallStatus::Kept | FirewallStatus::Volatile),
            detail: match f.firewall {
                FirewallStatus::Kept => "Ready: blocks are kept across restarts.",
                FirewallStatus::Volatile => {
                    "Ready: a restart empties the firewall, and the next scan offers to block the same addresses again."
                }
                FirewallStatus::NotRestored => {
                    "Blocks were not put back at this startup: the grt-sentry-firewall service did not run."
                }
                FirewallStatus::Unavailable => "Not available: Block address will not work.",
            }
            .to_string(),
        },
        Protection {
            name: "Decoy port",
            on: f.decoy.is_some(),
            detail: match f.decoy {
                Some(port) => format!("Listening on {port}: whoever knocks is noted."),
                None => "Off.".to_string(),
            },
        },
        Protection {
            name: "Administrator rights",
            on: f.elevated,
            detail: if f.elevated {
                "This window runs with them: every file and process can be read.".to_string()
            } else {
                "This window runs as you: others' files and processes, and the memory checks, wait for a scan as administrator.".to_string()
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offline_unconfined_install_says_so() {
        let facts = Facts {
            confinement: "not confined: x".into(),
            confined: false,
            virustotal_key: false,
            watch_enabled: true,
            watch_running: false,
            schedule_enabled: false,
            firewall: FirewallStatus::Volatile,
            elevated: false,
            decoy: None,
        };
        let list = list(&facts);
        let on: Vec<(&str, bool)> = list.iter().map(|p| (p.name, p.on)).collect();
        assert_eq!(on[0], ("Confinement", false));
        assert_eq!(on[1], ("Network", true));
        assert_eq!(on[3], ("Background watch", false));
        assert!(list[3].detail.starts_with("Set to start"));
    }
}
