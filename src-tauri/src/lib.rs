//! The surface the window talks to.
//!
//! Every command the interface can call is here, and each one validates what
//! arrived and hands it to a module. The interface holds issue ids and never a
//! path or a pid: the mapping from an id to something real stays in the
//! backend snapshot.
//!
//! The VirusTotal key is treated the same way. It is read from a file this
//! process owns and used from Rust, and the settings tab is told only whether
//! a key is set and how it ends.

mod accounts;
mod actionlog;
mod allowlist;
mod audit;
mod authlog;
mod autostart;
mod backdoors;
mod capabilities;
mod cli;
mod config;
mod content;
mod dashboard;
mod db;
mod decoy;
mod defender;
mod documents;
mod evidence;
mod extensions;
mod firewall;
mod folders;
mod geoip;
mod hardening;
mod history;
mod indicators;
mod inspect;
mod integrity;
mod knownhashes;
mod logrules;
mod logtamper;
mod mail;
mod memory;
mod netmon;
mod packages;
mod paths;
mod pcap;
mod platform;
mod privilege;
mod processes;
mod protections;
mod quarantine;
mod report;
mod resolve;
mod response;
mod rootkit;
mod rules;
mod scanner;
mod schedule;
mod sniffers;
mod state;
#[cfg(test)]
mod testenv;
mod timeline;
mod updates;
mod usb;
mod vulns;
mod watch;
mod watcher;
mod winevents;

use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::config::{ConfigUpdate, ConfigView};
use crate::db::{ActionRecord, AllowEntry, IpRecord, QuarantineEntry, ScanRecord};
use crate::netmon::Connection;
use crate::state::{AppState, Issue, IssueTarget, SystemStatus};

/// Holds the optional folder watcher, so switching it off drops it.
struct WatcherState(Mutex<Option<watcher::FolderWatcher>>);

/// Holds the decoy listener while the window is open and it is switched on.
struct DecoyState(Mutex<Option<decoy::Decoy>>);

// --- scanning -------------------------------------------------------------

#[tauri::command]
async fn quick_scan(app: AppHandle, state: State<'_, AppState>) -> Result<SystemStatus, String> {
    let emitter = app.clone();
    dashboard::scan(&state, None, &move |progress| {
        let _ = emitter.emit("scan-progress", progress);
    })
    .await
}

#[tauri::command]
async fn full_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
) -> Result<SystemStatus, String> {
    let paths = if paths.is_empty() { None } else { Some(paths) };
    let emitter = app.clone();
    dashboard::scan(&state, paths, &move |progress| {
        let _ = emitter.emit("scan-progress", progress);
    })
    .await
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    cli::cancel(&state);
}

#[tauri::command]
fn current_status(state: State<'_, AppState>) -> SystemStatus {
    dashboard::current(&state)
}

/// What came back about one chosen file.
#[derive(Serialize)]
struct FileReport {
    path: String,
    sha256: String,
    size: u64,
    /// False when there is no key, so VirusTotal was not asked.
    asked_virustotal: bool,
    /// Engines flagging it, when there is an answer.
    malicious: Option<u32>,
    total: Option<u32>,
    known: bool,
    trusted: bool,
    /// What GRT Sentry's own rules found, and what an archive kept from view.
    rule_hits: Vec<rules::RuleHit>,
    unchecked: Vec<String>,
    members: u32,
    /// Present when the file is worth reporting, and carries the actions.
    issue: Option<Issue>,
}

/// Checks a single file on demand, ignoring the extension filters.
#[tauri::command]
async fn scan_file(state: State<'_, AppState>, path: String) -> Result<FileReport, String> {
    let target = std::path::PathBuf::from(&path);
    if !target.is_file() {
        return Err(format!("{path} is not a file."));
    }

    let metadata = std::fs::metadata(&target).map_err(|e| format!("Cannot read {path}: {e}"))?;
    let size = metadata.len();

    let hash_path = target.clone();
    let sha256 = tokio::task::spawn_blocking(move || scanner::hash_file(&hash_path))
        .await
        .map_err(|e| format!("The hash could not be computed: {e}"))?
        .map_err(|e| format!("Cannot read {path}: {e}"))?;

    let (trusted, cached) = {
        let conn = state.db.lock().unwrap();
        let _ = db::put_file(&conn, &path, &sha256, size, scanner::modified_at(&metadata));
        (db::is_allowed(&conn, &sha256), db::verdict_for_hash(&conn, &sha256, scanner::VERDICT_MAX_AGE))
    };

    let (api_key, interval, mut limits) = {
        let config = state.config.lock().unwrap();
        (config.api_key(), config.vt_interval_seconds, content::Limits::for_config(&config))
    };
    // The user's own rules, indicators and known hashes count here as in a scan.
    limits.own_rules = indicators::load_rules().rules;
    let own_indicators = indicators::Indicators::load();
    limits.indicators = std::sync::Arc::new(own_indicators.clone());
    let known = knownhashes::Known::open();
    limits.known = known.clone();

    let inspect_path = target.clone();
    let mut report = tokio::task::spawn_blocking(move || content::inspect(&inspect_path, &limits))
        .await
        .map_err(|e| format!("The file could not be inspected: {e}"))?;
    if let Some(note) = own_indicators.match_file(&path, &sha256) {
        report.hits.push(rules::indicator_hit(&note));
    }
    if let Some(list) = known.lookup(&sha256) {
        report.hits.push(knownhashes::hit(&list));
    }

    let verdict = match (cached, api_key) {
        (Some(stored), _) => Some(scanner::VtVerdict::from_stored(stored)),
        (None, Some(key)) => {
            let client = scanner::VtClient::new(key, &state.vt, Duration::from_secs(interval))?;
            let verdict = client.lookup(&sha256).await?;
            let conn = state.db.lock().unwrap();
            let _ = db::put_verdict(&conn, &sha256, verdict.stored());
            Some(verdict)
        }
        (None, None) => None,
    };

    let issue = if trusted {
        None
    } else {
        scanner::file_finding(&path, &sha256, verdict.as_ref(), &report, false).map(|mut finding| {
            {
                let conn = state.db.lock().unwrap();
                history::apply(&conn, std::slice::from_mut(&mut finding), db::now());
            }
            let mut snapshot = state.snapshot.lock().unwrap();
            snapshot.targets.insert(finding.issue.id.clone(), finding.target);
            finding.issue
        })
    };

    Ok(FileReport {
        path,
        sha256,
        size,
        asked_virustotal: verdict.is_some(),
        malicious: verdict.as_ref().filter(|v| v.known).map(|v| v.malicious),
        total: verdict.as_ref().map(|v| v.total).filter(|t| *t > 0),
        known: verdict.as_ref().is_some_and(|v| v.known),
        trusted,
        rule_hits: report.hits.clone(),
        unchecked: report.unchecked.iter().map(|u| u.sentence()).collect(),
        members: report.members,
        issue,
    })
}

// --- connections ----------------------------------------------------------

#[tauri::command(async)]
fn list_connections(state: State<'_, AppState>) -> Result<Vec<Connection>, String> {
    let conn = state.db.lock().unwrap();
    netmon::snapshot(&conn, state.geo.as_ref())
}

// --- acting on an issue ---------------------------------------------------

/// Carries out an action on an issue from the current snapshot.
///
/// The match is on the pair of target and action, so an action that makes no
/// sense for a target is refused rather than silently ignored.
#[tauri::command]
async fn resolve_issue(
    state: State<'_, AppState>,
    issue_id: String,
    action: String,
    note: Option<String>,
) -> Result<String, String> {
    let target = dashboard::target_of(&state, &issue_id)
        .ok_or_else(|| "That issue is not in the current results. Run a scan again.".to_string())?;

    if action == "ignore" || action == "bring_back" {
        let aside = action == "ignore";
        dashboard::set_aside(&state, &issue_id, aside)?;
        return Ok(if aside {
            "Set aside. Later scans keep it aside until it changes.".to_string()
        } else {
            "Back in the list.".to_string()
        });
    }

    // The only action that sends anything other than a hash.
    if action == "upload_vt" {
        let IssueTarget::File { path, sha256 } = &target else {
            return Err("Only a file can be sent for analysis.".to_string());
        };

        let (api_key, interval) = {
            let config = state.config.lock().unwrap();
            (config.api_key(), config.vt_interval_seconds)
        };
        let key = api_key.ok_or_else(|| "No VirusTotal API key is set.".to_string())?;
        let client = scanner::VtClient::new(key, &state.vt, Duration::from_secs(interval))?;
        let verdict = client.upload_file(std::path::Path::new(path), sha256).await?;

        let conn = state.db.lock().unwrap();
        let _ = db::put_verdict(&conn, sha256, verdict.stored());
        actionlog::record(&conn, actionlog::kind::UPLOAD_VT, path, Some("sent by the user"), false);
        dashboard::dismiss(&state, &issue_id);

        return Ok(if verdict.malicious > 0 {
            format!("{} of {} engines flag it. Scan again to see the issue with its actions.", verdict.malicious, verdict.total)
        } else {
            format!("No engine flagged it, out of {}.", verdict.total)
        });
    }

    // The actions that may wait for an administrator's password run before
    // the database is locked, and lock it only to record.
    let privileged = match (&target, action.as_str()) {
        (IssueTarget::Connection { ip, .. }, "block_ip") | (IssueTarget::LoginAttempts { ip, .. }, "block_ip") => {
            Some(resolve::block_ip(&state.db, ip).map(|_| format!("{ip} is blocked.")))
        }
        (IssueTarget::Connection { ip, pid, .. }, "close_connection") => {
            // The list on screen is a moment old, so the sockets are looked
            // up again rather than remembered from the scan.
            let connections = { netmon::snapshot(&state.db.lock().unwrap(), state.geo.as_ref())? };
            let sockets = netmon::sockets_for(&connections, ip, *pid);
            Some(
                resolve::close_connections(&state.db, &sockets)
                    .map(|n| format!("{n} {} closed.", if n == 1 { "connection" } else { "connections" })),
            )
        }
        (IssueTarget::Connection { pid, process, .. }, "kill_process") => {
            let pid = pid.ok_or_else(|| "That connection has no process to stop.".to_string())?;
            Some(resolve::kill_process(&state.db, pid, process.as_deref()).map(|_| format!("Asked process {pid} to stop.")))
        }
        (IssueTarget::Process { pid, name }, "kill_process") => {
            Some(resolve::kill_process(&state.db, *pid, Some(name)).map(|_| format!("Asked {name} (pid {pid}) to stop.")))
        }
        (IssueTarget::BlockProposal { .. }, "block_again") => {
            let blocked = firewall::block_again(&state.db)?;
            Some(Ok(format!("{blocked} {} blocked again.", if blocked == 1 { "address is" } else { "addresses are" })))
        }
        (IssueTarget::BlockProposal { ips }, "block_all") => {
            let after = { state.config.lock().unwrap().auto_block_after };
            let blocked = response::block_all_asking(&state.db, ips, after)?;
            let ips = ips.clone();
            dashboard::dismiss_where(&state, |t| matches!(t, IssueTarget::LoginAttempts { ip, .. } if ips.contains(ip)));
            Some(Ok(format!(
                "{blocked} {} blocked for {} hours.",
                if blocked == 1 { "address" } else { "addresses" },
                response::BLOCK_HOURS
            )))
        }
        (IssueTarget::Informational, "read_sudoers") => {
            let text = platform::sudoers_privileged()?;
            let count = dashboard::add_findings(&state, audit::sudo_findings(&text));
            Some(Ok(if count == 0 {
                "The sudo rules were read: none gives root without a password.".to_string()
            } else {
                format!("The sudo rules were read: {count} thing(s) worth seeing were added to the list.")
            }))
        }
        (IssueTarget::Informational, "read_authlog") => {
            let (path, threshold) = {
                let config = state.config.lock().unwrap();
                (config.auth_log_path.clone(), config.failed_login_threshold)
            };
            let text = authlog::read_privileged(&path)?;
            let mut found = authlog::findings_from_text(&text, threshold, db::now());
            {
                let conn = state.db.lock().unwrap();
                if winevents::is_event_xml(&text) {
                    found.extend(winevents::account_findings(&conn, &winevents::parse(&text, db::now()), db::now()));
                }
                response::mark_blocked(&conn, &mut found, db::now());
            }
            let count = dashboard::add_findings(&state, found);
            Some(Ok(if count == 0 {
                "The log was read: no repeated failures in the last 24 hours.".to_string()
            } else {
                format!("The log was read: {count} thing(s) worth seeing were added to the list.")
            }))
        }
        _ => None,
    };
    if let Some(result) = privileged {
        let message = result?;
        dashboard::dismiss(&state, &issue_id);
        return Ok(message);
    }

    let conn = state.db.lock().unwrap();

    let message = match (&target, action.as_str()) {
        (IssueTarget::File { path, sha256 }, "quarantine") => {
            quarantine::quarantine_scanned(&conn, path, sha256, note.as_deref().unwrap_or("quarantined from the dashboard"))?;
            format!("{path} is in quarantine.")
        }
        (IssueTarget::File { path, sha256 }, "delete") => {
            resolve::delete_scanned(&conn, path, sha256, note.as_deref().unwrap_or("deleted from the dashboard"))?;
            format!("{path} is gone.")
        }
        (IssueTarget::File { sha256, path }, "trust") => {
            allowlist::add(&conn, sha256, note.as_deref().or(Some(path)))?;
            "That file will not be reported again unless its contents change.".to_string()
        }
        (IssueTarget::File { path, .. }, "restore") => {
            let entry = db::list_quarantine(&conn)?
                .into_iter()
                .find(|e| &e.original_path == path)
                .ok_or_else(|| "That file is not in quarantine.".to_string())?;
            let restored = quarantine::restore(&conn, &entry.id)?;
            format!("Put back at {restored}.")
        }

        (IssueTarget::Connection { ip, .. }, "trust") | (IssueTarget::LoginAttempts { ip, .. }, "trust") => {
            resolve::trust_ip(&conn, ip, note.as_deref())?;
            format!("{ip} will not be reported again.")
        }
        (IssueTarget::Integrity { path, current_hash }, "update_baseline") => {
            integrity::accept_current(&conn, path, current_hash)?
        }
        (IssueTarget::Package { path, digest }, "update_baseline") => {
            packages::accept(&conn, path, digest)?;
            format!("{path} will not be reported again unless it changes.")
        }

        (IssueTarget::Baseline { kind, key, value }, "trust" | "update_baseline") => {
            resolve::accept_baseline(&conn, kind, key, value)?;
            "That is the new normal; it will not be reported again unless it changes.".to_string()
        }

        (IssueTarget::Autostart { key, name }, "trust") => {
            autostart::accept(&conn, key, name)?;
            format!("{name} is expected from now on.")
        }

        (IssueTarget::Packages { names }, "list_packages") => names.join(", "),

        (_, other) => return Err(format!("\"{other}\" cannot be done to this kind of issue.")),
    };

    drop(conn);

    // Showing a list resolves nothing, so that issue stays where it is.
    if action != "list_packages" {
        dashboard::dismiss(&state, &issue_id);
    }
    Ok(message)
}

/// Closes one socket from the connections table.
///
/// Asynchronous because it waits for an authentication dialog, which on the
/// main thread would freeze the window.
#[tauri::command]
async fn close_connection(
    state: State<'_, AppState>,
    socket: netmon::SocketRef,
) -> Result<String, String> {
    let endpoint = socket.endpoint();
    resolve::close_connections(&state.db, std::slice::from_ref(&socket))?;
    Ok(format!("The connection to {endpoint} is closed."))
}

/// Blocks the address of a connection in the list, which need not have been reported.
#[tauri::command]
async fn block_address(state: State<'_, AppState>, ip: String) -> Result<String, String> {
    resolve::block_ip(&state.db, &ip)?;
    Ok(format!("{ip} is blocked."))
}

// --- quarantine -----------------------------------------------------------

#[tauri::command(async)]
fn list_quarantine(state: State<'_, AppState>) -> Result<Vec<QuarantineEntry>, String> {
    let conn = state.db.lock().unwrap();
    quarantine::list(&conn)
}

#[tauri::command(async)]
fn restore_from_quarantine(state: State<'_, AppState>, id: String) -> Result<String, String> {
    let conn = state.db.lock().unwrap();
    quarantine::restore(&conn, &id)
}

#[tauri::command(async)]
fn delete_from_quarantine(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    quarantine::discard(&conn, &id)
}

// --- lists the interface shows --------------------------------------------

#[tauri::command(async)]
fn trust_ip(state: State<'_, AppState>, ip: String, label: Option<String>) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    resolve::trust_ip(&conn, &ip, label.as_deref())
}

#[tauri::command(async)]
fn untrust_ip(state: State<'_, AppState>, ip: String) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    db::set_ip_trust(&conn, &ip, false, None)
}

#[tauri::command(async)]
fn list_trusted_ips(state: State<'_, AppState>) -> Result<Vec<IpRecord>, String> {
    let conn = state.db.lock().unwrap();
    db::list_trusted_ips(&conn)
}

#[tauri::command(async)]
fn list_allowlist(state: State<'_, AppState>) -> Result<Vec<AllowEntry>, String> {
    let conn = state.db.lock().unwrap();
    allowlist::list(&conn)
}

#[tauri::command(async)]
fn remove_from_allowlist(state: State<'_, AppState>, sha256: String) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    allowlist::remove(&conn, &sha256)
}

/// One line per action, already turned into a sentence.
#[derive(Serialize)]
struct ActionLine {
    #[serde(flatten)]
    record: ActionRecord,
    description: String,
}

#[tauri::command(async)]
fn list_action_log(state: State<'_, AppState>, limit: Option<u32>) -> Result<Vec<ActionLine>, String> {
    let conn = state.db.lock().unwrap();
    Ok(actionlog::list(&conn, limit.unwrap_or(200))?
        .into_iter()
        .map(|record| ActionLine { description: actionlog::describe(&record), record })
        .collect())
}

/// Asynchronous because undoing a block may wait for a password, which on
/// the main thread would freeze the window.
#[tauri::command]
async fn revert_action(state: State<'_, AppState>, id: i64) -> Result<String, String> {
    resolve::revert(&state.db, id)
}

#[tauri::command(async)]
fn list_autostart() -> Vec<autostart::AutostartEntry> {
    autostart::list()
}

// --- history, reports and evidence ----------------------------------------

/// A path the user chose in a save dialog, refused when it is relative.
fn chosen_path(path: &str) -> Result<std::path::PathBuf, String> {
    let path = std::path::PathBuf::from(path.trim());
    if !path.is_absolute() {
        return Err("Choose where to save it.".to_string());
    }
    Ok(path)
}

fn write_text(path: &str, text: &str) -> Result<String, String> {
    let path = chosen_path(path)?;
    std::fs::write(&path, text).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    Ok(format!("Saved to {}.", path.display()))
}

#[tauri::command(async)]
fn list_scans(state: State<'_, AppState>, limit: Option<u32>) -> Result<Vec<ScanRecord>, String> {
    let conn = state.db.lock().unwrap();
    db::recent_scans(&conn, limit.unwrap_or(50).clamp(1, 500))
}

#[tauri::command(async)]
fn scan_report(state: State<'_, AppState>, scan_id: Option<i64>) -> Result<String, String> {
    let conn = state.db.lock().unwrap();
    report::scan_text(&conn, scan_id)
}

#[tauri::command(async)]
fn export_report(state: State<'_, AppState>, scan_id: Option<i64>, path: String) -> Result<String, String> {
    let text = {
        let conn = state.db.lock().unwrap();
        report::scan_text(&conn, scan_id)?
    };
    write_text(&path, &text)
}

#[tauri::command(async)]
fn compare_scans(state: State<'_, AppState>, older: Option<i64>, newer: Option<i64>) -> Result<report::Comparison, String> {
    let conn = state.db.lock().unwrap();
    report::comparison(&conn, older, newer)
}

#[tauri::command(async)]
fn export_comparison(
    state: State<'_, AppState>,
    older: Option<i64>,
    newer: Option<i64>,
    path: String,
) -> Result<String, String> {
    let text = {
        let conn = state.db.lock().unwrap();
        report::render_comparison(&report::comparison(&conn, older, newer)?)
    };
    write_text(&path, &text)
}

/// Saves an issue from the current results as an evidence archive.
#[tauri::command]
async fn export_evidence(state: State<'_, AppState>, issue_id: String, path: String) -> Result<String, String> {
    let (issue, target) = dashboard::issue_of(&state, &issue_id)
        .ok_or_else(|| "That issue is not in the current results. Run a scan again.".to_string())?;
    let auth_log = { state.config.lock().unwrap().auth_log_path.clone() };
    let path = chosen_path(&path)?;
    let conn = state.db.lock().unwrap();
    evidence::export_issue(&conn, &issue, &target, &auth_log, &path)
}

#[tauri::command]
async fn export_quarantine_evidence(state: State<'_, AppState>, id: String, path: String) -> Result<String, String> {
    let path = chosen_path(&path)?;
    let conn = state.db.lock().unwrap();
    evidence::export_quarantined(&conn, &id, &path)
}

/// Looks inside a quarantined file without running it.
#[tauri::command]
async fn inspect_quarantined(state: State<'_, AppState>, id: String) -> Result<inspect::Inspection, String> {
    let entry = {
        let conn = state.db.lock().unwrap();
        db::get_quarantine(&conn, &id)?.ok_or_else(|| "That quarantine entry no longer exists.".to_string())?
    };
    let mut limits = { content::Limits::for_config(&state.config.lock().unwrap()) };
    limits.own_rules = indicators::load_rules().rules;
    limits.indicators = std::sync::Arc::new(indicators::Indicators::load());
    limits.known = knownhashes::Known::open();
    tokio::task::spawn_blocking(move || {
        quarantine::with_readable(&entry, |path| inspect::inspect(path, &entry.original_path, &limits))?
    })
    .await
    .map_err(|e| format!("The file could not be inspected: {e}"))?
}

/// Imports a list of known malware hashes from a file the user chose.
#[tauri::command]
async fn import_hash_list(path: String, name: Option<String>) -> Result<String, String> {
    let file = chosen_path(&path)?;
    let name = name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
    let count = tokio::task::spawn_blocking(move || knownhashes::import(&file, &name))
        .await
        .map_err(|e| format!("The list could not be imported: {e}"))??;
    Ok(format!("{count} hashes imported. Every scan from now on compares files with them."))
}

#[tauri::command(async)]
fn list_hash_lists() -> Result<Vec<knownhashes::List>, String> {
    knownhashes::lists()
}

#[tauri::command(async)]
fn remove_hash_list(id: i64) -> Result<(), String> {
    knownhashes::remove(id)
}

/// Imports security advisories in the OSV format from a file the user chose.
#[tauri::command]
async fn import_vuln_list(path: String, name: Option<String>) -> Result<String, String> {
    let file = chosen_path(&path)?;
    let name = name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
    let count = tokio::task::spawn_blocking(move || vulns::import(&file, &name))
        .await
        .map_err(|e| format!("The advisories could not be imported: {e}"))??;
    Ok(format!("{count} fixed vulnerabilities imported. Every scan from now on compares the installed packages with them."))
}

#[tauri::command(async)]
fn list_vuln_lists() -> Result<Vec<vulns::List>, String> {
    vulns::lists()
}

#[tauri::command(async)]
fn remove_vuln_list(id: i64) -> Result<(), String> {
    vulns::remove(id)
}

#[derive(Serialize)]
struct CaptureView {
    #[serde(flatten)]
    capture: pcap::Capture,
    /// Indicator matches added to the Status list.
    added: usize,
}

/// Reads a capture the user saved and compares its addresses with the indicators.
#[tauri::command]
async fn read_capture(state: State<'_, AppState>, path: String) -> Result<CaptureView, String> {
    let path = chosen_path(&path)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let indicators = indicators::Indicators::load();
    let capture = tokio::task::spawn_blocking(move || pcap::read(&path, &indicators))
        .await
        .map_err(|e| format!("The capture could not be read: {e}"))??;
    let added = dashboard::add_findings(&state, pcap::findings(&capture, &name));
    Ok(CaptureView { capture, added })
}

// --- settings and facts about the installation ----------------------------

#[tauri::command]
fn get_config(state: State<'_, AppState>) -> ConfigView {
    ConfigView::from(&*state.config.lock().unwrap())
}

#[tauri::command]
fn set_config(state: State<'_, AppState>, update: ConfigUpdate) -> Result<ConfigView, String> {
    let mut config = state.config.lock().unwrap();
    update.apply(&mut config);
    config.save()?;
    Ok(ConfigView::from(&*config))
}

#[derive(Serialize)]
struct SystemInfo {
    version: String,
    system: String,
    geoip_available: bool,
    geoip_path: Option<String>,
    elevation_available: bool,
    elevation_note: String,
    elevated: bool,
    firewall_available: bool,
    firewall_note: String,
    database_path: String,
    config_path: String,
    quarantine_path: String,
    cached_files: i64,
    rule_count: usize,
    rules_version: String,
    own_rules_dir: String,
    own_rule_files: usize,
    indicators_path: String,
    indicator_count: usize,
    quarantined_files: usize,
    /// What confines this process, in a sentence.
    confinement: String,
    recent_scans: Vec<ScanRecord>,
    schedule: schedule::ScheduleStatus,
    watched_folders: Vec<String>,
    /// The port the decoy listens on, when it does.
    decoy_listening: Option<u16>,
    background_watch: WatchStatus,
    protections: Vec<protections::Protection>,
}

/// Whether the background watch is set to start, and whether it runs now.
#[derive(Serialize)]
struct WatchStatus {
    enabled: bool,
    running: bool,
}

fn watch_status() -> WatchStatus {
    let (enabled, running) = watch::status();
    WatchStatus { enabled, running }
}

#[tauri::command(async)]
fn system_info(
    state: State<'_, AppState>,
    watcher_state: State<'_, WatcherState>,
    decoy_state: State<'_, DecoyState>,
) -> SystemInfo {
    let conn = state.db.lock().unwrap();
    let watch = watch_status();
    let schedule = schedule::status();
    let decoy = decoy_state.0.lock().unwrap().as_ref().map(|d| d.port);
    let firewall = platform::firewall_ready();
    let firewall_status = platform::firewall_status();
    let protections = protections::list(&protections::Facts {
        confinement: platform::confinement(),
        confined: platform::confined(),
        virustotal_key: state.config.lock().unwrap().api_key().is_some(),
        watch_enabled: watch.enabled,
        watch_running: watch.running,
        schedule_enabled: schedule.enabled,
        firewall: firewall_status,
        elevated: platform::is_elevated(),
        decoy,
    });
    SystemInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        system: platform::SYSTEM_NAME.to_string(),
        geoip_available: state.geo.is_some(),
        geoip_path: state.geo.as_ref().map(|g| g.path().to_string_lossy().into_owned()),
        elevation_available: platform::elevation_available(),
        elevation_note: platform::elevation_note().to_string(),
        elevated: platform::is_elevated(),
        firewall_available: firewall,
        firewall_note: platform::firewall_note().to_string(),
        database_path: paths::database_path().to_string_lossy().into_owned(),
        config_path: paths::config_path().to_string_lossy().into_owned(),
        quarantine_path: paths::quarantine_dir().to_string_lossy().into_owned(),
        cached_files: db::cached_file_count(&conn),
        rule_count: rules::count(),
        rules_version: rules::version().to_string(),
        own_rules_dir: indicators::rules_dir().to_string_lossy().into_owned(),
        own_rule_files: indicators::load_rules().files,
        indicators_path: indicators::indicators_path().to_string_lossy().into_owned(),
        indicator_count: indicators::Indicators::load().len(),
        quarantined_files: db::list_quarantine(&conn).map(|q| q.len()).unwrap_or(0),
        confinement: platform::confinement(),
        recent_scans: db::recent_scans(&conn, 10).unwrap_or_default(),
        schedule,
        watched_folders: watcher_state
            .0
            .lock()
            .unwrap()
            .as_ref()
            .map(|w| w.watching.clone())
            .unwrap_or_default(),
        decoy_listening: decoy,
        background_watch: watch,
        protections,
    }
}

/// Turns the background watch on or off. It is a service of its own, so the
/// choice lives in the service manager, not in the settings file.
#[tauri::command]
async fn set_background_watch(enabled: bool) -> Result<WatchStatus, String> {
    tokio::task::spawn_blocking(move || if enabled { watch::enable() } else { watch::disable() })
        .await
        .map_err(|e| e.to_string())??;
    Ok(watch_status())
}

#[tauri::command(async)]
fn set_schedule(enabled: bool, frequency: Option<String>) -> Result<schedule::ScheduleStatus, String> {
    if enabled {
        schedule::install(frequency.as_deref().unwrap_or("daily"))?;
    } else {
        schedule::remove()?;
    }
    Ok(schedule::status())
}

/// Turns the folder watcher on or off, and remembers the choice.
#[tauri::command]
fn set_watcher(
    app: AppHandle,
    state: State<'_, AppState>,
    watcher_state: State<'_, WatcherState>,
    enabled: bool,
) -> Result<bool, String> {
    {
        let mut config = state.config.lock().unwrap();
        config.watch_folders = enabled;
        config.save()?;
    }

    let mut slot = watcher_state.0.lock().unwrap();
    if !enabled {
        *slot = None;
        return Ok(false);
    }

    let (paths, deep) = {
        let config = state.config.lock().unwrap();
        (config.scan_paths.clone(), config.deep_scan)
    };

    let emitter = app.clone();
    let started = watcher::start(&paths, deep, watcher::DEBOUNCE, move |path| {
        let _ = emitter.emit("file-appeared", path);
    })?;
    *slot = Some(started);
    Ok(true)
}

/// Turns the decoy port on or off, and remembers the choice.
#[tauri::command]
fn set_decoy(
    app: AppHandle,
    state: State<'_, AppState>,
    decoy_state: State<'_, DecoyState>,
    enabled: bool,
    port: Option<u16>,
) -> Result<Option<u16>, String> {
    let port = {
        let mut config = state.config.lock().unwrap();
        if let Some(port) = port.filter(|p| *p > 0) {
            config.decoy_port = port;
        }
        config.decoy_port
    };
    let mut slot = decoy_state.0.lock().unwrap();
    // The old listener goes first, so the same port can be taken again.
    *slot = None;
    if enabled {
        let emitter = app.clone();
        *slot = Some(decoy::start(port, move |hit| {
            let _ = emitter.emit("decoy-touched", hit);
        })?);
    }
    let mut config = state.config.lock().unwrap();
    config.decoy = enabled;
    config.save()?;
    Ok(slot.as_ref().map(|d| d.port))
}

/// Runs a command-line mode when asked for one, otherwise opens the window.
pub fn run() {
    platform::harden_process();
    if let Some(code) = cli::maybe_run() {
        std::process::exit(code);
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // The GeoIP database travels as a bundled resource, and Tauri
            // knows where it landed.
            let bundled = app
                .path()
                .resolve("resources/GeoLite2-City.mmdb", tauri::path::BaseDirectory::Resource)
                .ok();

            let state = AppState::new(bundled.or_else(geoip::bundled_guess))
                .map_err(std::io::Error::other)?;

            let watch_on_start = state.config.lock().unwrap().watch_folders;
            let decoy_on_start = state.config.lock().unwrap().decoy;
            let scan_on_start = state.config.lock().unwrap().scan_on_startup;

            app.manage(state);
            app.manage(WatcherState(Mutex::new(None)));
            app.manage(DecoyState(Mutex::new(None)));

            if decoy_on_start {
                let handle = app.handle().clone();
                if let Err(e) = set_decoy(handle.clone(), handle.state(), handle.state(), true, None) {
                    eprintln!("grt-sentry: the decoy port did not open: {e}");
                }
            }

            if watch_on_start {
                let handle = app.handle().clone();
                let state: State<'_, AppState> = handle.state();
                let watcher_state: State<'_, WatcherState> = handle.state();
                if let Err(e) = set_watcher(handle.clone(), state, watcher_state, true) {
                    eprintln!("grt-sentry: the folder watcher did not start: {e}");
                }
            }

            // The first scan runs after the window exists, so it can show
            // progress rather than opening blank.
            if scan_on_start {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let state: State<'_, AppState> = handle.state();
                    let emitter = handle.clone();
                    let result = dashboard::scan(&state, None, &move |progress| {
                        let _ = emitter.emit("scan-progress", progress);
                    })
                    .await;
                    match result {
                        Ok(status) => {
                            let _ = handle.emit("scan-finished", status);
                        }
                        Err(e) => {
                            let _ = handle.emit("scan-failed", e);
                        }
                    }
                });
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            quick_scan,
            full_scan,
            cancel_scan,
            current_status,
            scan_file,
            list_connections,
            close_connection,
            block_address,
            resolve_issue,
            list_quarantine,
            restore_from_quarantine,
            delete_from_quarantine,
            trust_ip,
            untrust_ip,
            list_trusted_ips,
            list_allowlist,
            remove_from_allowlist,
            list_action_log,
            revert_action,
            list_autostart,
            list_scans,
            scan_report,
            export_report,
            compare_scans,
            export_comparison,
            export_evidence,
            export_quarantine_evidence,
            inspect_quarantined,
            read_capture,
            import_hash_list,
            list_hash_lists,
            remove_hash_list,
            import_vuln_list,
            list_vuln_lists,
            remove_vuln_list,
            get_config,
            set_config,
            system_info,
            set_schedule,
            set_background_watch,
            set_watcher,
            set_decoy,
        ])
        .run(tauri::generate_context!())
        .expect("GRT Sentry could not start");
}
