// The Settings tab, and the facts about this installation underneath it.

import { api, dialog } from "./api.js";
import { button, clear, el, errorText, formatCount, formatTime, nameButtons, timeAgo, toast } from "./ui.js";
import { setAutoRefresh } from "./connections.js";

let current = null;

export function initSettings(onThemeChange) {
  document.getElementById("btn-save-settings").addEventListener("click", () => save(onThemeChange));
  document.getElementById("btn-save-key").addEventListener("click", saveKey);
  document.getElementById("btn-clear-key").addEventListener("click", clearKey);
  document.getElementById("btn-save-schedule").addEventListener("click", saveSchedule);
  document.getElementById("watch-folders").addEventListener("change", toggleWatcher);
  document.getElementById("decoy").addEventListener("change", toggleDecoy);
  document.getElementById("background-watch").addEventListener("change", toggleWatch);
  document.getElementById("btn-import-hashes").addEventListener("click", importHashes);
  document.getElementById("btn-import-vulns").addEventListener("click", importVulns);
}

export async function load() {
  try {
    current = await api.getConfig();
    fill(current);
  } catch (error) {
    toast(errorText(error), true);
  }
  await Promise.all([loadFacts(), loadLists("hashes"), loadLists("vulns")]);
}

/** The lists imported by hand: known malware hashes and vulnerability advisories. */
const LISTS = {
  hashes: { container: "hash-lists", list: () => api.listHashLists(), remove: (id) => api.removeHashList(id), unit: "hashes" },
  vulns: {
    container: "vuln-lists",
    list: () => api.listVulnLists(),
    remove: (id) => api.removeVulnList(id),
    unit: "fixed vulnerabilities",
  },
};

async function loadLists(kind) {
  const { container: id, list: fetch, remove, unit } = LISTS[kind];
  const container = document.getElementById(id);
  clear(container);
  let lists = [];
  try {
    lists = await fetch();
  } catch (error) {
    container.append(el("div", "empty", errorText(error)));
    return;
  }
  if (lists.length === 0) {
    container.append(el("div", "empty", "No list imported."));
    return;
  }
  for (const list of lists) {
    const card = el("div", "card");
    const main = el("div", "card-main");
    main.append(el("div", "card-title", list.name));
    main.append(el("div", "card-sub", `${formatCount(list.count)} ${unit} · imported ${timeAgo(list.imported_at)}`));
    const actions = el("div", "card-actions");
    actions.append(
      button("Remove", async () => {
        try {
          await remove(list.id);
          loadLists(kind);
        } catch (error) {
          toast(errorText(error), true);
        }
      })
    );
    nameButtons(actions, list.name);
    card.append(main, actions);
    container.append(card);
  }
}

async function importHashes() {
  const chosen = await dialog.open({ multiple: false, title: "Choose a list of SHA-256 hashes" });
  if (!chosen) return;
  toast("Importing the list…");
  try {
    toast(await api.importHashList(chosen, null));
  } catch (error) {
    toast(errorText(error), true);
  }
  loadLists("hashes");
}

async function importVulns() {
  const chosen = await dialog.open({ multiple: false, title: "Choose advisories in the OSV format" });
  if (!chosen) return;
  toast("Importing the advisories…");
  try {
    toast(await api.importVulnList(chosen, null));
  } catch (error) {
    toast(errorText(error), true);
  }
  loadLists("vulns");
}

function fill(config) {
  document.getElementById("api-key").value = "";
  document.getElementById("api-key-hint").textContent = config.api_key_set
    ? `A key is set, ending ${config.api_key_hint}. Type a new one to replace it.`
    : "No key is set. The file scanner is the only module that needs one; everything else works without.";

  document.getElementById("vt-interval").value = config.vt_interval_seconds;
  document.getElementById("vt-budget").value = config.vt_budget_per_scan;
  document.getElementById("scan-paths").value = config.scan_paths.join("\n");
  document.getElementById("max-size").value = config.max_file_size_mb;
  document.getElementById("deep-scan").checked = config.deep_scan;
  document.getElementById("skip-folders").value = config.skip_folders.join("\n");
  document.getElementById("check-packages").checked = config.check_packages;
  document.getElementById("check-system").checked = config.check_system;
  document.getElementById("scan-on-startup").checked = config.scan_on_startup;
  document.getElementById("watch-folders").checked = config.watch_folders;
  document.getElementById("decoy").checked = config.decoy;
  document.getElementById("decoy-port").value = config.decoy_port;
  document.getElementById("auto-quarantine").checked = config.auto_quarantine;
  document.getElementById("auto-threshold").value = config.auto_quarantine_threshold;
  document.getElementById("auto-block").checked = config.auto_block;
  document.getElementById("auto-block-after").value = config.auto_block_after;
  document.getElementById("auth-log").value = config.auth_log_path;
  document.getElementById("login-threshold").value = config.failed_login_threshold;
  document.getElementById("integrity-paths").value = config.integrity_paths.join("\n");
  document.getElementById("refresh-seconds").value = config.connection_refresh_seconds;
  document.getElementById("theme").value = config.theme;

  setAutoRefresh(config.connection_refresh_seconds);
}

function lines(id) {
  return document
    .getElementById(id)
    .value.split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}

/** A number field, or undefined when it is empty so the setting stays as it was. */
function number(id) {
  const text = document.getElementById(id).value.trim();
  if (text === "") return undefined;
  const value = Number(text);
  return Number.isFinite(value) ? value : undefined;
}

async function save(onThemeChange) {
  const update = {
    scan_paths: lines("scan-paths"),
    integrity_paths: lines("integrity-paths"),
    max_file_size_mb: number("max-size"),
    deep_scan: document.getElementById("deep-scan").checked,
    skip_folders: lines("skip-folders"),
    check_packages: document.getElementById("check-packages").checked,
    check_system: document.getElementById("check-system").checked,
    scan_on_startup: document.getElementById("scan-on-startup").checked,
    auto_quarantine: document.getElementById("auto-quarantine").checked,
    auto_quarantine_threshold: number("auto-threshold"),
    auto_block: document.getElementById("auto-block").checked,
    auto_block_after: number("auto-block-after"),
    vt_interval_seconds: number("vt-interval"),
    vt_budget_per_scan: number("vt-budget"),
    connection_refresh_seconds: number("refresh-seconds"),
    decoy_port: number("decoy-port"),
    auth_log_path: document.getElementById("auth-log").value.trim(),
    failed_login_threshold: number("login-threshold"),
    theme: document.getElementById("theme").value,
  };

  try {
    const portChanged = current && update.decoy_port !== undefined && update.decoy_port !== current.decoy_port;
    current = await api.setConfig(update);
    // A decoy already listening moves to the new port at once.
    if (portChanged && current.decoy) await api.setDecoy(true, current.decoy_port);
    fill(current);
    onThemeChange(current.theme);
    document.getElementById("settings-saved").textContent = "Saved.";
    setTimeout(() => {
      document.getElementById("settings-saved").textContent = "";
    }, 2500);
  } catch (error) {
    toast(errorText(error), true);
  }
}

// The key travels on its own, so a stray click on Save cannot wipe it.
async function saveKey() {
  const key = document.getElementById("api-key").value.trim();
  if (!key) {
    toast("Type the key first.", true);
    return;
  }
  try {
    current = await api.setConfig({ virustotal_api_key: key });
    fill(current);
    toast("Key saved. It is kept in a file only you can read.");
  } catch (error) {
    toast(errorText(error), true);
  }
}

async function clearKey() {
  try {
    current = await api.setConfig({ virustotal_api_key: "" });
    fill(current);
    toast("Key removed.");
  } catch (error) {
    toast(errorText(error), true);
  }
}

async function toggleWatcher(event) {
  const enabled = event.target.checked;
  try {
    await api.setWatcher(enabled);
    toast(enabled ? "Watching the scan folders." : "No longer watching.");
  } catch (error) {
    event.target.checked = false;
    toast(errorText(error), true);
  }
  loadFacts();
}

async function toggleDecoy(event) {
  const enabled = event.target.checked;
  try {
    const port = await api.setDecoy(enabled, number("decoy-port"));
    toast(enabled ? `Listening on port ${port}. Nothing is answered.` : "The decoy port is closed.");
  } catch (error) {
    event.target.checked = false;
    toast(errorText(error), true);
  }
  loadFacts();
}

async function toggleWatch(event) {
  const enabled = event.target.checked;
  try {
    showWatch(await api.setBackgroundWatch(enabled));
    toast(enabled ? "The background watch is on, now and at every login." : "The background watch is off.");
  } catch (error) {
    event.target.checked = !enabled;
    toast(errorText(error), true);
  }
}

function showWatch(watch) {
  document.getElementById("background-watch").checked = watch.enabled;
  document.getElementById("background-watch-status").textContent = !watch.enabled
    ? "Off. When on, a small process of yours checks each new file in the scan folders with the rules, your indicators and known hashes, and looks at new connections every few seconds. It notifies and blocks nothing."
    : watch.running
      ? "On and running. Notifications come for a file that matches, an address among your indicators, or a program using the network for the first time. The next scan lists what it saw."
      : "On, but not running now. It starts at the next login.";
}

async function saveSchedule() {
  const choice = document.getElementById("schedule-frequency").value;
  try {
    const status = await api.setSchedule(choice !== "off", choice === "off" ? null : choice);
    showSchedule(status);
    toast(choice === "off" ? "Scheduled scan switched off." : `Scheduled scan set to ${choice}.`);
  } catch (error) {
    toast(errorText(error), true);
  }
}

function showSchedule(schedule) {
  const node = document.getElementById("schedule-status");
  const select = document.getElementById("schedule-frequency");

  if (!schedule.supported) {
    node.textContent = "This system has no systemd user session, so a scheduled scan cannot be installed from here.";
    select.disabled = true;
    return;
  }

  select.value = schedule.enabled && schedule.frequency ? schedule.frequency : "off";
  node.textContent = schedule.enabled
    ? `On${schedule.next_run ? `. Next: ${schedule.next_run}` : "."} The scan runs without a window and sends a notification only when something new needs attention.${schedule.other_program ? ` It runs another copy of the program, ${schedule.other_program}: save the schedule again to run this one.` : ""}`
    : "Off. A scheduled scan runs the same checks in the background and notifies you only when something new is found.";
}

/** One line per protection: whether it is on, and what that means. */
function showProtections(list) {
  const node = document.getElementById("protections");
  clear(node);
  for (const item of list) {
    const row = el("li", item.on ? "is-on" : "is-off");
    row.append(el("span", "protection-state", item.on ? "on" : "off"), " ", el("strong", null, item.name), el("span", null, ` ${item.detail}`));
    node.append(row);
  }
}

async function loadFacts() {
  const list = document.getElementById("system-facts");
  clear(list);

  let info;
  try {
    info = await api.systemInfo();
  } catch (error) {
    list.append(el("dt", null, "error"), el("dd", null, errorText(error)));
    return;
  }

  showSchedule(info.schedule);
  showWatch(info.background_watch);
  showProtections(info.protections || []);

  const facts = [
    ["version", info.version],
    ["system", info.system],
    ["database", info.database_path],
    ["configuration", info.config_path],
    ["quarantine", info.quarantine_path],
    ["files in cache", formatCount(info.cached_files)],
    ["detection rules", `${formatCount(info.rule_count)}, version ${info.rules_version}`],
    [
      "your own rules",
      info.own_rule_files > 0
        ? `${formatCount(info.own_rule_files)} file(s) in ${info.own_rules_dir}`
        : `none; YARA files put in ${info.own_rules_dir} are run with every scan`,
    ],
    [
      "your indicators",
      info.indicator_count > 0
        ? `${formatCount(info.indicator_count)} in ${info.indicators_path}`
        : `none; hashes, file names, paths and addresses, one per line, go in ${info.indicators_path}`,
    ],
    ["files in quarantine", formatCount(info.quarantined_files)],
    ["geolocation data", info.geoip_available ? info.geoip_path : "not installed, so connections show no place"],
    [
      "firewall",
      info.firewall_available
        ? info.firewall_note
        : `${info.firewall_note} is not available, so blocking an address will not work`,
    ],
    [
      "administrator rights",
      info.elevation_available
        ? info.elevation_note
        : `not available: ${info.elevation_note}. Blocking an address and closing a connection need it.`,
    ],
    ["confinement", info.confinement],
    ["decoy port", info.decoy_listening ? `listening on ${info.decoy_listening}` : "off"],
    [
      "folder watcher",
      info.watched_folders.length > 0 ? `watching ${info.watched_folders.join(", ")}` : "off",
    ],
  ];

  for (const [name, value] of facts) {
    list.append(el("dt", null, name), el("dd", null, value));
  }

  if (info.recent_scans.length > 0) {
    const recent = info.recent_scans
      .slice(0, 5)
      .map((scan) => `${formatTime(scan.timestamp)}: ${scan.files_checked} files, ${scan.issues_found} issues`)
      .join("\n");
    list.append(el("dt", null, "recent scans"), el("dd", null, recent));
  }
}
