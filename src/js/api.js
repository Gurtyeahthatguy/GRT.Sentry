// The only place that talks to the backend.
//
// Nothing here reaches the filesystem or the network. The webview has no
// permission to, and neither the HTTP nor the shell plugin is compiled into
// the binary.

const { invoke } = window.__TAURI__.core;
export const { listen } = window.__TAURI__.event;
export const dialog = window.__TAURI__.dialog;

export const api = {
  quickScan: () => invoke("quick_scan"),
  fullScan: (paths) => invoke("full_scan", { paths }),
  cancelScan: () => invoke("cancel_scan"),
  currentStatus: () => invoke("current_status"),
  scanFile: (path) => invoke("scan_file", { path }),

  listConnections: () => invoke("list_connections"),
  closeConnection: (socket) => invoke("close_connection", { socket }),
  blockAddress: (ip) => invoke("block_address", { ip }),

  resolveIssue: (issueId, action, note) => invoke("resolve_issue", { issueId, action, note }),

  listQuarantine: () => invoke("list_quarantine"),
  restoreFromQuarantine: (id) => invoke("restore_from_quarantine", { id }),
  deleteFromQuarantine: (id) => invoke("delete_from_quarantine", { id }),
  inspectQuarantined: (id) => invoke("inspect_quarantined", { id }),
  exportQuarantineEvidence: (id, path) => invoke("export_quarantine_evidence", { id, path }),
  exportEvidence: (issueId, path) => invoke("export_evidence", { issueId, path }),

  listScans: (limit) => invoke("list_scans", { limit }),
  scanReport: (scanId) => invoke("scan_report", { scanId }),
  exportReport: (scanId, path) => invoke("export_report", { scanId, path }),
  compareScans: (older, newer) => invoke("compare_scans", { older, newer }),
  exportComparison: (older, newer, path) => invoke("export_comparison", { older, newer, path }),

  readCapture: (path) => invoke("read_capture", { path }),

  trustIp: (ip, label) => invoke("trust_ip", { ip, label }),
  untrustIp: (ip) => invoke("untrust_ip", { ip }),
  listTrustedIps: () => invoke("list_trusted_ips"),

  listAllowlist: () => invoke("list_allowlist"),
  removeFromAllowlist: (sha256) => invoke("remove_from_allowlist", { sha256 }),

  listActionLog: (limit) => invoke("list_action_log", { limit }),
  revertAction: (id) => invoke("revert_action", { id }),

  listAutostart: () => invoke("list_autostart"),

  getConfig: () => invoke("get_config"),
  setConfig: (update) => invoke("set_config", { update }),
  systemInfo: () => invoke("system_info"),
  setSchedule: (enabled, frequency) => invoke("set_schedule", { enabled, frequency }),
  setWatcher: (enabled) => invoke("set_watcher", { enabled }),
  setDecoy: (enabled, port) => invoke("set_decoy", { enabled, port }),
  setBackgroundWatch: (enabled) => invoke("set_background_watch", { enabled }),
  importHashList: (path, name) => invoke("import_hash_list", { path, name }),
  listHashLists: () => invoke("list_hash_lists"),
  removeHashList: (id) => invoke("remove_hash_list", { id }),
  importVulnList: (path, name) => invoke("import_vuln_list", { path, name }),
  listVulnLists: () => invoke("list_vuln_lists"),
  removeVulnList: (id) => invoke("remove_vuln_list", { id }),
};
