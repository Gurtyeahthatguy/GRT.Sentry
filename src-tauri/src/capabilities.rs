//! What a program is able to do, from the functions it imports and the
//! strings it carries, without running it.
//!
//! Each capability needs every word of one of its sets: `VirtualAllocEx`
//! alone is a debugger, with `WriteProcessMemory` and `CreateRemoteThread` it
//! is code put into another program. Words match whole, case ignored, so
//! `connect` does not match inside `disconnected`.

use memchr::memmem;
use serde::Serialize;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Capability {
    pub name: &'static str,
    /// The words that showed it, from the first set that matched.
    pub evidence: Vec<&'static str>,
    /// Common in ordinary programs, and listed after the rest.
    pub ordinary: bool,
}

struct Rule {
    name: &'static str,
    ordinary: bool,
    sets: &'static [&'static [&'static str]],
}

const RULES: &[Rule] = &[
    Rule {
        name: "Puts code into other running programs",
        ordinary: false,
        sets: &[
            &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
            &["VirtualAllocEx", "WriteProcessMemory", "QueueUserAPC"],
            &["NtUnmapViewOfSection", "WriteProcessMemory", "SetThreadContext"],
            &["PTRACE_POKETEXT"],
        ],
    },
    Rule {
        name: "Records what is typed",
        ordinary: false,
        sets: &[&["SetWindowsHookExA", "GetAsyncKeyState"], &["SetWindowsHookExW", "GetAsyncKeyState"], &["GetAsyncKeyState", "GetForegroundWindow"], &["/dev/input/event"], &["XQueryKeymap"], &["keylogger"]],
    },
    Rule {
        name: "Takes pictures of the screen",
        ordinary: false,
        sets: &[&["BitBlt", "GetDesktopWindow", "CreateCompatibleBitmap"], &["XGetImage", "XGetWindowAttributes"], &["CopyFromScreen"]],
    },
    Rule {
        name: "Opens a shell for someone at the other end of a connection",
        ordinary: false,
        sets: &[&["WSASocketA", "CreateProcessA", "cmd.exe"], &["WSASocketW", "CreateProcessW", "cmd.exe"], &["socket", "connect", "dup2", "sh -i"], &["socket", "connect", "dup2", "bash -i"]],
    },
    Rule {
        name: "Starts itself when the computer or the session starts",
        ordinary: false,
        sets: &[
            &["CurrentVersion\\Run"],
            &["schtasks"],
            &["CreateServiceA"],
            &["CreateServiceW"],
            &[".config/autostart"],
            &["crontab"],
            &["/etc/rc.local"],
            &["systemctl enable"],
            &["/etc/systemd/system/"],
            &["LaunchAgents"],
        ],
    },
    Rule {
        name: "Reads passwords saved by browsers",
        ordinary: false,
        sets: &[&["Login Data", "CryptUnprotectData"], &["logins.json", "key4.db"], &["Login Data", "Local State"]],
    },
    Rule {
        name: "Reads the system's password hashes",
        ordinary: false,
        sets: &[&["/etc/shadow"], &["SAM", "SYSTEM", "reg save"], &["lsass"]],
    },
    Rule {
        name: "Encrypts files across the disk",
        ordinary: false,
        sets: &[
            &["FindFirstFileW", "FindNextFileW", "CryptEncrypt"],
            &["FindFirstFileW", "FindNextFileW", "BCryptEncrypt"],
            &["opendir", "readdir", "EVP_EncryptInit_ex", "rename"],
            &["your files have been encrypted"],
        ],
    },
    Rule {
        name: "Deletes backups and restore points",
        ordinary: false,
        sets: &[&["vssadmin"], &["wbadmin"], &["shadowcopy"], &["bcdedit"]],
    },
    Rule {
        name: "Switches off security tools or the firewall",
        ordinary: false,
        sets: &[&["Set-MpPreference"], &["DisableRealtimeMonitoring"], &["netsh advfirewall"], &["setenforce 0"], &["ufw disable"], &["iptables -F"]],
    },
    Rule {
        name: "Checks whether it is being watched or run in a virtual machine",
        ordinary: false,
        sets: &[&["IsDebuggerPresent", "CheckRemoteDebuggerPresent"], &["VBoxService"], &["vmtoolsd"], &["TracerPid"], &["PTRACE_TRACEME"], &["sandboxie"]],
    },
    Rule {
        name: "Mines cryptocurrency",
        ordinary: false,
        sets: &[&["stratum+tcp"], &["stratum+ssl"], &["xmrig"], &["randomx"]],
    },
    Rule {
        name: "Sends data to a chat bot",
        ordinary: false,
        sets: &[&["api.telegram.org"], &["discord.com/api/webhooks"], &["discordapp.com/api/webhooks"]],
    },
    Rule {
        name: "Hides files or processes",
        ordinary: false,
        sets: &[&["ld.so.preload"]],
    },
    Rule {
        name: "Raises its own privileges",
        ordinary: false,
        sets: &[&["AdjustTokenPrivileges", "SeDebugPrivilege"], &["ImpersonateLoggedOnUser"], &["pkexec"]],
    },
    Rule {
        name: "Reads and changes the clipboard",
        ordinary: false,
        sets: &[&["GetClipboardData", "SetClipboardData"], &["xclip"], &["wl-paste", "wl-copy"]],
    },
    Rule {
        name: "Downloads files",
        ordinary: true,
        sets: &[&["URLDownloadToFileA"], &["URLDownloadToFileW"], &["InternetOpenUrlA"], &["InternetOpenUrlW"], &["WinHttpOpen"], &["curl_easy_perform"], &["wget"], &["Invoke-WebRequest"]],
    },
    Rule {
        name: "Uses the network",
        ordinary: true,
        sets: &[&["WSAStartup"], &["socket", "connect"], &["getaddrinfo"]],
    },
    Rule {
        name: "Runs other programs",
        ordinary: true,
        sets: &[&["CreateProcessA"], &["CreateProcessW"], &["ShellExecuteA"], &["ShellExecuteW"], &["WinExec"], &["execve"], &["execvp"], &["popen"], &["system"]],
    },
    Rule {
        name: "Encrypts or decrypts data",
        ordinary: true,
        sets: &[&["CryptEncrypt"], &["BCryptEncrypt"], &["EVP_EncryptInit_ex"], &["AES_encrypt"], &["chacha20"]],
    },
    Rule {
        name: "Loads code while it runs",
        ordinary: true,
        sets: &[&["LoadLibraryA", "GetProcAddress"], &["LoadLibraryW", "GetProcAddress"], &["dlopen", "dlsym"]],
    },
];

fn word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether a word appears whole, in bytes already lower-cased.
fn has(lower: &[u8], token: &str) -> bool {
    let needle = token.to_ascii_lowercase();
    let needle = needle.as_bytes();
    let starts_word = needle.first().is_some_and(|&b| word(b));
    let ends_word = needle.last().is_some_and(|&b| word(b));
    memmem::find_iter(lower, needle).any(|at| {
        let before = at.checked_sub(1).map(|i| lower[i]);
        let after = lower.get(at + needle.len()).copied();
        // Windows imports come as Name, NameA and NameW.
        let after_ok = !ends_word || after.is_none_or(|b| !word(b) || ((b == b'a' || b == b'w') && lower.get(at + needle.len() + 1).is_none_or(|&c| !word(c))));
        (!starts_word || before.is_none_or(|b| !word(b))) && after_ok
    })
}

/// The capabilities of a program, from its bytes; meant for programs and
/// scripts, since any long text names some of these words.
pub fn of(data: &[u8]) -> Vec<Capability> {
    let lower = data.to_ascii_lowercase();
    let mut out: Vec<Capability> = RULES
        .iter()
        .filter_map(|rule| {
            let set = rule.sets.iter().find(|set| set.iter().all(|token| has(&lower, token)))?;
            Some(Capability { name: rule.name, evidence: set.to_vec(), ordinary: rule.ordinary })
        })
        .collect();
    out.sort_by_key(|c| c.ordinary);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(data: &[u8]) -> Vec<&'static str> {
        of(data).into_iter().map(|c| c.name).collect()
    }

    #[test]
    fn imports_make_a_capability_only_together() {
        let injector = b"\0KERNEL32.dll\0VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0LoadLibraryA\0GetProcAddress\0";
        assert_eq!(names(injector), vec!["Puts code into other running programs", "Loads code while it runs"]);
        assert!(names(b"\0VirtualAllocEx\0ReadProcessMemory\0").is_empty());
    }

    #[test]
    fn words_match_whole_and_with_their_a_or_w() {
        assert!(has(b"\0setwindowshookexw\0", "SetWindowsHookEx"));
        assert!(!has(b"disconnected", "connect"));
        assert!(!has(b"systematic", "system"));
        assert!(has(b"call system(cmd)", "system"));
        assert!(has(b"run /etc/shadow now", "/etc/shadow"));
    }

    #[test]
    fn a_reverse_shell_and_its_persistence_are_named() {
        let elf = b"\x7fELF\0socket\0connect\0dup2\0execve\0/bin/sh -i\0@reboot /tmp/.x\0crontab\0";
        let found = names(elf);
        assert_eq!(found[..2], ["Opens a shell for someone at the other end of a connection", "Starts itself when the computer or the session starts"]);
        assert!(found.contains(&"Runs other programs"));
        let first = &of(elf)[0];
        assert_eq!(first.evidence, vec!["socket", "connect", "dup2", "sh -i"]);
        assert!(!first.ordinary);
    }

    /// Counts what the programs in GRT_CAP_DIR are said to do: --ignored --nocapture.
    #[test]
    #[ignore]
    fn survey() {
        use std::io::Read;
        let dir = std::env::var("GRT_CAP_DIR").unwrap_or_else(|_| "/usr/bin".into());
        let mut counts: std::collections::BTreeMap<&str, Vec<String>> = Default::default();
        let mut files = 0;
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let Ok(file) = std::fs::File::open(entry.path()) else { continue };
            let mut data = Vec::new();
            if file.take(16 << 20).read_to_end(&mut data).is_err() || !data.starts_with(b"\x7fELF") {
                continue;
            }
            files += 1;
            for capability in of(&data).into_iter().filter(|c| !c.ordinary) {
                counts.entry(capability.name).or_default().push(format!("{} {:?}", entry.file_name().to_string_lossy(), capability.evidence));
            }
        }
        println!("{files} programs");
        for (name, list) in counts {
            println!("{} {name}: {}", list.len(), list.iter().take(8).cloned().collect::<Vec<_>>().join("; "));
        }
    }

    #[test]
    fn an_ordinary_program_shows_only_ordinary_things() {
        let tool = b"\x7fELF\0socket\0connect\0getaddrinfo\0dlopen\0dlsym\0printf\0";
        assert!(of(tool).iter().all(|c| c.ordinary));
    }
}
