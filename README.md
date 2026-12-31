# GRT Sentry

A security scanner for the machine it runs on. It opens, checks, shows what it
found, and offers something to do about each thing.

- **One answer for the whole machine.** Files, documents and mail
  attachments, connections, processes and their memory, rootkits, startup
  entries and ways back in, logins, accounts and the logs themselves, browser
  extensions, USB devices, privileged files, system folders, packaged
  programs, the settings that leave a door open, and pending updates.
- **Offline first.** Files are judged by rules that ship with the program, and
  archives are opened and judged too. VirusTotal adds its engines when given a
  key; nothing depends on it.
- **On demand.** Nothing runs in the background unless it is switched on.
- **It remembers.** Every problem carries its history: new in this scan, seen
  in the last five, or set aside. What was set aside stays aside until it
  changes, and a notification comes only for something new.
- **Reversible.** Quarantine before deletion, an undo log, and a firewall it
  drives rather than replaces.
- **Small.** Built for machines with under 4 GB of memory: no framework, no
  resident process unless you switch the background watch on, and a hash
  cache so the second scan is not the first one again.

Ready-made programs for Linux and Windows are attached to each release.
Building and installing: [INSTALL.md](INSTALL.md).

It belongs to the GRT family but is separate from [GRT
Office](https://github.com/Gurtyeahthatguy/GRT.Office), which promises it never
touches the network. This program asks VirusTotal about files, when it has a
key.

## What leaves the machine

| What | Where | When |
|---|---|---|
| The SHA-256 of a file, 64 characters that cannot be turned back into it | VirusTotal | During a scan, if an API key is set |
| The contents of a file | VirusTotal | Only by pressing **Send for analysis** on an issue and confirming |
| Nothing else | | |

Locating an IP address uses a MaxMind database file on disk, not a lookup
service, because a lookup service would learn every address the machine talks
to. There is no telemetry, no update check and no analytics. See
[Checking the claims](#checking-the-claims) for how to confirm that.

## What it checks

**Files.** Reads what is in the download folders and runs it through GRT
Sentry's own rules, 120 of them: reverse shells in every language a Linux
system carries, scripts that download and run something, persistence in cron,
launchers, services, udev and Python's startup files, keys and sudo rules
planted by a script, kernel rootkits and process-hiding libraries, IoT bots,
Windows attacks on Defender, backups, event logs and User Account Control,
stealers of browser passwords, chat tokens, wallets and keystrokes, attack
frameworks such as Mimikatz, Cobalt Strike, Sliver and Metasploit, web shells
and phishing kits, cryptocurrency miners, ransom notes, and the EICAR test
file. The rules are [YARA](src-tauri/rules), run by
[yara-x](https://github.com/VirusTotal/yara-x), and need no network and no key.
Each has, in [rules/samples.txt](src-tauri/rules/samples.txt), a sample it must
find and a lookalike it must leave alone.

**Documents that run something.** Word, Excel and PowerPoint files, old and
new, are opened and their macros read and judged: a macro that runs when the
document opens and starts a program is critical. PDF objects are decoded,
compressed streams included, for JavaScript that runs on opening, a program
launched, or an attachment opened. OneNote files are read for the scripts and
programs embedded in them, shortcuts for the command they hide, RTF files for
objects that update themselves and the Equation Editor exploit. Excel 4
macros, remote templates, the MSDT link and DDE are each a rule.

**Mail attachments.** Thunderbird's and Evolution's mail, Maildir and the
system mailbox are read message by message, and every attachment is decoded
and goes through the rules, the indicators and the known hashes, archives and
documents included. One that could not be checked, such as a zip with a
password, is listed too. A mailbox is read once: later scans read only what arrived
since, and what matched stays listed until the message is deleted in the mail
program. Reading a gigabyte of mail takes about ten seconds and 24 MB.

Archives are opened in memory, never on disk: `.zip` (and `.jar`, `.apk` and
the other formats that are zips underneath), `.tar`, `.gz`, `.xz`, both around a
`.tar` too, and `.7z`. A RAR, bzip2 or Zstandard archive is not opened, and the
scan says so, except for the distribution's own in `/usr/lib` and `/usr/share`.
Every file inside is hashed and run through the rules, and an archive inside an
archive is opened in turn, three levels down. A file that unpacks to more than
two hundred times its compressed size is a decompression bomb and is reported
as one, without being unpacked. Whatever a limit or a password kept from view
is reported too, never skipped in silence.

With a VirusTotal key, each file's hash is also looked up: ten or more engines
is treated as malicious, one to nine as worth deciding about, and a file nobody
has ever seen as neither. A file whose size and modification time have not
changed since last time is not read again.

Folders full of generated files are skipped: `.git`, `node_modules`, `.cache`,
`__pycache__`, `.venv`, and any folder holding a `CACHEDIR.TAG`, which Cargo,
pip and most build tools leave in their output. The list is in Settings.

**Connections.** Reads the open sockets, matches each to the process that owns
it, and marks the addresses this machine has never talked to before. Each
remote address gets a place from the offline GeoLite2 database. A new address
is never an alarm on its own: visiting a site for the first time is what a
browser is for.

**Pending updates.** Lists what the system's package tool has a newer version
for. It installs nothing: it shows the list and the command.

**Processes.** Every process this user may inspect, and where its program
lives: deleted from the disk, held only in memory, or in a temporary folder
anyone can write to. A program still running the version an update replaced
is told apart and mentioned once, as a reminder. A program whose file is gone
is read back from memory and judged by the rules.

**Code put into running programs.** A library loaded from a deleted file with
no newer copy beside it, from a file that only ever existed in memory, or from
a temporary folder; `LD_PRELOAD` in one process's environment pointing outside
the system's folders. Run as root, the memory itself is read: executable
memory that no file backs is normal for every JIT, from browsers to GNOME
Shell, so it is reported only when a whole program sits in it or when a rule
matches it. Reading another program's memory takes the right to trace it, so
on Linux it is done by a child process under an AppArmor profile of its own,
with no network and nothing to write to, and the main profile never holds
that right.

**Ways back in.** Every key in `authorized_keys`, yours and root's, a script
run at every SSH login, jobs queued with `at`, timers started with
`systemd-run` that no unit file declares, and the lines that set every
session's environment. They join the startup list: what is there at the first
scan is taken as given, and a new key, or a known key given a forced command,
is named.

**Sniffers.** A program holding a packet socket for every protocol, which is
what reading other programs' traffic takes, and an interface in promiscuous
mode. DHCP clients and Wi-Fi supplicants, which open such sockets for one
protocol, and a bridge's ports are told apart; tcpdump and Wireshark are
information.

**Logs that were edited.** An erased record in `wtmp` or `btmp`, a log that
ends in the middle of a record, a log cut short in place rather than rotated,
an archived journal file that changed after journald closed it, and one that
fails `journalctl --verify`. Each archived journal file is verified once, so
the check costs nothing after the first scans.

**Rules over the logs.** The lines written since the last scan go through
[rules written as data](src-tauri/rules/logs.rules): a root shell opened with
sudo, a service enabled, an SSH login with a key never seen before, root
logging in with a password, a burst of crashes, an unsigned kernel module, a
new account, the root password changed, the audit rules removed, a log
emptied by hand. What they find stays listed for seven days, or until it is
set aside. Rules of your own go in `log-rules.txt` in the rules folder, in the
same format.

**USB devices.** Each device is remembered by vendor, product and serial
number. A new one is mentioned, and a new keyboard is a warning: a stick that
types attacks is a keyboard as far as the computer knows.

**Rootkits.** What a rootkit hides is found by asking the kernel twice. A
process that answers at `/proc/PID` but is missing from the listing, a TCP port
that cannot be bound but holds no visible socket, a kernel module in
`/sys/module` that `/proc/modules` leaves out. Modules built outside the
kernel, such as graphics drivers, are recorded once and only a new one is
reported.

**Startup entries.** Desktop entries, user and system services, user and
system cron, the scripts in `/etc/cron.*`, the modules loaded at boot, and each
line of the files a shell reads when it starts. Recorded the first time each
place is read, and afterwards only what is new is reported. A list of forty
legitimate entries says nothing; "this one was not here yesterday" says a lot,
and it stays on the list until it is marked Expected or set aside.
A new line in `.bashrc` is information unless the rules see something in it.

**Logins and accounts.** Counts authentication failures per address in the
last 24 hours, from `/var/log/auth.log` or from the journal, and offers to
block the ones that are clearly knocking. A second account with user ID 0, a
new account that can log in, a user who starts using sudo, and an SSH login at
an hour when the machine has never seen one are each reported.

The automatic response, off until it is switched on in Settings, gathers every
address past a number of failures into one card with one button that blocks
them all for 24 hours, with one password. A scan run as root blocks them
without asking. Either way each block is in the action log and can be lifted
sooner, and an address that is blocked is not offered again.

**Browser extensions.** Firefox and the Chromium family, including the snap
and flatpak builds. An extension that did not come from the store, loaded
unpacked, placed by another program or forced in by a policy, is reported until
it is accepted. One from the store is mentioned when it is new.

**Privileged files.** Set-user-ID, set-group-ID and file capabilities. One on a
program that can be asked to start a shell, such as `find` or an interpreter,
is root for everyone; one no package installed, or in a temporary folder or
the home, is how a machine is kept open. The list of programs that escalate
was written for this program. Nothing is changed.

**System folders.** In `/usr/bin` and `/usr/sbin` every file should come from a
package: one that does not is reported at once. In the parts of `/etc` that
decide who logs in and what runs as root (`sudoers.d`, `pam.d`, `ld.so.conf.d`,
`systemd/system`, the cron folders and a few more), a change is quiet when it
is the package's own version of the file, as after an update, and reported
otherwise. An ordinary file in `/dev`, where only devices belong, is reported by
name; `/dev/shm` is left to the checks on temporary folders.

**Settings that leave a door open.** About fifty checks, each answering what a
setting lets someone do. SSH that lets root or an empty password in, or lets a
login set its own environment; sudo rules that give root without a password or
keep `LD_PRELOAD`; a folder on the search path anyone can write to. Kernel
settings that switch a protection off or start a program as root on every
crash, module load or device event. Account files and `/etc` that others can
change, `/etc/shadow` that everyone can read, an account with no password, a
weak hash, two names for one user, the groups that amount to root. A service,
cron job or library folder that runs as root what someone else can change. PAM
rules that let anyone in or hand typed passwords to a program, `LD_PRELOAD` in
a startup file, a umask that makes new files everyone's, automatic login, keys
and saved passwords in the home folder that others can read, a hosts file that
redirects update sites, package sources installed without a signature check,
NFS and Samba shares open to anyone, a polkit rule that says yes to everything.
On Windows the same idea reads the registry: User Account Control,
AlwaysInstallElevated, a password stored for automatic login, WDigest, what
Winlogon and the LSA start, SMB1, Remote Desktop without Network Level
Authentication, the firewall profiles, Defender, Windows Update and SmartScreen
switched off by policy, a debugger hung on a login-screen program, and the
hosts file.

**System file integrity.** Keeps a hash of a short list of files and says when
one changes, and their permissions, owner and extended attributes, which can
open a file to everyone without changing a byte of it. A system update changes some of them legitimately, so every such
issue offers "this was expected", which makes the new contents the reference.
It also reports a library forced into every process that starts, which is how a
rootkit hides.

**What a program can do.** Look inside, in quarantine, lists what a program or
script is able to do from the functions it imports and the words it carries,
without running it: put code into other programs, record keys, take pictures
of the screen, open a shell for someone at the other end of a connection,
start itself with the system, read saved passwords, encrypt files across the
disk. Ordinary abilities such as using the network come last and in grey.

**Your own rules and indicators.** YARA files in `~/.config/grt-sentry/rules/`
run with every scan, inside archives too. `~/.config/grt-sentry/indicators.txt`
takes hashes, file names, paths and IP addresses, one per line, with a note
after the first space; a match on a file, a running program or a connection is
critical. Both change only when you edit them.

**What changed on the machine.** Every scan records what starts by itself,
the accounts, the installed packages and the files in the scan folders, and
keeps how each differs from the scan before. After a suspicion, "what is
different since Tuesday" has an answer: in the History tab, in a saved
comparison and from `--compare`. These are facts rather than problems, so they
raise no alarm; something added and removed again in between is left out.

**A decoy port.** Off until it is switched on. A port that offers no service
and answers nothing, port 2222 unless another is chosen: nobody was told about
it, so whoever connects is looking at what the machine answers. Each address is
noted at most every ten seconds and reported at the next scan, with a button to
block it. It listens only while the window is open, or while
`grt-sentry --decoy` runs in a terminal, and never as a resident service.

**A background watch.** Off until it is switched on in Settings, and then a
process of your own, never root's, started at every login: a systemd user unit
on Linux, a Run entry on Windows. Each new file in the scan folders goes
through the rules, your indicators and the known hashes as soon as it stops
growing; VirusTotal waits for the next scan. Every five seconds it looks at the
connections. A notification comes for a file that matches, for an address
among your indicators, and for a program that uses the network for the first
time. An address that is merely new does not get one, since a browser meets
hundreds a day. It warns and blocks nothing; what it saw is listed by the next
scan, a file gone since and a connection closed since included. A burst
becomes one notification every thirty seconds, and a change of settings, rules
or indicators is picked up within thirty.

**A saved capture.** GRT Sentry never captures traffic, but it reads a `.pcap`
or `.pcapng` that tcpdump or Wireshark recorded: who talked to whom, on which
port, how much. Every address is compared with your indicators, and a match
joins the Status list like any other problem. Only headers are read.

**Known malware hashes.** Lists of SHA-256 hashes of known malware, which you
download yourself and import in Settings or with `--import-hashes`, such as
the full SHA-256 list MalwareBazaar publishes. They go into a database of
their own, so a list of millions costs tens of megabytes on disk and nothing
in memory, and every file a scan reads is looked up there, inside archives
too. GRT Sentry fetches no list itself, and ships none.

**Known vulnerabilities.** Security advisories in the OSV format, which you
download yourself and import in Settings or with `--import-vulns`, such as the
Debian export of osv.dev (`Debian/all.zip`, about 90 MB, CC-BY 4.0) or its
Ubuntu one. The Debian export, 194,313 fixed ranges, imports in about four
seconds into a 21 MB database.
Each scan compares the installed packages, by source name and with dpkg's own
version order, with the advisories for this release, and names the packages a
published fix has not reached. Only fixed advisories are kept, so an up to
date system says nothing, and a list older than six weeks says so.

**Packaged programs.** dpkg keeps an MD5 of every file it installs and rpm a
SHA-256. Each program in `bin` and `sbin`, each library in the folders every
program loads them from, and each PAM module, which decides who may log in, is
compared with that record. A replaced `ls` or `libc` is found with no network
and no signatures. Configuration files are left out, since editing them is what
they are for. Only files whose size or change time moved are read again: the
first scan reads a few gigabytes, the next ones cost a few milliseconds.

## Linux and Windows

The two builds are the same program. What differs is who answers the questions.
Where Windows cannot answer one, the table says so instead of pretending.

| | Linux | Windows |
|---|---|---|
| Files, rules, archives, VirusTotal, quarantine, trusted list | the same | the same |
| Open connections | `/proc/net` | the Win32 socket table, **TCP only** |
| Close one connection | `ss --kill` | `SetTcpEntry`, **IPv4 TCP only** |
| Block an address | an nftables set | a Defender Firewall rule |
| Block for 24 hours | an nftables set whose elements time out | a firewall rule the first elevated scan after the day removes |
| Stop a process | SIGTERM | `taskkill` |
| Failed logins | `/var/log/auth.log` or the journal | Security event log, event 4625 |
| New accounts, new administrators | `/etc/passwd`, sudo in the log | events 4720 and 4732, read by field name so a translated Windows reads the same |
| Programs that run unsigned from the profile | **not checked**: Linux programs carry no signature | Authenticode, without the network |
| The resident antivirus | none to ask | Defender: switched off, real-time protection off, signatures older than a week |
| Confinement | the AppArmor profile in the `.deb` | libraries only from this machine, System32 first; nothing like AppArmor exists for a desktop program |
| Startup entries | desktop files, user units, cron | Run keys, Startup folder, scheduled tasks |
| Pending updates | `apt`, security pocket only | `winget`, every pending upgrade |
| Known vulnerabilities | Debian and Ubuntu, from imported OSV advisories | **not checked**: no advisories to match installed programs against |
| Mail attachments | Thunderbird, Evolution, Maildir, `/var/mail` | Thunderbird |
| Code put into programs | maps, `LD_PRELOAD`, and as root the memory, through a confined child | private executable memory, as administrator |
| Ways back in | `authorized_keys`, `~/.ssh/rc`, `at`, transient timers, session environment | the OpenSSH key files |
| Sniffers, edited logs, rules over the logs | checked | **not checked** |
| New USB devices | sysfs | the registry's `Enum` keys, keyboards through `kbdhid` |
| Forced libraries | `/etc/ld.so.preload` | `AppInit_DLLs` |
| Packaged programs | dpkg or rpm records | **not checked**: Windows keeps no record to compare against |
| Processes | `/proc` | the process list, each program's path and signature |
| What changed between scans | files, startup entries, accounts, dpkg or rpm packages | files, startup entries, local accounts, installed programs |
| Hidden processes, ports, modules | compared against `/proc` and `/sys` | **not checked**: no second listing to compare |
| Privileged files, system folders, SSH, sudo, PATH | checked | **not checked** |
| Settings that leave a door open | kernel, permissions, accounts, PAM, services, package sources, shares | the registry and the hosts file |
| Browser extensions | Firefox, Chrome, Chromium, Brave, Edge, Vivaldi | the same |
| Scheduled scan | systemd user timer | Task Scheduler |
| Background watch | systemd user unit | a Run entry in the user's registry |
| Notifications | `notify-send` | a toast, under GRT Sentry's name when installed |
| Administrator rights | `pkexec`, asked for per action | the whole program runs elevated, or not |

Windows has no per-command authentication dialog, so blocking an address,
closing a connection and reading the security log need GRT Sentry to have been
started with **Run as administrator**. It says so rather than failing quietly,
and everything else works without it.

**On Windows, only the machines have looked.** Every push runs a job on a
Windows runner, as administrator, that closes a real connection with
`SetTcpEntry`, adds and removes firewall rules both ways, lists a Run value
with spaces in its name and a scheduled task, checks a signed and an unsigned
program, asks Defender, reads a failed logon from the Security log, switches
the background watch on and off, and then scans a profile with EICAR, a zip, a
Run value, a task and an unsigned program running from it planted, each of
which must be named. The window and the notifications have never been seen
by a person on Windows. Treat it as a build to try rather than one to rely
on, and say so in an issue if something does not behave.

## Using it

**The first scan** runs when the window opens. It hashes what is in the scan
folders, reads the open connections, checks for updates, and records what
starts automatically and what the watched system files contain. That first run
reports almost nothing: it is establishing what normal looks like. From the
second scan onwards it reports what changed.

**The Status tab** is the answer. Green means nothing above information was
found. Otherwise every problem is a card: what it is, where it is, whether it
is new or how many scans have reported it, and a row of buttons. Destructive
buttons ask for confirmation.

| Problem | What is offered |
|---|---|
| A file engines flag | Quarantine, Delete, Trust this file, Set aside |
| A file a rule matches, or an archive with one inside | Quarantine, Delete, Trust this file, Set aside |
| An archive a limit or a password kept from view | Quarantine, Delete, Trust this file, Set aside |
| A file nobody has seen | Send for analysis, Trust this file, Set aside |
| A connection | Close connection, Stop process, Block address, Trust, Set aside |
| Failed logins from an address | Block address, Expected, Set aside |
| Addresses past the automatic response's limit | Block for 24 hours, Set aside |
| A changed system file | This was expected, Set aside |
| A system program that differs from its package | This was expected, Set aside |
| A process running from somewhere odd | Stop process, Set aside |
| A new kernel module, extension, account or privileged file | Expected, Set aside |
| A changed file in a watched system folder | This was expected, Set aside |
| Unreadable sudo rules | Read with administrator rights, Set aside |
| Pending updates | Show the whole list, Set aside |
| A new startup entry | Expected, Set aside |

Quarantine, Delete, Send for analysis and Save as evidence act on a file only
while it still holds the contents the scan reported. A file swapped since, or
a link put in its place, is refused with a request to scan again, so nothing
is moved, deleted or sent that nobody looked at.

**Set aside** moves a card to a folded list at the bottom. It no longer counts
towards the verdict, and later scans keep it there for as long as it stays the
same: a file until its contents change, an address, a startup entry or a
setting until it is a different one. *Bring back* undoes it. **Trust** is
stronger: a trusted file or address stops being reported at all.

**Save as evidence** on any card writes a zip with what was found, what GRT
Sentry did about it, the log lines that mention it and the files it is about.
The files go in encrypted with the password `infected`, the usual convention
for passing samples on, so no antivirus deletes the archive on the way and
nobody opens a sample by mistake. Every entry carries the same date and
permissions, so the archive says nothing about the machine beyond what is in
it.

**The Connections tab** is the full list of open sockets, with the process that
owns each one and where the remote address is announced from. *Close* ends one
connection; *Block address* adds the address to the firewall; *Trust* stops it
being reported. The filter box matches process names, addresses and places. *Read a capture* opens a saved `.pcap` or
`.pcapng` and lists its conversations, biggest first, with any address from
your indicators at the top.

An unwanted connection has three answers, in increasing order of force:

1. **Close connection** ends this conversation. The program stays running and
   can open another one immediately.
2. **Block address** adds it to the firewall. Nothing reaches it until it is
   unblocked.
3. **Stop process** asks the program that opened it to stop.

**The Quarantine tab** holds the files that were moved out of the way, the log
of everything GRT Sentry has done, and the lists of trusted files and trusted
addresses. *Look inside* reads a quarantined file without running it: what the
bytes say it is, and whether its name pretends otherwise, its SHA-256 and MD5,
its entropy, the readable strings with addresses and commands picked out, and
the rules it matches. *Save as evidence* writes the same zip as on a card.
*Put back* restores a file to its original path, contents and permissions.
*Undo* on a log line reverses a block or a quarantine. Nothing here deletes
anything until *Delete for good* is pressed.

**The History tab** lists past scans. Each one opens as a report, plain text to
read, print or send. *What changed* compares it with the scan before and
*Since then* with the latest: which problems appeared and went, and what
changed on the machine itself. The latest hundred scans keep everything they
found.

**The Settings tab** holds the API key, the folders to scan and to skip, the
thresholds, the package check and the scheduled scan. At the bottom it lists where everything lives and whether
the optional pieces are present.

**A scheduled scan** runs the same checks without a window and notifies only
when something new needs attention: what it already said yesterday stays
quiet. Turn it on in Settings.

Keyboard: Ctrl+1 to Ctrl+5 change tab.

## The command line

```
grt-sentry                 open the window
grt-sentry --scan          run a scan without a window and print the result
grt-sentry --status        print the result of the last scan
grt-sentry --report        print the last scan in full, to save or send
grt-sentry --compare       print what changed between the last two scans
grt-sentry --connections   list the active network connections
grt-sentry --decoy         listen on the decoy port until stopped, and print who knocks
grt-sentry --watch         check new files and connections until stopped, and notify
grt-sentry --memory        as root, print what other programs' memory holds, as JSON
grt-sentry --import-hashes FILE [NAME]
                           import a list of known malware SHA-256 hashes
grt-sentry --import-vulns FILE [NAME]
                           import security advisories in the OSV format
grt-sentry --where         print where the data, configuration and quarantine live
```

`--scan` exits 0 when nothing above information was found and 1 when something
was, so it fits into a script; what was set aside does not count. It is also
what the scheduled scan runs.

## Where things are

| What | Linux | Windows |
|---|---|---|
| Database and quarantine | `~/.local/share/grt-sentry/` | `%LOCALAPPDATA%\grt-sentry\` |
| Configuration, including the API key | `~/.config/grt-sentry/config.toml` | `%APPDATA%\grt-sentry\config.toml` |
| Your rules and indicators | `~/.config/grt-sentry/rules/`, `indicators.txt` | `%APPDATA%\grt-sentry\rules\`, `indicators.txt` |

The configuration file is written with mode 0600 on Linux, and on Windows it
inherits the profile's own permissions. Quarantined files are renamed to a
random identifier with no extension and stripped of what permissions the system
allows. Restoring one puts back its original path, contents and permissions; if
something else has taken that name, it is restored beside it rather than over
it.

## Checking the claims

```bash
./scripts/check-build.sh src-tauri/target/release/grt-sentry
```

Reads the release binary and reports absolute build paths, contactable
addresses, telemetry libraries, debug symbols and anything shaped like an
embedded credential. The addresses it tolerates are in
[scripts/allowed-strings.txt](scripts/allowed-strings.txt), each with a written
reason.

```bash
./scripts/check-network.sh src-tauri/target/release/grt-sentry
```

Runs the program under `strace` and lists every address it opened a socket to.
Use it normally, close it, read the list. The expected answer is VirusTotal
during a scan and nothing else.

```bash
cd src-tauri && cargo test
```

396 tests, and 17 more run by hand or by the Windows job. Among them: with no key and no network, EICAR is found on its own
and inside a zip; a zip, a gzip and a tar.gz bomb are each stopped and named,
and an honest log file that compresses well is not; a replaced program in a fake
dpkg tree is found and an untouched one is not; every rule has a sample it must
match and the benign lookalikes it must not, such as the rustup installer line
and a port check through `/dev/tcp`; a file is re-hashed when its size or
modification time change and skipped when they do not; VirusTotal requests are
exactly the configured interval apart; a quarantined file crossing a filesystem
boundary is copied, verified against its hash and only then removed; and a scan
where every module is unavailable still produces a result; a module that hides
from /proc/modules, a second root account, a sudo rule without a password, a
command linked into /tmp, a Firefox extension sideloaded by another program and
a `.bashrc` line that opens a reverse shell are each found, and an update that
ships a new version of a PAM file is not reported; EICAR set aside in one scan
is still aside in the next and not called new, while the same file with new
contents is; a notification comes only for something new; an evidence archive
opens without a password except for its samples, and holds no real date; a
pcap and a pcapng of the same packets give the same conversations; and
failed logins from a trusted address or from the local network are never
offered for blocking. No malware sample is
stored anywhere: EICAR is built at run time, and the rest are a line or two of
text.

```bash
./scripts/check-false-positives.sh
```

Runs the rules and the archive reader over every file under `/usr`, `/etc` and
`/opt` and counts what they would report, then every system check twice on the
machine it runs on. The budget for a clean machine is zero in both, and the
first half is checked on every push. The second scan may not report anything
new either, pending updates and failed logins included: those describe the
machine's real life, and the history already knows them. On a desktop Debian install:
190,000 files, 9 GB and 177,000 archive members in 83 seconds, no alarms, and
171 MB of memory at the peak.

A home made up of half a million files, 116,000 of them programs, scripts,
archives and documents, is scanned the first time in 36 seconds and the
second in under two, with 133 MB at the peak; the test that builds it is
`half_a_million_files_stay_within_the_budget`, run by hand.

Every push also runs `cargo-deny`, `cargo-audit` and `npm audit` against known
vulnerabilities, licences and sources (what passes, and why, is in
[src-tauri/deny.toml](src-tauri/deny.toml)), builds the same commit twice
and requires the same binary byte for byte
([scripts/check-reproducible.sh](scripts/check-reproducible.sh)), and runs the
Windows job above. A release attaches a CycloneDX SBOM for each system,
listing every crate with its licence and checksum and every rule file with its
hash. The `.deb` of a version named in
[scripts/release-deb.sha256](scripts/release-deb.sha256) is the file the GRT OS
images hold, built outside GitHub and checked against that hash. The release
signs `SHA256SUMS` with the Ed25519 key in
[release-key.pem](release-key.pem), whose SHA-256 over the DER form is
`8d106d8688f5e6f4c9163ccde81b2dc35e93f121fd45fb6973be5097fbbcf989`:

```bash
openssl pkeyutl -verify -pubin -inkey release-key.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
```

```bash
./scripts/check-weight.sh
```

Holds the binary and every package to [scripts/weight-budget.txt](scripts/weight-budget.txt).
The rules engine is most of the weight: yara-x compiles rules to WebAssembly and
brings wasmtime to run them.

To look at the interface without building anything:

```bash
./scripts/preview-ui.sh
```

## Limits

- A scanner that arrives after the fact takes the machine as it finds it. The
  first run records what starts automatically and what the system files contain
  now. On a machine already suspected of being compromised, investigate from
  outside it.
- The rules are about a hundred and twenty, written for this program to catch
  the shapes attacks keep taking. They are not a signature database and name
  only a few tool families. Something new and careful will match none of them.
- Reading memory is a sample, not a full picture: at most 128 MB a process and
  a gigabyte a scan, executable memory only, and only as root.
- VirusTotal knows about files, not behaviour. New malware is a file nobody has
  seen, which this reports as exactly that: an absence of information, not a
  clean bill of health.
- The package check covers programs, shared libraries and PAM modules, not the
  plugins a program keeps in a folder of its own. Root can also rewrite the
  package records it compares with.
- Of the programs waiting for connections from the network only SSH is judged,
  and on Linux nothing says that the system's firewall is off.
- An ordinary user sees only part of the machine: processes of other users,
  `/etc/sudoers` and `/etc/sudoers.d` are root's, and TCP ports below 1024
  cannot be probed. `sudo grt-sentry --scan` sees all of it.
- A rootkit in the kernel can lie to both listings at once. What is compared
  here catches the ones that lie to one, which is most of them; for the rest,
  boot from a live USB and look from outside.
- The geolocation says where the network announcing an address is registered.
  That is a data centre or a provider, not a person and not a street.
- Blocking an address cuts it off both ways: this machine does not reach it,
  and it does not reach this machine. On Linux a restart empties the firewall:
  the `.deb` and `.rpm` put the blocks back at startup, and otherwise the next
  scan offers to. Restarting the nftables service is followed by the same
  service; a `flush ruleset` typed by hand is not.
- On Windows a block made before 1.0 is outbound only, until it is removed
  and made again. On Windows a
  firewall rule cannot expire, so the first scan run as administrator after the
  day removes it.
- The password on an evidence archive is a convention, not protection: anyone
  who knows it can open the files, and the archive's encryption is the old zip
  kind every tool can read.
- On Windows the connections list is TCP only, and only IPv4 TCP connections
  can be closed. This stays so: the UDP table Windows exposes holds the local
  end and the process but never the peer, and the only public call that ends
  a connection, `SetTcpEntry`, takes an IPv4 row. Seeing UDP peers would take
  a packet driver, which this program does not install. An unwanted IPv6
  connection is answered by blocking the address or stopping the process.
- A Windows program signed through a system catalog rather than in its own
  file reads as unsigned, so only programs under the user's profile are
  checked, where catalogs do not reach.

## People

- Max Hughes ([MaxHughesAnCap](https://github.com/MaxHughesAnCap)), creative collaborator.
- [sofialas](https://github.com/sofialas), design.

## Licence

MIT. See [LICENSE](LICENSE).

The GeoLite2 data, if installed, is MaxMind's and carries its own terms.
