// SPDX-License-Identifier: MIT
// Linux: more reverse shells, ways back in, ways up to root, and damage.

rule reverse_shell_socat
{
    meta:
        severity = "critical"
        title = "Reverse shell"
        detail = "Uses socat to connect a shell to a remote address, which hands control of this account to whoever is listening there."

    strings:
        $exec = /socat\s[^\n]{0,120}exec:["']?\/?[a-z\/]{0,12}(ba|z|da)?sh\b[^\n]{0,120}tcp(4|6)?(-connect)?:[^\s:]+:[0-9]{1,5}/ nocase
        $reverse = /socat\s[^\n]{0,120}tcp(4|6)?(-connect)?:[^\s:]+:[0-9]{1,5}[^\n]{0,120}exec:["']?\/?[a-z\/]{0,12}(ba|z|da)?sh\b/ nocase

    condition:
        any of them
}

rule reverse_shell_php_cli
{
    meta:
        severity = "critical"
        title = "Reverse shell"
        detail = "A PHP line that opens a connection to a remote address and runs a shell over it."

    strings:
        $sock = /fsockopen\s*\(\s*["'][^"']{3,64}["']\s*,\s*[0-9]{1,5}\s*\)/
        $shell = /(exec|shell_exec|system|passthru|popen|proc_open)\s*\(\s*["']\/bin\/(ba)?sh\s+-i\s*<&\s*[0-9]/

    condition:
        $sock and $shell
}

rule reverse_shell_ruby
{
    meta:
        severity = "critical"
        title = "Reverse shell"
        detail = "A Ruby program that connects to a remote address and runs a shell over that connection."

    strings:
        $socket = "TCPSocket.new"
        $exec = /exec\s*\(?\s*sprintf\s*\(\s*["']\/bin\/(ba)?sh\s+-i\s*<&%d/
        $spawn = /spawn\s*\(\s*["']\/bin\/(ba)?sh["'][^\n]{0,60}:in\s*=>/

    condition:
        $socket and ($exec or $spawn)
}

rule reverse_shell_awk
{
    meta:
        severity = "critical"
        title = "Reverse shell"
        detail = "Uses awk's network files to read commands from a remote address and run them."

    strings:
        $inet = /awk\s[^\n]{0,200}\/inet\/tcp\/0\/[^\/\s]+\/[0-9]{1,5}/
        $run = /\|&?\s*getline/

    condition:
        $inet and $run
}

rule reverse_shell_relay
{
    meta:
        severity = "critical"
        title = "Reverse shell"
        detail = "Feeds a shell from one network connection and sends its output to another, with telnet or openssl. It hands control of this account to whoever is listening."

    strings:
        $telnet = /telnet\s+[^\s|]+\s+[0-9]{1,5}\s*\|\s*\/bin\/(ba)?sh\s*\|\s*telnet\s/
        $openssl = /\/bin\/(ba)?sh\s+-i[^\n]{0,60}\|\s*openssl\s+s_client\s[^\n]{0,40}-connect\s/
        $openssl2 = /openssl\s+s_client\s[^\n]{0,40}-connect\s[^\n|]{0,80}\|\s*\/bin\/(ba)?sh/

    condition:
        any of them
}

rule reverse_shell_node
{
    meta:
        severity = "critical"
        title = "Reverse shell"
        detail = "A Node.js program that connects to a remote address and pipes a shell through the connection."

    strings:
        $net = /require\s*\(\s*["']net["']\s*\)/
        $spawn = /spawn\s*\(\s*["'](\/bin\/)?(ba)?sh["']/
        $connect = /\.connect\s*\(\s*[0-9]{1,5}\s*,/
        $pipe = /\.stdout\.pipe\s*\(/

    condition:
        all of them
}

rule ssh_key_planted_by_script
{
    meta:
        severity = "warning"
        title = "Adds a key that lets someone log in"
        detail = "Appends an SSH public key to an authorized_keys file. Whoever holds the matching private key can then log in as that account without a password, and keeps that way in after every other trace is removed."

    strings:
        $append = /(echo|printf)\s+["']?ssh-(rsa|ed25519|dss)\s+AAAA[A-Za-z0-9+\/]{20,}[^\n]{0,200}>>\s*["']?[~$\/][^\n]{0,60}authorized_keys/

    condition:
        $append
}

rule sudoers_written_by_script
{
    meta:
        severity = "critical"
        title = "Gives itself root without a password"
        detail = "Writes a rule into the sudo configuration that lets an account run anything as root without being asked for a password."

    strings:
        $write = /(echo|printf)\s+["']?[^\n"']{1,64}ALL\s*=\s*\(?[A-Za-z:]*\)?\s*NOPASSWD\s*:\s*ALL["']?\s*(>>|\|\s*(sudo\s+)?tee\s+(-a\s+)?)\s*\/etc\/sudoers/

    condition:
        $write
}

rule root_account_added_by_script
{
    meta:
        severity = "critical"
        title = "Adds a second root account"
        detail = "Creates an account with user ID 0, which is root under another name. It is a way back in that survives a changed root password."

    strings:
        $passwd = /(echo|printf)\s+["']?[a-z_][a-z0-9_-]{0,31}:[^:\n]{0,120}:0:0:[^\n]{0,200}>>\s*\/etc\/passwd/
        $useradd = /useradd\s[^\n]{0,80}-o\s[^\n]{0,40}-u\s*0\b/
        $useradd2 = /useradd\s[^\n]{0,80}-u\s*0\s[^\n]{0,40}-o\b/

    condition:
        any of them
}

rule root_shell_left_behind
{
    meta:
        severity = "critical"
        title = "Leaves a root shell behind"
        detail = "Makes a shell or an interpreter run as root for anyone who starts it, by setting the set-user-ID bit or a capability on it. It is how an intruder keeps root after the first way in is closed."

    strings:
        $suid_shell = /chmod\s+(u\+s|\+s|[46][0-7]{3})\s+["']?\/(bin|usr\/bin)\/(ba|da|z)?sh\b/
        $suid_copy = /cp\s+\/(usr\/)?bin\/(ba|da|z)?sh\s+(\/tmp|\/var\/tmp|\/dev\/shm)\/[^\n]{0,80}\n?[^\n]{0,40}chmod\s+(u\+s|\+s|[46][0-7]{3})\s/
        $cap = /setcap\s+["']?cap_setuid[+=]e?i?p["']?\s+[^\n]{0,40}(python|perl|ruby|node|php|bash|vim)/

    condition:
        any of them
}

rule system_protection_switched_off
{
    meta:
        severity = "warning"
        title = "Switches off the system's protections"
        detail = "Turns off SELinux, AppArmor, the firewall or the audit daemon. An administrator may do one of these while debugging; a script doing two of them is clearing the way for what comes next."

    strings:
        $selinux = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?setenforce\s+0/
        $selinux_cfg = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?sed\s[^\n]{0,40}SELINUX=enforcing\/SELINUX=disabled/
        $apparmor = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?(systemctl\s+(stop|disable)\s+apparmor|service\s+apparmor\s+(stop|teardown)|aa-teardown)/
        $ufw = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?ufw\s+disable/
        $iptables = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?iptables\s+(-F|--flush)\b/
        $firewalld = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?systemctl\s+(stop|disable)\s+firewalld/
        $audit = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?(systemctl\s+(stop|disable)\s+auditd|service\s+auditd\s+stop|auditctl\s+-e\s*0)/

    condition:
        2 of them
}

rule password_file_sent_away
{
    meta:
        severity = "critical"
        title = "Sends the password file away"
        detail = "Reads /etc/shadow, which holds every account's password hash, and sends it over the network, where the passwords can be cracked at leisure."

    strings:
        $send = /(cat|base64|tar\s[^\n]{0,20})\s+\/etc\/shadow[^\n]{0,80}\|\s*(curl|wget|nc|ncat|netcat)\s/
        $upload = /(curl|wget)\s[^\n]{0,120}(--data-binary|--data|-d|-F|--upload-file|-T|--post-file)\s*["']?[^\n]{0,10}@?\/etc\/shadow/

    condition:
        any of them
}

rule container_escape
{
    meta:
        severity = "warning"
        title = "Breaks out of a container onto the host"
        detail = "Enters the namespaces of the host's first process, or mounts the host's root into a privileged container and changes into it. Either way, whatever runs next runs on the host as root."

    strings:
        $nsenter = /nsenter\s+(--target|-t)\s*1\s[^\n]{0,40}(-m\s|--mount)[^\n]{0,60}(\/bin\/)?(ba)?sh/
        $mount = /docker\s+run\s[^\n]{0,200}-v\s*["']?\/:\/[a-z]+[^\n]{0,200}chroot\s+\/[a-z]+/
        $privileged = /docker\s+run\s[^\n]{0,200}--privileged[^\n]{0,200}--pid[= ]host[^\n]{0,200}nsenter\s/

    condition:
        any of them
}

rule runs_without_touching_disk
{
    meta:
        severity = "warning"
        title = "Runs a program without writing it to disk"
        detail = "Loads a program into an anonymous memory file and runs it from there, so that nothing appears among the files for a scanner to find."

    strings:
        $memfd = "memfd_create"
        $exec_fd = /exec[a-z]{0,3}\s*\(\s*f?["']\/proc\/self\/fd\//
        $fexecve = "fexecve"
        $download = /(urlopen|requests\.get|urllib\.request|socket\.socket|http\.client)/

    condition:
        filesize < 1MB and $memfd and ($exec_fd or $fexecve) and $download and not uint32(0) == 0x464C457F
}

rule download_over_bare_socket
{
    meta:
        severity = "warning"
        title = "Downloads with the shell alone"
        detail = "Opens a raw connection with /dev/tcp and speaks HTTP by hand. It is how a script fetches its next stage on a machine with no curl or wget, which is a machine nobody expected to be used this way."

    strings:
        $open = /exec\s+[0-9]{1,2}\s*<>\s*\/dev\/tcp\/[^\/\s]+\/(80|8080|443|8000|8888)\b/
        $get = /(echo|printf)\s+(-e\s+)?["']GET\s+\/[^\n]{0,80}>&\s*[0-9]/

    condition:
        $open and $get
}

rule files_locked_against_repair
{
    meta:
        severity = "warning"
        title = "Locks files so they cannot be put right"
        detail = "Sets the immutable attribute on account, cron or SSH files, so that even root cannot change them until the attribute is lifted. Malware does this to keep its changes in place."

    strings:
        $lock = /chattr\s+(-R\s+)?\+[ai]+\s+[^\n]{0,40}(\/etc\/(passwd|shadow|sudoers|crontab|ld\.so\.preload|rc\.local)|\/var\/spool\/cron|\.ssh\/authorized_keys|\/etc\/cron\.d)/

    condition:
        $lock
}

rule boot_script_appended
{
    meta:
        severity = "warning"
        title = "Adds itself to a file run at boot or login"
        detail = "Appends a command to rc.local, a profile file or the APT hooks, which run on their own at every boot, login or update."

    strings:
        $rc = /(echo|printf)\s[^\n]{0,300}>>\s*\/etc\/(rc\.local|profile|bash\.bashrc|environment)\b/
        $apt = /APT::Update::(Pre|Post)-Invoke[^\n]{0,40}\{[^\n]{0,300}(curl\s|wget\s|\/dev\/tcp\/|base64\s+(-d|--decode)|\bnc\s)/

    condition:
        any of them
}

rule autostart_from_hidden_place
{
    meta:
        severity = "warning"
        title = "Starts at login from a temporary folder"
        detail = "A login item, udev rule or cron line that runs something from /tmp, /var/tmp or /dev/shm. Those folders are writable by everyone and emptied on reboot; software installed properly does not live there."

    strings:
        $desktop = "[Desktop Entry]"
        $exec = /\nExec\s*=\s*["']?(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/
        $udev = /RUN\+?=\s*"(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/
        $reboot = /@reboot\s+[^\n]{0,40}(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/

    condition:
        ($desktop and $exec) or $udev or $reboot
}

rule sudo_password_stolen
{
    meta:
        severity = "critical"
        title = "Steals the sudo password"
        detail = "Replaces sudo with a shell function or alias that asks for the password itself, keeps or sends it, then runs the real sudo so that nothing looks wrong."

    strings:
        $alias = /alias\s+sudo\s*=\s*["'][^"'\n]{0,10}[\/~$][^"'\n]{0,120}["']/
        $function = /(function\s+sudo|\bsudo\s*\(\s*\))\s*\{/
        $read = /read\s+(-[a-z]+\s+)+(["'][^"'\n]{0,80}["']\s+)?[A-Za-z_]+/
        $prompt = /\[sudo\] password for/

    condition:
        ($alias or $function) and $read and $prompt
}

rule commands_sent_away
{
    meta:
        severity = "warning"
        title = "Sends every command typed away"
        detail = "Sets the shell to run something before each prompt that sends the last command to another machine. Everything typed, passwords given on the command line included, leaves the machine."

    strings:
        $prompt = /PROMPT_COMMAND\s*=\s*["'][^\n]{0,200}(curl\s|wget\s|\/dev\/tcp\/|\bnc\s|logger\s+-n\s)/

    condition:
        $prompt
}

rule disk_wiper
{
    meta:
        severity = "critical"
        title = "Erases the whole disk"
        detail = "Overwrites a whole disk or deletes everything from the root down. Run by accident or by an attacker, what it reaches does not come back."

    strings:
        $dd = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?dd\s+if=\/dev\/(zero|urandom|random)\s+of=\/dev\/(sd[a-z]|nvme[0-9]n[0-9]|vd[a-z]|xvd[a-z]|mmcblk[0-9])\b[^0-9p]/
        $shred = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?shred\s[^\n]{0,30}\/dev\/(sd[a-z]|nvme[0-9]n[0-9]|vd[a-z])\b[^0-9p]/
        $rm = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?rm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,3}--no-preserve-root\s+\/(\s|$|\*)/
        $wipefs = /(^|\n|;|&&|\|\||["'`(])[ \t]*(sudo\s+)?wipefs\s+(-a|--all)\s[^\n]{0,30}\/dev\/(sd[a-z]|nvme[0-9]n[0-9]|vd[a-z])\b[^0-9p]/

    condition:
        any of them
}

rule fork_bomb
{
    meta:
        severity = "warning"
        title = "Fork bomb"
        detail = "A shell function that starts two copies of itself, forever, until the machine has no room left for any other program."

    strings:
        $classic = /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/

    condition:
        any of them
}

rule competing_miners_removed
{
    meta:
        severity = "warning"
        title = "Removes other miners and takes their place"
        detail = "Kills a list of known cryptocurrency miners and malware by name. Cryptojacking campaigns do this first, so that the machine's processor is theirs alone."

    strings:
        $kill = /(pkill|killall|kill\s+-9\s+\$\(\s*pgrep)\s+(-9\s+)?(-f\s+)?["']?(kdevtmpfsi|kinsing|xmrig|xmr-stak|minerd|cpuminer|sysupdate|networkservice|watchbog|dbused|kthreaddi|tsm64|ddgs)/
        $chattr = /chattr\s+-[ai]+\s/

    condition:
        #kill >= 3 or (#kill >= 2 and $chattr)
}

rule python_runs_hidden_code
{
    meta:
        severity = "warning"
        title = "Python that runs hidden code"
        detail = "Decodes or decompresses a block of text and runs it as Python, so that what runs cannot be read in the file. Packers for malicious packages do exactly this."

    strings:
        $exec = /exec\s*\(\s*(__import__\s*\(\s*["'](base64|zlib|marshal|codecs)["']\s*\)|base64|zlib|marshal|codecs)\.(b64decode|b32decode|b85decode|decompress|loads|decode)\s*\(/
        $exec2 = /exec\s*\(\s*(zlib\.decompress|marshal\.loads)\s*\(\s*(base64\.)?b64decode\s*\(/

    condition:
        any of them
}

rule perl_runs_hidden_code
{
    meta:
        severity = "warning"
        title = "Perl that runs hidden code"
        detail = "Unpacks a block of hex or base64 and runs it as Perl, so that what runs cannot be read in the file."

    strings:
        $eval = /eval\s*\(?\s*(unpack\s*\(?\s*["'][uHm]\*?["']|pack\s*\(?\s*["']H\*["']|decode_base64\s*\()/

    condition:
        $eval
}

rule startup_file_in_python_path
{
    meta:
        severity = "warning"
        title = "A Python start-up file that runs code"
        detail = "A .pth file whose import line decodes, downloads or starts something. Python runs these lines every time it starts, for every program, which makes them a quiet way to come back."

    strings:
        $line = /import\s+[a-z_][a-z0-9_.]*\s*;[^\n]{0,400}(exec\s*\(|eval\s*\(|b64decode|urlopen|subprocess|os\.system|socket\.)/

    condition:
        filesize < 8KB and $line at 0
}

rule package_install_script_downloads
{
    meta:
        severity = "warning"
        title = "A package that runs a download when installed"
        detail = "A package.json whose install hooks fetch something from the network, decode hidden text or open a shell. Installing such a package is enough to run it; this is how most poisoned packages work."

    strings:
        $scripts = "\"scripts\""
        $hook = /"(pre|post)?install"\s*:\s*"[^"\n]{0,300}(curl\s|wget\s|powershell|\/dev\/tcp\/|base64\s+(-d|--decode)|node\s+-e\s[^"\n]{0,80}https?:\/\/)/

    condition:
        filesize < 64KB and $scripts and $hook
}

rule setup_script_downloads_and_runs
{
    meta:
        severity = "warning"
        title = "A Python package that runs a download when installed"
        detail = "A setup.py that hooks installation to download something and run it. Installing the package with pip runs it, before a single line of the package is used."

    strings:
        $setup = /\bsetup\s*\(/
        $cmdclass = "cmdclass"
        $fetch = /(urlopen|urlretrieve|requests\.get)\s*\(/
        $run = /(exec\s*\(|os\.system\s*\(|subprocess\.(Popen|call|run|check_output)\s*\()/

    condition:
        filesize < 256KB and all of them
}

rule reverse_tunnel_kept_open
{
    meta:
        severity = "warning"
        title = "Keeps a way in open from outside"
        detail = "Starts an SSH tunnel that lets a remote machine reach into this one, without checking whose server it is, from cron, a service or a login file. A machine behind a router becomes reachable to whoever set it."

    strings:
        $ssh = /(ssh|autossh)\s[^\n]{0,200}-[a-zA-Z]*R\s*[0-9]{1,5}:(localhost|127\.0\.0\.1|0\.0\.0\.0)?:?[0-9]{1,5}[^\n]{0,200}/
        $nocheck = /StrictHostKeyChecking=no/
        $background = /(-[a-zA-Z]*N[a-zA-Z]*\s|@reboot|ExecStart\s*=)/

    condition:
        $ssh and $nocheck and $background
}

rule kernel_rootkit_module
{
    meta:
        severity = "critical"
        title = "Kernel rootkit"
        detail = "A kernel module that looks up the system call table and replaces the calls that list files, processes or signals. It is how a rootkit hides from every program on the machine, this one included."

    strings:
        $table = "sys_call_table"
        $lookup = "kallsyms_lookup_name"
        $getdents = /(__x64_sys_getdents64|__x64_sys_kill|hooked_getdents|hacked_getdents|hook_getdents|orig_getdents)/
        $cr0 = "write_cr0"

    condition:
        uint32(0) == 0x464C457F and $table and $lookup and ($getdents or $cr0)
}

rule process_hiding_library
{
    meta:
        severity = "critical"
        title = "Library that hides processes"
        detail = "A shared library that replaces readdir so that a chosen process disappears from /proc. Loaded through the preload file, it hides that process from ps, top and every scanner."

    strings:
        $readdir = "readdir"
        $dlsym = "dlsym"
        $proc = "/proc/self/fd/%d"
        $stat = "/proc/%s/stat"
        $filter = /(process_to_filter|hide_process|HIDE_PROC|hidden_process)/

    condition:
        uint32(0) == 0x464C457F and $readdir and $dlsym and ($proc or $stat) and $filter
}

rule pam_module_keeps_passwords
{
    meta:
        severity = "critical"
        title = "Login module that keeps passwords"
        detail = "A PAM module that writes what is typed at login to a hidden or temporary file. Every password used on this machine from then on ends up there."

    strings:
        $pam = "pam_sm_authenticate"
        $authtok = "PAM_AUTHTOK"
        $item = "pam_get_item"
        $file = /\/(tmp|var\/tmp|dev\/shm|usr\/share|var\/log)\/\.[a-zA-Z0-9_.-]{1,40}/
        $fopen = "fopen"

    condition:
        uint32(0) == 0x464C457F and $pam and ($authtok or $item) and $file and $fopen
}

rule iot_botnet
{
    meta:
        severity = "critical"
        title = "IoT botnet (Mirai family)"
        detail = "A program that tries factory passwords on cameras and routers, kills whatever holds their ports and floods addresses on command. On a computer it is usually spreading from here, or waiting for orders."

    strings:
        $busybox = "/bin/busybox"
        $cred1 = "xc3511"
        $cred2 = "vizxv"
        $cred3 = "7ujMko0admin"
        $cred4 = "Zte521"
        $watchdog = "/dev/watchdog"
        $tcp = "/proc/net/tcp"
        $kill = "/proc/%d/exe"

    condition:
        $busybox and 2 of ($cred*) and ($watchdog or $tcp or $kill)
}

rule flood_bot
{
    meta:
        severity = "critical"
        title = "Denial-of-service bot"
        detail = "A program that waits for orders and floods a target with traffic. Running here, it is using this machine's connection against someone else."

    strings:
        $udp = /\b(udp|UDP)_?(flood|FLOOD)\b/
        $syn = /\b(syn|SYN)_?(flood|FLOOD)\b/
        $ack = /\b(ack|ACK)_?(flood|FLOOD)\b/
        $http = /\b(http|HTTP)_?(flood|FLOOD)\b/
        $tcp = /\b(tcp|TCP)_?(flood|FLOOD)\b/
        $irc = /PRIVMSG\s+%s\s+:/
        $botnick = /NICK\s+%s/

    condition:
        3 of ($udp, $syn, $ack, $http, $tcp) or (2 of ($udp, $syn, $ack, $http, $tcp) and ($irc or $botnick))
}
