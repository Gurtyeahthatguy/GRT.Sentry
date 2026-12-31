// SPDX-License-Identifier: MIT
// Known attack frameworks and intrusion tools, by the names and strings they cannot do without.

rule mimikatz
{
    meta:
        severity = "critical"
        title = "Password-stealing tool (Mimikatz)"
        detail = "Mimikatz reads passwords, hashes and tickets out of Windows memory. Penetration testers use it with permission; anywhere else it means someone is collecting the keys to this machine and the network around it."

    strings:
        $logon = "sekurlsa::logonpasswords" nocase ascii wide
        $debug = "privilege::debug" nocase ascii wide
        $lsadump = /lsadump::(sam|secrets|dcsync|lsa)/ nocase ascii wide
        $kerberos = /kerberos::(golden|ptt|list)/ nocase ascii wide
        $name = "mimikatz" nocase ascii wide
        $author = "gentilkiwi" nocase ascii wide
        $invoke = "Invoke-Mimikatz" nocase ascii wide

    condition:
        $invoke or ($name and ($author or $logon)) or 2 of ($logon, $debug, $lsadump, $kerberos)
}

rule cobalt_strike_beacon
{
    meta:
        severity = "critical"
        title = "Remote-control implant (Cobalt Strike)"
        detail = "Strings of a Cobalt Strike beacon, the implant most intrusions and ransomware operators use to control a machine once inside. A copy outside a sanctioned test means someone else is at the controls."

    strings:
        $pipe = /\\\\\.\\pipe\\(MSSE-[0-9]{1,5}-server|msagent_[0-9a-f]{2}|postex_[0-9a-f]{4}|status_[0-9a-f]{2})/ ascii wide
        $beacon = "beacon.dll" ascii wide
        $beacon64 = "beacon.x64.dll" ascii wide
        $sleep = "%s as %s\\%s: %d" ascii wide
        $reflective = "ReflectiveLoader" ascii

    condition:
        $pipe or (($beacon or $beacon64) and ($reflective or $sleep)) or ($sleep and $reflective)
}

rule sliver_implant
{
    meta:
        severity = "critical"
        title = "Remote-control implant (Sliver)"
        detail = "A Sliver implant, an open-source command-and-control framework used in red-team work and in real intrusions alike. It gives whoever runs the server full control of this machine."

    strings:
        $pkg = "github.com/bishopfox/sliver" ascii
        $pb = "sliverpb" ascii
        $handlers = "sliver/implant/sliver/handlers" ascii

    condition:
        2 of them
}

rule metasploit_payload
{
    meta:
        severity = "critical"
        title = "Remote-control payload (Metasploit)"
        detail = "A Meterpreter or Metasploit payload, which connects back to whoever generated it and gives them control of this machine."

    strings:
        $metsrv = "metsrv" ascii wide
        $meterpreter = "meterpreter" nocase ascii wide
        $mettle = "mettle" ascii
        $ext = /ext_server_(stdapi|priv|kiwi|extapi)/ ascii wide
        $reflective = "ReflectiveLoader" ascii
        $core = /core_(channel_open|loadlib|migrate|machine_id)/ ascii wide

    condition:
        ($metsrv and ($reflective or $ext)) or ($meterpreter and $core) or ($mettle and $core) or ($ext and $core)
}

rule powershell_attack_framework
{
    meta:
        severity = "critical"
        title = "PowerShell attack framework"
        detail = "Functions from PowerShell Empire, PowerSploit, Nishang or a similar kit: injecting code, stealing tickets, moving to other machines. They are for attacking a network, from inside it."

    strings:
        // Not after a slash: blocklists hold the addresses these scripts are served from.
        $kit = /(^|[^\/])Invoke-(Empire|Shellcode|ReflectivePEInjection|Kerberoast|DllInjection|PowerShellTcp|TokenManipulation|WmiCommand|PsExec|SMBExec|TheHash|Inveigh)/ nocase ascii wide

    condition:
        $kit
}

rule active_directory_attack_tool
{
    meta:
        severity = "warning"
        title = "Network attack tool for Windows domains"
        detail = "SharpHound, Rubeus, Seatbelt, Certify, PowerView or a similar tool that maps a Windows domain or abuses its tickets and certificates. A step that comes after getting in, on the way to the rest of the network."

    strings:
        $sharphound = "SharpHound" ascii wide
        $bloodhound = "BloodHound" ascii wide
        $rubeus = "Rubeus" ascii wide
        $asktgt = "asktgt" ascii wide
        $kerberoast = "kerberoast" nocase ascii wide
        $seatbelt = "Seatbelt" ascii wide
        $certify = "Certify.exe" ascii wide
        $powerview = /Get-Domain(User|Computer|Trust|GPO)\b/ ascii wide
        $userhunter = "Invoke-UserHunter" nocase ascii wide
        $acl = "Find-InterestingDomainAcl" nocase ascii wide

    condition:
        ($sharphound and $bloodhound) or ($rubeus and ($asktgt or $kerberoast)) or ($seatbelt and $certify) or ($userhunter or $acl) or #powerview >= 3
}

rule privilege_escalation_survey
{
    meta:
        severity = "warning"
        title = "Script that hunts for a way to become root"
        detail = "LinPEAS, WinPEAS, LinEnum, PowerUp or a relative: a script that lists every misconfiguration that could turn this account into an administrator. Useful in an audit; found on its own, someone was looking."

    strings:
        $peass = "PEASS-ng" ascii wide
        $linpeas = "linpeas" nocase ascii wide
        $winpeas = "winPEAS" nocase ascii wide
        $linenum = "LinEnum" ascii wide
        $rebootuser = "rebootuser.com" ascii wide
        $powerup = "Invoke-AllChecks" nocase ascii wide
        $lse = "linux-smart-enumeration" ascii wide
        $les = "linux-exploit-suggester" nocase ascii wide

    condition:
        ($peass and ($linpeas or $winpeas)) or ($linenum and $rebootuser) or $powerup or $lse or $les
}

rule password_recovery_kit
{
    meta:
        severity = "critical"
        title = "Password-recovery kit (LaZagne)"
        detail = "LaZagne pulls the saved passwords out of browsers, mail clients, Wi-Fi settings and dozens of other programs. Running on this machine, it hands all of them to whoever started it."

    strings:
        $name = "lazagne" nocase ascii wide
        $softwares = /lazagne[\\\/.]softwares/ nocase ascii wide
        $config = /lazagne[\\\/.]config/ nocase ascii wide

    condition:
        $softwares or ($name and $config)
}

rule tunnel_tool
{
    meta:
        severity = "info"
        title = "Tunnel program"
        detail = "chisel, frp, ngrok or a similar program that makes a service on this machine reachable from the internet through an outgoing connection. Developers use them; intruders do too, to come back in around the firewall."

    strings:
        $chisel = "github.com/jpillora/chisel" ascii
        $frp = "github.com/fatedier/frp" ascii
        $ngrok = "ngrok.com/ngrok" ascii
        $ligolo = "github.com/nicocha30/ligolo-ng" ascii
        $gost = "github.com/ginuerzh/gost" ascii

    condition:
        any of them
}

rule remote_access_trojan
{
    meta:
        severity = "critical"
        title = "Remote-access trojan"
        detail = "Strings of a known remote-access trojan: Quasar, AsyncRAT, njRAT, Remcos, DcRAT and their many copies. It gives whoever controls it the screen, the files, the camera and the keyboard of this machine."

    strings:
        $quasar = "Quasar.Common" ascii wide
        $quasar2 = "QuasarRAT" ascii wide
        $async = "AsyncRAT" ascii wide
        $async2 = "AsyncClient" ascii wide
        $dcrat = "DcRat" ascii wide
        $remcos = "Remcos" ascii wide
        $remcos2 = "Breaking-Security.Net" ascii wide
        $njrat = "njRAT" nocase ascii wide
        $njrat2 = "|'|'|" ascii wide
        $pastebin = "Pastebin" ascii wide
        $keylog = /(keylog|KeyLogger)/ nocase ascii wide
        $mutex = /(Mutex|MUTEX)/ ascii wide

    condition:
        ($quasar and $quasar2) or ($async and ($async2 or $pastebin)) or ($dcrat and $mutex) or ($remcos and ($remcos2 or $keylog)) or ($njrat and $njrat2)
}

rule exploit_kit_shellcode_loader
{
    meta:
        severity = "warning"
        title = "Loads raw machine code into memory and runs it"
        detail = "A script that allocates executable memory, copies bytes into it and starts a thread there. That is how a payload is run without ever being a file; legitimate scripts almost never need it."

    strings:
        $alloc = /VirtualAlloc(Ex)?\s*\(/ ascii wide
        $rwx = /(0x40|PAGE_EXECUTE_READWRITE|0x3000)/ ascii wide
        $copy = /(RtlMoveMemory|Marshal\]?::Copy|memmove|ctypes\.memmove|WriteProcessMemory)/ ascii wide
        $thread = /(CreateThread|CreateRemoteThread|QueueUserAPC|EnumSystemLocales|CallWindowProc)/ ascii wide
        $script = /(ctypes\.windll|Add-Type|DllImport|kernel32\.dll|\[DllImport)/ ascii wide

    condition:
        filesize < 2MB and not uint16(0) == 0x5A4D and not uint32(0) == 0x464C457F and $script and all of ($alloc, $rwx, $copy, $thread)
}
