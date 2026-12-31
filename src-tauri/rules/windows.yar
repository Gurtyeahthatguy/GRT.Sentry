// SPDX-License-Identifier: MIT
// Windows: scripts and commands that switch protections off, persist, escalate or destroy backups.

rule defender_switched_off
{
    meta:
        severity = "critical"
        title = "Switches Microsoft Defender off"
        detail = "Turns off Defender's real-time protection or its other shields from a script. Malware does this first, so that what it brings next is not stopped."

    strings:
        $realtime = /Set-MpPreference\s[^\n]{0,80}-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|BlockAtFirstSeen)\s+(\$true|1)/ nocase ascii wide
        $policy = /DisableAntiSpyware[^\n]{0,40}(\/d\s+1|dword:00000001|-Value\s+1)/ nocase ascii wide
        $service = /(sc(\.exe)?\s+(stop|config)\s+WinDefend|Stop-Service\s[^\n]{0,20}WinDefend)/ nocase ascii wide

    condition:
        any of them
}

rule defender_exclusion_added
{
    meta:
        severity = "warning"
        title = "Hides a folder from Microsoft Defender"
        detail = "Adds a folder, a process or a file type to Defender's exclusions. Whatever lands there afterwards is never scanned, which is why droppers add their own folder before unpacking into it."

    strings:
        $add = /Add-MpPreference\s[^\n]{0,40}-Exclusion(Path|Process|Extension)\s/ nocase ascii wide
        $reg = /Windows Defender\\Exclusions\\(Paths|Processes|Extensions)/ nocase ascii wide

    condition:
        any of them
}

rule backups_deleted
{
    meta:
        severity = "critical"
        title = "Deletes the backups ransomware deletes"
        detail = "Deletes the volume shadow copies or the backup catalogue, or turns recovery off. Ransomware does this just before encrypting, so that the files cannot be restored from Windows itself."

    strings:
        $vss = /vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)/ nocase ascii wide
        $wmic = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase ascii wide
        $wbadmin = /wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)/ nocase ascii wide
        $bcdedit = /bcdedit(\.exe)?\s[^\n]{0,30}recoveryenabled\s+no/ nocase ascii wide
        $ps = /Get-WmiObject\s+Win32_ShadowCopy[^\n]{0,60}(Remove-WmiObject|\.Delete\(\))/ nocase ascii wide

    condition:
        any of them
}

rule scheduled_task_from_user_folder
{
    meta:
        severity = "warning"
        title = "A scheduled task that runs from a user folder"
        detail = "Creates a scheduled task whose program sits in a temporary or per-user folder, or is a script host. It brings that program back at every logon or every few minutes."

    strings:
        $create = /schtasks(\.exe)?\s[^\n]{0,40}\/create\s[^\n]{0,300}\/tr\s+["']?[^\n]{0,40}(\\AppData\\|\\Temp\\|%TEMP%|%APPDATA%|%PUBLIC%|\\Users\\Public\\|powershell|mshta|wscript|cscript|rundll32|regsvr32)/ nocase ascii wide
        $xml = /<Exec>\s*<Command>[^<]{0,200}(\\AppData\\|\\Temp\\|%TEMP%|%APPDATA%|\\Users\\Public\\|mshta|wscript|cscript)/ nocase ascii wide

    condition:
        any of them
}

rule wmi_persistence
{
    meta:
        severity = "critical"
        title = "Hides a command in WMI"
        detail = "Registers a WMI event filter bound to a command consumer. The command runs whenever the event happens, from nowhere that a list of startup programs shows."

    strings:
        $filter = "__EventFilter" nocase ascii wide
        $consumer = /(CommandLineEventConsumer|ActiveScriptEventConsumer)/ nocase ascii wide
        $binding = "__FilterToConsumerBinding" nocase ascii wide

    condition:
        all of them
}

rule system_tool_runs_remote_script
{
    meta:
        severity = "critical"
        title = "A Windows tool made to run a remote script"
        detail = "Uses mshta, regsvr32 or rundll32, all signed parts of Windows, to fetch a script from the network and run it. The trick is that the program doing it looks like Windows itself."

    strings:
        $mshta = /mshta(\.exe)?\s+["']?(https?:\/\/|vbscript:|javascript:)/ nocase ascii wide
        $regsvr = /regsvr32(\.exe)?\s[^\n]{0,30}\/i:\s*["']?https?:\/\/[^\n]{0,200}scrobj\.dll/ nocase ascii wide
        $rundll = /rundll32(\.exe)?\s+javascript:/ nocase ascii wide
        $bits = /bitsadmin(\.exe)?\s[^\n]{0,30}\/transfer\s[^\n]{0,200}https?:\/\/[^\n]{0,200}\.(exe|dll|ps1|bat|vbs|hta|scr)\b/ nocase ascii wide

    condition:
        any of them
}

rule amsi_bypass
{
    meta:
        severity = "critical"
        title = "Blinds the antivirus inside PowerShell"
        detail = "Switches off AMSI, the hook through which antivirus programs read PowerShell scripts before they run. Nothing honest needs to do this."

    strings:
        $utils = "AmsiUtils" nocase ascii wide
        $failed = "amsiInitFailed" nocase ascii wide
        $scan = "AmsiScanBuffer" nocase ascii wide
        $patch = /(VirtualProtect|WriteProcessMemory|Marshal\]::Copy)/ nocase ascii wide

    condition:
        ($utils and $failed) or ($scan and $patch and filesize < 1MB and not uint16(0) == 0x5A4D)
}

rule powershell_loads_hidden_program
{
    meta:
        severity = "warning"
        title = "PowerShell that loads a hidden program"
        detail = "Decodes a program from text and loads it straight into memory with .NET reflection, without ever saving it. Most PowerShell malware works this way."

    strings:
        $load = /\[(System\.)?Reflection\.Assembly\]::Load\s*\(/ nocase ascii wide
        $decode = /(FromBase64String|GZipStream|DeflateStream)/ nocase ascii wide

    condition:
        $load and $decode
}

rule event_logs_cleared
{
    meta:
        severity = "warning"
        title = "Clears the Windows event logs"
        detail = "Empties the Security, System or another event log. An intruder does it to remove the record of how they got in."

    strings:
        $wevtutil = /wevtutil(\.exe)?\s+(cl|clear-log)\s+(Security|System|Application|Microsoft-Windows-[A-Za-z\/-]+)/ nocase ascii wide
        $ps = /Clear-EventLog\s[^\n]{0,20}(-LogName\s+)?(Security|System|Application)/ nocase ascii wide
        $all = /wevtutil(\.exe)?\s+el\s*\|\s*Foreach-Object\s*\{\s*wevtutil(\.exe)?\s+cl/ nocase ascii wide

    condition:
        any of them
}

rule hidden_administrator_added
{
    meta:
        severity = "warning"
        title = "Adds an account and makes it an administrator"
        detail = "Creates a local account and adds it to the Administrators group in one go. It is a way back in that does not depend on the password of any existing account."

    strings:
        $add = /net(1)?(\.exe)?\s+user\s+[^\n\/]{1,40}\s+\/add/ nocase ascii wide
        $admin = /net(1)?(\.exe)?\s+localgroup\s+(administrators|administratoren|administrateurs|administradores|administratori|"Remote Desktop Users")\s+[^\n\/]{1,40}\s+\/add/ nocase ascii wide

    condition:
        $add and $admin
}

rule windows_firewall_switched_off
{
    meta:
        severity = "warning"
        title = "Switches the Windows firewall off"
        detail = "Turns the firewall off for every profile, or opens Remote Desktop to everyone. It makes the machine reachable from the network in ways it was not before."

    strings:
        $netsh = /netsh(\.exe)?\s+(advfirewall\s+set\s+(allprofiles|currentprofile|publicprofile|domainprofile)\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable)/ nocase ascii wide
        $ps = /Set-NetFirewallProfile\s[^\n]{0,60}-Enabled\s+(False|0|\$false)/ nocase ascii wide
        $rdp = /fDenyTSConnections[^\n]{0,40}(\/d\s+0|dword:00000000|-Value\s+0)/ nocase ascii wide

    condition:
        any of them
}

rule uac_bypass
{
    meta:
        severity = "critical"
        title = "Gets administrator rights without asking"
        detail = "Writes a command where a program that Windows trusts to elevate without a prompt will pick it up. The command then runs as administrator, and no UAC window ever appears."

    strings:
        $fodhelper = /ms-settings\\Shell\\Open\\command/ nocase ascii wide
        $delegate = "DelegateExecute" nocase ascii wide
        $eventvwr = /mscfile\\Shell\\Open\\command/ nocase ascii wide
        $sdclt = /Folder\\shell\\open\\command[^\n]{0,200}DelegateExecute/ nocase ascii wide
        $trigger = /(fodhelper|computerdefaults|eventvwr|sdclt|slui)(\.exe)?/ nocase ascii wide

    condition:
        (($fodhelper and $delegate) or $eventvwr or $sdclt) and $trigger
}

rule accessibility_backdoor
{
    meta:
        severity = "critical"
        title = "Opens a shell at the login screen"
        detail = "Replaces Sticky Keys, the On-Screen Keyboard or another accessibility tool with a command prompt, directly or through a debugger setting. Pressing Shift five times at the login screen then gives a SYSTEM shell to anyone at the keyboard."

    strings:
        $ifeo = /Image File Execution Options\\(sethc|utilman|osk|narrator|magnify|displayswitch|atbroker)\.exe[^\n]{0,200}Debugger/ nocase ascii wide
        $copy = /(copy|move|xcopy)\s[^\n]{0,40}\\(cmd|powershell)\.exe\s+[^\n]{0,40}\\(sethc|utilman|osk|narrator|magnify)\.exe/ nocase ascii wide

    condition:
        any of them
}

rule credentials_dumped_from_memory
{
    meta:
        severity = "critical"
        title = "Copies the memory that holds Windows passwords"
        detail = "Dumps the memory of lsass.exe, the process that holds the passwords and tickets of everyone logged in, or saves the SAM and SECURITY hives. With that file, the passwords can be read elsewhere."

    strings:
        $comsvcs = /comsvcs(\.dll)?[^\n]{0,20}MiniDump/ nocase ascii wide
        $procdump = /procdump(64)?(\.exe)?\s[^\n]{0,20}-ma\s+lsass/ nocase ascii wide
        $sam = /reg(\.exe)?\s+save\s+(HKLM|HKEY_LOCAL_MACHINE)\\(SAM|SECURITY)\s/ nocase ascii wide
        $ntds = /ntdsutil(\.exe)?\s[^\n]{0,60}ifm[^\n]{0,60}create\s+full/ nocase ascii wide

    condition:
        any of them
}

rule security_services_stopped
{
    meta:
        severity = "warning"
        title = "Stops antivirus and backup services"
        detail = "Stops several antivirus or backup services by name in one script. Ransomware does this so that nothing interrupts the encryption and no copy is left."

    strings:
        $stop = /(net\s+stop|sc(\.exe)?\s+(stop|config)|Stop-Service\s+(-Name\s+)?|taskkill(\.exe)?\s[^\n]{0,20}\/im\s+)\s*["']?(WinDefend|MsMpSvc|SAVService|SophosAgent|McShield|ekrn|avp|AVP|klnagent|VSS|wbengine|SQLWriter|BackupExecAgentAccelerator|veeam[A-Za-z]*|Sophos [A-Za-z ]+|sense|mbamservice)/ nocase ascii wide

    condition:
        #stop >= 3
}

rule hidden_startup_batch
{
    meta:
        severity = "warning"
        title = "A batch file that hides itself and starts at every login"
        detail = "Marks a file hidden and system, then adds it to the programs that start at login. Honest installers show what they install."

    strings:
        $attrib = /attrib(\.exe)?\s+\+[hs]\s+\+[hs]\s/ nocase ascii wide
        $run = /reg(\.exe)?\s+add\s+["']?(HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/ nocase ascii wide
        $startup = /\\Start Menu\\Programs\\Startup\\/ nocase ascii wide

    condition:
        $attrib and ($run or $startup)
}

rule script_application_runs_shell
{
    meta:
        severity = "warning"
        title = "An HTML application that runs commands"
        detail = "An .hta file, which Windows runs with the rights of a program and none of a browser's limits, that starts a shell or PowerShell. Attached to a mail, it is a common first stage."

    strings:
        $hta = /<hta:application/ nocase ascii wide
        $script = /<script\s[^>]{0,40}language\s*=\s*["']?(vbscript|jscript|javascript)/ nocase ascii wide
        $shell = /(WScript\.Shell|Shell\.Application)/ nocase ascii wide
        $run = /(powershell|cmd(\.exe)?\s+\/c|\.ShellExecute\s*\(|\.Run\s*\()/ nocase ascii wide

    condition:
        $hta and $script and $shell and $run
}

rule logon_script_changed
{
    meta:
        severity = "warning"
        title = "Changes what runs when Windows logs in"
        detail = "Edits Winlogon's Userinit or Shell, or a user's logon script, to add a program. It runs before the desktop appears, at every logon, for every user it applies to."

    strings:
        $userinit = /userinit\.exe\s*,\s*["']?[A-Za-z%]/ nocase ascii wide
        $shell_reg = /"Shell"\s*=\s*"explorer\.exe\s*[, ]\s*[A-Za-z%]/ nocase ascii wide
        $shell_add = /Winlogon["']?\s+\/v\s+Shell\s[^\n]{0,60}explorer\.exe\s*[, ]\s*[A-Za-z%]/ nocase ascii wide
        $script = /(HKCU|HKEY_CURRENT_USER)\\Environment[^\n]{0,40}UserInitMprLogonScript/ nocase ascii wide

    condition:
        any of them
}
