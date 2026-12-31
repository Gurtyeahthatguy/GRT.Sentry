// SPDX-License-Identifier: MIT
// Web servers, web pages and what arrives through them: shells, phishing kits, smuggled files, exploit attempts.

rule known_php_web_shell
{
    meta:
        severity = "critical"
        title = "PHP web shell"
        detail = "The marks of a known PHP web shell: c99, r57, WSO, b374k, P.A.S. and their copies. Placed on a server, it gives a full file manager and command line to whoever finds it."

    strings:
        $c99 = "c99shell" nocase
        $r57 = "r57shell" nocase
        $wso = /WSO\s+[0-9.]+/
        $filesman = "FilesMan"
        $b374k = "b374k" nocase
        $pas = /P\.A\.S\.\s+(v|Fork)/
        $alfa = "AlfaTeam" nocase
        $indoxploit = "IndoXploit" nocase
        $php = "<?php" nocase

    condition:
        $php and ($c99 or $r57 or ($wso and $filesman) or $b374k or $pas or $alfa or $indoxploit)
}

rule php_uploader_shell
{
    meta:
        severity = "warning"
        title = "PHP page that accepts files and commands"
        detail = "A small PHP page that saves any uploaded file where it is told and runs commands from the request. It is the usual first thing dropped on a broken web server."

    strings:
        $upload = /move_uploaded_file\s*\(\s*\$_FILES\s*\[/
        $cmd = /(system|passthru|shell_exec|exec|popen)\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/
        $pwd = /(getcwd|php_uname)\s*\(/

    condition:
        filesize < 64KB and $upload and $cmd and $pwd
}

rule php_hidden_callback
{
    meta:
        severity = "critical"
        title = "PHP that runs code sent in a request"
        detail = "Builds a function name from the request, or runs request data through a callback or a regular expression that executes it. It is a web shell written to slip past simple checks."

    strings:
        $callback = /(call_user_func|call_user_func_array|array_map|array_filter|usort|register_shutdown_function)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[/
        $preg = /preg_replace\s*\(\s*["']\/[^"']{0,40}\/e["']\s*,\s*\$_(GET|POST|REQUEST|COOKIE)/
        $create = /create_function\s*\([^)]{0,40}\$_(GET|POST|REQUEST|COOKIE)\s*\[/
        $dynamic = /\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*["'][^"']{1,20}["']\s*\]\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[/

    condition:
        any of them
}

rule jsp_web_shell
{
    meta:
        severity = "critical"
        title = "JSP web shell"
        detail = "A Java server page that runs the command it receives in a request. Placed on an application server, it lets anyone who knows the address control that server."

    strings:
        $exec = /Runtime\.getRuntime\(\)\.exec\s*\(\s*(new\s+String\s*\[\]\s*\{[^}]{0,80})?request\.getParameter\s*\(/
        $builder = /new\s+ProcessBuilder\s*\([^)]{0,80}request\.getParameter\s*\(/
        $classloader = /defineClass\s*\([^)]{0,80}(Base64|base64)[^)]{0,80}request\.getParameter/

    condition:
        any of them
}

rule aspx_web_shell
{
    meta:
        severity = "critical"
        title = "ASP.NET web shell"
        detail = "An ASP or ASP.NET page that runs what arrives in a request, as a command or as code. Placed on IIS, it lets anyone who knows the address control that server."

    strings:
        $page = /<%@\s*Page\s+Language\s*=\s*["']?(C#|Jscript|VB)/ nocase
        $eval = /eval\s*\(\s*Request(\.Item)?\s*\[/ nocase
        $process = /Process\.Start\s*\([^)]{0,120}Request(\.Form|\.QueryString|\.Item)?\s*\[/ nocase
        $startinfo = /FileName\s*=\s*["']cmd\.exe["'][^\n]{0,200}\n[^\n]{0,200}Arguments\s*=\s*[^\n]{0,40}Request/ nocase
        $asp = /<%\s*(eval|execute(global)?)\s*\(?\s*request\s*\(/ nocase

    condition:
        ($page and ($eval or $process or $startinfo)) or $asp
}

rule phishing_kit_to_telegram
{
    meta:
        severity = "critical"
        title = "Phishing page that sends passwords to Telegram"
        detail = "A page or script that takes a login form's username and password and posts them to a Telegram bot. It is how most phishing kits deliver what they catch."

    strings:
        $bot = /api\.telegram\.org\/bot[^\n]{0,80}\/sendMessage/
        $php = /\$_POST\s*\[\s*["'](pass|password|passwd|pwd|pw|email|login|user)/ nocase
        $js = /(getElementById|querySelector|\$)\s*\(\s*["'][#.]?(pass|password|passwd|pwd)["']\s*\)\.val(ue)?/ nocase
        $ip = /(REMOTE_ADDR|HTTP_X_FORWARDED_FOR|api\.ipify\.org|ipinfo\.io)/

    condition:
        filesize < 512KB and $bot and ($php or $js) and $ip
}

rule html_smuggled_file
{
    meta:
        severity = "warning"
        title = "Web page that builds a file to download"
        detail = "A page carrying a program or archive as text, which it turns back into a file and offers for download as soon as it opens. The file arrives without crossing the mail or web filter as a file, which is the point."

    strings:
        $mz = "TVqQAAMAAAAEAAAA"
        $zip = "UEsDBBQA"
        $iso = "Q0QwMDEB"
        $atob = /atob\s*\(/
        $blob = /new\s+Blob\s*\(/
        $save = /(msSaveOrOpenBlob|msSaveBlob|\.download\s*=|setAttribute\s*\(\s*["']download["'])/
        $click = /\.click\s*\(\s*\)/

    condition:
        filesize < 50MB and ($mz or $zip or $iso) and $atob and $blob and $save and $click
}

rule program_hidden_as_text
{
    meta:
        severity = "warning"
        title = "A program hidden as text inside a script"
        detail = "A script carrying a whole Windows or Linux program as base64 or hex, to be written out and run. Installers ship programs as programs; droppers smuggle them inside text."

    strings:
        $pe = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        $elf = "f0VMRgIBAQAAAAAAAAAAAAIAPgAB"
        $elf_hex = /(\\x7f\\x45\\x4c\\x46|\\x7fELF\\x02\\x01\\x01|7f454c4602010100)/ nocase
        $pe_hex = /(4d5a90000300000004000000ffff0000|\\x4d\\x5a\\x90\\x00\\x03\\x00)/ nocase
        $write = /(WriteAllBytes|FromBase64String|b64decode|base64\s+(-d|--decode)|xxd\s+-r|unhexlify|bytes\.fromhex|Buffer\.from\s*\()/

    condition:
        filesize < 30MB and not uint16(0) == 0x5A4D and not uint32(0) == 0x464C457F and not uint32(0) == 0x04034B50 and ($pe or $elf or $elf_hex or $pe_hex) and $write
}

rule log4shell_attempt
{
    meta:
        severity = "warning"
        title = "Log4Shell attack recorded"
        detail = "A log line carrying a JNDI lookup, the attack on Log4j from December 2021. A server that was still vulnerable would have fetched and run code from the address in it."

    strings:
        $jndi = /\$\{(jndi|\$\{[a-z:-]{1,20}j\}ndi|\$\{lower:j\}|j\$\{)[^\n}]{0,60}(ldap|ldaps|rmi|dns|iiop|corba|nds|http)[s]?:\/\//
        $obfuscated = /\$\{\$\{(lower|upper|::-)[^\n}]{0,10}\}[^\n]{0,40}ndi:/

    condition:
        any of them
}

rule shellshock_attempt
{
    meta:
        severity = "warning"
        title = "Shellshock attack recorded"
        detail = "A request or log line carrying a Bash function definition followed by a command, the Shellshock attack from 2014. A server with an old Bash behind a CGI script would have run the command."

    strings:
        $shock = /\(\)\s*\{\s*:\s*;?\s*\}\s*;\s*[^\n]{0,20}(\/bin\/|echo|wget|curl|ping|nc\s)/

    condition:
        $shock
}

rule malicious_browser_extension
{
    meta:
        severity = "warning"
        title = "Browser extension that reads every page and sends data away"
        detail = "An extension script that reads cookies, form fields or keystrokes on every site and posts them to an outside address. Some honest extensions read every page; few need to ship what they read elsewhere."

    strings:
        $cookies = /chrome\.cookies\.getAll\s*\(\s*\{\s*\}/
        $keys = /addEventListener\s*\(\s*["']key(down|press|up)["']/
        $forms = /querySelectorAll\s*\(\s*["']input\[type=["']?password["']?\]/
        $send = /(fetch|XMLHttpRequest|navigator\.sendBeacon|new\s+Image\s*\(\s*\)\s*\.src)\s*[(=]?\s*["'`]https?:\/\//
        $b64 = /btoa\s*\(\s*(JSON\.stringify|document\.cookie|encodeURIComponent)/

    condition:
        filesize < 2MB and $send and $b64 and ($cookies or $keys or $forms)
}

rule obfuscated_javascript
{
    meta:
        severity = "warning"
        title = "Heavily obfuscated JavaScript"
        detail = "JavaScript run through an obfuscator: every name replaced with a hex code, every string moved into a shuffled table. Some sites protect their code this way; malicious attachments and injected scripts nearly always do."

    strings:
        $hex_name = /_0x[0-9a-f]{4,6}\s*\(\s*0x[0-9a-f]{1,4}\s*\)/
        $shuffle = /while\s*\(\s*!!\s*\[\s*\]\s*\)\s*\{\s*try\s*\{/
        $push = /\['push'\]\s*\(\s*_0x[0-9a-f]{4,6}\['shift'\]\s*\(\s*\)\s*\)/
        $push2 = /_0x[0-9a-f]{4,6}\s*\[\s*["']push["']\s*\]\s*\(\s*_0x[0-9a-f]{4,6}\s*\[\s*["']shift["']\s*\]/

    condition:
        filesize < 10MB and #hex_name > 30 and ($shuffle or $push or $push2)
}
