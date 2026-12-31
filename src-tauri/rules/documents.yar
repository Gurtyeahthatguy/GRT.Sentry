// SPDX-License-Identifier: MIT
// Documents with active content: macros, PDF actions, Office links, shortcuts.
// Macro source and PDF objects are taken out of their containers first, see documents.rs.

rule macro_runs_on_open
{
    meta:
        severity = "info"
        title = "Document with macros that run when it opens"
        detail = "The document carries VBA macros that start on their own when it is opened, if macros are allowed. Many business templates do this; a document that arrived from a stranger and asks to enable content is the classic way in."

    strings:
        $name = "Attribute VB_Name" nocase
        $auto = /\b(Sub|Function)\s+(AutoOpen|Auto_Open|AutoExec|AutoNew|AutoClose|Auto_Close|Document_Open|Document_New|Document_Close|DocumentOpen|Workbook_Open|Workbook_Activate|Workbook_BeforeClose|Presentation_Open|InkPicture1_Painted|Frame1_Layout|TextBox1_Change)\b/ nocase

    condition:
        $name at 0 and $auto
}

rule macro_starts_a_program
{
    meta:
        severity = "critical"
        title = "Macro that runs a program when the document opens"
        detail = "VBA that starts when the document opens and downloads something, launches a shell or PowerShell, or writes a file and runs it. Enabling content on this document runs all of that with your account's rights."

    strings:
        $name = "Attribute VB_Name" nocase
        $auto = /\b(Sub|Function)\s+(AutoOpen|Auto_Open|AutoExec|AutoNew|AutoClose|Auto_Close|Document_Open|Document_Close|DocumentOpen|Workbook_Open|Workbook_Activate|Workbook_BeforeClose|Presentation_Open|InkPicture1_Painted|Frame1_Layout)\b/ nocase
        $shell = /\bShell\s*\(?\s*["a-zA-Z(]/ nocase
        $wshell = "WScript.Shell" nocase
        $app = "Shell.Application" nocase
        $download = "URLDownloadToFile" nocase
        $http1 = "MSXML2.XMLHTTP" nocase
        $http2 = "MSXML2.ServerXMLHTTP" nocase
        $http3 = "WinHttp.WinHttpRequest" nocase
        $ps = "powershell" nocase
        $create = /CreateProcess(A|W)?\b/ nocase
        $exec = /ShellExecute(A|W|Ex)?\b/ nocase
        $wmi = /winmgmts:[^\n]{0,80}Win32_Process/ nocase
        $mshta = "mshta" nocase

    condition:
        $name at 0 and $auto and any of ($shell, $wshell, $app, $download, $http1, $http2, $http3, $ps, $create, $exec, $wmi, $mshta)
}

rule macro_hides_its_code
{
    meta:
        severity = "warning"
        title = "Macro that hides what it does"
        detail = "VBA that starts on its own and builds its commands out of character codes, reversed strings or base64, so that they cannot be read in the source. Honest macros have nothing to hide."

    strings:
        $name = "Attribute VB_Name" nocase
        $auto = /\b(Sub|Function)\s+(AutoOpen|Auto_Open|AutoExec|Document_Open|DocumentOpen|Workbook_Open|Presentation_Open)\b/ nocase
        $chr = /Chr[WB$]?\s*\(\s*[0-9&H]+\s*[-+*\/]?\s*[0-9]*\s*\)\s*&/ nocase
        $reverse = "StrReverse" nocase
        $b64 = /bin\.base64|Base64Decode|DecodeBase64/ nocase
        $callbyname = "CallByName" nocase

    condition:
        $name at 0 and $auto and (#chr > 20 or ($reverse and ($b64 or $callbyname)) or ($b64 and $callbyname))
}

rule excel4_macro_runs_program
{
    meta:
        severity = "critical"
        title = "Excel 4.0 macro that runs a program"
        detail = "A macro sheet, the kind Excel kept from 1992, whose formulas call EXEC, REGISTER or CALL to run a program or load a library. These sheets escape most macro warnings that VBA gets."

    strings:
        $sheet = /<(xm:)?macrosheet|xl\/macrosheets\// nocase
        $call = /<(xm:)?f>[^<]{0,200}(EXEC|REGISTER|CALL)\s*\(/ nocase
        $download = "URLDownloadToFile" nocase

    condition:
        $sheet and ($call or $download)
}

rule office_remote_template
{
    meta:
        severity = "warning"
        title = "Document that loads a template from the internet"
        detail = "The document points Word at a template on a web server, fetched every time it opens. The template can carry macros the document itself does not, which is how this trick gets past scanners."

    strings:
        $type = "relationships/attachedTemplate"
        $external = "TargetMode=\"External\""
        $http = /Target="https?:\/\//

    condition:
        filesize < 1MB and all of them
}

rule office_msdt_link
{
    meta:
        severity = "critical"
        title = "Document that runs a command through the support tool"
        detail = "A link to ms-msdt, the Windows troubleshooter, with a command hidden in its arguments. Known as Follina, it ran code from a Word document without any macro, even in preview."

    strings:
        $msdt = /ms-msdt:\/?[-\/]?id\s/ nocase
        $browse = "IT_BrowseForFile=" nocase
        $rebrowse = "IT_RebrowseForFile=" nocase

    condition:
        $msdt or ($browse and $rebrowse)
}

rule office_dde_command
{
    meta:
        severity = "warning"
        title = "Document field that runs a command"
        detail = "A DDE field in a Word or Excel file that starts a program when the document updates its links. Office asks first, with a question most people answer yes to."

    strings:
        $ddeauto = /DDEAUTO\s/ nocase
        $dde = /<w:instrText[^>]{0,40}>\s*DDE\s+["']?[a-z]:\\/ nocase
        $cell = /=\s*(cmd|msexcel|powershell)\s*\|\s*['"]/ nocase

    condition:
        any of them
}

rule rtf_object_updates_itself
{
    meta:
        severity = "warning"
        title = "RTF document with an object that loads on its own"
        detail = "An RTF file with an embedded object set to update when the document opens. That is how a long line of Office exploits is delivered: the object loads before anyone clicks anything."

    strings:
        $rtf = "{\\rt"
        $update = "\\objupdate"
        $data = "\\objdata"

    condition:
        $rtf at 0 and $update and $data
}

rule rtf_equation_editor_exploit
{
    meta:
        severity = "critical"
        title = "RTF document aimed at the old Equation Editor"
        detail = "An RTF file with an Equation Editor object set to load on its own. The Equation Editor had a hole (CVE-2017-11882) that ran code just by opening the document, and is still the most common way these files attack."

    strings:
        $rtf = "{\\rt"
        $update = "\\objupdate"
        $class = /\\objclass\s+Equation/ nocase
        $hex = /4571756174696f6e2e3[0-9]/ nocase
        $hex2 = /6571756174696f6e2e3[0-9]/ nocase

    condition:
        $rtf at 0 and $update and ($class or $hex or $hex2)
}

rule pdf_runs_javascript_on_open
{
    meta:
        severity = "warning"
        title = "PDF that runs hidden JavaScript when opened"
        detail = "A PDF that starts JavaScript as soon as it opens, and builds that script out of encoded text or reaches for functions exploits use. Forms use JavaScript to add up fields; they do not need to hide it."

    strings:
        $view = "%PDF-objects"
        $open = /\/(OpenAction|AA)\b/
        $js = /\/(JS|JavaScript)\b/
        $eval = /\beval\s*\(/
        $unescape = /\bunescape\s*\(/
        $fromchar = "String.fromCharCode"
        $printf = "util.printf"
        $collab = "Collab.collectEmailInfo"
        $media = "media.newPlayer"
        $annots = "getAnnots"
        $icon = "getIcon"
        $spray = /%u[0-9a-fA-F]{4}%u[0-9a-fA-F]{4}%u[0-9a-fA-F]{4}/

    condition:
        $view at 0 and $open and $js and 2 of ($eval, $unescape, $fromchar, $printf, $collab, $media, $annots, $icon, $spray)
}

rule pdf_launches_program
{
    meta:
        severity = "critical"
        title = "PDF that starts a program"
        detail = "A PDF with a Launch action pointing at a shell, a script or a program. Opening it, and clicking through one warning, runs that program."

    strings:
        $view = "%PDF-objects"
        $launch = /\/Launch\b/
        $target = /\/(F|Win|Unix)\s*(<<[^>]{0,200})?\(\s*[^)]{0,200}(cmd\.exe|cmd\s+\/c|powershell|mshta|wscript|cscript|\/bin\/(ba)?sh|\.exe|\.bat|\.vbs|\.hta|\.ps1)/ nocase

    condition:
        $view at 0 and $launch and $target
}

rule pdf_opens_its_attachment
{
    meta:
        severity = "warning"
        title = "PDF that opens a file it carries"
        detail = "A PDF that carries an attached file and runs a script to save or open it. The attachment, not the PDF, is usually the real payload."

    strings:
        $view = "%PDF-objects"
        $embedded = "/EmbeddedFile"
        $export = /exportDataObject\s*\(\s*\{[^}]{0,200}nLaunch\s*:\s*[12]/

    condition:
        $view at 0 and $embedded and $export
}

rule onenote_carries_a_script
{
    meta:
        severity = "warning"
        title = "OneNote page that carries a script or program"
        detail = "A OneNote section with a script, a shortcut or a program attached, usually under a fake button that says to double-click. Attachments like these replaced macros as the favourite way in once Office blocked macros from the internet."

    strings:
        $file = { E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC }
        $ext = /\.(hta|bat|cmd|vbs|vbe|jse|wsf|wsh|ps1|exe|scr|lnk|chm|msi|pif)/ nocase wide

    condition:
        uint32(0) == 0x7B5C52E4 and $file and $ext
}

rule shortcut_runs_a_command
{
    meta:
        severity = "critical"
        title = "Shortcut that runs a hidden command"
        detail = "A .lnk file whose target is a shell, PowerShell or a script host, with arguments that download something, hide the window or decode text. It looks like a document; double-clicking it runs the command."

    strings:
        $shell = /(powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|bitsadmin|certutil|curl\.exe|forfiles|conhost)/ nocase ascii wide
        $http = /https?:\/\// nocase ascii wide
        $hidden = /(-w(indowstyle)?\s+h(idden)?\b|\/min\b|-nop\b|-noni\b)/ nocase ascii wide
        $encoded = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{20,}/ nocase ascii wide
        $iex = /(iex|invoke-expression|downloadstring|frombase64string)/ nocase ascii wide
        $padding = /\x20{100,}|(\x20\x00){100,}/

    condition:
        filesize < 1MB and uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and $shell and ($http or $hidden or $encoded or $iex or $padding)
}
