// SPDX-License-Identifier: MIT
// Programs that take what is stored on the machine: saved passwords, tokens, wallets, keystrokes.

rule browser_passwords_read
{
    meta:
        severity = "critical"
        title = "Reads the passwords saved in the browser"
        detail = "Opens the browser's saved-password store and the key that unlocks it. A script has no reason to, nor a program that sends what it reads to a chat bot; information stealers all do."

    strings:
        $chrome_db = "Login Data" ascii wide
        $chrome_key = "Local State" ascii wide
        $chrome_decrypt = /(CryptUnprotectData|os_crypt|encrypted_key|AESGCM|AES\.MODE_GCM)/ ascii wide
        $ff_logins = "logins.json" ascii wide
        $ff_key = "key4.db" ascii wide
        $ff_decrypt = /(PK11SDR_Decrypt|NSS_Init|nss3)/ ascii wide
        $exfil = /(discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot)/ ascii wide
        $sql = /SELECT\s+(origin_url|action_url)\s*,\s*username_value\s*,\s*password_value/ nocase ascii wide

    condition:
        filesize < 20MB and ($sql or ((($chrome_db and $chrome_key and $chrome_decrypt) or ($ff_logins and $ff_key and $ff_decrypt)) and ($exfil or not (uint32(0) == 0x464C457F or uint16(0) == 0x5A4D))))
}

rule chat_token_stealer
{
    meta:
        severity = "critical"
        title = "Steals chat and game account tokens"
        detail = "Searches the local storage of Discord, Telegram or Steam for login tokens. With one, an account can be used without its password and without a second factor."

    strings:
        $leveldb = /(Local Storage|Local\x20Storage)[\\\/]{1,2}leveldb/ ascii wide
        $discord = /discord(canary|ptb)?/ nocase ascii wide
        $token = "[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{" ascii wide
        $mfa = "mfa\\.[\\w-]{84}" ascii wide
        $tdata = /Telegram Desktop[\\\/]{1,2}tdata/ nocase ascii wide
        $ssfn = /ssfn[\*\d]/ ascii wide
        $steam = "loginusers.vdf" ascii wide
        $send = /(discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|requests\.post|UploadValues|UploadFile|HttpClient)/ ascii wide

    condition:
        filesize < 20MB and $send and (($leveldb and $discord and ($token or $mfa)) or ($tdata and ($steam or $ssfn or $leveldb)))
}

rule wallet_stealer
{
    meta:
        severity = "critical"
        title = "Steals cryptocurrency wallets"
        detail = "Looks for the files of several cryptocurrency wallets and browser wallet extensions and sends them away. Whoever receives them can empty the wallets."

    strings:
        $exodus = /Exodus[\\\/]{1,2}exodus\.wallet/ nocase ascii wide
        $electrum = /Electrum[\\\/]{1,2}wallets/ nocase ascii wide
        $atomic = /atomic[\\\/]{1,2}Local Storage/ nocase ascii wide
        $armory = /Armory[\\\/]{1,2}/ ascii wide
        $ethereum = /Ethereum[\\\/]{1,2}keystore/ nocase ascii wide
        $metamask = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $phantom = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
        $coinbase = "hnfanknocfeofbddgcijnmhnfnkdnaad" ascii wide
        $wallet_dat = "wallet.dat" ascii wide
        $send = /(discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|requests\.post|UploadValues|UploadFile|HttpClient|curl_easy_perform|multipart\/form-data)/ ascii wide

    condition:
        filesize < 20MB and $send and 3 of ($exodus, $electrum, $atomic, $armory, $ethereum, $metamask, $phantom, $coinbase, $wallet_dat)
}

rule clipboard_address_swapper
{
    meta:
        severity = "critical"
        title = "Swaps cryptocurrency addresses on the clipboard"
        detail = "Watches the clipboard for a cryptocurrency address and replaces it with another. A payment pasted afterwards goes to whoever wrote the program."

    strings:
        $btc = /\[13\]\[a-km-zA-HJ-NP-Z1-9\]\{2[0-9],\s?3[0-9]\}/ ascii wide
        $btc2 = "(bc1|[13])" ascii wide
        $eth = "0x[a-fA-F0-9]{40}" ascii wide
        $set1 = /pyperclip\.copy\s*\(/ ascii wide
        $set2 = "SetClipboardData" ascii wide
        $set3 = /Clipboard\]?::SetText/ nocase ascii wide
        $set4 = /(xclip|xsel|wl-copy)\s[^\n]{0,40}(-selection\s+clipboard|-i|--clipboard)/ ascii wide
        $get = /(pyperclip\.paste|GetClipboardData|Clipboard\]?::GetText|xclip\s[^\n]{0,30}-o|wl-paste)/ nocase ascii wide

    condition:
        filesize < 10MB and ($btc or $btc2 or $eth) and $get and any of ($set*)
}

rule keystroke_logger
{
    meta:
        severity = "warning"
        title = "Records keystrokes and sends them away"
        detail = "Listens to every key pressed, in every program, and sends or mails what it collects. Whatever is typed, passwords included, ends up with someone else."

    strings:
        $pynput = /from\s+pynput(\.keyboard)?\s+import/ ascii wide
        $listener = /keyboard\.Listener\s*\(\s*on_press/ ascii wide
        $keyboard = /keyboard\.(on_press|hook)\s*\(/ ascii wide
        $async = "GetAsyncKeyState" ascii wide
        $hook = /SetWindowsHookEx(A|W)?[^\n]{0,40}(13|WH_KEYBOARD_LL)/ ascii wide
        $evdev = /\/dev\/input\/event[0-9*]/ ascii wide
        $evkey = /(EV_KEY|ecodes\.EV_KEY|InputDevice)/ ascii wide
        $send = /(smtplib|SMTP\(|api\.telegram\.org\/bot|discord(app)?\.com\/api\/webhooks\/|requests\.post|socket\.send|Net\.Mail\.SmtpClient|UploadString|ftplib)/ ascii wide

    condition:
        filesize < 5MB and not uint16(0) == 0x5A4D and not uint32(0) == 0x464C457F and $send and (($pynput and $listener) or $keyboard or ($async and $hook) or ($evdev and $evkey))
}

rule files_sent_to_chat_bot
{
    meta:
        severity = "warning"
        title = "Collects files and sends them to a chat bot"
        detail = "Walks through folders picking out documents or keys and uploads them to a Telegram bot or a Discord webhook. Chat services are popular with thieves because the traffic looks ordinary."

    strings:
        $telegram = /api\.telegram\.org\/bot[^\n]{0,80}\/send(Document|Photo)/ ascii wide
        $discord = /discord(app)?\.com\/api\/webhooks\/[0-9]{17,20}\// ascii wide
        $walk = /(os\.walk|glob\.glob|Get-ChildItem\s[^\n]{0,60}-Recurse|Directory\.GetFiles|find\s+[~$\/][^\n]{0,60}-name)/ ascii wide
        $kinds = /(\.(docx?|xlsx?|pdf|txt|kdbx|pem|key|ovpn|rdp|sqlite)["'][^\n]{0,40}){3}/ nocase ascii wide
        $keys = /(id_rsa|id_ed25519|\.aws[\\\/]{1,2}credentials|\.kube[\\\/]{1,2}config|\.docker[\\\/]{1,2}config\.json|\.git-credentials)/ ascii wide

    condition:
        filesize < 10MB and ($telegram or $discord) and $walk and ($kinds or $keys)
}

rule saved_credentials_harvested
{
    meta:
        severity = "critical"
        title = "Gathers saved logins from many programs"
        detail = "Reads the saved credentials of several unrelated programs: FTP clients, mail clients, VPNs, remote desktops. Only a credential stealer needs all of them."

    strings:
        $filezilla = /FileZilla[\\\/]{1,2}(recentservers|sitemanager)\.xml/ nocase ascii wide
        $winscp = /Martin Prikryl[\\\/]{1,2}WinSCP/ nocase ascii wide
        $putty = /SimonTatham[\\\/]{1,2}PuTTY[\\\/]{1,2}Sessions/ nocase ascii wide
        $outlook = /Outlook[\\\/]{1,2}Profiles|Windows Messaging Subsystem[\\\/]{1,2}Profiles/ nocase ascii wide
        $thunderbird = /Thunderbird[\\\/]{1,2}Profiles/ nocase ascii wide
        $openvpn = /OpenVPN Connect[\\\/]{1,2}profiles/ nocase ascii wide
        $nordvpn = /NordVPN[\\\/]{1,2}/ nocase ascii wide
        $rdp = /Microsoft[\\\/]{1,2}Credentials/ nocase ascii wide
        $pidgin = /\.purple[\\\/]{1,2}accounts\.xml/ nocase ascii wide
        $foxmail = /Foxmail[\\\/]{1,2}/ nocase ascii wide
        $git = ".git-credentials" ascii wide
        $aws = /\.aws[\\\/]{1,2}credentials/ ascii wide

    condition:
        filesize < 20MB and 5 of them
}
