//! Attachments in the mail kept on this machine.
//!
//! Thunderbird keeps each folder as one mbox file, often gigabytes; Evolution
//! and most other programs keep one file per message. Every attachment is
//! decoded in memory and goes through the rules, the indicators and the known
//! hashes, never VirusTotal. A mailbox is read once: the scan remembers how
//! far it got and reads only what arrived since, and what matched is kept
//! until the mailbox is rewritten.

use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::content::{self, Limits};
use crate::db::{self, MailHit};
use crate::state::{Action, Finding, Issue, IssueKind, Severity};

/// The most mail one scan reads; the rest waits for the next.
const BUDGET: u64 = 2 * 1024 * 1024 * 1024;
/// A message larger than this is skipped.
const MESSAGE_CAP: usize = 64 * 1024 * 1024;
/// Parts inside parts, as far as anyone nests them.
const DEPTH: u32 = 8;

/// One attachment, decoded.
#[derive(Debug, Clone, PartialEq)]
pub struct Attachment {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Message {
    pub subject: String,
    pub sender: String,
    pub attachments: Vec<Attachment>,
}

// --- decoding --------------------------------------------------------------

fn base64(text: &[u8]) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0;
    for &c in text {
        if c == b'=' {
            break;
        }
        let Some(v) = value(c) else { continue };
        buffer = buffer << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

fn quoted_printable(text: &[u8], underscore_is_space: bool) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'=' if text.get(i + 1) == Some(&b'\r') && text.get(i + 2) == Some(&b'\n') => i += 3,
            b'=' if text.get(i + 1) == Some(&b'\n') => i += 2,
            b'=' if i + 2 < text.len() => match (hex(text[i + 1]), hex(text[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                }
                _ => {
                    out.push(b'=');
                    i += 1;
                }
            },
            b'_' if underscore_is_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn text_in(charset: &str, bytes: &[u8]) -> String {
    if charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("us-ascii") {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        bytes.iter().map(|&b| b as char).collect()
    }
}

/// Undoes RFC 2047, the `=?UTF-8?B?...?=` that headers use for anything not ASCII.
fn header_text(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("=?") {
        let encoded = &rest[start + 2..];
        let parts: Vec<&str> = encoded.splitn(3, '?').collect();
        let Some(end) = parts.get(2).and_then(|p| p.find("?=")) else { break };
        let (charset, kind, text) = (parts[0], parts[1], &parts[2][..end]);
        let bytes = match kind {
            "B" | "b" => base64(text.as_bytes()),
            "Q" | "q" => quoted_printable(text.as_bytes(), true),
            _ => break,
        };
        let before = &rest[..start];
        // Whitespace between two encoded words is not part of the text.
        if !(before.trim().is_empty() && !out.is_empty()) {
            out.push_str(before);
        }
        out.push_str(&text_in(charset, &bytes));
        rest = &parts[2][end + 2..];
    }
    out.push_str(rest);
    out
}

/// A header's value split at its semicolons, but not at those between quotes.
fn pieces_of(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (at, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                out.push(&value[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    out.push(&value[start..]);
    out
}

/// A header's parameter, `name="x"`, or its RFC 2231 form `name*=UTF-8''x`.
fn parameter(value: &str, key: &str) -> Option<String> {
    let mut plain = None;
    let mut extended = Vec::new();
    for part in pieces_of(value).into_iter().skip(1) {
        let Some((name, raw)) = part.split_once('=') else { continue };
        let name = name.trim().to_ascii_lowercase();
        let raw = raw.trim().trim_matches('"');
        if name == key {
            plain = Some(header_text(raw));
        } else if let Some(index) = name.strip_prefix(key).and_then(|n| n.strip_prefix('*')) {
            let index: u32 = index.trim_end_matches('*').parse().unwrap_or(0);
            extended.push((index, raw.to_string()));
        }
    }
    if extended.is_empty() {
        return plain;
    }
    extended.sort();
    let joined: String = extended.into_iter().map(|(_, v)| v).collect();
    let (charset, text) = match joined.splitn(3, '\'').collect::<Vec<_>>()[..] {
        [charset, _, text] => (charset.to_string(), text.to_string()),
        _ => ("utf-8".to_string(), joined),
    };
    Some(text_in(&charset, &quoted_printable(text.replace('%', "=").as_bytes(), false)))
}

/// Headers, unfolded and with lower-case names, and where the body starts.
fn split(raw: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .into_iter()
        .chain(raw.windows(2).position(|w| w == b"\n\n").map(|p| (p, p + 2)))
        .min_by_key(|(p, _)| *p)
        .unwrap_or((raw.len(), raw.len()));
    let head = String::from_utf8_lossy(&raw[..end.0]);
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    (headers, &raw[end.1..])
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn parts(raw: &[u8], limit: usize, depth: u32, out: &mut Vec<Attachment>) {
    if depth > DEPTH {
        return;
    }
    let (headers, body) = split(raw);
    let kind = header(&headers, "content-type");
    let media = kind.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if media.starts_with("multipart/") {
        let Some(boundary) = parameter(kind, "boundary") else { return };
        let marker = format!("--{boundary}");
        let mut pieces = Vec::new();
        let mut from = None;
        // Line by line, so the time taken grows with the message and no faster.
        let mut next = 0;
        for line in body.split_inclusive(|&b| b == b'\n') {
            let at = next;
            next += line.len();
            // Anything more on the line makes it another boundary, one that starts with this one.
            let Some(ending) = line.strip_prefix(marker.as_bytes()).map(<[u8]>::trim_ascii) else { continue };
            if !ending.is_empty() && ending != b"--" {
                continue;
            }
            if let Some(start) = from {
                pieces.push(&body[start..at]);
            }
            from = (ending.is_empty() && line.ends_with(b"\n")).then_some(next);
            if ending == b"--" {
                break;
            }
        }
        if let Some(start) = from {
            pieces.push(&body[start..]);
        }
        for piece in pieces {
            parts(piece, limit, depth + 1, out);
        }
        return;
    }
    if media == "message/rfc822" {
        return parts(body, limit, depth + 1, out);
    }
    let disposition = header(&headers, "content-disposition");
    let name = parameter(disposition, "filename").or_else(|| parameter(kind, "name"));
    let attached = disposition.to_ascii_lowercase().starts_with("attachment") || name.is_some();
    if !attached && (media.is_empty() || media.starts_with("text/")) {
        return;
    }
    let data = match header(&headers, "content-transfer-encoding").to_ascii_lowercase().as_str() {
        "base64" => base64(body),
        "quoted-printable" => quoted_printable(body, false),
        _ => body.to_vec(),
    };
    if !data.is_empty() {
        let mut data = data;
        data.truncate(limit);
        out.push(Attachment { name: name.unwrap_or_else(|| format!("(unnamed {media} part)")), data });
    }
}

pub fn parse_message(raw: &[u8], limit: usize) -> Message {
    let (headers, _) = split(raw);
    let mut message = Message {
        subject: header_text(header(&headers, "subject")),
        sender: header_text(header(&headers, "from")),
        attachments: Vec::new(),
    };
    parts(raw, limit, 0, &mut message.attachments);
    message
}

// --- mailboxes ------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    /// Many messages, each after a "From " line.
    Mbox,
    /// One message.
    Single,
}

/// Whether a file is mail, from its first bytes.
pub fn format_of(head: &[u8]) -> Option<Format> {
    if head.starts_with(b"From ") {
        return Some(Format::Mbox);
    }
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    let first = text.lines().next().unwrap_or("");
    let named = first.split_once(':').is_some_and(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    let mail = ["from:", "subject:", "message-id:", "date:", "received:", "return-path:"]
        .iter()
        .filter(|h| text.starts_with(*h) || text.contains(&format!("\n{h}")))
        .count();
    (named && mail >= 2).then_some(Format::Single)
}

/// Where mail programs keep their mail.
fn roots() -> Vec<PathBuf> {
    let home = crate::platform::home_dir();
    if cfg!(windows) {
        return vec![crate::platform::config_dir().join("Thunderbird").join("Profiles")];
    }
    let user = std::env::var("USER").unwrap_or_default();
    vec![
        home.join(".thunderbird"),
        home.join("snap/thunderbird/common/.thunderbird"),
        home.join(".var/app/org.mozilla.Thunderbird/.thunderbird"),
        home.join(".local/share/evolution/mail"),
        home.join(".cache/evolution/mail"),
        home.join("Maildir"),
        home.join("Mail"),
        PathBuf::from("/var/mail").join(&user),
    ]
}

/// Files Thunderbird and Evolution keep beside the mail, never mail themselves.
const NOT_MAIL: &[&str] = &[
    "msf", "dat", "json", "sqlite", "sqlite-wal", "sqlite-shm", "js", "html", "css", "ini", "txt", "db", "cmeta", "mozlz4", "log",
    "png", "jpg", "xml", "lock", "ics", "vcf", "xpi", "baklz4", "bak", "ldif",
];

pub fn stores(roots: &[PathBuf]) -> Vec<(PathBuf, Format)> {
    let mut out = Vec::new();
    for root in roots {
        for entry in walkdir::WalkDir::new(root).max_depth(12).follow_links(false).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            if NOT_MAIL.contains(&ext.as_str()) {
                continue;
            }
            let mut head = Vec::new();
            let Ok(file) = std::fs::File::open(path) else { continue };
            if file.take(2048).read_to_end(&mut head).is_err() {
                continue;
            }
            if let Some(format) = format_of(&head) {
                out.push((path.to_path_buf(), format));
            }
        }
    }
    out
}

// --- checking --------------------------------------------------------------

/// What came of reading the mail: the matches are in the database.
#[derive(Debug, Default, PartialEq)]
pub struct Reading {
    pub messages: u64,
    pub attachments: u64,
    pub bytes: u64,
}

fn check(conn: &Connection, limits: &Limits, path: &str, offset: u64, message: &Message, reading: &mut Reading) {
    for attachment in &message.attachments {
        reading.attachments += 1;
        let sha256 = format!("{:x}", Sha256::digest(&attachment.data));
        let mut report = content::inspect_data(&attachment.data, limits);
        if let Some(note) = limits.indicators.match_file(&attachment.name, &sha256) {
            report.hits.push(crate::rules::indicator_hit(&note));
        }
        if let Some(list) = limits.known.lookup(&sha256) {
            report.hits.push(crate::knownhashes::hit(&list));
        }
        let worst = report.hits.iter().filter(|h| h.severity > Severity::Info).max_by_key(|h| h.severity);
        let (title, severity) = match worst {
            Some(worst) => (worst.title.clone(), worst.severity),
            None => match report.unchecked.iter().map(|u| u.severity()).max() {
                Some(severity) => (report.unchecked_title().to_string(), severity),
                None => continue,
            },
        };
        let detail = report
            .hits
            .iter()
            .filter(|h| h.severity > Severity::Info)
            .map(|h| match &h.member {
                Some(member) => format!("{}, in {member}. {}", h.title, h.detail),
                None => format!("{}. {}", h.title, h.detail),
            })
            .chain(report.unchecked.iter().map(|u| u.sentence()))
            .collect::<Vec<_>>()
            .join("\n\n");
        let _ = db::add_mail_hit(
            conn,
            &MailHit {
                path: path.to_string(),
                offset,
                subject: message.subject.clone(),
                sender: message.sender.clone(),
                name: attachment.name.clone(),
                sha256,
                title,
                detail,
                severity,
            },
        );
    }
}

fn modified(meta: &std::fs::Metadata) -> i64 {
    meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Reads what is new in one mailbox, within `budget` bytes.
pub fn read_store(conn: &Connection, limits: &Limits, path: &Path, format: Format, budget: &mut u64) -> Reading {
    let mut reading = Reading::default();
    let key = path.to_string_lossy().into_owned();
    let Ok(meta) = std::fs::metadata(path) else { return reading };
    let (size, mtime) = (meta.len(), modified(&meta));
    let limit = limits.member_bytes as usize;

    if format == Format::Single {
        if db::mail_progress(conn, &key) == Some((size, size, mtime)) {
            return reading;
        }
        let _ = db::clear_mail(conn, &key);
        let mut raw = Vec::new();
        if std::fs::File::open(path).and_then(|f| f.take(MESSAGE_CAP as u64).read_to_end(&mut raw)).is_err() {
            return reading;
        }
        let message = parse_message(&raw, limit);
        reading.messages = 1;
        reading.bytes = size;
        *budget = budget.saturating_sub(size);
        check(conn, limits, &key, 0, &message, &mut reading);
        let _ = db::set_mail_progress(conn, &key, size, size, mtime);
        return reading;
    }

    let Ok(mut file) = std::fs::File::open(path) else { return reading };
    // Resumes where it stopped, if a message still starts there; a mailbox
    // that was compacted or rewritten is read again from the start.
    let mut start = 0;
    if let Some((offset, _, _)) = db::mail_progress(conn, &key) {
        let mut probe = [0u8; 5];
        let resumes = offset == size
            || (offset < size && file.seek(SeekFrom::Start(offset)).is_ok() && file.read_exact(&mut probe).is_ok() && &probe == b"From ");
        if resumes {
            if offset == size {
                return reading;
            }
            start = offset;
        }
    }
    if start == 0 {
        let _ = db::clear_mail(conn, &key);
    }
    if file.seek(SeekFrom::Start(start)).is_err() {
        return reading;
    }

    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut position = start;
    let mut message_start = start;
    let mut message: Vec<u8> = Vec::new();
    let mut too_big = false;
    let mut line = Vec::new();
    let mut previous_blank = true;
    let finish = |message: &mut Vec<u8>, too_big: &mut bool, at: u64, reading: &mut Reading| {
        if !message.is_empty() && !*too_big {
            let parsed = parse_message(message, limit);
            reading.messages += 1;
            check(conn, limits, &key, at, &parsed, reading);
        }
        message.clear();
        *too_big = false;
    };
    loop {
        line.clear();
        // In pieces, should one line be longer than any message kept.
        let Ok(read) = (&mut reader).take(MESSAGE_CAP as u64).read_until(b'\n', &mut line) else { break };
        if read == 0 {
            break;
        }
        if line.starts_with(b"From ") && previous_blank {
            finish(&mut message, &mut too_big, message_start, &mut reading);
            message_start = position;
            if reading.bytes >= *budget {
                break;
            }
        } else if !too_big {
            if message.len() + line.len() > MESSAGE_CAP {
                too_big = true;
                message.clear();
            } else {
                message.extend_from_slice(&line);
            }
        }
        previous_blank = line == b"\n" || line == b"\r\n";
        position += read as u64;
        reading.bytes += read as u64;
    }
    let stopped_early = position < size;
    if !stopped_early {
        finish(&mut message, &mut too_big, message_start, &mut reading);
    }
    *budget = budget.saturating_sub(reading.bytes);
    let resume = if stopped_early { message_start } else { position };
    let _ = db::set_mail_progress(conn, &key, resume, size, mtime);
    reading
}

/// Reads the mail that arrived since the last scan, and lists every
/// attachment that ever matched in a mailbox still there.
pub fn findings(conn: &Connection, limits: &Limits) -> Vec<Finding> {
    let mut budget = BUDGET;
    for (path, format) in stores(&roots()) {
        if budget == 0 {
            break;
        }
        read_store(conn, limits, &path, format, &mut budget);
    }
    listed(conn)
}

fn listed(conn: &Connection) -> Vec<Finding> {
    for path in db::mail_paths(conn).unwrap_or_default() {
        if !Path::new(&path).exists() {
            let _ = db::clear_mail(conn, &path);
        }
    }
    db::mail_hits(conn)
        .unwrap_or_default()
        .into_iter()
        .map(|hit| {
            let subject = if hit.subject.is_empty() { "(no subject)".to_string() } else { hit.subject.clone() };
            Finding::note(Issue {
                kind: if content::is_unchecked_title(&hit.title) { IssueKind::UncheckedArchive } else { IssueKind::RuleMatch },
                severity: hit.severity,
                title: format!("{}, in a mail attachment", hit.title),
                location: format!("{} › {subject} › {}", hit.path, hit.name),
                detail: Some(format!(
                    "The attachment {} of the message \"{subject}\" came from {}.\n\n{}\n\nSHA-256 of the attachment: {}\n\n\
                     It sits inside the mailbox, which GRT Sentry does not change. Delete the message in the mail program, \
                     and empty the trash there; the next scan then stops listing it.",
                    hit.name,
                    if hit.sender.is_empty() { "an unknown sender" } else { &hit.sender },
                    hit.detail,
                    hit.sha256
                )),
                actions: vec![Action::ignore()],
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::samples;

    fn limits() -> Limits {
        Limits::for_config(&crate::config::Config::default())
    }

    fn encode64(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
            for i in 0..4 {
                out.push(if i <= chunk.len() { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
            if out.len() % 77 == 76 {
                out.push('\n');
            }
        }
        out
    }

    fn mail(subject: &str, name: &str, data: &[u8]) -> String {
        format!(
            "From: Shipping <noreply@example.net>\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XyZ\"\r\n\r\n\
             --XyZ\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee the attached file.\r\n\
             --XyZ\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--XyZ--\r\n",
            encode64(data)
        )
    }

    #[test]
    fn headers_and_parameters_are_decoded() {
        assert_eq!(header_text("=?UTF-8?B?RmF0dHVyYSDDqA==?="), "Fattura è");
        assert_eq!(header_text("=?iso-8859-1?Q?Caf=E9_ouvert?= today"), "Café ouvert today");
        assert_eq!(header_text("=?UTF-8?Q?a?= =?UTF-8?Q?b?="), "ab");
        assert_eq!(parameter("attachment; filename=\"a b.zip\"", "filename").as_deref(), Some("a b.zip"));
        assert_eq!(parameter("attachment; filename*=UTF-8''fattura%20%C3%A8.zip", "filename").as_deref(), Some("fattura è.zip"));
        assert_eq!(parameter("attachment; filename*0=\"long\"; filename*1=\"name.pdf\"", "filename").as_deref(), Some("longname.pdf"));
        assert_eq!(parameter("attachment; filename=\"a;b \\\"c; d.zip\"; size=3", "size").as_deref(), Some("3"));
        assert_eq!(parameter("attachment; filename=\"report; final.zip\"", "filename").as_deref(), Some("report; final.zip"));
        assert_eq!(base64(b"aGVs\r\nbG8="), b"hello");
        assert_eq!(quoted_printable(b"a=3Db=\r\nc", false), b"a=bc");
    }

    #[test]
    fn an_attachment_is_taken_out_of_nested_parts() {
        let inner = mail("inner", "e.com", b"payload");
        let outer = format!(
            "From: a@example.org\r\nSubject: =?UTF-8?B?RndkOiBmYXR0dXJh?=\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--b1\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--b1--\r\n"
        );
        let message = parse_message(outer.as_bytes(), 1 << 20);
        assert_eq!(message.subject, "Fwd: fattura");
        assert_eq!(message.attachments, vec![Attachment { name: "e.com".into(), data: b"payload".to_vec() }]);
    }

    #[test]
    fn a_boundary_that_starts_with_the_outer_one_stays_inside_it() {
        let inner = "Content-Type: multipart/alternative; boundary=\"b11\"\r\n\r\n--b11\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b11\r\nContent-Type: application/zip; name=\"in.zip\"\r\n\r\nPK\r\n--b11--\r\n";
        let raw = format!(
            "From: a@example.org\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1  \r\n{inner}\r\n--b1\r\nContent-Type: application/zip; name=\"out.zip\"\r\n\r\nPK\r\n--b1--\r\n"
        );
        let names: Vec<String> = parse_message(raw.as_bytes(), 1 << 20).attachments.into_iter().map(|a| a.name).collect();
        assert_eq!(names, ["in.zip", "out.zip"]);
    }

    #[test]
    fn mail_files_are_told_from_other_files() {
        assert_eq!(format_of(b"From MAILER-DAEMON Mon Dec 21 06:00:00 2026\n"), Some(Format::Mbox));
        assert_eq!(format_of(b"Return-Path: <a@b>\nReceived: from x\nFrom: a@b\nSubject: s\n\nbody"), Some(Format::Single));
        assert_eq!(format_of(b"# Mozilla User Preferences\nuser_pref(\"a\", 1);\n"), None);
        assert_eq!(format_of(b"name: value\nother: x\n"), None);
    }

    #[test]
    fn an_attachment_that_cannot_be_checked_is_listed_as_such() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Inbox");
        let conn = db::open_memory();
        std::fs::write(&path, format!("From - Mon Dec 21 06:00:00 2026\n{}\n", mail("Parcel", "parcel.rar", b"Rar!\x1a\x07\x01\0rest"))).unwrap();
        read_store(&conn, &limits(), &path, Format::Mbox, &mut { BUDGET });
        let found = listed(&conn);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.kind, IssueKind::UncheckedArchive);
        assert_eq!(found[0].issue.severity, Severity::Info);
        assert_eq!(found[0].issue.title, "Archive not opened, in a mail attachment");
        assert!(found[0].issue.detail.as_ref().unwrap().contains("is a RAR archive"));
    }

    #[test]
    fn a_mailbox_is_read_once_and_then_only_what_arrived() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Inbox");
        let conn = db::open_memory();
        let limits = limits();
        let first = format!("From - Mon Dec 21 06:00:00 2026\n{}\nFrom - Mon Dec 21 06:01:00 2026\n{}\n", mail("Hello", "notes.txt", b"hello"), mail("Invoice", "invoice.com", &samples::eicar()));
        std::fs::write(&path, &first).unwrap();

        let mut budget = BUDGET;
        let reading = read_store(&conn, &limits, &path, Format::Mbox, &mut budget);
        assert_eq!((reading.messages, reading.attachments), (2, 2));
        let found = listed(&conn);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].issue.title, "Antivirus test file (EICAR), in a mail attachment");
        assert!(found[0].issue.location.ends_with("Inbox › Invoice › invoice.com"), "{}", found[0].issue.location);

        // Nothing new: nothing read.
        assert_eq!(read_store(&conn, &limits, &path, Format::Mbox, &mut budget), Reading::default());

        // One message more: only that one is read, and the old match stays.
        let more = format!("From - Mon Dec 21 07:00:00 2026\n{}\n", mail("Zip", "parcel.zip", &zip_with_eicar()));
        std::fs::write(&path, format!("{first}{more}")).unwrap();
        let reading = read_store(&conn, &limits, &path, Format::Mbox, &mut budget);
        assert_eq!(reading.messages, 1);
        assert_eq!(reading.bytes, more.len() as u64);
        assert_eq!(listed(&conn).len(), 2);

        // Compacted to the clean message alone: read again, and nothing listed.
        let clean = format!("From - Mon Dec 21 06:00:00 2026\n{}\n", mail("Hello", "notes.txt", b"hello"));
        std::fs::write(&path, &clean).unwrap();
        let reading = read_store(&conn, &limits, &path, Format::Mbox, &mut budget);
        assert_eq!(reading.messages, 1);
        assert!(listed(&conn).is_empty());

        // Gone altogether: forgotten.
        std::fs::write(&path, &first).unwrap();
        read_store(&conn, &limits, &path, Format::Mbox, &mut budget);
        std::fs::remove_file(&path).unwrap();
        assert!(listed(&conn).is_empty());
    }

    #[test]
    fn the_budget_stops_a_large_mailbox_and_the_next_scan_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Archive");
        let conn = db::open_memory();
        let one = format!("From - x\n{}\n", mail("Invoice", "invoice.com", &samples::eicar()));
        std::fs::write(&path, one.repeat(10)).unwrap();
        let mut budget = one.len() as u64 * 3;
        let reading = read_store(&conn, &limits(), &path, Format::Mbox, &mut budget);
        assert!(reading.messages >= 3 && reading.messages < 10, "{reading:?}");
        let mut budget = BUDGET;
        let rest = read_store(&conn, &limits(), &path, Format::Mbox, &mut budget);
        assert_eq!(reading.messages + rest.messages, 10);
        assert_eq!(listed(&conn).len(), 10);
    }

    #[test]
    fn a_single_message_file_is_read_when_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("1703136000.M1P2.host:2,S");
        let conn = db::open_memory();
        std::fs::write(&path, mail("Invoice", "invoice.com", &samples::eicar())).unwrap();
        assert_eq!(stores(&[dir.path().to_path_buf()]), vec![(path.clone(), Format::Single)]);
        let mut budget = BUDGET;
        assert_eq!(read_store(&conn, &limits(), &path, Format::Single, &mut budget).messages, 1);
        assert_eq!(read_store(&conn, &limits(), &path, Format::Single, &mut budget).messages, 0);
        assert_eq!(listed(&conn).len(), 1);
    }

    /// How fast a large mailbox is read: run with --ignored --nocapture.
    #[test]
    #[ignore]
    fn reading_speed() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Archive");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
        let filler: Vec<u8> = (0..300_000u32).map(|i| (i * 7919 % 251) as u8).collect();
        let one = format!("From - x\n{}\n", mail("Report", "report.pdf", &filler));
        for _ in 0..(1usize << 30) / one.len() {
            file.write_all(one.as_bytes()).unwrap();
        }
        drop(file);
        let peak = || std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|l| l.starts_with("VmHWM")).unwrap_or("").to_string();
        println!("after writing: {}", peak());
        let conn = db::open_memory();
        let started = std::time::Instant::now();
        let mut budget = BUDGET;
        let reading = read_store(&conn, &limits(), &path, Format::Mbox, &mut budget);
        let seconds = started.elapsed().as_secs_f64();
        println!("{reading:?} in {seconds:.1} s, {:.0} MB/s, {}", reading.bytes as f64 / seconds / 1e6, peak());
        assert!(listed(&conn).is_empty());
    }

    fn zip_with_eicar() -> Vec<u8> {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file("readme.com", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(&samples::eicar()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn a_long_line_of_boundaries_takes_no_time() {
        for (boundary, body) in [("b".to_string(), "--b".repeat(8 << 18)), ("a".repeat(1 << 20), "-".to_string() + &"-a".repeat(4 << 19))] {
            let raw = format!("From: a@example.org\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\n\n{body}");
            let started = std::time::Instant::now();
            parse_message(raw.as_bytes(), 1 << 20);
            assert!(started.elapsed().as_secs() < 3);
        }
    }
}
