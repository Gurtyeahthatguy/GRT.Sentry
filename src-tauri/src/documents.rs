//! What a document can run: VBA macros, PDF objects, files inside OneNote.
//!
//! The rules see a document as it is stored, which hides most of what matters:
//! VBA source is compressed inside an OLE file, PDF objects sit in compressed
//! streams with names spelt in hex, and OneNote keeps attachments as raw
//! blobs. This module takes each apart, read-only and within the same limits
//! as an archive, and hands back text and files for the rules.
//!
//! The OLE reader is written here rather than taken from a crate: reading is a
//! small part of the format, and the crates that exist also write it.

use std::collections::{HashMap, HashSet};

/// Old Office files and vbaProject.bin.
pub const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
/// The first bytes of a OneNote section.
pub const ONENOTE_MAGIC: [u8; 16] = [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3];
/// Marks a file stored inside a OneNote section.
const ONENOTE_FILE: [u8; 16] = [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];

/// The longest path of storages followed; real ones nest a few deep.
const MAX_PATH: usize = 512;

/// Sector numbers at or above this are markers, not sectors.
const MAX_SECTOR: u32 = 0xFFFF_FFFA;
const NO_ENTRY: u32 = 0xFFFF_FFFF;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    data.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// One stream or storage of an OLE file.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Storages and stream joined with "/", from the root down.
    pub path: String,
    pub stream: bool,
    start: u32,
    size: u64,
}

/// An OLE compound file, read from memory.
pub struct Ole<'a> {
    data: &'a [u8],
    sector: usize,
    mini_cutoff: u64,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    mini_stream: Vec<u8>,
    pub entries: Vec<Entry>,
}

impl<'a> Ole<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 512 || data[..8] != OLE_MAGIC {
            return None;
        }
        let shift = u16_at(data, 0x1E)?;
        if shift != 9 && shift != 12 {
            return None;
        }
        let sector = 1usize << shift;
        let mut ole = Ole { data, sector, mini_cutoff: u32_at(data, 0x38)? as u64, fat: Vec::new(), minifat: Vec::new(), mini_stream: Vec::new(), entries: Vec::new() };

        // The FAT's own sectors: 109 in the header, the rest in a chain of DIFAT sectors.
        let mut fat_sectors: Vec<u32> = (0..109).filter_map(|i| u32_at(data, 0x4C + 4 * i)).filter(|s| *s < MAX_SECTOR).collect();
        let mut next = u32_at(data, 0x44)?;
        let per = sector / 4 - 1;
        let mut guard = 0;
        while next < MAX_SECTOR && guard < data.len() / sector {
            // A chain that breaks off still leaves the sectors listed before.
            let Some(at) = ole.offset(next) else { break };
            fat_sectors.extend((0..per).filter_map(|i| u32_at(data, at + 4 * i)).filter(|s| *s < MAX_SECTOR));
            next = u32_at(data, at + 4 * per)?;
            guard += 1;
        }
        let mut read = HashSet::new();
        for s in fat_sectors {
            // Entries are found by position, so nothing after a missing sector can be used, and no sector is listed twice.
            let Some(at) = ole.offset(s).filter(|_| read.insert(s)) else { break };
            ole.fat.extend((0..sector / 4).filter_map(|i| u32_at(data, at + 4 * i)));
        }

        let directory = ole.chain(u32_at(data, 0x30)?, u64::MAX, false);
        let minifat = ole.chain(u32_at(data, 0x3C)?, u64::MAX, false);
        ole.minifat = minifat.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();

        struct Raw {
            name: String,
            kind: u8,
            left: u32,
            right: u32,
            child: u32,
            start: u32,
            size: u64,
        }
        let raw: Vec<Raw> = directory
            .chunks_exact(128)
            .map(|e| {
                let length = (u16_at(e, 64).unwrap_or(0) as usize).min(64);
                let units: Vec<u16> = e[..length.saturating_sub(2)].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let mut size = u64_at(e, 120).unwrap_or(0);
                if sector == 512 {
                    size &= 0xFFFF_FFFF;
                }
                Raw {
                    name: String::from_utf16_lossy(&units),
                    kind: e[66],
                    left: u32_at(e, 68).unwrap_or(NO_ENTRY),
                    right: u32_at(e, 72).unwrap_or(NO_ENTRY),
                    child: u32_at(e, 76).unwrap_or(NO_ENTRY),
                    start: u32_at(e, 116).unwrap_or(NO_ENTRY),
                    size,
                }
            })
            .collect();
        let root = raw.first().filter(|r| r.kind == 5)?;
        ole.mini_stream = ole.chain(root.start, root.size, false);

        // The tree: each storage's children hang from one node as a binary tree of siblings.
        let mut seen = vec![false; raw.len()];
        let mut pending = vec![(root.child, String::new())];
        while let Some((id, prefix)) = pending.pop() {
            let Some(node) = raw.get(id as usize) else { continue };
            if std::mem::replace(&mut seen[id as usize], true) {
                continue;
            }
            pending.push((node.left, prefix.clone()));
            pending.push((node.right, prefix.clone()));
            let path = format!("{prefix}{}", node.name);
            match node.kind {
                1 if path.len() < MAX_PATH => pending.push((node.child, format!("{path}/"))),
                2 => ole.entries.push(Entry { path, stream: true, start: node.start, size: node.size }),
                _ => {}
            }
        }
        Some(ole)
    }

    fn offset(&self, sector: u32) -> Option<usize> {
        let at = (sector as usize + 1).checked_mul(self.sector)?;
        (at + self.sector <= self.data.len()).then_some(at)
    }

    /// Follows a chain of sectors, or of mini sectors, up to `size` bytes.
    fn chain(&self, start: u32, size: u64, mini: bool) -> Vec<u8> {
        let (table, unit) = if mini { (&self.minifat, 64) } else { (&self.fat, self.sector) };
        // An honest chain passes through each sector once, so it is no longer than what it runs through.
        let most = if mini { self.mini_stream.len() } else { self.data.len() } / unit;
        let mut out = Vec::new();
        let mut at = start;
        let mut steps = 0;
        while at < MAX_SECTOR && (out.len() as u64) < size && steps < most {
            let piece = if mini {
                let from = at as usize * 64;
                self.mini_stream.get(from..from + unit)
            } else {
                self.offset(at).and_then(|o| self.data.get(o..o + unit))
            };
            let Some(piece) = piece else { break };
            out.extend_from_slice(piece);
            at = table.get(at as usize).copied().unwrap_or(MAX_SECTOR);
            steps += 1;
        }
        out.truncate(size.min(out.len() as u64) as usize);
        out
    }

    /// A stream's bytes, at most `limit` of them.
    pub fn read(&self, entry: &Entry, limit: u64) -> Vec<u8> {
        let size = entry.size.min(limit);
        self.chain(entry.start, size, entry.size < self.mini_cutoff)
    }

}

/// Undoes the compression of MS-OVBA 2.4.1, up to `limit` bytes. A damaged
/// container gives what came before the damage.
pub fn decompress_vba(data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    if data.first() != Some(&1) {
        return out;
    }
    let mut pos = 1;
    while pos + 2 <= data.len() && out.len() < limit {
        let header = u16_at(data, pos).unwrap_or(0);
        let end = (pos + (header & 0x0FFF) as usize + 3).min(data.len());
        pos += 2;
        if header & 0x8000 == 0 {
            let raw = &data[pos..(pos + 4096).min(data.len())];
            out.extend_from_slice(raw);
            pos += 4096;
            continue;
        }
        let chunk_start = out.len();
        while pos < end {
            let flags = data[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(data[pos]);
                    pos += 1;
                    continue;
                }
                let Some(token) = u16_at(data, pos) else { return out };
                pos += 2;
                let difference = out.len() - chunk_start;
                let bits = (usize::BITS - difference.saturating_sub(1).leading_zeros()).max(4);
                let length_mask = 0xFFFFu16 >> bits;
                let length = (token & length_mask) as usize + 3;
                let offset = ((token & !length_mask) >> (16 - bits)) as usize + 1;
                if offset > difference {
                    return out;
                }
                for _ in 0..length {
                    out.push(out[out.len() - offset]);
                }
            }
        }
    }
    out.truncate(limit);
    out
}

/// The module streams a VBA `dir` stream lists, with where their source begins.
fn vba_modules(dir: &[u8]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut stream = None;
    let mut pos = 0;
    while let (Some(id), Some(size)) = (u16_at(dir, pos), u32_at(dir, pos + 2)) {
        pos += 6;
        // PROJECTVERSION says 4 and holds 6.
        if id == 0x0009 {
            pos += 6;
            continue;
        }
        let Some(body) = dir.get(pos..pos + size as usize) else { break };
        pos += size as usize;
        match id {
            0x001A => stream = Some(String::from_utf8_lossy(body).into_owned()),
            0x0031 if size == 4 => {
                if let Some(name) = stream.take() {
                    out.push((name, u32_at(body, 0).unwrap_or(0) as usize));
                }
            }
            0x0010 => break,
            _ => {}
        }
    }
    out
}

/// Every VBA module in an OLE file, as (where, source), and whether `limit` cut them short.
///
/// The limit is for all of them together, since a crafted file can list one module many times.
pub fn vba_macros(ole: &Ole, limit: usize) -> (Vec<(String, String)>, bool) {
    let mut out = Vec::new();
    let (mut room, mut work) = (limit, limit);
    let mut streams: HashMap<String, &Entry> = HashMap::new();
    for entry in &ole.entries {
        streams.entry(entry.path.to_ascii_lowercase()).or_insert(entry);
    }
    let mut seen = HashSet::new();
    let dirs: Vec<&Entry> = ole
        .entries
        .iter()
        .filter(|e| e.stream && (e.path.eq_ignore_ascii_case("VBA/dir") || e.path.to_ascii_lowercase().ends_with("/vba/dir")))
        .collect();
    for dir in dirs {
        let parent = &dir.path[..dir.path.len() - 4];
        if !seen.insert(dir.path.to_ascii_lowercase()) {
            continue;
        }
        let packed = ole.read(dir, work as u64);
        work -= packed.len();
        let listing = decompress_vba(&packed, room);
        room -= listing.len();
        for (name, offset) in vba_modules(&listing) {
            if room == 0 || work == 0 {
                return (out, true);
            }
            let path = format!("{parent}/{name}");
            let key = path.to_ascii_lowercase();
            let Some(module) = streams.get(&key) else { continue };
            if !seen.insert(key) {
                continue;
            }
            let data = ole.read(module, work as u64);
            work -= data.len();
            let Some(compressed) = data.get(offset..) else { continue };
            let source = decompress_vba(compressed, room);
            room -= source.len();
            if !source.is_empty() {
                out.push((path, String::from_utf8_lossy(&source).into_owned()));
            }
        }
    }
    (out, room == 0 || work == 0)
}

/// A PDF taken apart: its objects as one text with every stream unpacked, and
/// the files it carries.
#[derive(Default)]
pub struct PdfParts {
    pub view: Vec<u8>,
    pub embedded: Vec<Vec<u8>>,
    /// Set when the limit left something out.
    pub cut: bool,
}

/// Writes a PDF name's `#xx` escapes out, so `/J#61vaScript` reads `/JavaScript`.
fn plain_names(text: &[u8], out: &mut Vec<u8>) {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut i = 0;
    let mut in_name = false;
    while i < text.len() {
        let b = text[i];
        if b == b'/' {
            in_name = true;
        } else if in_name && (b.is_ascii_whitespace() || b"()<>[]{}%".contains(&b)) {
            in_name = false;
        }
        if in_name && b == b'#' && i + 2 < text.len() {
            if let (Some(h), Some(l)) = (hex(text[i + 1]), hex(text[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// The limit holds for the text and, apart, for the embedded files together.
pub fn pdf_parts(data: &[u8], limit: usize) -> PdfParts {
    use std::io::Read;
    let mut parts = PdfParts::default();
    parts.view.extend_from_slice(b"%PDF-objects\n");
    let mut pos = 0;
    let mut streams = 0;
    let mut embedded_room = limit;
    while let Some(at) = find(data, b"stream", pos) {
        if parts.view.len() >= limit || streams > 100_000 {
            break;
        }
        let keyword_end = at + 6;
        let before = &data[pos..at];
        // "endstream" is the end of one, not the start.
        if at >= 3 && &data[at - 3..at] == b"end" {
            plain_names(&data[pos..keyword_end], &mut parts.view);
            pos = keyword_end;
            continue;
        }
        let body_start = match data.get(keyword_end..keyword_end + 2) {
            Some([b'\r', b'\n']) => keyword_end + 2,
            Some([b'\n', _]) | Some([b'\r', _]) => keyword_end + 1,
            _ => {
                plain_names(&data[pos..keyword_end], &mut parts.view);
                pos = keyword_end;
                continue;
            }
        };
        let body_end = find(data, b"endstream", body_start).unwrap_or(data.len());
        plain_names(before, &mut parts.view);
        parts.view.push(b'\n');
        streams += 1;

        let dictionary_start = rfind(before, b"obj").map(|p| p + 3).unwrap_or(0);
        let mut dictionary = Vec::new();
        plain_names(&before[dictionary_start..], &mut dictionary);
        let contains = |name: &[u8]| dictionary.windows(name.len()).any(|w| w == name);
        let body = &data[body_start..body_end];
        let embedded = contains(b"/EmbeddedFile");
        let room = if embedded { embedded_room } else { limit.saturating_sub(parts.view.len()) } as u64;
        let unpacked = if contains(b"/FlateDecode") || contains(b"/Fl ") || contains(b"/Fl/") || contains(b"/Fl]") {
            let mut out = Vec::new();
            let _ = flate2::read::ZlibDecoder::new(body).take(room).read_to_end(&mut out);
            Some(out)
        } else if contains(b"/Filter") {
            None
        } else {
            Some(body[..body.len().min(room as usize)].to_vec())
        };
        if let Some(unpacked) = unpacked {
            if embedded {
                embedded_room -= unpacked.len();
                if !unpacked.is_empty() {
                    parts.embedded.push(unpacked);
                }
            } else {
                plain_names(&unpacked, &mut parts.view);
                parts.view.push(b'\n');
            }
        }
        pos = body_end;
    }
    plain_names(&data[pos..], &mut parts.view);
    parts.cut = parts.view.len() >= limit || embedded_room == 0;
    parts.view.truncate(limit);
    parts
}

/// The files kept inside a OneNote section, and whether `limit`, for all of them together, cut them short.
pub fn onenote_files(data: &[u8], limit: usize) -> (Vec<Vec<u8>>, bool) {
    let mut out = Vec::new();
    let mut room = limit;
    let mut pos = 0;
    while let Some(at) = find(data, &ONENOTE_FILE, pos) {
        let length = u64_at(data, at + 16).unwrap_or(0) as usize;
        let start = at + 36;
        let end = start.saturating_add(length.min(room)).min(data.len());
        if start < end {
            room -= end - start;
            out.push(data[start..end].to_vec());
        }
        pos = at + 16;
    }
    (out, room == 0)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        text.split_whitespace().map(|h| u8::from_str_radix(h, 16).unwrap()).collect()
    }

    #[test]
    fn the_examples_of_the_vba_specification_unpack() {
        // MS-OVBA 3.2.1 and 3.2.2.
        let plain = hex("01 19 B0 00 61 62 63 64 65 66 67 68 00 69 6A 6B 6C 6D 6E 6F 70 00 71 72 73 74 75 76 2E");
        assert_eq!(decompress_vba(&plain, 1 << 20), b"abcdefghijklmnopqrstuv.");
        let packed = hex("01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 30 6D 6E 6F 70 06 71 02 70 04 10 72 73 74 75 76 10 77 78 79 7A 00 3C");
        assert_eq!(decompress_vba(&packed, 1 << 20), b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa");
        assert_eq!(decompress_vba(&packed, 10).len(), 10, "the limit holds");
        assert!(decompress_vba(b"\x02junk", 100).is_empty());
    }

    /// A VBA container that only holds literals, which is valid and simple.
    pub fn pack_vba(text: &[u8]) -> Vec<u8> {
        let mut out = vec![1];
        for chunk in text.chunks(3000) {
            let mut body = Vec::new();
            for group in chunk.chunks(8) {
                body.push(0);
                body.extend_from_slice(group);
            }
            let header = 0xB000u16 | (body.len() as u16 + 2 - 3);
            out.extend_from_slice(&header.to_le_bytes());
            out.extend_from_slice(&body);
        }
        out
    }

    /// A version 3 OLE file holding the given streams, each in one storage
    /// path, all in regular sectors.
    pub fn build_ole(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
        const S: usize = 512;
        struct Node {
            name: String,
            kind: u8,
            children: Vec<usize>,
            data: Vec<u8>,
            start: u32,
        }
        let mut nodes = vec![Node { name: "Root Entry".into(), kind: 5, children: vec![], data: vec![], start: 0xFFFF_FFFE }];
        for (path, data) in streams {
            let mut parent = 0;
            let parts: Vec<&str> = path.split('/').collect();
            for (i, part) in parts.iter().enumerate() {
                let last = i == parts.len() - 1;
                let found = nodes[parent].children.iter().copied().find(|c| nodes[*c].name == *part);
                parent = match found {
                    Some(c) => c,
                    None => {
                        nodes.push(Node { name: part.to_string(), kind: if last { 2 } else { 1 }, children: vec![], data: if last { data.clone() } else { vec![] }, start: 0xFFFF_FFFE });
                        let id = nodes.len() - 1;
                        nodes[parent].children.push(id);
                        id
                    }
                };
            }
        }
        // Sectors: streams first, then the directory, then the FAT.
        let mut sectors: Vec<Vec<u8>> = Vec::new();
        let mut fat: Vec<u32> = Vec::new();
        let place = |bytes: &[u8], sectors: &mut Vec<Vec<u8>>, fat: &mut Vec<u32>| -> u32 {
            if bytes.is_empty() {
                return 0xFFFF_FFFE;
            }
            let first = sectors.len() as u32;
            let pieces: Vec<&[u8]> = bytes.chunks(S).collect();
            for (i, piece) in pieces.iter().enumerate() {
                let mut sector = piece.to_vec();
                sector.resize(S, 0);
                sectors.push(sector);
                fat.push(if i + 1 == pieces.len() { 0xFFFF_FFFE } else { sectors.len() as u32 });
            }
            first
        };
        for i in 0..nodes.len() {
            let data = nodes[i].data.clone();
            nodes[i].start = place(&data, &mut sectors, &mut fat);
        }
        let mut directory = Vec::new();
        for node in &nodes {
            let mut e = vec![0u8; 128];
            let units: Vec<u16> = node.name.encode_utf16().collect();
            for (i, u) in units.iter().enumerate() {
                e[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            e[64..66].copy_from_slice(&((units.len() as u16 + 1) * 2).to_le_bytes());
            e[66] = node.kind;
            // Siblings as a chain to the right, children from the first.
            e[68..72].copy_from_slice(&NO_ENTRY.to_le_bytes());
            e[72..76].copy_from_slice(&NO_ENTRY.to_le_bytes());
            e[76..80].copy_from_slice(&node.children.first().map(|c| *c as u32).unwrap_or(NO_ENTRY).to_le_bytes());
            e[116..120].copy_from_slice(&node.start.to_le_bytes());
            e[120..128].copy_from_slice(&(node.data.len() as u64).to_le_bytes());
            directory.push(e);
        }
        for node in &nodes {
            for pair in node.children.windows(2) {
                directory[pair[0]][72..76].copy_from_slice(&(pair[1] as u32).to_le_bytes());
            }
        }
        let directory: Vec<u8> = directory.concat();
        let dir_start = place(&directory, &mut sectors, &mut fat);
        let fat_sector = sectors.len() as u32;
        fat.push(0xFFFF_FFFD);
        let mut fat_bytes: Vec<u8> = fat.iter().flat_map(|f| f.to_le_bytes()).collect();
        fat_bytes.resize(S, 0xFF);
        sectors.push(fat_bytes);

        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(&OLE_MAGIC);
        header[0x18..0x1A].copy_from_slice(&0x3Eu16.to_le_bytes());
        header[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes());
        header[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
        header[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
        header[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        header[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        header[0x30..0x34].copy_from_slice(&dir_start.to_le_bytes());
        // Every stream in regular sectors.
        header[0x38..0x3C].copy_from_slice(&0u32.to_le_bytes());
        header[0x3C..0x40].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        header[0x44..0x48].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        for i in 0..109 {
            let value = if i == 0 { fat_sector } else { 0xFFFF_FFFF };
            header[0x4C + 4 * i..0x50 + 4 * i].copy_from_slice(&value.to_le_bytes());
        }
        [header, sectors.concat()].concat()
    }

    /// A vbaProject.bin with one module holding `source`.
    pub fn vba_project(source: &str) -> Vec<u8> {
        let mut dir = Vec::new();
        let mut record = |id: u16, body: &[u8]| {
            dir.extend_from_slice(&id.to_le_bytes());
            dir.extend_from_slice(&(body.len() as u32).to_le_bytes());
            dir.extend_from_slice(body);
        };
        record(0x0001, &3u32.to_le_bytes());
        record(0x0004, b"VBAProject");
        record(0x000F, &1u16.to_le_bytes());
        record(0x0013, &0xFFFFu16.to_le_bytes());
        record(0x0019, b"ThisDocument");
        record(0x001A, b"ThisDocument");
        record(0x0032, &"ThisDocument".encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>());
        record(0x0031, &16u32.to_le_bytes());
        record(0x002B, &[]);
        record(0x0010, &[]);
        let mut dir_bytes = dir;
        // PROJECTVERSION, with its odd size, between the information records.
        let mut version = Vec::new();
        version.extend_from_slice(&0x0009u16.to_le_bytes());
        version.extend_from_slice(&4u32.to_le_bytes());
        version.extend_from_slice(&[1, 0, 0, 0, 2, 0]);
        dir_bytes.splice(10..10, version);
        let mut module = vec![0u8; 16];
        module.extend(pack_vba(source.as_bytes()));
        build_ole(&[("VBA/dir", pack_vba(&dir_bytes)), ("VBA/ThisDocument", module), ("PROJECT", b"ID=\"{0}\"\r\n".to_vec())])
    }

    #[test]
    fn a_macro_is_read_out_of_a_vba_project() {
        let source = "Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\n  MsgBox \"hi\"\r\nEnd Sub\r\n";
        let bin = vba_project(&source.repeat(40));
        let ole = Ole::parse(&bin).expect("a valid OLE file");
        let paths: Vec<&str> = ole.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"VBA/dir") && paths.contains(&"VBA/ThisDocument") && paths.contains(&"PROJECT"), "{paths:?}");
        let (macros, cut) = vba_macros(&ole, 1 << 20);
        assert!(!cut && vba_macros(&ole, 1000).1, "a limit that is reached is said");
        assert_eq!(macros.len(), 1);
        assert_eq!(macros[0].0, "VBA/ThisDocument");
        assert_eq!(macros[0].1, source.repeat(40));
    }

    /// Lists the streams of the files in GRT_OLE_FILES, to compare with another reader.
    #[test]
    #[ignore]
    fn list_ole_streams() {
        for path in std::env::var("GRT_OLE_FILES").unwrap_or_default().split(':').filter(|p| !p.is_empty()) {
            let data = std::fs::read(path).unwrap();
            let ole = Ole::parse(&data).expect(path);
            let mut lines: Vec<String> = ole.entries.iter().map(|e| format!("{} {}", e.path, ole.read(e, u64::MAX).len())).collect();
            lines.sort();
            println!("== {path}\n{}", lines.join("\n"));
        }
    }

    #[test]
    fn broken_ole_files_give_nothing_and_do_not_panic() {
        assert!(Ole::parse(b"not an ole file").is_none());
        let mut bin = vba_project("Sub AutoOpen()\r\nEnd Sub\r\n");
        for cut in [600, 1000, 1500, bin.len() - 10] {
            if let Some(ole) = Ole::parse(&bin[..cut]) {
                let _ = vba_macros(&ole, 1 << 20);
            }
        }
        // A FAT that loops on itself.
        let fat_at = 512 + 512 * (bin.len() / 512 - 2);
        for i in 0..128 {
            bin[fat_at + 4 * i..fat_at + 4 * i + 4].copy_from_slice(&(i as u32).to_le_bytes());
        }
        if let Some(ole) = Ole::parse(&bin) {
            let _ = vba_macros(&ole, 1 << 20);
        }
    }

    #[test]
    fn pdf_streams_are_unpacked_and_names_spelt_out() {
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"<< /S /JavaScript /JS (app.alert(1)) >>").unwrap();
        let packed = z.finish().unwrap();
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Open#41ction 2 0 R >>\nendobj\n2 0 obj\n<< /Length 9 /Filter /FlateDecode >>\nstream\n".to_vec();
        pdf.extend_from_slice(&packed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n3 0 obj\n<< /Type /EmbeddedFile /Length 5 >>\nstream\nMZabc\nendstream\nendobj\n%%EOF\n");
        let parts = pdf_parts(&pdf, 1 << 20);
        let view = String::from_utf8_lossy(&parts.view);
        assert!(view.contains("/OpenAction"), "{view}");
        assert!(view.contains("/JS (app.alert(1))"), "{view}");
        assert_eq!(parts.embedded, vec![b"MZabc\n".to_vec()]);
        assert!(!parts.cut);
        let short = pdf_parts(&pdf, 20);
        assert!(short.view.len() <= 20 && short.cut);
    }

    #[test]
    fn what_a_crafted_document_unpacks_to_is_bounded_as_a_whole() {
        use std::io::Write;
        const LIMIT: usize = 100_000;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(&vec![0u8; LIMIT]).unwrap();
        let packed = z.finish().unwrap();
        let mut pdf = b"%PDF-1.7\n".to_vec();
        for _ in 0..50 {
            pdf.extend_from_slice(b"1 0 obj\n<< /Type /EmbeddedFile /Filter /FlateDecode >>\nstream\n");
            pdf.extend_from_slice(&packed);
            pdf.extend_from_slice(b"\nendstream\nendobj\n");
        }
        pdf.extend_from_slice(b"2 0 obj\n<< /S /JavaScript >>\nendobj\n");
        let parts = pdf_parts(&pdf, LIMIT);
        assert!(parts.cut && parts.embedded.iter().map(Vec::len).sum::<usize>() <= LIMIT);
        assert!(String::from_utf8_lossy(&parts.view).contains("/JavaScript"), "what follows the files is still read");

        let mut one = ONENOTE_MAGIC.to_vec();
        for _ in 0..200 {
            one.extend_from_slice(&ONENOTE_FILE);
            one.extend_from_slice(&u64::MAX.to_le_bytes());
            one.extend_from_slice(&[7; 1000]);
        }
        let (files, cut) = onenote_files(&one, LIMIT);
        assert!(cut && files.iter().map(Vec::len).sum::<usize>() <= LIMIT);

        // Every entry of the DIFAT names the same sector.
        let mut bin = vba_project("Sub AutoOpen()\r\nEnd Sub\r\n");
        let fat = u32_at(&bin, 0x4C).unwrap();
        for i in 1..109 {
            bin[0x4C + 4 * i..0x50 + 4 * i].copy_from_slice(&fat.to_le_bytes());
        }
        let ole = Ole::parse(&bin).unwrap();
        assert_eq!(ole.fat.len(), 128);
        assert_eq!(vba_macros(&ole, 1 << 20).0.len(), 1);
    }

    #[test]
    fn files_inside_a_onenote_section_are_found() {
        let mut one = ONENOTE_MAGIC.to_vec();
        one.extend_from_slice(&[0; 40]);
        one.extend_from_slice(&ONENOTE_FILE);
        one.extend_from_slice(&5u64.to_le_bytes());
        one.extend_from_slice(&[0; 12]);
        one.extend_from_slice(b"@echo");
        one.extend_from_slice(&[0; 16]);
        assert_eq!(onenote_files(&one, 1 << 20), (vec![b"@echo".to_vec()], false));
        one.truncate(one.len() - 20);
        assert_eq!(onenote_files(&one, 1 << 20).0, vec![b"@".to_vec()], "a cut section gives what is there");
    }
}
