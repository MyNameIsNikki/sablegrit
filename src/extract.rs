//! Text extraction from documents and archives: PDF, ZIP, DOCX/XLSX/PPTX/ODT,
//! TAR/TAR.GZ/GZIP, HTML, RTF and optional OCR via a local `tesseract` binary.
//!
//! Everything here is pure local processing: files never leave the machine and
//! archives are read with hard size/entry limits so hostile dumps cannot cause
//! unbounded allocations. OCR is opt-in at call sites and never bypasses
//! anything; if `tesseract` is missing the caller gets a clear warning.

use anyhow::{Context, Result};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

pub const MAX_INPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_TEXT: usize = 24 * 1024 * 1024;
const MAX_ENTRIES: usize = 512;

#[derive(Debug, Default, Clone)]
pub struct Extracted {
    pub kind: String,
    pub text: String,
    pub parts: usize,
    pub warnings: Vec<String>,
}

fn ext_of(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase()
}

pub fn is_text_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt"
            | "md"
            | "csv"
            | "tsv"
            | "json"
            | "jsonl"
            | "ndjson"
            | "xml"
            | "html"
            | "htm"
            | "xhtml"
            | "log"
            | "sql"
            | "eml"
            | "mbox"
            | "vcf"
            | "vcard"
            | "rtf"
            | "yaml"
            | "yml"
            | "ini"
            | "conf"
    )
}

pub fn is_image_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "bmp" | "gif" | "tif" | "tiff" | "webp"
    )
}

/// Extract text from a file on disk.
pub fn extract_path(path: &Path) -> Result<Extracted> {
    let bytes = read_limited(path, MAX_INPUT_BYTES)
        .with_context(|| format!("reading {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();
    Ok(extract_bytes(&name, &bytes))
}

/// Extract text from in-memory bytes; `name` drives format detection.
pub fn extract_bytes(name: &str, bytes: &[u8]) -> Extracted {
    let ext = ext_of(name);
    let mut out = Extracted::default();
    match ext.as_str() {
        "pdf" => {
            out.kind = "pdf".into();
            out.text = pdf_text(bytes);
            out.parts = 1;
            if out.text.trim().len() < 40 {
                out.warnings
                    .push("PDF has little or no text layer (scan? try OCR on rendered pages)".into());
            }
        }
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" => {
            out.kind = if ext == "zip" { "zip".into() } else { ext.clone() };
            let mut text = String::new();
            let mut parts = 0usize;
            match read_zip(bytes) {
                Ok(entries) => {
                    let office = matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "odt" | "ods");
                    let wanted: Vec<&ZipEntry> = entries
                        .iter()
                        .filter(|e| {
                            let n = e.name.to_lowercase();
                            if n.ends_with('/') || n.contains("..") {
                                return false;
                            }
                            if office {
                                match ext.as_str() {
                                    "docx" => n == "word/document.xml",
                                    "xlsx" => {
                                        n == "xl/sharedStrings.xml"
                                            || n.starts_with("xl/worksheets/")
                                            || n == "xl/workbook.xml"
                                    }
                                    "pptx" => n.starts_with("ppt/slides/slide"),
                                    "odt" | "ods" => n == "content.xml",
                                    _ => false,
                                }
                            } else {
                                let e2 = ext_of(&n);
                                is_text_ext(&e2) || e2 == "pdf"
                            }
                        })
                        .collect();
                    for e in wanted.iter().take(MAX_ENTRIES) {
                        if text.len() >= MAX_TOTAL_TEXT {
                            out.warnings.push("archive text truncated at size limit".into());
                            break;
                        }
                        let raw = match inflate_entry_impl(bytes, e) {
                            Ok(r) => r,
                            Err(err) => {
                                out.warnings.push(format!("{}: {err}", e.name));
                                continue;
                            }
                        };
                        let piece = if office {
                            office_xml_text(&e.name, &String::from_utf8_lossy(&raw))
                        } else if ext_of(&e.name) == "pdf" {
                            pdf_text(&raw)
                        } else {
                            clean_text(&String::from_utf8_lossy(&raw))
                        };
                        if piece.trim().is_empty() {
                            continue;
                        }
                        text.push_str(&format!("\n=== {} ===\n", e.name));
                        text.push_str(&piece);
                        text.push('\n');
                        parts += 1;
                    }
                }
                Err(e) => out.warnings.push(format!("zip: {e}")),
            }
            out.text = finish_text(&text);
            out.parts = parts;
            if out.text.trim().is_empty() && out.warnings.is_empty() {
                out.warnings
                    .push("no text-bearing entries found in archive".into());
            }
        }
        "tar" => {
            out.kind = "tar".into();
            let entries = read_tar(bytes);
            build_archive_text(&mut out, entries, |n, b| {
                let e = ext_of(n);
                if e == "pdf" {
                    pdf_text(b)
                } else {
                    clean_text(&String::from_utf8_lossy(b))
                }
            });
        }
        "gz" | "tgz" => {
            out.kind = "gzip".into();
            let inner_name = name.trim_end_matches(".gz").trim_end_matches(".tgz");
            match gunzip(bytes) {
                Ok(raw) => {
                    if ext_of(inner_name) == "tar" || ext_of(name) == "tgz" {
                        let entries = read_tar(&raw);
                        build_archive_text(&mut out, entries, |n, b| {
                            let e = ext_of(n);
                            if e == "pdf" {
                                pdf_text(b)
                            } else {
                                clean_text(&String::from_utf8_lossy(b))
                            }
                        });
                    } else {
                        out.text = clean_text(&String::from_utf8_lossy(&raw));
                        out.parts = 1;
                    }
                }
                Err(e) => out.warnings.push(format!("gzip: {e}")),
            }
        }
        e @ ("eml" | "mbox" | "vcf" | "vcard") => {
            out.kind = if e == "eml" {
                "eml".into()
            } else {
                "text".into()
            };
            out.text = clean_text(&String::from_utf8_lossy(bytes));
            out.parts = 1;
        }
        "html" | "htm" | "xhtml" => {
            out.kind = "html".into();
            out.text = clean_text(&String::from_utf8_lossy(bytes));
            out.parts = 1;
        }
        "rtf" => {
            out.kind = "rtf".into();
            out.text = rtf_text(&String::from_utf8_lossy(bytes));
            out.parts = 1;
        }
        e if is_image_ext(e) => {
            out.kind = "image".into();
            out.warnings
                .push("image is not text (use `photos` / OCR on images)".into());
        }
        _ => {
            out.kind = "text".into();
            out.text = clean_text(&String::from_utf8_lossy(bytes));
            out.parts = 1;
        }
    }
    out
}

fn build_archive_text<F>(out: &mut Extracted, entries: Vec<(String, Vec<u8>)>, mut f: F)
where
    F: FnMut(&str, &[u8]) -> String,
{
    let mut text = String::new();
    let mut parts = 0usize;
    for (name, data) in entries.into_iter().take(MAX_ENTRIES) {
        if text.len() >= MAX_TOTAL_TEXT {
            out.warnings.push("archive text truncated at size limit".into());
            break;
        }
        let e = ext_of(&name);
        if !(is_text_ext(&e) || e == "pdf") {
            continue;
        }
        let piece = f(&name, &data);
        if piece.trim().is_empty() {
            continue;
        }
        text.push_str(&format!("\n=== {name} ===\n{piece}\n"));
        parts += 1;
    }
    out.text = finish_text(&text);
    out.parts = parts;
    if out.text.trim().is_empty() && out.warnings.is_empty() {
        out.warnings
            .push("no text-bearing entries found in archive".into());
    }
}

pub fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take((limit + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > limit {
        anyhow::bail!("file exceeds {} MB extraction limit", limit / (1024 * 1024));
    }
    Ok(buf)
}

/// Normalise text: strip NULs, decode HTML/RTF bits, collapse blank runs.
pub fn clean_text(s: &str) -> String {
    let no_nul: String = s.chars().filter(|c| *c != '\0').collect();
    let t = no_nul.trim();
    let looks_html = t.len() > 16
        && (t.to_ascii_lowercase().contains("<html")
            || t.to_ascii_lowercase().contains("<body")
            || t.to_ascii_lowercase().contains("<div")
            || t.to_ascii_lowercase().contains("<p>"));
    let text = if looks_html { html_to_text(t) } else { no_nul };
    finish_text(&text)
}

fn finish_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blank = 0usize;
    for line in s.replace("\r\n", "\n").replace('\r', "\n").lines() {
        let l = line.trim_end();
        if l.trim().is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
            out.push('\n');
        } else {
            blank = 0;
            out.push_str(l);
            out.push('\n');
        }
    }
    out.trim().to_string()
}

fn html_to_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len() / 2);
    let mut in_tag = false;
    let mut in_script = false;
    let mut lower = String::new();
    for ch in s.chars() {
        match ch {
            '<' => {
                in_tag = true;
                lower.clear();
            }
            '>' if in_tag => {
                in_tag = false;
                let l = lower.trim().to_ascii_lowercase();
                if l.starts_with("script") || l.starts_with("style") {
                    in_script = true;
                } else if l.starts_with("/script") || l.starts_with("/style") {
                    in_script = false;
                } else if l.starts_with("br")
                    || l.starts_with("/p")
                    || l.starts_with("/div")
                    || l.starts_with("/tr")
                    || l.starts_with("/li")
                    || l.starts_with("/h1")
                    || l.starts_with("/h2")
                    || l.starts_with("/h3")
                    || l.starts_with("/title")
                {
                    out.push('\n');
                } else if l.starts_with("td") || l.starts_with("th") {
                    out.push('\t');
                }
            }
            _ => {
                if in_tag {
                    lower.push(ch);
                } else if !in_script {
                    out.push(ch);
                }
            }
        }
    }
    xml_unescape(&out)
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

fn office_xml_text(entry: &str, xml: &str) -> String {
    let n = entry.to_lowercase();
    if n.ends_with("sharedStrings.xml") {
        // one shared string per <si>; join runs inside each
        let mut out = String::new();
        for chunk in xml.split("<si>").skip(1) {
            let piece = chunk.split("</si>").next().unwrap_or("");
            out.push_str(&xml_runs(piece));
            out.push('\n');
        }
        return finish_text(&out);
    }
    let mut prepared = xml.to_string();
    for tag in [
        "</w:p>", "</a:p>", "</text:p>", "</row>", "</table:table-cell>", "</table:table-row>",
        "</si>", "</c>", "</comment>", "</shape>",
    ] {
        let spaced = format!("{tag}\n");
        prepared = prepared.replace(tag, &spaced);
    }
    for tag in [
        "</w:tc>", "</w:tab/>", "<w:tab/>", "</text:tab/>", "<text:tab/>", "</a:tab/>",
    ] {
        prepared = prepared.replace(tag, "\t");
    }
    for tag in ["<w:br/>", "<w:br />", "<a:br/>", "<a:br />", "<text:line-break/>"] {
        prepared = prepared.replace(tag, "\n");
    }
    let mut out = String::with_capacity(xml.len() / 3);
    let mut in_tag = false;
    for ch in prepared.chars() {
        if ch == '<' {
            in_tag = true;
        } else if ch == '>' {
            in_tag = false;
        } else if !in_tag {
            out.push(ch);
        }
    }
    // dedicated text runs keep sw:tab etc. clean automatically because they
    // arrive as separate <w:t> elements; undo double-unscape ordering.
    finish_text(&xml_unescape(&out))
}

fn xml_runs(xml: &str) -> String {
    let mut out = String::new();
    for part in xml.split("<t").skip(1) {
        if let Some(gt) = part.find('>') {
            let head = &part[..gt];
            if !head.ends_with('/') {
                if let Some(end) = part[gt + 1..].find("</t>") {
                    out.push_str(&part[gt + 1..gt + 1 + end]);
                }
            }
        }
    }
    xml_unescape(&out)
}

fn rtf_text(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    let mut depth = 0i32;
    let mut skip_depth: Option<i32> = None;
    while let Some(c) = chars.next() {
        match c {
            '{' => {
                depth += 1;
                if skip_depth.is_none() {
                    let mut peek = chars.clone();
                    let mut group = String::new();
                    for _ in 0..12 {
                        match peek.next() {
                            Some(ch) if ch == '\\' || ch.is_ascii_alphabetic() => group.push(ch),
                            _ => break,
                        }
                    }
                    if group.starts_with("\\fonttbl")
                        || group.starts_with("\\colortbl")
                        || group.starts_with("\\stylesheet")
                        || group.starts_with("\\info")
                        || group.starts_with("\\pict")
                        || group == "\\*"
                    {
                        skip_depth = Some(depth);
                    }
                }
            }
            '}' => {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                }
                depth -= 1;
                if skip_depth.is_none() && depth < 0 {
                    depth = 0;
                }
            }
            '\\' => {
                if skip_depth.is_some() {
                    // still need to consume control word chars
                    while let Some(&n) = chars.peek() {
                        if n.is_ascii_alphabetic() {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
                match chars.next() {
                    Some('\'') => {
                        let h1 = chars.next().unwrap_or('0');
                        let h2 = chars.next().unwrap_or('0');
                        if let Ok(v) = u8::from_str_radix(&format!("{h1}{h2}"), 16) {
                            out.push(v as char);
                        }
                    }
                    Some('\\') => out.push('\\'),
                    Some('{') => out.push('{'),
                    Some('}') => out.push('}'),
                    Some('~') => out.push(' '),
                    Some('-') => {}
                    Some('\n') => out.push('\n'),
                    Some(ch) if ch.is_ascii_alphabetic() => {
                        let mut word = String::new();
                        word.push(ch);
                        while let Some(&n) = chars.peek() {
                            if n.is_ascii_alphabetic() {
                                word.push(n);
                                chars.next();
                            } else {
                                break;
                            }
                        }
                        let mut num = String::new();
                        while let Some(&n) = chars.peek() {
                            if n.is_ascii_digit() || n == '-' {
                                num.push(n);
                                chars.next();
                            } else {
                                break;
                            }
                        }
                        if chars.peek() == Some(&' ') {
                            chars.next();
                        }
                        match word.as_str() {
                            "par" | "line" | "row" => out.push('\n'),
                            "tab" => out.push('\t'),
                            "u" => {
                                if let Ok(n) = num.parse::<i32>() {
                                    if let Some(ch) = char::from_u32((n.rem_euclid(65536)) as u32) {
                                        out.push(ch);
                                    }
                                }
                                // skip fallback replacement char(s) until space/backslash/brace
                                let mut n = 1;
                                while n > 0 {
                                    match chars.peek() {
                                        Some(' ') => {
                                            chars.next();
                                            n -= 1;
                                        }
                                        Some(&c2) if c2 != '\\' && c2 != '{' && c2 != '}' => {
                                            chars.next();
                                            n -= 1;
                                        }
                                        _ => break,
                                    }
                                    if n > 4 {
                                        break;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            c if skip_depth.is_none() => out.push(c),
            _ => {}
        }
    }
    finish_text(&out)
}

/// Best-effort PDF text extraction: zlib streams + Tj/TJ/'/" literal strings.
pub fn pdf_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    let mut streams = 0usize;
    while let Some(found) = find_bytes(bytes, b"stream", pos) {
        let dict_start = bytes[..found]
            .windows(2)
            .rposition(|w| w == b"<<")
            .unwrap_or(found.saturating_sub(512));
        let dict = &bytes[dict_start..found];
        let mut data_start = found + 6;
        if bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if bytes.get(data_start) == Some(&b'\n') {
            data_start += 1;
        }
        let end_rel = find_bytes(&bytes[data_start..], b"endstream", 0);
        let Some(end_rel) = end_rel else { break };
        let data = &bytes[data_start..data_start + end_rel];
        pos = data_start + end_rel + 9;
        if !dict_has_stream_text(dict) {
            continue;
        }
        streams += 1;
        let decoded: Vec<u8> = if dict.windows(11).any(|w| w == b"/FlateDecode") {
            match zlib_decode(data) {
                Some(d) => d,
                None => continue,
            }
        } else {
            data.to_vec()
        };
        if decoded.len() > 16 * 1024 * 1024 {
            continue;
        }
        let piece = content_stream_text(&decoded);
        if !piece.trim().is_empty() {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&piece);
        }
    }
    if out.trim().is_empty() && streams == 0 {
        // tolerate PDFs whose dictionaries are unusual: scan literal strings
        return finish_text(&String::from_utf8_lossy(bytes));
    }
    finish_text(&out)
}

fn dict_has_stream_text(dict: &[u8]) -> bool {
    let d = String::from_utf8_lossy(dict);
    // images/fonts/metadata are noise; text content streams rarely carry /Image or /FontFile
    !(d.contains("/Image") || d.contains("/FontFile") || d.contains("/Metadata") || d.contains("/ICCBased"))
}

fn zlib_decode(data: &[u8]) -> Option<Vec<u8>> {
    let dec = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::new();
    dec.take(32 * 1024 * 1024).read_to_end(&mut out).ok()?;
    if out.is_empty() {
        return None;
    }
    Some(out)
}

fn content_stream_text(s: &[u8]) -> String {
    let mut out = String::new();
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    let n = s.len();
    let mut last_break = false;
    while i < n {
        let b = s[i];
        match b {
            b'(' => {
                let (raw, next) = read_pdf_string(s, i + 1);
                pending.push(raw);
                i = next;
            }
            b'<' => {
                if i + 1 < n && s[i + 1] != b'<' {
                    let mut j = i + 1;
                    let mut hex = String::new();
                    while j < n && s[j] != b'>' {
                        let c = s[j] as char;
                        if c.is_ascii_hexdigit() {
                            hex.push(c);
                        }
                        j += 1;
                    }
                    if hex.len() >= 2 {
                        let mut raw = Vec::new();
                        let hb = hex.as_bytes();
                        let mut k = 0;
                        while k + 1 < hb.len() {
                            if let Ok(v) = u8::from_str_radix(
                                std::str::from_utf8(&hb[k..k + 2]).unwrap_or("00"),
                                16,
                            ) {
                                raw.push(v);
                            }
                            k += 2;
                        }
                        pending.push(raw);
                    }
                    i = j + 1;
                } else {
                    i += 2;
                }
            }
            b'[' | b']' => i += 1,
            b'\'' | b'"' => {
                flush_strings(&mut out, &mut pending, true);
                last_break = true;
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == b'*' => {
                let start = i;
                while i < n && (s[i].is_ascii_alphabetic() || s[i] == b'*') {
                    i += 1;
                }
                let word = &s[start..i];
                match word {
                    b"Tj" | b"TJ" => {
                        flush_strings(&mut out, &mut pending, false);
                        last_break = false;
                    }
                    b"T*" | b"Td" | b"TD" | b"Tm" | b"ET" => {
                        flush_strings(&mut out, &mut pending, false);
                        if !last_break {
                            out.push('\n');
                            last_break = true;
                        }
                    }
                    _ => {}
                }
            }
            _ => i += 1,
        }
    }
    flush_strings(&mut out, &mut pending, false);
    //
    finish_text(&out)
}

fn flush_strings(out: &mut String, pending: &mut Vec<Vec<u8>>, newline: bool) {
    if pending.is_empty() {
        return;
    }
    for raw in pending.drain(..) {
        out.push_str(&decode_pdf_text(&raw));
        out.push(' ');
    }
    if newline {
        out.push('\n');
    }
}

fn decode_pdf_text(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let units: Vec<u16> = raw[2..]
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let s = String::from_utf8_lossy(raw).to_string();
    s.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\t').collect()
}

fn read_pdf_string(s: &[u8], mut i: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut depth = 1i32;
    let n = s.len();
    while i < n {
        let b = s[i];
        match b {
            b'\\' => {
                i += 1;
                if i >= n {
                    break;
                }
                match s[i] {
                    b'n' => {
                        out.push(b'\n');
                        i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 1;
                    }
                    b'b' => {
                        out.push(8);
                        i += 1;
                    }
                    b'f' => {
                        out.push(12);
                        i += 1;
                    }
                    b'\r' | b'\n' => {
                        // line continuation
                        if s[i] == b'\r' && i + 1 < n && s[i + 1] == b'\n' {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    c @ b'0'..=b'7' => {
                        let mut v = (c - b'0') as u32;
                        i += 1;
                        let mut k = 0;
                        while k < 2 && i < n && (b'0'..=b'7').contains(&s[i]) {
                            v = v * 8 + (s[i] - b'0') as u32;
                            i += 1;
                            k += 1;
                        }
                        out.push(v as u8);
                    }
                    other => {
                        out.push(other);
                        i += 1;
                    }
                }
            }
            b'(' => {
                depth += 1;
                out.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (out, i + 1);
                }
                out.push(b')');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    (out, i)
}

pub fn find_bytes(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() || needle.is_empty() || needle.len() > hay.len() - from {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

// ---------------- zip ----------------

#[derive(Debug, Clone)]
struct ZipEntry {
    name: String,
    method: u16,
    flags: u16,
    comp_size: usize,
    uncomp_size: usize,
    data_offset: usize,
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    if off + 2 > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    if off + 4 > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
}

fn read_zip(b: &[u8]) -> Result<Vec<ZipEntry>> {
    if b.len() < 22 {
        anyhow::bail!("too small to be a zip");
    }
    let search_from = b.len().saturating_sub(65557);
    let eocd = (search_from..b.len() - 3)
        .rev()
        .find(|&i| b[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| anyhow::anyhow!("zip end record not found"))?;
    let total_entries = rd_u16(b, eocd + 10).unwrap_or(0) as usize;
    let cd_size = rd_u32(b, eocd + 12).unwrap_or(0) as usize;
    let cd_off = rd_u32(b, eocd + 16).unwrap_or(0) as usize;
    if cd_off >= b.len() || cd_off + cd_size > b.len() {
        anyhow::bail!("zip central directory out of bounds");
    }
    let mut entries = Vec::new();
    let mut p = cd_off;
    let end = (cd_off + cd_size).min(b.len());
    let mut count = 0usize;
    while p + 46 <= end && count < MAX_ENTRIES {
        if &b[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let flags = rd_u16(b, p + 8).unwrap_or(0);
        let method = rd_u16(b, p + 10).unwrap_or(0);
        let comp_size = rd_u32(b, p + 20).unwrap_or(0) as usize;
        let uncomp_size = rd_u32(b, p + 24).unwrap_or(0) as usize;
        let name_len = rd_u16(b, p + 28).unwrap_or(0) as usize;
        let extra_len = rd_u16(b, p + 30).unwrap_or(0) as usize;
        let comment_len = rd_u16(b, p + 32).unwrap_or(0) as usize;
        let lho = rd_u32(b, p + 42).unwrap_or(0) as usize;
        if p + 46 + name_len > b.len() {
            break;
        }
        let name = String::from_utf8_lossy(&b[p + 46..p + 46 + name_len]).to_string();
        p += 46 + name_len + extra_len + comment_len;
        count += 1;
        if lho + 30 > b.len() || &b[lho..lho + 4] != b"PK\x03\x04" {
            continue;
        }
        let ln_len = rd_u16(b, lho + 26).unwrap_or(0) as usize;
        let le_len = rd_u16(b, lho + 28).unwrap_or(0) as usize;
        let data_offset = lho + 30 + ln_len + le_len;
        if data_offset > b.len() {
            continue;
        }
        entries.push(ZipEntry {
            name,
            method,
            flags,
            comp_size,
            uncomp_size,
            data_offset,
        });
    }
    if total_entries == 0 && entries.is_empty() {
        anyhow::bail!("zip has no readable entries");
    }
    Ok(entries)
}

fn inflate_entry_from(bytes: &[u8], data_offset: usize, comp_size: usize, uncomp_size: usize, method: u16, flags: u16) -> Result<Vec<u8>> {
    if flags & 1 != 0 {
        anyhow::bail!("encrypted entry skipped");
    }
    let avail = bytes.len().saturating_sub(data_offset);
    let len = if comp_size == 0 || comp_size > avail { avail } else { comp_size };
    let data = &bytes[data_offset..data_offset + len];
    match method {
        0 => {
            let take = data.len().min(MAX_ENTRY_BYTES);
            Ok(data[..take].to_vec())
        }
        8 => {
            let dec = flate2::read::DeflateDecoder::new(data);
            let mut out = Vec::with_capacity(uncomp_size.min(MAX_ENTRY_BYTES));
            dec.take(MAX_ENTRY_BYTES as u64).read_to_end(&mut out)?;
            Ok(out)
        }
        other => anyhow::bail!("unsupported compression method {other}"),
    }
}

fn inflate_entry_impl(bytes: &[u8], e: &ZipEntry) -> Result<Vec<u8>> {
    inflate_entry_from(
        bytes,
        e.data_offset,
        e.comp_size,
        e.uncomp_size,
        e.method,
        e.flags,
    )
}

fn gunzip(b: &[u8]) -> Result<Vec<u8>> {
    let dec = flate2::read::GzDecoder::new(b);
    let mut out = Vec::new();
    dec.take((MAX_TOTAL_TEXT * 2) as u64).read_to_end(&mut out)?;
    Ok(out)
}

fn read_tar(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut total = 0usize;
    while off + 512 <= b.len() && out.len() < MAX_ENTRIES {
        let block = &b[off..off + 512];
        if block.iter().all(|&c| c == 0) {
            break;
        }
        let name_raw = &block[0..100];
        let name_end = name_raw.iter().position(|&c| c == 0).unwrap_or(100);
        let mut name = String::from_utf8_lossy(&name_raw[..name_end]).to_string();
        // ustar prefix
        if &block[257..263] == b"ustar\0" {
            let pre_raw = &block[345..500];
            let pe = pre_raw.iter().position(|&c| c == 0).unwrap_or(155);
            if pe > 0 {
                name = format!(
                    "{}/{}",
                    String::from_utf8_lossy(&pre_raw[..pe]),
                    name
                );
            }
        }
        let size_str = String::from_utf8_lossy(&block[124..136]);
        let size_s = size_str.trim_matches(|c: char| c == '\0' || c.is_whitespace());
        let size = usize::from_str_radix(size_s, 8).unwrap_or(0);
        let typeflag = block[156];
        let data_start = off + 512;
        let data_end = data_start.saturating_add(size).min(b.len());
        off = data_start.saturating_add((size + 511) / 512 * 512);
        if typeflag == b'5' || typeflag == b'L' || typeflag == b'g' || typeflag == b'x' {
            if typeflag == b'L' {
                let long = String::from_utf8_lossy(&b[data_start..data_end])
                    .trim_end_matches('\0')
                    .to_string();
                if off + 512 <= b.len() {
                    let next_name_raw = &b[off..off + 100];
                    let ne = next_name_raw.iter().position(|&c| c == 0).unwrap_or(100);
                    let _ = long;
                    let _ = ne;
                }
            }
            continue;
        }
        if data_end <= b.len() && !name.ends_with('/') && looks_text_name(&name) {
            total += size;
            if total > MAX_TOTAL_TEXT {
                break;
            }
            out.push((name, b[data_start..data_end].to_vec()));
        }
    }
    out
}

fn looks_text_name(name: &str) -> bool {
    let e = ext_of(name);
    is_text_ext(&e) || e == "pdf"
}

/// OCR an image using an external local `tesseract`; returns None if absent.
pub fn ocr_available() -> bool {
    std::process::Command::new("tesseract")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn ocr_lang() -> String {
    std::env::var("SABLEGRIT_OCR_LANG").unwrap_or_else(|_| "eng+rus".to_string())
}

/// Run OCR on an image path; errors are returned as messages for warnings.
pub fn ocr_image(path: &Path) -> Result<String> {
    let lang = ocr_lang();
    let try_run = |lang: &str| -> Result<String> {
        let mut child = std::process::Command::new("tesseract")
            .arg(path)
            .arg("stdout")
            .arg("-l")
            .arg(lang)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .context("tesseract not found (install tesseract-ocr to enable OCR)")?;
        let start = Instant::now();
        loop {
            if let Some(_status) = child.try_wait()? {
                break;
            }
            if start.elapsed() > Duration::from_secs(90) {
                let _ = child.kill();
                anyhow::bail!("tesseract timed out after 90s");
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("tesseract failed: {}", err.lines().next().unwrap_or("unknown error"));
        }
        Ok(clean_text(&String::from_utf8_lossy(&out.stdout)))
    };
    match try_run(&lang) {
        Ok(text) => Ok(text),
        Err(e) => {
            if lang.contains('+') {
                try_run("eng").map_err(|e2| anyhow::anyhow!("{e}; fallback eng: {e2}"))
            } else {
                Err(e)
            }
        }
    }
}

/// Extract text from an image, using OCR when available.
pub fn extract_image(path: &Path, ocr: bool) -> Extracted {
    let mut out = Extracted {
        kind: "image".into(),
        ..Default::default()
    };
    if !ocr {
        out.warnings.push("ocr disabled".into());
        return out;
    }
    if !ocr_available() {
        out.warnings
            .push("tesseract not installed: OCR skipped".into());
        return out;
    }
    match ocr_image(path) {
        Ok(t) => {
            out.parts = 1;
            out.text = t;
        }
        Err(e) => out.warnings.push(format!("{e:#}")),
    }
    out
}

/// Extract text from any supported file, honoring OCR for image files when
/// `ocr` is true.
pub fn extract_file(path: &Path, ocr: bool) -> Extracted {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if is_image_ext(&ext) {
        return extract_image(path, ocr);
    }
    match extract_path(path) {
        Ok(mut e) => {
            // tesseract can also OCR scanned PDFs if the CLI passes --ocr and
            // no text layer was found; keep extraction pure here (warn only).
            if ocr && e.kind == "pdf" && e.text.trim().len() < 40 && ocr_available() {
                if let Ok(t) = ocr_image(path) {
                    if t.trim().len() > e.text.trim().len() {
                        e.text = t;
                    }
                }
            }
            e
        }
        Err(err) => Extracted {
            kind: ext,
            text: String::new(),
            parts: 0,
            warnings: vec![format!("{err:#}")],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_and_rtf_text() {
        let e = extract_bytes("page.html", b"<html><body><p>Hello <b>Bob</b> &amp; Co</p><script>evil()</script></body></html>");
        assert!(e.text.contains("Hello Bob & Co"));
        assert!(!e.text.contains("evil"));
        let r = extract_bytes("doc.rtf", b"{\\rtf1\\ansi {\\fonttbl\\f0 Arial;}Hello \\b bold\\b0\\par Second line}");
        assert!(r.text.contains("Hello bold"));
        assert!(r.text.contains("Second line"));
        assert!(!r.text.contains("Arial"));
    }

    #[test]
    fn pdf_literal_text_stream() {
        let content = b"BT /F1 12 Tf 72 720 Td (Email: Bob@Example.COM) Tj 0 -14 Td [(Phone ) -20 (+7 999 123-45-67)] TJ ET";
        let mut pdf = b"%PDF-1.4\n1 0 obj\n<< /Length ".to_vec();
        pdf.extend_from_slice(content.len().to_string().as_bytes());
        pdf.extend_from_slice(b" >>\nstream\n");
        pdf.extend_from_slice(content);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        let text = pdf_text(&pdf);
        assert!(text.contains("Bob@Example.COM"), "text={text}");
        assert!(text.contains("+7 999 123-45-67"), "text={text}");
    }

    #[test]
    fn docx_xml_and_zip_roundtrip() {
        // minimal stored zip with word/document.xml
        fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
            let crc = crc32(data);
            let mut out = Vec::new();
            let mut local = Vec::new();
            local.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            local.extend_from_slice(&crc.to_le_bytes());
            local.extend_from_slice(&(data.len() as u32).to_le_bytes());
            local.extend_from_slice(&(data.len() as u32).to_le_bytes());
            local.extend_from_slice(&(name.len() as u16).to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(name.as_bytes());
            local.extend_from_slice(data);
            let cd_off = local.len() as u32;
            let mut cd = Vec::new();
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
            let cd_size = cd.len() as u32;
            out.extend_from_slice(&local);
            out.extend_from_slice(&cd);
            out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0]);
            out.extend_from_slice(&cd_size.to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &b in data {
                crc ^= b as u32;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
                }
            }
            !crc
        }
        let xml = br#"<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>Hello </w:t></w:r><w:r><w:t>DOCX &amp; friends</w:t></w:r></w:p><w:p><w:r><w:t>line two</w:t></w:r></w:p></w:body></w:document>"#;
        let zip = stored_zip("word/document.xml", xml);
        let e = extract_bytes("report.docx", &zip);
        assert!(e.text.contains("Hello DOCX & friends"), "got {:?}", e.text);
        assert!(e.text.contains("line two"));
    }

    #[test]
    fn tar_and_gzip_text() {
        let data = b"mail: bob@example.org\n";
        let name = b"leak.txt";
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name);
        hdr[100..107].copy_from_slice(b"0000644");
        hdr[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        let mut tar = hdr.to_vec();
        tar.extend_from_slice(data);
        tar.resize(1024, 0);
        let e = extract_bytes("dump.tar", &tar);
        assert!(e.text.contains("bob@example.org"), "got {:?}", e.text);
        let mut gz = Vec::new();
        {
            use flate2::write::GzEncoder;
            use std::io::Write;
            let mut enc = GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(&tar).unwrap();
            enc.finish().unwrap();
        }
        let g = extract_bytes("dump.tar.gz", &gz);
        assert!(g.text.contains("bob@example.org"), "got {:?}", g.text);
    }

    #[test]
    fn clean_text_strips_nuls_and_collapses_blanks() {
        let t = clean_text("a\0b\n\n\n\nc\r\nd  \n");
        assert_eq!(t, "ab\n\nc\nd");
    }
}
