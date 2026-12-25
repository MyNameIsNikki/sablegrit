//! Offline PDF dossier.
//!
//! No external tools, no network, no fonts to install: JetBrains Mono is
//! embedded in the binary (SIL OFL, see assets/OFL.txt) and written as a
//! CIDFontType2 with Identity-H encoding, so Cyrillic survives the trip.
//! Text is laid out by hand on A4, with a ToUnicode map so the result stays
//! selectable and searchable in any viewer.

use anyhow::{Context, Result};
use pdf_writer::types::{CidFontType, FontFlags, SystemInfo};
use pdf_writer::{Content, Name, Pdf, Rect, Ref, Str};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

use crate::models::summarize;
use crate::report::now_iso8601;
use crate::resolve::{self, Resolution};
use crate::store::Store;
use crate::verify;

thread_local! {
    static REDACTION: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

struct RedactGuard;
impl Drop for RedactGuard {
    fn drop(&mut self) {
        REDACTION.with(|p| p.borrow_mut().clear());
    }
}

fn rtext(s: &str) -> String {
    REDACTION.with(|p| {
        let prof = p.borrow();
        if prof.is_empty() {
            s.to_string()
        } else {
            crate::redact::redact(s, &prof).0
        }
    })
}

/// JetBrains Mono Regular, embedded so the binary stays self-contained.
const FONT_DATA: &[u8] = include_bytes!("../assets/JetBrainsMono-Regular.ttf");
const FONT_PS: &str = "JetBrainsMono-Regular";

// A4 in points.
const PW: f32 = 595.28;
const PH: f32 = 841.89;
const ML: f32 = 48.0;
const MR: f32 = 48.0;
const TOP: f32 = 62.0;
const BOTTOM: f32 = 62.0;
const BODY: f32 = 9.0;
const LEAD: f32 = 12.8;

const fn rgb(v: u32) -> [f32; 3] {
    [
        ((v >> 16) & 0xff) as f32 / 255.0,
        ((v >> 8) & 0xff) as f32 / 255.0,
        (v & 0xff) as f32 / 255.0,
    ]
}

/// Baseline-to-baseline distance for a given type size.
fn advance(size: f32) -> f32 {
    (size * 1.42).max(LEAD)
}

/// Russian plural form: `plural(2, "запись", "записи", "записей")`.
fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let last = n % 10;
    let tail = n % 100;
    let word = if last == 1 && tail != 11 {
        one
    } else if (2..=4).contains(&last) && !(12..=14).contains(&tail) {
        few
    } else {
        many
    };
    format!("{n} {word}")
}

#[derive(Clone, Copy)]
pub struct Theme {
    bg: [f32; 3],
    fg: [f32; 3],
    dim: [f32; 3],
    accent: [f32; 3],
    amber: [f32; 3],
    red: [f32; 3],
    rule: [f32; 3],
}

impl Theme {
    fn get(name: &str) -> Self {
        match name {
            "light" | "paper" => Theme {
                bg: rgb(0xf7f7f0),
                fg: rgb(0x16211a),
                dim: rgb(0x5b6b5f),
                accent: rgb(0x0a6b33),
                amber: rgb(0x8a5a00),
                red: rgb(0xa12222),
                rule: rgb(0xc3d2c6),
            },
            _ => Theme {
                bg: rgb(0x070a07),
                fg: rgb(0xd6ffd9),
                dim: rgb(0x5d9a6c),
                accent: rgb(0x33ff66),
                amber: rgb(0xffb000),
                red: rgb(0xff5a5a),
                rule: rgb(0x1d5c33),
            },
        }
    }
}

struct Fonts {
    face: ttf_parser::Face<'static>,
    /// Advance width of one glyph in em units (the face is monospaced).
    cw: f32,
    ascent: f32,
    descent: f32,
    bbox: [f32; 4],
}

impl Fonts {
    fn load() -> Result<Self> {
        let face = ttf_parser::Face::parse(FONT_DATA, 0).context("embedded font is unreadable")?;
        let upem = face.units_per_em() as f32;
        let adv = face
            .glyph_index('M')
            .and_then(|g| face.glyph_hor_advance(g))
            .unwrap_or(600) as f32;
        let bb = face.global_bounding_box();
        Ok(Fonts {
            cw: adv / upem,
            ascent: face.ascender() as f32 / upem * 1000.0,
            descent: face.descender() as f32 / upem * 1000.0,
            bbox: [
                bb.x_min as f32 / upem * 1000.0,
                bb.y_min as f32 / upem * 1000.0,
                bb.x_max as f32 / upem * 1000.0,
                bb.y_max as f32 / upem * 1000.0,
            ],
            face,
        })
    }

    fn has(&self, c: char) -> bool {
        self.face.glyph_index(c).is_some()
    }

    fn gid(&self, c: char) -> u16 {
        if let Some(g) = self.face.glyph_index(c) {
            return g.0;
        }
        self.face.glyph_index('?').map(|g| g.0).unwrap_or(0)
    }

    fn width(&self, s: &str, size: f32) -> f32 {
        s.chars().count() as f32 * self.cw * size
    }

    fn encode(&self, s: &str, used: &mut BTreeMap<u16, char>) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for ch in s.chars() {
            let ch = if self.has(ch) { ch } else { '?' };
            let g = self.gid(ch);
            used.entry(g).or_insert(ch);
            out.push((g >> 8) as u8);
            out.push((g & 0xff) as u8);
        }
        out
    }
}

enum Op {
    Text {
        x: f32,
        y: f32,
        size: f32,
        color: [f32; 3],
        bytes: Vec<u8>,
    },
    Rule {
        y: f32,
        color: [f32; 3],
    },
}

struct Builder {
    fonts: Fonts,
    theme: Theme,
    sheets: Vec<Vec<Op>>,
    y: f32,
    used: BTreeMap<u16, char>,
}

impl Builder {
    fn new(theme: Theme) -> Result<Self> {
        Ok(Builder {
            fonts: Fonts::load()?,
            theme,
            sheets: vec![Vec::new()],
            y: PH - TOP,
            used: BTreeMap::new(),
        })
    }

    fn want(&mut self, h: f32) {
        if self.y - h < BOTTOM {
            self.sheets.push(Vec::new());
            self.y = PH - TOP;
        }
    }

    fn put(&mut self, x: f32, baseline: f32, size: f32, color: [f32; 3], text: &str) {
        let bytes = self.fonts.encode(text, &mut self.used);
        if let Some(sheet) = self.sheets.last_mut() {
            sheet.push(Op::Text {
                x,
                y: baseline,
                size,
                color,
                bytes,
            });
        }
    }

    /// One visual line; advances the cursor.
    fn line(&mut self, text: &str, size: f32, color: [f32; 3], indent: f32) {
        let text = rtext(text);
        let adv = advance(size);
        self.want(adv);
        let baseline = self.y - size * 0.78;
        self.put(ML + indent, baseline, size, color, &text);
        self.y -= adv;
    }

    /// Word-wrapped paragraph.
    fn para(&mut self, text: &str, size: f32, color: [f32; 3], indent: f32) {
        let text = rtext(text);
        let avail = PW - ML - MR - indent;
        let per = (avail / (self.fonts.cw * size)).floor().max(8.0) as usize;
        let adv = advance(size);
        for l in wrap(&text, per) {
            self.want(adv);
            let baseline = self.y - size * 0.78;
            self.put(ML + indent, baseline, size, color, &l);
            self.y -= adv;
        }
    }

    fn kv(&mut self, key: &str, value: &str, accent: bool) {
        self.want(LEAD);
        let baseline = self.y - BODY * 0.78;
        let x = ML + 20.0 * self.fonts.cw * BODY;
        let budget = ((PW - MR - x) / (self.fonts.cw * BODY)).floor().max(8.0) as usize;
        let color = if accent { self.theme.accent } else { self.theme.fg };
        self.put(ML, baseline, BODY, self.theme.dim, key);
        self.put(x, baseline, BODY, color, &truncate(value, budget));
        self.y -= LEAD;
    }

    fn gap(&mut self, h: f32) {
        self.y -= h;
    }

    fn rule(&mut self) {
        self.want(10.0);
        let y = self.y - 3.0;
        if let Some(sheet) = self.sheets.last_mut() {
            sheet.push(Op::Rule {
                y,
                color: self.theme.rule,
            });
        }
        self.y -= 9.0;
    }

    fn section(&mut self, title: &str) {
        self.gap(9.0);
        self.want(2.0 * LEAD);
        let y = self.y - 7.0;
        if let Some(sheet) = self.sheets.last_mut() {
            sheet.push(Op::Rule {
                y: y + 9.0,
                color: self.theme.rule,
            });
        }
        self.put(ML, y, 9.0, self.theme.accent, &title.to_uppercase());
        self.y -= 17.0;
    }
}

/// Soft-wrap on spaces, hard-split tokens that do not fit.
fn wrap(text: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    for para in text.split('\n') {
        let mut cur = String::new();
        for word in para.split_whitespace() {
            let wl = word.chars().count();
            if wl > max {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                let chars: Vec<char> = word.chars().collect();
                for chunk in chars.chunks(max) {
                    out.push(chunk.iter().collect());
                }
                continue;
            }
            if cur.is_empty() {
                cur.push_str(word);
            } else if cur.chars().count() + 1 + wl <= max {
                cur.push(' ');
                cur.push_str(word);
            } else {
                out.push(std::mem::take(&mut cur));
                cur.push_str(word);
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn truncate(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_string();
    }
    if max <= 3 {
        return s.chars().take(max).collect();
    }
    let mut out: String = s.chars().take(max - 3).collect();
    out.push_str("...");
    out
}

fn join(set: &Value, key: &str) -> Vec<String> {
    set.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn fill(b: &mut Builder, res: &Resolution, v: &Value, selector: &str, basis: &str) {
    let theme = b.theme;
    let total = res.records.len();

    let mut per_source: BTreeMap<String, usize> = BTreeMap::new();
    for r in &res.records {
        if let Some(s) = &r.source {
            *per_source.entry(s.clone()).or_insert(0) += 1;
        }
    }
    let distinct = per_source.len();
    let grade = match distinct {
        0 => "F6",
        1 => "C3",
        2 => "B2",
        _ => "A1",
    };
    let confidence = v
        .get("confidence")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let grade_note = match distinct {
        0 => "ни одного источника",
        1 => "один источник, не подтверждено",
        2 => "два независимых источника",
        _ => "три и более независимых источника",
    };

    // Masthead.
    b.line("SABLEGRIT // LOCAL OSINT DOSSIER", 8.0, theme.dim, 0.0);
    b.gap(2.0);
    b.para(selector, 16.0, theme.accent, 0.0);
    b.gap(1.0);
    b.para(
        &format!(
            "generated {} · {} records · {} sources · Admiralty {} · confidence {:.2}",
            now_iso8601(),
            total,
            distinct,
            grade,
            confidence
        ),
        8.2,
        theme.dim,
        0.0,
    );
    b.rule();

    // Summary.
    b.kv("SELECTOR", selector, true);
    b.kv("RECORDS", &total.to_string(), false);
    b.kv("SOURCES", &distinct.to_string(), false);
    b.kv("CLUSTERS", &res.clusters.len().to_string(), false);
    b.kv("CONFIDENCE", &format!("{confidence:.2}"), false);
    b.kv("ADMIRALTY", &format!("{grade} — {grade_note}"), !matches!(grade, "F6"));
    b.kv("LEGAL BASIS", basis, basis != "НЕ ЗАФИКСИРОВАНО");

    // Sources.
    b.section("Источники");
    if per_source.is_empty() {
        b.line("нет данных", BODY, theme.dim, 0.0);
    } else {
        for (name, count) in &per_source {
            b.line(&format!("{:<30}{:>6}", truncate(name, 30), count), 8.8, theme.fg, 0.0);
        }
    }

    // Clusters.
    b.section("Кластеры");
    if res.clusters.is_empty() {
        b.line("кластеры не выделены", BODY, theme.dim, 0.0);
    } else {
        for (i, c) in res.clusters.iter().enumerate().take(12) {
            b.line(
                &format!(
                    "#{:02}  score {:.2}  {}  {}  {}",
                    i + 1,
                    c.score,
                    c.confidence,
                    plural(c.records, "запись", "записи", "записей"),
                    plural(c.sources.len(), "источник", "источника", "источников")
                ),
                9.0,
                match c.confidence.as_str() {
                    "A1" => theme.accent,
                    "B2" => theme.amber,
                    _ => theme.dim,
                },
                0.0,
            );
            b.para(
                &format!("ids: {}", c.identifiers.join(", ")),
                8.4,
                theme.dim,
                4.0,
            );
        }
    }

    // Contradictions.
    b.section("Противоречия");
    let mut any = false;
    if let Some(c) = v.get("contradictions") {
        for (label, key) in [("имена", "names"), ("телефоны", "phones"), ("email", "emails")] {
            let values = join(c, key);
            if values.len() > 1 {
                any = true;
                b.line(&format!("{label}: {}", values.join(" · ")), 8.6, theme.red, 0.0);
            }
        }
    }
    if !any {
        b.line("расхождений по источникам нет", BODY, theme.dim, 0.0);
    }

    // Timeline.
    b.section("Таймлайн");
    if res.timeline.is_empty() {
        b.line("пусто", BODY, theme.dim, 0.0);
    } else {
        for t in res.timeline.iter().take(40) {
            let src = t.get("source").and_then(Value::as_str).unwrap_or("?");
            let order = t.get("order").and_then(Value::as_i64).unwrap_or(0);
            let summary = t.get("summary").and_then(Value::as_str).unwrap_or("");
            b.para(
                &format!("{order:>3}  {:<16}  {summary}", truncate(src, 16)),
                8.4,
                theme.fg,
                0.0,
            );
        }
    }

    // Raw records.
    b.section("Записи");
    if res.records.is_empty() {
        b.line("ничего не найдено", BODY, theme.dim, 0.0);
    } else {
        for (i, r) in res.records.iter().take(70).enumerate() {
            let src = r.source.as_deref().unwrap_or("?");
            b.para(
                &format!("{:04}  {:<16}  {}", i + 1, truncate(src, 16), summarize(r)),
                8.2,
                theme.fg,
                0.0,
            );
        }
        if total > 70 {
            b.line(
                &format!("... ещё {} записей в индексе", total - 70),
                BODY,
                theme.dim,
                0.0,
            );
        }
    }

    b.gap(10.0);
    b.para(
        "Оценки вероятностные, а не доказательства: проверяй каждый идентификатор \
         по независимому источнику. Собрано локально, без внешних запросов.",
        7.8,
        theme.dim,
        0.0,
    );
}

fn put_text(
    c: &mut Content,
    fonts: &Fonts,
    used: &mut BTreeMap<u16, char>,
    x: f32,
    y: f32,
    size: f32,
    color: [f32; 3],
    text: &str,
) {
    let bytes = fonts.encode(text, used);
    c.set_fill_rgb(color[0], color[1], color[2])
        .begin_text()
        .set_font(Name(b"F1"), size)
        .set_text_matrix([1.0, 0.0, 0.0, 1.0, x, y])
        .show(Str(bytes.as_slice()))
        .end_text();
}

fn pua_cmap(used: &BTreeMap<u16, char>) -> Vec<u8> {
    let mut s = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    let entries: Vec<(u16, u16)> = used
        .iter()
        .filter(|(_, ch)| (**ch as u32) <= 0xFFFF)
        .map(|(g, ch)| (*g, *ch as u16))
        .collect();
    for chunk in entries.chunks(100) {
        s.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for (g, ch) in chunk {
            s.push_str(&format!("<{g:04X}> <{ch:04X}>\n"));
        }
        s.push_str("endbfchar\n");
    }
    s.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
    s.into_bytes()
}

fn render(b: Builder, label: &str) -> Vec<u8> {
    let n = b.sheets.len();
    let theme = b.theme;
    let fonts = &b.fonts;
    let mut used = b.used;

    let mut pages_bytes: Vec<Vec<u8>> = Vec::with_capacity(n);
    for (i, sheet) in b.sheets.iter().enumerate() {
        let mut c = Content::new();
        c.set_fill_rgb(theme.bg[0], theme.bg[1], theme.bg[2])
            .rect(0.0, 0.0, PW, PH)
            .fill_nonzero();

        // Running header.
        put_text(&mut c, fonts, &mut used, ML, PH - 36.0, 8.0, theme.dim, label);
        let label = format!("{} / {}", i + 1, n);
        let lw = fonts.width(&label, 8.0);
        put_text(&mut c, fonts, &mut used, PW - MR - lw, PH - 36.0, 8.0, theme.dim, &label);
        c.set_fill_rgb(theme.rule[0], theme.rule[1], theme.rule[2])
            .rect(ML, PH - 42.0, PW - ML - MR, 0.6)
            .fill_nonzero();

        // Running footer.
        c.set_fill_rgb(theme.rule[0], theme.rule[1], theme.rule[2])
            .rect(ML, 46.0, PW - ML - MR, 0.6)
            .fill_nonzero();
        put_text(
            &mut c,
            fonts,
            &mut used,
            ML,
            32.0,
            7.6,
            theme.dim,
            "sablegrit · local-first · verify independently",
        );

        for op in sheet {
            match op {
                Op::Text {
                    x,
                    y,
                    size,
                    color,
                    bytes,
                } => {
                    c.set_fill_rgb(color[0], color[1], color[2])
                        .begin_text()
                        .set_font(Name(b"F1"), *size)
                        .set_text_matrix([1.0, 0.0, 0.0, 1.0, *x, *y])
                        .show(Str(bytes.as_slice()))
                        .end_text();
                }
                Op::Rule { y, color } => {
                    c.set_fill_rgb(color[0], color[1], color[2])
                        .rect(ML, *y, PW - ML - MR, 0.7)
                        .fill_nonzero();
                }
            }
        }
        pages_bytes.push(c.finish().into_vec());
    }

    // Object ids: catalog, page tree, type0, cid, descriptor, font file,
    // to-unicode, then one page + one content stream per sheet.
    let catalog = Ref::new(1);
    let pages_id = Ref::new(2);
    let font_id = Ref::new(3);
    let cid_id = Ref::new(4);
    let desc_id = Ref::new(5);
    let file_id = Ref::new(6);
    let tounicode_id = Ref::new(7);
    let page_ids: Vec<Ref> = (0..n).map(|i| Ref::new(9 + i as i32)).collect();
    let content_ids: Vec<Ref> = (0..n)
        .map(|i| Ref::new(9 + n as i32 + i as i32))
        .collect();

    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(pages_id);
    pdf.pages(pages_id)
        .kids(page_ids.iter().copied())
        .count(n as i32);

    // Composite font.
    pdf.type0_font(font_id)
        .base_font(Name(FONT_PS.as_bytes()))
        .encoding_predefined(Name(b"Identity-H"))
        .descendant_font(cid_id)
        .to_unicode(tounicode_id);

    {
        let mut cid = pdf.cid_font(cid_id);
        cid.subtype(CidFontType::Type2)
            .base_font(Name(FONT_PS.as_bytes()))
            .system_info(SystemInfo {
                registry: Str(b"Adobe"),
                ordering: Str(b"Identity"),
                supplement: 0,
            })
            .font_descriptor(desc_id)
            .default_width(fonts.cw * 1000.0)
            .cid_to_gid_map_predefined(Name(b"Identity"));
    }

    pdf.font_descriptor(desc_id)
        .name(Name(FONT_PS.as_bytes()))
        .flags(FontFlags::FIXED_PITCH | FontFlags::NON_SYMBOLIC)
        .bbox(Rect::new(fonts.bbox[0], fonts.bbox[1], fonts.bbox[2], fonts.bbox[3]))
        .italic_angle(0.0)
        .ascent(fonts.ascent)
        .descent(fonts.descent)
        .cap_height(fonts.ascent * 0.72)
        .stem_v(80.0)
        .font_file2(file_id);

    pdf.stream(file_id, FONT_DATA)
        .pair(Name(b"Length1"), FONT_DATA.len() as i32);

    let cmap = pua_cmap(&used);
    pdf.stream(tounicode_id, &cmap);

    for i in 0..n {
        pdf.stream(content_ids[i], &pages_bytes[i]);
        let mut page = pdf.page(page_ids[i]);
        page.parent(pages_id)
            .media_box(Rect::new(0.0, 0.0, PW, PH))
            .contents(content_ids[i]);
        page.resources().fonts().pair(Name(b"F1"), font_id);
        drop(page);
    }

    pdf.finish()
}

/// Render a dossier to PDF bytes. `theme` is `dark` or `light`.
#[allow(dead_code)]
pub fn bytes(store: &Store, selector: &str, theme: &str) -> Result<Vec<u8>> {
    bytes_with(store, selector, theme, None)
}

/// PDF dossier with optional web.db evidence + cross-resolution sections.
#[allow(dead_code)]
pub fn bytes_with(store: &Store, selector: &str, theme_name: &str, web_db: Option<&Path>) -> Result<Vec<u8>> {
    bytes_with_profile(store, selector, theme_name, web_db, "full")
}

/// PDF dossier with optional web.db sections and a Safe Export redaction profile
/// (`full`, `client` or `public`). Redaction happens at text emission time.
pub fn bytes_with_profile(
    store: &Store,
    selector: &str,
    theme_name: &str,
    web_db: Option<&Path>,
    redaction: &str,
) -> Result<Vec<u8>> {
    let profile = crate::redact::normalized(redaction);
    let _guard = RedactGuard;
    REDACTION.with(|p| *p.borrow_mut() = profile);
    let theme = Theme::get(theme_name);
    let res = resolve::resolve(store, selector, 2)?;
    let v = verify::verify(store, selector)?;
    let basis = crate::consent::label(store.subject_get(selector)?.as_ref());
    let mut b = Builder::new(theme)?;
    fill(&mut b, &res, &v, selector, &basis);
    if let Some(wdb) = web_db {
        if wdb.exists() {
            if let Ok(c) = crate::cross::cross(store, wdb, selector, 100) {
                b.section("Кросс-резолв web");
                let s = &c["stats"];
                b.para(
                    &format!(
                        "подтверждено T1: {} · только локально: {} · только веб: {} · конфликтов: {}",
                        s["confirmed"], s["local_only"], s["web_only"], s["conflicts"]
                    ),
                    BODY,
                    theme.fg,
                    0.0,
                );
                for item in c["confirmed"].as_array().into_iter().flatten().take(30) {
                    b.para(
                        &format!(
                            "T1 {:<8} {} · лок {} · веб {}",
                            item["kind"].as_str().unwrap_or(""),
                            item["value"].as_str().unwrap_or(""),
                            item["local_records"],
                            item["web_documents"]
                        ),
                        8.2,
                        theme.fg,
                        0.0,
                    );
                }
                for item in c["conflicts"].as_array().into_iter().flatten().take(15) {
                    b.para(
                        &format!(
                            "конфликт {}: локально {} vs веб {}",
                            item["kind"].as_str().unwrap_or(""),
                            item["local_values"],
                            item["web_values"]
                        ),
                        8.0,
                        theme.amber,
                        0.0,
                    );
                }
                let timeline = c["timeline"].as_array().cloned().unwrap_or_default();
                if !timeline.is_empty() {
                    b.section("Таймлайн web");
                    for t in timeline.iter().take(25) {
                        b.para(
                            &format!(
                                "{}  {}  {} {}",
                                t["date"].as_str().unwrap_or(""),
                                t["kind"].as_str().unwrap_or(""),
                                t["title"].as_str().unwrap_or(""),
                                t["url"].as_str().unwrap_or("")
                            ),
                            7.8,
                            theme.fg,
                            0.0,
                        );
                    }
                }
            }
            let rows = crate::report::web_evidence(Some(wdb), selector, 20);
            b.section("Веб-доказательства");
            if rows.is_empty() {
                b.line("сохранённых упоминаний нет", BODY, theme.dim, 0.0);
            } else {
                for r in rows.iter().take(20) {
                    b.para(
                        &format!(
                            "{} {} — {}",
                            r["kind"].as_str().unwrap_or("mention"),
                            r["value"].as_str().unwrap_or(""),
                            r["url"].as_str().unwrap_or("")
                        ),
                        7.8,
                        theme.fg,
                        0.0,
                    );
                }
            }
        }
    }
    Ok(render(b, "DOSSIER"))
}

/// Render and write; returns the file size in bytes.
#[allow(dead_code)]
pub fn write(store: &Store, selector: &str, out: &Path, theme: &str) -> Result<usize> {
    write_with(store, selector, out, theme, None)
}

/// Render and write a dossier with optional web.db sections.
pub fn write_with(store: &Store, selector: &str, out: &Path, theme: &str, web_db: Option<&Path>) -> Result<usize> {
    write_with_profile(store, selector, out, theme, web_db, "full")
}

/// Render and write a dossier PDF with optional web.db sections and redaction profile.
pub fn write_with_profile(
    store: &Store,
    selector: &str,
    out: &Path,
    theme: &str,
    web_db: Option<&Path>,
    redaction: &str,
) -> Result<usize> {
    let data = bytes_with_profile(store, selector, theme, web_db, redaction)?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(out, &data)?;
    Ok(data.len())
}

// ---------------------------------------------------------------------------
// Evidence case record
// ---------------------------------------------------------------------------

/// Render an evidence case folder (manifest.json + chain.jsonl) to PDF bytes.
pub fn evidence_bytes(dir: &Path, theme: &str) -> Result<Vec<u8>> {
    let manifest = dir.join("manifest.json");
    let sheet: Value = serde_json::from_slice(
        &std::fs::read(&manifest).with_context(|| format!("reading {}", manifest.display()))?,
    )
    .with_context(|| format!("{} is not valid JSON", manifest.display()))?;
    let report = crate::evidence::verify(dir)?;
    let chain = std::fs::read_to_string(dir.join("chain.jsonl")).unwrap_or_default();
    let mut events: Vec<Value> = Vec::new();
    for line in chain.lines() {
        if let Ok(v) = serde_json::from_str(line) {
            events.push(v);
        }
    }
    let mut b = Builder::new(Theme::get(theme))?;
    fill_evidence(&mut b, &sheet, &report, &events);
    Ok(render(b, "EVIDENCE"))
}

/// Render and write an evidence record; returns the file size in bytes.
pub fn evidence_write(dir: &Path, out: &Path, theme: &str) -> Result<usize> {
    let data = evidence_bytes(dir, theme)?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(out, &data)?;
    Ok(data.len())
}

fn fill_evidence(b: &mut Builder, sheet: &Value, report: &Value, events: &[Value]) {
    let case = sheet["case"].as_str().unwrap_or("case");
    let subject = sheet["subject"].as_str().unwrap_or("—");
    let basis = sheet["basis"].as_str().unwrap_or("НЕ ЗАФИКСИРОВАНО");
    let created = sheet["created"].as_str().unwrap_or("");
    let head = report["head"].as_str().unwrap_or("");
    let ok = report["ok"].as_bool().unwrap_or(false);
    let entries = report["entries"].as_u64().unwrap_or(0);
    let files = report["files"].as_u64().unwrap_or(0);

    b.line("SABLEGRIT // EVIDENCE RECORD", 8.0, b.theme.dim, 0.0);
    b.gap(2.0);
    b.para(case, 16.0, b.theme.accent, 0.0);
    b.line(
        &format!(
            "generated {} · tool sablegrit · subject {}",
            now_iso8601(),
            subject
        ),
        8.2,
        b.theme.dim,
        0.0,
    );
    b.rule();

    b.kv("CASE", case, true);
    b.kv("SUBJECT", subject, false);
    b.kv("LEGAL BASIS", basis, basis != "НЕ ЗАФИКСИРОВАНО");
    b.kv("CREATED", created, false);
    b.kv(
        "ENTRIES",
        &plural(entries as usize, "событие", "события", "событий"),
        false,
    );
    b.kv(
        "FILES",
        &plural(files as usize, "файл", "файла", "файлов"),
        false,
    );
    b.kv("CHAIN HEAD", &format!("{}…", &head[..head.len().min(32)]), false);
    b.kv(
        "STATUS",
        if ok {
            "целостность подтверждена"
        } else {
            "ЦЕЛОСТНОСТЬ НАРУШЕНА"
        },
        ok,
    );

    b.section("ЦЕПОЧКА ХРАНЕНИЯ");
    if events.is_empty() {
        b.line("событий нет", 8.4, b.theme.dim, 0.0);
    }
    for ev in events.iter().take(80) {
        let ts = ev["ts"].as_str().unwrap_or("");
        let ts = ts.replace('T', " ").replace('Z', "");
        let action = ev["action"].as_str().unwrap_or("?");
        let sha = ev["hash"].as_str().unwrap_or("");
        b.line(
            &format!(
                "{:<19}  {:<5}  {}",
                truncate(&ts, 19),
                action.to_uppercase(),
                &sha[..sha.len().min(16)]
            ),
            8.4,
            if action == "init" {
                b.theme.accent
            } else {
                b.theme.fg
            },
            0.0,
        );
        let mut detail: Vec<String> = Vec::new();
        if let Some(p) = ev["path"].as_str() {
            detail.push(format!("path: {p}"));
        }
        if let Some(s) = ev["source"].as_str() {
            detail.push(format!("source: {s}"));
        }
        if let Some(n) = ev["note"].as_str() {
            detail.push(format!("note: {n}"));
        }
        if let Some(sz) = ev["size_bytes"].as_i64() {
            detail.push(format!("size: {sz} bytes"));
        }
        if !detail.is_empty() {
            b.para(&detail.join(" · "), 8.2, b.theme.dim, 4.0);
        }
        b.gap(1.0);
    }
    if events.len() > 80 {
        b.line(
            &format!("… ещё {} событий", events.len() - 80),
            8.2,
            b.theme.dim,
            0.0,
        );
    }

    b.section("ПРОВЕРКА");
    if ok {
        b.line(
            "цепочка целостна, все файлы совпадают с записями",
            9.0,
            b.theme.accent,
            0.0,
        );
    } else {
        for issue in report["issues"].as_array().cloned().unwrap_or_default() {
            b.para(
                &format!(
                    "line {}: {}",
                    issue["line"],
                    issue["reason"].as_str().unwrap_or("")
                ),
                8.6,
                b.theme.red,
                0.0,
            );
        }
    }

    b.gap(10.0);
    b.para(
        "Записи сделаны локально и не покидали машину. Целостность проверена повторным \
         вычислением хешей; PDF — читаемая копия, юридическую силу имеет оригинальный \
         chain.jsonl.",
        7.8,
        b.theme.dim,
        0.0,
    );
}
