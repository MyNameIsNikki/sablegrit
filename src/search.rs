//! Strong local search over the records index.
//!
//! Goals: multi-token AND with prefix/substring matching, key:value filters,
//! Cyrillic↔Latin transliteration, phone-digit normalization, typo fallback,
//! relevance scoring with explanations, and facets. All local; no network.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use anyhow::Result;
use serde::Serialize;

use crate::models::Record;
use crate::namefind;
use crate::store::Store;

const LIKE_SCAN_LIMIT: i64 = 60_000;
const CANDIDATE_CAP: usize = 4000;
const PHONE_NORM_SQL: &str = "REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(COALESCE(phone,''),'+',''),'-',''),' ',''),'(',''),')',''),'.',''),'/','')";

#[derive(Clone, Debug, Serialize)]
pub struct QueryTermInfo {
    pub raw: String,
    pub value: String,
    pub field: Option<String>,
    pub kind: String,
    pub variants: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MatchInfo {
    pub term: String,
    pub field: String,
    pub quality: String,
    pub via: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SearchHit {
    pub record: Record,
    pub score: f64,
    pub coverage: f64,
    pub complete: bool,
    pub matched_fields: Vec<String>,
    pub matches: Vec<MatchInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SourceFacet {
    pub source: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct FieldFacet {
    pub field: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Facets {
    pub by_source: Vec<SourceFacet>,
    pub kinds: BTreeMap<String, usize>,
    pub fields: Vec<FieldFacet>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SearchResult {
    pub query: String,
    pub terms: Vec<QueryTermInfo>,
    pub hits: Vec<SearchHit>,
    pub total: usize,
    pub returned: usize,
    pub took_ms: u64,
    pub fts: bool,
    pub fuzzy: bool,
    pub name_like: bool,
    pub facets: Facets,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Email,
    Phone,
    Username,
    Name,
    Hash,
    Address,
    Ip,
    Source,
    Raw,
}

impl Field {
    fn name(self) -> &'static str {
        match self {
            Field::Email => "email",
            Field::Phone => "phone",
            Field::Username => "username",
            Field::Name => "name",
            Field::Hash => "password_hash",
            Field::Address => "address",
            Field::Ip => "ip",
            Field::Source => "source",
            Field::Raw => "raw",
        }
    }

    fn from_alias(s: &str) -> Option<Field> {
        match s {
            "email" | "mail" | "e-mail" | "почта" | "мейл" => Some(Field::Email),
            "phone" | "tel" | "тел" | "телефон" | "номер" => Some(Field::Phone),
            "username" | "user" | "nick" | "login" | "логин" | "ник" => Some(Field::Username),
            "name" | "фио" | "fio" | "имя" | "фамилия" => Some(Field::Name),
            "hash" | "password" | "pass" | "passwd" | "пароль" | "хэш" | "хеш" => Some(Field::Hash),
            "address" | "addr" | "адрес" => Some(Field::Address),
            "ip" => Some(Field::Ip),
            "source" | "src" | "источник" => Some(Field::Source),
            "raw" => Some(Field::Raw),
            _ => None,
        }
    }

    fn weight(self) -> f64 {
        match self {
            Field::Email => 100.0,
            Field::Phone => 100.0,
            Field::Username => 100.0,
            Field::Hash => 90.0,
            Field::Name => 95.0,
            Field::Address => 70.0,
            Field::Ip => 95.0,
            Field::Source => 55.0,
            Field::Raw => 30.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VariantKind {
    Plain,
    Translit,
    Fuzzy,
}

impl VariantKind {
    fn name(self) -> &'static str {
        match self {
            VariantKind::Plain => "plain",
            VariantKind::Translit => "translit",
            VariantKind::Fuzzy => "fuzzy",
        }
    }
}

#[derive(Clone, Debug)]
struct Variant {
    text: String,
    kind: VariantKind,
    weight: f64,
}

#[derive(Clone, Debug)]
struct Term {
    raw: String,
    value: String,
    field: Option<Field>,
    kind: String,
    variants: Vec<Variant>,
    digits: Option<String>,
    tail10: Option<String>,
}

impl Term {
    fn info(&self) -> QueryTermInfo {
        let mut variants: Vec<String> = self
            .variants
            .iter()
            .filter(|v| v.kind != VariantKind::Fuzzy)
            .map(|v| v.text.clone())
            .collect();
        variants.dedup();
        QueryTermInfo {
            raw: self.raw.clone(),
            value: self.value.clone(),
            field: self.field.map(|f| f.name().to_string()),
            kind: self.kind.clone(),
            variants,
        }
    }
}

fn split_query(q: &str) -> Vec<String> {
    let chars: Vec<char> = q.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        // optional field prefix: alias:"quoted value" or alias:value
        let mut j = i;
        let mut prefix = String::new();
        while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_' || chars[j] == '-') {
            prefix.push(chars[j]);
            j += 1;
        }
        if j < chars.len()
            && chars[j] == ':'
            && !prefix.is_empty()
            && Field::from_alias(&prefix.to_lowercase()).is_some()
        {
            let mut tok = String::new();
            tok.push_str(&prefix);
            tok.push(':');
            i = j + 1;
            if i < chars.len() && chars[i] == '"' {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    tok.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    i += 1;
                }
            } else {
                while i < chars.len() && !chars[i].is_whitespace() {
                    tok.push(chars[i]);
                    i += 1;
                }
            }
            out.push(tok);
            continue;
        }
        let mut tok = String::new();
        if chars[i] == '"' {
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                tok.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                tok.push(chars[i]);
                i += 1;
            }
        }
        // Phones are often typed with spaces (+7 999 555-66-77): merge runs of
        // phone-only tokens into one term.
        if i < chars.len() && tok.chars().any(|c| c.is_ascii_digit()) && tok.chars().all(is_phone_char) {
            loop {
                let mut k = i;
                let mut ws = false;
                while k < chars.len() && chars[k].is_whitespace() {
                    k += 1;
                    ws = true;
                }
                if !ws || k >= chars.len() || !(chars[k].is_ascii_digit() || chars[k] == '(' || chars[k] == '+') {
                    break;
                }
                let mut run = String::new();
                let mut m = k;
                while m < chars.len() && !chars[m].is_whitespace() && is_phone_char(chars[m]) {
                    run.push(chars[m]);
                    m += 1;
                }
                if run.is_empty() || !run.chars().any(|c| c.is_ascii_digit()) {
                    break;
                }
                tok.push(' ');
                tok.push_str(&run);
                i = m;
            }
        }
        if !tok.is_empty() {
            out.push(tok);
        }
    }
    out
}

fn is_phone_char(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | '.' | '/')
}

fn push_variant(variants: &mut Vec<Variant>, seen: &mut HashSet<String>, text: String, kind: VariantKind, weight: f64) {
    let t = text.trim().to_lowercase();
    if t.is_empty() {
        return;
    }
    let key = format!("{}|{}", t, kind.name());
    if seen.insert(key) {
        variants.push(Variant { text: t, kind, weight });
    }
}

fn make_term(raw_token: &str) -> Option<Term> {
    let mut raw = raw_token.trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let mut field: Option<Field> = None;
    let mut value = raw.clone();
    if let Some(pos) = raw.find(':') {
        let (pre, rest) = raw.split_at(pos);
        if let Some(f) = Field::from_alias(&pre.to_lowercase()) {
            field = Some(f);
            value = rest[1..].to_string();
            raw = format!("{}:{}", pre, value);
        }
    }
    let mut value = value.trim().trim_matches('"').to_lowercase();
    if value.is_empty() {
        return None;
    }
    let digits_count = value.chars().filter(|c| c.is_ascii_digit()).count();
    let phone_chars = value
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | ' ' | '.' | '/'));
    let kind: String = match field {
        Some(Field::Email) => "email".into(),
        Some(Field::Phone) => "phone".into(),
        Some(Field::Username) => "username".into(),
        Some(Field::Hash) => "hash".into(),
        Some(_) => "text".into(),
        None => {
            if (phone_chars && digits_count >= 5) || (value.starts_with('+') && digits_count >= 5) {
                "phone".into()
            } else if value.starts_with('@') && value.len() > 1 {
                value = value.trim_start_matches('@').to_string();
                "username".into()
            } else if value.contains('@') && !value.starts_with('@') && value.split('@').nth(1).is_some_and(|d| d.contains('.')) {
                "email".into()
            } else if value.len() >= 24 && value.chars().all(|c| c.is_ascii_hexdigit()) {
                "hash".into()
            } else {
                "text".into()
            }
        }
    };
    let mut term = Term {
        raw,
        value: value.clone(),
        field,
        kind,
        variants: Vec::new(),
        digits: None,
        tail10: None,
    };
    let mut seen: HashSet<String> = HashSet::new();
    push_variant(&mut term.variants, &mut seen, value.clone(), VariantKind::Plain, 1.0);
    match term.kind.as_str() {
        "phone" => {
            let d: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
            if d.is_empty() {
                return None;
            }
            term.digits = Some(d.clone());
            if d.len() >= 10 {
                term.tail10 = Some(d[d.len() - 10..].to_string());
            }
            let mut nums: Vec<String> = vec![d.clone()];
            if d.len() == 11 && d.starts_with('8') {
                nums.push(format!("7{}", &d[1..]));
            }
            if d.len() == 11 && d.starts_with('7') {
                nums.push(format!("8{}", &d[1..]));
            }
            if d.len() == 10 {
                nums.push(format!("7{d}"));
                nums.push(format!("8{d}"));
                nums.push(format!("+7{d}"));
            }
            if let Some(t10) = &term.tail10 {
                nums.push(t10.clone());
            }
            nums.sort();
            nums.dedup();
            for n in nums {
                if n != d {
                    push_variant(&mut term.variants, &mut seen, n, VariantKind::Translit, 0.95);
                }
            }
            if d != value {
                push_variant(&mut term.variants, &mut seen, d, VariantKind::Translit, 0.95);
            }
        }
        "hash" => {}
        _ => {
            let lat = namefind::to_latin(&value);
            if !lat.is_empty() && lat != value {
                push_variant(&mut term.variants, &mut seen, lat.clone(), VariantKind::Translit, 0.88);
                for part in lat.split_whitespace() {
                    push_variant(&mut term.variants, &mut seen, part.to_string(), VariantKind::Translit, 0.88);
                }
            }
            if value.is_ascii() && term.kind == "text" {
                let cyr = namefind::from_latin(&value);
                if !cyr.is_empty() && cyr != value {
                    push_variant(&mut term.variants, &mut seen, cyr, VariantKind::Translit, 0.86);
                }
            }
            // е and ё are interchangeable in Russian search: "елкина" must
            // find "Ёлкина" and vice versa, in both FTS and scoring.
            if term.kind == "text" {
                if value.contains('ё') {
                    push_variant(&mut term.variants, &mut seen, value.replace('ё', "е"), VariantKind::Translit, 0.97);
                }
                if value.contains('е') {
                    push_variant(&mut term.variants, &mut seen, value.replace('е', "ё"), VariantKind::Translit, 0.97);
                }
            }
        }
    }
    Some(term)
}

fn parse_terms(query: &str) -> Vec<Term> {
    let mut terms = Vec::new();
    for tok in split_query(query) {
        if let Some(t) = make_term(&tok) {
            terms.push(t);
        }
    }
    terms
}

fn fuzzy_word_variants(word: &str, out: &mut HashSet<String>) {
    let chars: Vec<char> = word.chars().collect();
    let n = chars.len();
    if !(4..=28).contains(&n) || n * 2 > 40 {
        return;
    }
    // single-char deletions
    for skip in 0..n {
        let s: String = chars
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .map(|(_, c)| *c)
            .collect();
        if s.len() >= 3 && s.chars().count() >= 3 {
            out.insert(s);
        }
    }
    // adjacent transpositions
    for i in 0..n.saturating_sub(1) {
        if chars[i] == chars[i + 1] {
            continue;
        }
        let mut v = chars.clone();
        v.swap(i, i + 1);
        let s: String = v.into_iter().collect();
        out.insert(s);
    }
}

fn add_fuzzy_variants(term: &Term) -> Term {
    let mut t = term.clone();
    let mut seen: HashSet<String> = HashSet::new();
    let mut extra: HashSet<String> = HashSet::new();
    let base_chars = t.value.chars().count();
    if base_chars >= 4 && base_chars <= 28 {
        let words: Vec<&str> = t.value.split(|c: char| !c.is_alphanumeric()).filter(|w| w.chars().count() >= 4).collect();
        for w in words {
            let mut wv = HashSet::new();
            fuzzy_word_variants(w, &mut wv);
            for alt in wv {
                if alt == w || alt == t.value {
                    continue;
                }
                if w == t.value {
                    extra.insert(alt);
                } else if let Some(pos) = t.value.find(w) {
                    let mut joined = String::new();
                    joined.push_str(&t.value[..pos]);
                    joined.push_str(&alt);
                    joined.push_str(&t.value[pos + w.len()..]);
                    extra.insert(joined);
                }
            }
        }
    }
    let mut extras: Vec<String> = extra.into_iter().collect();
    extras.sort();
    for alt in extras.into_iter().take(48) {
        push_variant(&mut t.variants, &mut seen, alt, VariantKind::Fuzzy, 0.6);
    }
    t
}

fn fts_phrase(text: &str) -> Option<String> {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| format!("{w}*"))
        .collect();
    if words.is_empty() {
        None
    } else {
        Some(format!("({})", words.join(" AND ")))
    }
}

fn fts_query(terms: &[Term], any_mode: bool, include_fuzzy: bool) -> Option<String> {
    let mut groups: Vec<String> = Vec::new();
    for t in terms {
        let mut vs: Vec<String> = t
            .variants
            .iter()
            .filter(|v| include_fuzzy || v.kind != VariantKind::Fuzzy)
            .filter_map(|v| fts_phrase(&v.text))
            .collect();
        vs.sort();
        vs.dedup();
        if !vs.is_empty() {
            groups.push(format!("({})", vs.join(" OR ")));
        }
    }
    if groups.is_empty() {
        return None;
    }
    let need_all = !any_mode && groups.len() == terms.len();
    if any_mode {
        Some(groups.join(" OR "))
    } else if need_all {
        Some(groups.join(" AND "))
    } else {
        Some(groups.join(" AND "))
    }
}

fn fetch_fts(store: &Store, match_expr: &str, source: Option<&str>, cap: usize) -> HashMap<i64, Record> {
    let mut out: HashMap<i64, Record> = HashMap::new();
    let Ok(mut stmt) = store.conn().prepare(
        "SELECT r.id, r.email, r.phone, r.username, r.password_hash, r.name, r.address,
                r.ip, r.source, r.line_no, r.raw
         FROM records_fts JOIN records r ON r.id = records_fts.rowid
         WHERE records_fts MATCH ?1 AND (?3 IS NULL OR COALESCE(r.source,'?') = ?3)
         ORDER BY rank LIMIT ?2",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map(rusqlite::params![match_expr, cap as i64, source], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            Record {
                email: row.get(1)?,
                phone: row.get(2)?,
                username: row.get(3)?,
                password_hash: row.get(4)?,
                name: row.get(5)?,
                address: row.get(6)?,
                ip: row.get(7)?,
                source: row.get(8)?,
                line_no: row.get(9)?,
                raw: row.get(10)?,
            },
        ))
    }) else {
        return out;
    };
    for r in rows.flatten() {
        out.insert(r.0, r.1);
    }
    out
}

fn like_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn term_like_clause(t: &Term, params: &mut Vec<String>) -> String {
    let cols: Vec<Field> = match t.field {
        Some(f) => vec![f],
        None => vec![
            Field::Email,
            Field::Phone,
            Field::Username,
            Field::Name,
            Field::Hash,
            Field::Address,
            Field::Ip,
            Field::Raw,
        ],
    };
    let mut ors: Vec<String> = Vec::new();
    for v in &t.variants {
        let pat = format!("%{}%", like_escape(&v.text));
        for f in &cols {
            match f {
                Field::Phone if t.kind == "phone" => {
                    if t.digits.is_some() {
                        let vdigits: String = v.text.chars().filter(|c| c.is_ascii_digit()).collect();
                        if vdigits.len() >= 5 {
                            params.push(format!("%{}%", vdigits));
                            ors.push(format!("{PHONE_NORM_SQL} LIKE ?{}", params.len()));
                        }
                    }
                    params.push(pat.clone());
                    ors.push(format!("sg_lower(COALESCE(phone,'')) LIKE ?{} ESCAPE '\\'", params.len()));
                }
                _ => {
                    // phone columns never hold non-phone text useful for text terms
                    if matches!(f, Field::Phone) && t.kind != "phone" {
                        continue;
                    }
                    params.push(pat.clone());
                    ors.push(format!(
                        "sg_lower(COALESCE({},'')) LIKE ?{} ESCAPE '\\'",
                        f.name(),
                        params.len()
                    ));
                }
            }
        }
    }
    if ors.is_empty() {
        "0".to_string()
    } else {
        format!("({})", ors.join(" OR "))
    }
}

fn fetch_like(
    store: &Store,
    terms: &[Term],
    source: Option<&str>,
    any_mode: bool,
    cap: usize,
) -> HashMap<i64, Record> {
    let mut out: HashMap<i64, Record> = HashMap::new();
    if terms.is_empty() {
        return out;
    }
    let mut params: Vec<String> = Vec::new();
    let clauses: Vec<String> = terms
        .iter()
        .map(|t| term_like_clause(t, &mut params))
        .collect();
    let joiner = if any_mode { " OR " } else { " AND " };
    let mut sql = format!(
        "SELECT id, email, phone, username, password_hash, name, address, ip, source, line_no, raw
         FROM records WHERE ({})",
        clauses.join(joiner)
    );
    if let Some(s) = source {
        params.push(s.to_string());
        sql.push_str(&format!(" AND COALESCE(source,'?') = ?{}", params.len()));
    }
    sql.push_str(&format!(" LIMIT {}", cap));
    let Ok(mut stmt) = store.conn().prepare(&sql) else {
        return out;
    };
    let p: Vec<&dyn rusqlite::ToSql> = params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let Ok(rows) = stmt.query_map(p.as_slice(), |row| {
        Ok((
            row.get::<_, i64>(0)?,
            Record {
                email: row.get(1)?,
                phone: row.get(2)?,
                username: row.get(3)?,
                password_hash: row.get(4)?,
                name: row.get(5)?,
                address: row.get(6)?,
                ip: row.get(7)?,
                source: row.get(8)?,
                line_no: row.get(9)?,
                raw: row.get(10)?,
            },
        ))
    }) else {
        return out;
    };
    for r in rows.flatten() {
        out.insert(r.0, r.1);
    }
    out
}

fn norm_digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn phone_quality(field_digits: &str, variant_digits: &str, tail10: Option<&str>) -> Option<(f64, &'static str)> {
    if field_digits.is_empty() || variant_digits.is_empty() {
        return None;
    }
    if field_digits == variant_digits {
        return Some((1.0, "exact"));
    }
    if field_digits.len() >= 10 && variant_digits.len() >= 10
        && field_digits[field_digits.len() - 10..] == variant_digits[variant_digits.len() - 10..]
    {
        return Some((0.92, "prefix"));
    }
    if let Some(t) = tail10 {
        if variant_digits == t && field_digits.len() >= 10 && field_digits[field_digits.len() - 10..] == *t {
            return Some((0.92, "prefix"));
        }
    }
    if variant_digits.len() >= 5 {
        if field_digits.ends_with(variant_digits) || variant_digits.ends_with(field_digits) {
            return Some((0.8, "prefix"));
        }
        if field_digits.contains(variant_digits) {
            return Some((0.55, "substring"));
        }
    }
    None
}

fn text_quality(haystack: &str, needle: &str) -> Option<(f64, &'static str)> {
    if needle.is_empty() || haystack.is_empty() {
        return None;
    }
    if haystack == needle {
        return Some((1.0, "exact"));
    }
    if haystack.starts_with(needle) {
        return Some((0.82, "prefix"));
    }
    // word-boundary match: a whole field word equals the needle
    for word in haystack.split(|c: char| !c.is_alphanumeric()) {
        if !word.is_empty() && word.starts_with(needle) {
            if word == needle {
                return Some((0.93, "word"));
            }
            return Some((0.78, "prefix"));
        }
    }
    if haystack.contains(needle) {
        return Some((0.45, "substring"));
    }
    None
}

fn score_terms(record: &Record) -> Vec<(Field, String, String)> {
    let mut out = Vec::new();
    if let Some(v) = &record.email {
        if !v.is_empty() {
            out.push((Field::Email, v.clone(), v.to_lowercase()));
        }
    }
    if let Some(v) = &record.phone {
        if !v.is_empty() {
            out.push((Field::Phone, v.clone(), v.to_lowercase()));
        }
    }
    if let Some(v) = &record.username {
        if !v.is_empty() {
            out.push((Field::Username, v.clone(), v.to_lowercase()));
        }
    }
    if let Some(v) = &record.password_hash {
        if !v.is_empty() {
            out.push((Field::Hash, v.clone(), v.to_lowercase()));
        }
    }
    if let Some(v) = &record.name {
        if !v.is_empty() {
            out.push((Field::Name, v.clone(), v.to_lowercase()));
        }
    }
    if let Some(v) = &record.address {
        if !v.is_empty() {
            out.push((Field::Address, v.clone(), v.to_lowercase()));
        }
    }
    if let Some(v) = &record.ip {
        if !v.is_empty() {
            out.push((Field::Ip, v.clone(), v.to_lowercase()));
        }
    }
    if let Some(v) = &record.source {
        if !v.is_empty() {
            out.push((Field::Source, v.clone(), v.to_lowercase()));
        }
    }
    if !record.raw.is_empty() {
        out.push((Field::Raw, record.raw.clone(), record.raw.to_lowercase()));
    }
    out
}

fn score_record(record: &Record, terms: &[Term], phrase: &str, phrase_lower: &str) -> Option<SearchHit> {
    if terms.is_empty() {
        return None;
    }
    let fields = score_terms(record);
    let mut matches: Vec<MatchInfo> = Vec::new();
    let mut term_scores: Vec<f64> = Vec::new();
    let mut matched_fields: Vec<String> = Vec::new();
    let mut coverage_hits = 0usize;

    for t in terms {
        let mut best: Option<(f64, Field, String, String, String, String)> = None;
        for (f, orig, lower) in &fields {
            if let Some(want) = t.field {
                if *f != want {
                    continue;
                }
            } else if *f == Field::Source {
                continue;
            }
            for v in &t.variants {
                let q = if *f == Field::Phone && t.kind == "phone" {
                    let fd = norm_digits(lower);
                    let vd = norm_digits(&v.text);
                    phone_quality(&fd, &vd, t.tail10.as_deref())
                } else {
                    if *f == Field::Phone && t.kind != "phone" {
                        continue;
                    }
                    text_quality(lower, &v.text)
                };
                if let Some((quality, qlabel)) = q {
                    let sc = f.weight() * quality * v.weight;
                    if best.as_ref().is_none_or(|b| sc > b.0) {
                        best = Some((
                            sc,
                            *f,
                            qlabel.to_string(),
                            v.kind.name().to_string(),
                            v.text.clone(),
                            orig.chars().take(120).collect(),
                        ));
                    }
                }
            }
        }
        if let Some((sc, field, quality, via, _vt, orig)) = best {
            coverage_hits += 1;
            term_scores.push(sc);
            let fname = field.name().to_string();
            if !matched_fields.contains(&fname) {
                matched_fields.push(fname.clone());
            }
            matches.push(MatchInfo {
                term: t.raw.clone(),
                field: fname,
                quality,
                via,
                value: orig,
            });
        } else {
            term_scores.push(0.0);
        }
    }
    if coverage_hits == 0 {
        return None;
    }
    let n = terms.len() as f64;
    let avg = term_scores.iter().sum::<f64>() / n;
    let coverage = coverage_hits as f64 / n;
    let complete = coverage_hits == terms.len();
    let mut score = avg * coverage;
    // phrase bonus
    if phrase_lower.chars().count() >= 2 && !phrase.contains(' ') {
        // single token: already scored
    } else if phrase_lower.chars().count() >= 3 {
        let bonuses: [(Field, f64); 5] = [
            (Field::Name, 14.0),
            (Field::Email, 10.0),
            (Field::Username, 10.0),
            (Field::Raw, 4.0),
            (Field::Address, 8.0),
        ];
        for (f, bonus) in bonuses {
            if let Some((_, _, lower)) = fields.iter().find(|(ff, _, _)| *ff == f) {
                if lower.contains(phrase_lower) {
                    score += bonus;
                    break;
                }
            }
        }
    }
    // multi-field bonus
    if matched_fields.len() > 1 {
        score += ((matched_fields.len() - 1) as f64 * 3.0).min(10.0);
    }
    let score = (score.min(100.0) * 10.0).round() / 10.0;
    Some(SearchHit {
        record: record.clone(),
        score,
        coverage,
        complete,
        matched_fields,
        matches,
    })
}

fn build_facets(hits: &[SearchHit]) -> Facets {
    let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
    let mut fields: HashMap<String, usize> = HashMap::new();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for k in ["email", "phone", "username", "name", "hash"] {
        kinds.insert(k.to_string(), 0);
    }
    for h in hits.iter().take(2000) {
        *by_source
            .entry(h.record.source.clone().unwrap_or_else(|| "?".to_string()))
            .or_default() += 1;
        for f in &h.matched_fields {
            *fields.entry(f.clone()).or_default() += 1;
        }
        let r = &h.record;
        if r.email.as_deref().is_some_and(|v| !v.is_empty()) {
            *kinds.entry("email".into()).or_default() += 1;
        }
        if r.phone.as_deref().is_some_and(|v| !v.is_empty()) {
            *kinds.entry("phone".into()).or_default() += 1;
        }
        if r.username.as_deref().is_some_and(|v| !v.is_empty()) {
            *kinds.entry("username".into()).or_default() += 1;
        }
        if r.name.as_deref().is_some_and(|v| !v.is_empty()) {
            *kinds.entry("name".into()).or_default() += 1;
        }
        if r.password_hash.as_deref().is_some_and(|v| !v.is_empty()) {
            *kinds.entry("hash".into()).or_default() += 1;
        }
    }
    let mut source_vec: Vec<SourceFacet> = by_source
        .into_iter()
        .map(|(source, count)| SourceFacet { source, count })
        .collect();
    source_vec.sort_by(|a, b| b.count.cmp(&a.count).then(a.source.cmp(&b.source)));
    let mut field_vec: Vec<FieldFacet> = fields
        .into_iter()
        .map(|(field, count)| FieldFacet { field, count })
        .collect();
    field_vec.sort_by(|a, b| b.count.cmp(&a.count).then(a.field.cmp(&b.field)));
    Facets {
        by_source: source_vec,
        kinds,
        fields: field_vec,
    }
}

fn looks_name_like(terms: &[Term], query: &str) -> bool {
    if terms.len() < 2 {
        return false;
    }
    if query.contains('@') || query.contains(':') || query.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    terms.iter().all(|t| {
        t.field.is_none()
            && t.kind == "text"
            && t.value.chars().all(|c| c.is_alphabetic() || c == '-' )
            && t.value.chars().count() >= 2
    })
}

/// Public entry: parse, gather candidates, score, rank, facet.
pub fn smart_search(store: &Store, query: &str, limit: usize, source: Option<&str>) -> Result<SearchResult> {
    let started = Instant::now();
    let query = query.trim();
    let limit = limit.clamp(1, 1000);
    let terms = parse_terms(query);
    let clean_source = source.map(str::trim).filter(|s| !s.is_empty());

    if terms.is_empty() {
        return Ok(SearchResult {
            query: query.to_string(),
            terms: Vec::new(),
            hits: Vec::new(),
            total: 0,
            returned: 0,
            took_ms: started.elapsed().as_millis() as u64,
            fts: store.has_fts(),
            fuzzy: false,
            name_like: false,
            facets: Facets::default(),
            notes: if query.is_empty() { Vec::new() } else { vec!["no_terms".into()] },
        });
    }

    let total_db = store.total().unwrap_or(0);
    let mut candidates: HashMap<i64, Record> = HashMap::new();
    let mut notes: Vec<String> = Vec::new();

    // 1. FTS5 candidates (prefix, multi-token, translit variants)
    if store.has_fts() {
        if let Some(q) = fts_query(&terms, false, false) {
            candidates.extend(fetch_fts(store, &q, clean_source, CANDIDATE_CAP));
        }
        if candidates.len() < limit.saturating_mul(3).max(50) {
            if let Some(q) = fts_query(&terms, true, false) {
                let broad = fetch_fts(store, &q, clean_source, 1500);
                for (k, v) in broad {
                    candidates.entry(k).or_insert(v);
                }
            }
        }
    }

    // 2. LIKE candidates — substring matching, phone digits; needed for
    //    FTS-less databases and for small/medium indexes where it is cheap.
    let like_allowed = !store.has_fts() || total_db <= LIKE_SCAN_LIMIT;
    if like_allowed {
        let strict_like = fetch_like(store, &terms, clean_source, false, CANDIDATE_CAP);
        for (k, v) in &strict_like {
            candidates.entry(*k).or_insert_with(|| v.clone());
        }
        let strict_count = strict_like.len();
        if strict_count < limit.saturating_mul(3).max(50) {
            let broad = fetch_like(store, &terms, clean_source, true, 1500);
            for (k, v) in broad {
                candidates.entry(k).or_insert(v);
            }
        }
    }

    let phrase = terms
        .iter()
        .map(|t| t.value.clone())
        .collect::<Vec<_>>()
        .join(" ");
    let phrase_lower = phrase.to_lowercase();

    let mut hits: Vec<SearchHit> = Vec::new();
    for rec in candidates.values() {
        if let Some(h) = score_record(rec, &terms, &phrase, &phrase_lower) {
            hits.push(h);
        }
    }

    // 3. Fuzzy fallback when exact pass found nothing complete.
    let mut fuzzy_used = false;
    let complete_count = hits.iter().filter(|h| h.complete).count();
    if complete_count == 0 && total_db <= LIKE_SCAN_LIMIT {
        let fuzzy_terms: Vec<Term> = terms.iter().map(add_fuzzy_variants).collect();
        let any_fuzzy = fuzzy_terms
            .iter()
            .zip(terms.iter())
            .any(|(a, b)| a.variants.len() > b.variants.len());
        if any_fuzzy {
            let fc = fetch_like(store, &fuzzy_terms, clean_source, false, CANDIDATE_CAP);
            let mut fuzzy_hits: Vec<SearchHit> = Vec::new();
            for rec in fc.values() {
                if let Some(h) = score_record(rec, &fuzzy_terms, &phrase, &phrase_lower) {
                    fuzzy_hits.push(h);
                }
            }
            if !fuzzy_hits.is_empty() {
                fuzzy_used = true;
                notes.push("fuzzy".into());
                hits = fuzzy_hits;
            }
        }
    }

    // keep the strongest, stable order
    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.complete.cmp(&a.complete))
            .then_with(|| a.record.source.cmp(&b.record.source))
            .then_with(|| a.record.line_no.cmp(&b.record.line_no))
    });

    let total = hits.len();
    if total == 0 {
        notes.push("no_hits".into());
    } else if hits.iter().all(|h| !h.complete) {
        notes.push("partial_only".into());
    }
    let facets = build_facets(&hits);
    let returned = hits.len().min(limit);

    Ok(SearchResult {
        query: query.to_string(),
        terms: if fuzzy_used {
            Vec::new()
        } else {
            terms.iter().map(|t| t.info()).collect()
        },
        hits: hits.into_iter().take(limit).collect(),
        total,
        returned,
        took_ms: started.elapsed().as_millis() as u64,
        fts: store.has_fts(),
        fuzzy: fuzzy_used,
        name_like: looks_name_like(&terms, query),
        facets,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fields_and_kinds() {
        let terms = parse_terms("email:Bob@Test.ru Иван Петров +7 999 555-66-77");
        assert_eq!(terms.len(), 4);
        assert_eq!(terms[0].field, Some(Field::Email));
        assert_eq!(terms[0].kind, "email");
        assert_eq!(terms[1].value, "иван");
        assert_eq!(terms[2].value, "петров");
        assert_eq!(terms[3].kind, "phone");
        assert_eq!(terms[3].digits.as_deref(), Some("79995556677"));
    }

    #[test]
    fn translit_variants_added() {
        let terms = parse_terms("петров");
        let has_latin = terms[0].variants.iter().any(|v| v.text == "petrov" && v.kind == VariantKind::Translit);
        assert!(has_latin);
    }

    #[test]
    fn phone_quality_handles_eight_and_seven() {
        assert_eq!(phone_quality("79995556677", "79995556677", Some("9995556677")), Some((1.0, "exact")));
        let q = phone_quality("79995556677", "89995556677", Some("9995556677")).unwrap();
        assert_eq!(q.1, "prefix");
        let q2 = phone_quality("79995556677", "9995556677", Some("9995556677")).unwrap();
        assert_eq!(q2.1, "prefix");
    }

    #[test]
    fn text_quality_exact_prefix_substring() {
        assert_eq!(text_quality("bobby", "bobby"), Some((1.0, "exact")));
        assert_eq!(text_quality("bobby", "bob").unwrap().1, "prefix");
        assert_eq!(text_quality("bob@test.ru", "test.ru").unwrap().1, "substring");
        assert!(text_quality("alice", "bob").is_none());
    }

    #[test]
    fn yo_variants_cover_both_directions() {
        let t = parse_terms("елкина");
        assert!(t[0].variants.iter().any(|v| v.text == "ёлкина"));
        let t = parse_terms("Ёлкина");
        assert!(t[0].variants.iter().any(|v| v.text == "елкина"));
    }

    fn temp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let mut p = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        p.push(format!("sablegrit-search-{tag}-{}-{nanos}.db", std::process::id()));
        let store = Store::open(&p).unwrap();
        (store, p)
    }

    #[test]
    fn cyrillic_case_and_yo_match() {
        let (mut store, path) = temp_store("cyr");
        store
            .insert_many(
                vec![
                    Record {
                        email: Some("ivan.petrov@mail.ru".into()),
                        username: Some("ivanpetrov".into()),
                        name: Some("Иван ПЕТРОВ".into()),
                        address: Some("Москва, ул. Ленина".into()),
                        source: Some("cyr".into()),
                        line_no: 1,
                        raw: "ivan.petrov@mail.ru;Иван ПЕТРОВ;Москва".into(),
                        ..Default::default()
                    },
                    Record {
                        email: Some("elena@mail.ru".into()),
                        username: Some("elenas".into()),
                        name: Some("Елена Ёлкина".into()),
                        address: Some("Санкт-Петербург".into()),
                        source: Some("cyr".into()),
                        line_no: 2,
                        raw: "elena@mail.ru;Елена Ёлкина;Санкт-Петербург".into(),
                        ..Default::default()
                    },
                ]
                .into_iter(),
            )
            .unwrap();

        // Case-insensitive Cyrillic in any case combination.
        for q in ["иван", "ИВАН", "Иван", "иВаН", "петров", "ПЕТРОВ"] {
            let r = smart_search(&store, q, 10, None).unwrap();
            assert!(r.total >= 1, "no hits for {q}");
            assert_eq!(r.hits[0].record.username.as_deref(), Some("ivanpetrov"), "{q}");
            assert!(r.hits[0].complete, "{q}");
        }
        // Cyrillic substring inside an uppercase word (LIKE path) must fold case.
        let r = smart_search(&store, "ЕТРОВ", 10, None).unwrap();
        assert!(r.total >= 1);
        assert_eq!(r.hits[0].record.username.as_deref(), Some("ivanpetrov"));
        let r = smart_search(&store, "москва", 10, None).unwrap();
        assert_eq!(r.hits[0].record.username.as_deref(), Some("ivanpetrov"));
        let r = smart_search(&store, "МОСКВА", 10, None).unwrap();
        assert_eq!(r.hits[0].record.username.as_deref(), Some("ivanpetrov"));

        // е and ё are equivalent in both directions, without low-score fuzzy.
        for q in ["елкина", "ЕЛКИНА", "ёлкина", "Ёлкина"] {
            let r = smart_search(&store, q, 10, None).unwrap();
            assert_eq!(r.hits[0].record.username.as_deref(), Some("elenas"), "{q}");
            assert!(r.hits[0].complete, "{q}");
            assert!(!r.fuzzy, "{q}");
            assert!(r.hits[0].score > 60.0, "{q}: {}", r.hits[0].score);
        }

        drop(store);
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", path.display(), ext));
        }
    }

    #[test]
    fn scoring_prefers_complete_matches() {
        let terms = parse_terms("bob ivanov");
        let rec = Record {
            email: Some("bob@test.ru".into()),
            username: Some("bobby".into()),
            name: Some("Bob Ivanov".into()),
            raw: "bob@test.ru plainpass123 bobby Bob Ivanov +79995556677".into(),
            source: Some("demo".into()),
            line_no: 2,
            ..Default::default()
        };
        let h = score_record(&rec, &terms, "bob ivanov", "bob ivanov").unwrap();
        assert!(h.complete);
        assert!(h.score > 60.0);
        let partial = Record { name: Some("Bob".into()), ..Default::default() };
        let h2 = score_record(&partial, &terms, "bob ivanov", "bob ivanov").unwrap();
        assert!(!h2.complete);
        assert!(h2.score < h.score);
    }
}
