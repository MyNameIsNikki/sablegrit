//! Hybrid local search: BM25/strong-search candidates + concept expansion
//! (RU/EN synonyms) + character-trigram cosine rerank with Cyrillic→Latin
//! transliteration. Model-free, fully offline, works on any feature set.

use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crate::models::Record;
use crate::search::smart_search;
use crate::store::Store;

const CONCEPTS: &[(&str, &[&str])] = &[
    ("email", &["email", "mail", "e-mail", "почта", "почту", "почты", "мейл", "емейл", "емэйл"]),
    ("phone", &["phone", "tel", "mobile", "telephone", "телефон", "тел", "моб", "мобильный", "номер", "звонок"]),
    ("username", &["username", "login", "nick", "nickname", "handle", "ник", "никнейм", "логин", "юзернейм", "псевдоним"]),
    ("name", &["name", "fullname", "фио", "имя", "фамилия", "зовут", "отчество"]),
    ("password", &["password", "pass", "hash", "пароль", "хэш", "хеш", "пароли", "хэши"]),
    ("address", &["address", "city", "street", "адрес", "город", "улица", "прописка", "живет", "живёт"]),
    ("ip", &["ip", "ipv4", "ipv6", "айпи", "айпишник"]),
    ("social", &["social", "vk", "telegram", "tg", "instagram", "twitter", "соцсети", "вконтакте", "телеграм", "инстаграм", "твиттер"]),
    ("leak", &["leak", "dump", "breach", "leaked", "утечка", "слив", "дамп", "база", "взлом", "утекли"]),
    ("person", &["person", "people", "user", "человек", "человека", "люди", "пользователь", "юзер", "гражданин"]),
];

fn fold(s: &str) -> String {
    s.to_lowercase().replace('ё', "е")
}

/// Cheap Cyrillic→Latin transliteration so trigram similarity works across
/// scripts and against latin-only dumps.
pub fn translit(s: &str) -> String {
    const MAP: &[(char, &str)] = &[
        ('а', "a"), ('б', "b"), ('в', "v"), ('г', "g"), ('д', "d"), ('е', "e"), ('ж', "zh"),
        ('з', "z"), ('и', "i"), ('й', "y"), ('к', "k"), ('л', "l"), ('м', "m"), ('н', "n"),
        ('о', "o"), ('п', "p"), ('р', "r"), ('с', "s"), ('т', "t"), ('у', "u"), ('ф', "f"),
        ('х', "h"), ('ц', "c"), ('ч', "ch"), ('ш', "sh"), ('щ', "sch"), ('ъ', ""), ('ы', "y"),
        ('ь', ""), ('э', "e"), ('ю', "yu"), ('я', "ya"), ('і', "i"), ('ї', "i"), ('є', "e"),
        ('ґ', "g"), ('ў', "u"),
    ];
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let low = ch.to_lowercase().next().unwrap_or(ch);
        if let Some((_, rep)) = MAP.iter().find(|(c, _)| *c == low) {
            out.push_str(rep);
        } else {
            out.push(ch);
        }
    }
    out
}

fn norm_text(s: &str) -> String {
    fold(&translit(s))
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Character trigram frequency vectors (padded boundaries per token).
fn trigrams(s: &str) -> HashMap<String, u32> {
    let mut m = HashMap::new();
    for tok in norm_text(s).split_whitespace() {
        let chars: Vec<char> = tok.chars().collect();
        if chars.is_empty() {
            continue;
        }
        let padded: Vec<char> = std::iter::once('^').chain(chars.iter().copied()).chain(std::iter::once('$')).collect();
        if padded.len() < 3 {
            *m.entry(padded.iter().collect::<String>()).or_insert(0) += 1;
            continue;
        }
        for w in padded.windows(3) {
            *m.entry(w.iter().collect::<String>()).or_insert(0) += 1;
        }
    }
    m
}

pub fn cosine_trigrams(a: &str, b: &str) -> f64 {
    let va = trigrams(a);
    let vb = trigrams(b);
    if va.is_empty() || vb.is_empty() {
        return 0.0;
    }
    let dot: f64 = va.iter().filter_map(|(k, x)| vb.get(k).map(|y| (*x as f64) * (*y as f64))).sum();
    let na: f64 = va.values().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt();
    let nb: f64 = vb.values().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        (dot / (na * nb)).clamp(0.0, 1.0)
    }
}

/// Returns (concept names found in query, expanded queries).
pub fn expand_query(query: &str, max_expanded: usize) -> (Vec<String>, Vec<String>) {
    let toks: Vec<&str> = query.split_whitespace().collect();
    let mut concepts_hit: Vec<String> = Vec::new();
    let mut expanded: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(fold(query).trim().to_string());
    for (name, words) in CONCEPTS {
        let mut idxs = Vec::new();
        for (i, t) in toks.iter().enumerate() {
            let tl = fold(t.trim_matches(|c: char| !c.is_alphanumeric()));
            if words.iter().any(|w| *w == tl) {
                idxs.push(i);
            }
        }
        if idxs.is_empty() {
            continue;
        }
        concepts_hit.push((*name).to_string());
        for rep in words.iter() {
            if expanded.len() >= max_expanded {
                break;
            }
            let mut alt: Vec<String> = toks.iter().map(|s| s.to_string()).collect();
            let mut changed = false;
            for &i in &idxs {
                if fold(alt[i].trim_matches(|c: char| !c.is_alphanumeric())) != *rep {
                    alt[i] = (*rep).to_string();
                    changed = true;
                }
            }
            if !changed {
                continue;
            }
            let s = alt.join(" ");
            let key = fold(&s).trim().to_string();
            if seen.insert(key) {
                expanded.push(s);
            }
        }
    }
    (concepts_hit, expanded)
}

fn record_text(r: &Record) -> String {
    let mut s = String::new();
    for v in [&r.email, &r.phone, &r.username, &r.name, &r.address, &r.ip, &r.source] {
        if let Some(x) = v {
            s.push_str(x);
            s.push(' ');
        }
    }
    s.push_str(&r.raw.chars().take(600).collect::<String>());
    s
}

struct Cand {
    rec: Record,
    lexical: f64,
    coverage: f64,
    fields: Vec<String>,
    concepts: Vec<String>,
}

/// Hybrid search entry point. Explanation-friendly JSON output.
pub fn hybrid_search(store: &Store, query: &str, limit: usize) -> Result<Value> {
    hybrid_search_model(store, query, limit, None)
}

/// Hybrid search with an optional sentence-embedding ONNX model that reranks
/// the best candidates (needs the `onnx` feature and a model + vocab.txt).
pub fn hybrid_search_model(
    store: &Store,
    query: &str,
    limit: usize,
    model: Option<&std::path::Path>,
) -> Result<Value> {
    let started = Instant::now();
    let query = query.trim();
    let limit = limit.clamp(1, 500);
    if query.is_empty() {
        return Ok(json!({ "query": "", "hits": [], "expanded": [], "concepts": [], "notes": ["empty query"] }));
    }
    let (concepts, expanded) = expand_query(query, 6);
    let cand_limit = (limit * 6).clamp(60, 400);
    let mut map: HashMap<String, Cand> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut queries_run = 0usize;

    let mut ingest = |q: &str, bonus_concept: Option<&str>| -> Result<()> {
        let res = smart_search(store, q, cand_limit, None)?;
        queries_run += 1;
        for h in res.hits {
            let mut dh = std::collections::hash_map::DefaultHasher::new();
            std::hash::Hash::hash(h.record.raw.as_bytes(), &mut dh);
            let raw_h = std::hash::Hasher::finish(&dh);
            let key = format!(
                "{}|{}|{:x}",
                h.record.source.clone().unwrap_or_default(),
                h.record.line_no,
                raw_h
            );
            let entry = map.get_mut(&key);
            if let Some(c) = entry {
                if h.score > c.lexical {
                    c.lexical = h.score;
                }
                if h.coverage > c.coverage {
                    c.coverage = h.coverage;
                }
                for f in h.matched_fields {
                    if !c.fields.contains(&f) {
                        c.fields.push(f);
                    }
                }
                if let Some(b) = bonus_concept {
                    if !c.concepts.iter().any(|x| x == b) {
                        c.concepts.push(b.to_string());
                    }
                }
            } else {
                order.push(key.clone());
                map.insert(
                    key,
                    Cand {
                        rec: h.record,
                        lexical: h.score,
                        coverage: h.coverage,
                        fields: h.matched_fields,
                        concepts: bonus_concept.map(|b| vec![b.to_string()]).unwrap_or_default(),
                    },
                );
            }
        }
        Ok(())
    };

    // Original query first; then concept-expanded variants (each concept applies
    // to the hits it surfaces).
    ingest(query, if concepts.is_empty() { None } else { Some(concepts[0].as_str()) })?;
    let mut qi = 0usize;
    while qi < expanded.len() {
        let concept = concepts.get(qi.min(concepts.len().saturating_sub(1))).cloned();
        ingest(&expanded[qi], concept.as_deref())?;
        qi += 1;
    }

    let max_lex = map.values().map(|c| c.lexical).fold(0.0f64, f64::max).max(1e-9);
    let qnorm = norm_text(query);
    struct Row {
        key: String,
        score: f64,
        value: Value,
    }
    let mut rows: Vec<Row> = Vec::new();
    for key in &order {
        let c = &map[key];
        let doc_text = record_text(&c.rec);
        let sem_tri = cosine_trigrams(&qnorm, &doc_text).max(cosine_trigrams(&qnorm, &norm_text(&c.rec.raw)));
        let sem_boot = bootstrap_cosine(query, &doc_text).max(bootstrap_cosine(query, &c.rec.raw));
        let semantic = (0.65 * sem_tri + 0.35 * sem_boot).clamp(0.0, 1.0);
        let lex_norm = (c.lexical / max_lex).clamp(0.0, 1.0);
        let concept_bonus = if c.concepts.is_empty() { 0.0 } else { (0.06 * c.concepts.len() as f64).min(0.18) };
        let score = (0.62 * lex_norm + 0.30 * semantic + concept_bonus).clamp(0.0, 1.0);
        let r = &c.rec;
        let value = json!({
            "score": (score * 10000.0).round() / 10000.0,
            "lexical": (lex_norm * 10000.0).round() / 10000.0,
            "semantic": (semantic * 10000.0).round() / 10000.0,
            "semantic_trigram": (sem_tri * 10000.0).round() / 10000.0,
            "semantic_bootstrap": (sem_boot * 10000.0).round() / 10000.0,
            "coverage": c.coverage,
            "matched_fields": c.fields,
            "concepts": c.concepts,
            "record": {
                "email": r.email, "phone": r.phone, "username": r.username,
                "name": r.name, "address": r.address, "ip": r.ip,
                "password_hash": r.password_hash, "source": r.source,
                "line_no": r.line_no, "raw": r.raw.chars().take(400).collect::<String>(),
            }
        });
        rows.push(Row { key: key.clone(), score, value });
    }
    rows.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));

    // Optional neural rerank over the top candidates (bounded for CPU sanity).
    const RERANK_CANDIDATES: usize = 60;
    let k = rows.len().min(RERANK_CANDIDATES);
    let rr = if k == 0 {
        crate::rerank::RerankOutcome {
            scores: None,
            model: None,
            note: "no candidates".into(),
        }
    } else {
        let texts: Vec<String> = rows[..k]
            .iter()
            .map(|row| record_text(&map[&row.key].rec).chars().take(900).collect())
            .collect();
        crate::rerank::score_texts(query, &texts, model)
    };
    let mut neural_on = false;
    if let Some(scores) = &rr.scores {
        neural_on = true;
        for (i, row) in rows.iter_mut().take(k).enumerate() {
            let cos = scores.get(i).copied().unwrap_or(0.0).clamp(0.0, 1.0);
            let base = row.score;
            let blended = (0.50 * base + 0.50 * cos).clamp(0.0, 1.0);
            row.score = blended;
            if let Some(obj) = row.value.as_object_mut() {
                obj.insert("neural".into(), json!((cos * 10000.0).round() / 10000.0));
                obj.insert("base_score".into(), json!((base * 10000.0).round() / 10000.0));
                obj.insert("score".into(), json!((blended * 10000.0).round() / 10000.0));
            }
        }
        rows.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    }
    let total = rows.len();
    let hits: Vec<Value> = rows.into_iter().take(limit).map(|row| row.value).collect();
    let mut notes = vec![
        "local only: lexical strong-search + trigram cosine + RU/EN concept expansion".to_string(),
        "semantic score blends character-trigram cosine (0.65) with an offline hashed bootstrap embedding cosine (0.35), no neural model required".to_string(),
    ];
    if neural_on {
        notes.push("neural rerank blended 50/50 with the base score for the top candidates".to_string());
    } else if !rr.note.is_empty() && (model.is_some() || std::env::var("SABLEGRIT_EMBED_MODEL").is_ok()) {
        notes.push(rr.note.clone());
    }
    Ok(json!({
        "query": query,
        "mode": if neural_on { "hybrid-bm25-trigram-bootstrap-concepts+neural-rerank" } else { "hybrid-bm25-trigram-bootstrap-concepts" },
        "semantic_backend": "bootstrap-hash-256",
        "concepts": concepts,
        "expanded": expanded,
        "queries_run": queries_run,
        "rerank": {
            "enabled": neural_on,
            "model": rr.model,
            "candidates": k,
            "note": rr.note,
        },
        "total": total,
        "returned": hits.len(),
        "hits": hits,
        "took_ms": started.elapsed().as_millis() as u64,
        "notes": notes
    }))
}

/// Deterministic offline bootstrap embedding: hashed word unigrams + character
/// trigrams into a 256-dim L2-normalized vector. No model files or network.
pub fn bootstrap_embed(text: &str) -> Vec<f32> {
    const DIM: usize = 256;
    fn hash(s: &str) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in s.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }
    let norm = norm_text(text);
    let mut v = vec![0f32; DIM];
    for w in norm.split(|c: char| !c.is_alphanumeric()) {
        if w.is_empty() {
            continue;
        }
        let h = hash(w);
        v[(h as usize) % DIM] += 1.0;
        let chars: Vec<char> = w.chars().collect();
        if chars.len() >= 3 {
            for win in chars.windows(3) {
                let t: String = win.iter().collect();
                let ht = hash(&t);
                v[((ht >> 11) as usize) % DIM] += 0.5;
            }
        }
    }
    let chars: Vec<char> = norm.chars().collect();
    if chars.len() >= 3 {
        for win in chars.windows(3) {
            let t: String = win.iter().collect();
            let ht = hash(&t);
            v[((ht >> 17) as usize) % DIM] += 0.25;
        }
    }
    let n: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if n > 0.0 {
        for x in &mut v {
            *x /= n;
        }
    }
    v
}

/// Cosine similarity of two bootstrap embeddings, clamped to 0..=1.
pub fn bootstrap_cosine(a: &str, b: &str) -> f64 {
    let va = bootstrap_embed(a);
    let vb = bootstrap_embed(b);
    let dot: f32 = va.iter().zip(&vb).map(|(x, y)| x * y).sum();
    (dot as f64).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translit_and_cosine() {
        assert_eq!(translit("Иван"), "ivan");
        let a = cosine_trigrams("ivan petrov", "ivan petrov");
        assert!((a - 1.0).abs() < 1e-6);
        let b = cosine_trigrams("иван петров", "ivan petrov");
        assert!(b > 0.5, "translit cosine {b}");
    }

    #[test]
    fn bootstrap_embedding_is_deterministic_and_similar() {
        let a = bootstrap_embed("Иван Петров");
        let b = bootstrap_embed("Иван Петров");
        assert_eq!(a, b);
        assert_eq!(a.len(), 256);
        let same = bootstrap_cosine("иван петров", "ivan petrov");
        let diff = bootstrap_cosine("иван петров", "completely unrelated text zzz");
        assert!(same > diff, "same={same} diff={diff}");
    }

    #[test]
    fn query_expansion_ru_en() {
        let (c, ex) = expand_query("почта иванова", 4);
        assert!(c.contains(&"email".to_string()));
        assert!(ex.iter().any(|q| q.contains("email") || q.contains("mail")));
        let (c2, ex2) = expand_query("ник vasya", 4);
        assert!(c2.contains(&"username".to_string()));
        assert!(!ex2.is_empty());
        let (c3, ex3) = expand_query("vasya", 4);
        assert!(c3.is_empty() && ex3.is_empty());
    }
}
