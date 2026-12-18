//! Optional neural reranker for hybrid local search (feature `onnx`).
//!
//! Feed a sentence-embedding ONNX model (e.g. all-MiniLM-L6-v2 exported to
//! ONNX) plus its WordPiece `vocab.txt`; hybrid search then blends its base
//! lexical/trigram score with cosine similarity of neural embeddings.
//!
//! No network at runtime, no Python. Model path comes from `--model` or env
//! `SABLEGRIT_EMBED_MODEL`; vocabulary is `SABLEGRIT_EMBED_VOCAB` or
//! `vocab.txt` next to the model. Without the `onnx` feature or a model the
//! searcher gracefully keeps the model-free hybrid score.

#[cfg(any(feature = "onnx", test))]
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[cfg(any(feature = "onnx", test))]
const MAX_TOKENS: usize = 192;

/// Outcome of an optional neural rerank pass.
#[derive(Debug, Clone)]
pub struct RerankOutcome {
    /// Cosine score per input text when a model actually ran.
    pub scores: Option<Vec<f64>>,
    /// Model file that was used.
    pub model: Option<String>,
    /// Human-readable note (why it was skipped, or what ran).
    pub note: String,
}

/// Tokenize text into WordPiece ids for a BERT-style encoder. Adds [CLS]/[SEP].
#[cfg(any(feature = "onnx", test))]
pub fn wordpiece_ids(vocab: &HashMap<String, i64>, text: &str, max_tokens: usize) -> Vec<i64> {
    let cls = vocab
        .get("[CLS]")
        .or_else(|| vocab.get("<s>"))
        .copied()
        .unwrap_or(101);
    let sep = vocab
        .get("[SEP]")
        .or_else(|| vocab.get("</s>"))
        .copied()
        .unwrap_or(102);
    let unk = vocab.get("[UNK]").or_else(|| vocab.get("<unk>")).copied().unwrap_or(100);
    let limit = max_tokens.max(4);
    let mut ids = vec![cls];

    let lower = text.to_lowercase();
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in lower.chars() {
        if ch.is_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }

    'words: for w in words {
        if ids.len() + 2 >= limit {
            break;
        }
        let chars: Vec<char> = w.chars().collect();
        if chars.len() > 100 {
            ids.push(unk);
            continue;
        }
        let mut start = 0usize;
        let mut pieces: Vec<i64> = Vec::new();
        while start < chars.len() {
            let mut end = chars.len();
            let mut found: Option<i64> = None;
            while end > start {
                let mut sub: String = chars[start..end].iter().collect();
                if start > 0 {
                    sub.insert_str(0, "##");
                }
                if let Some(&id) = vocab.get(&sub) {
                    found = Some(id);
                    break;
                }
                end -= 1;
            }
            match found {
                Some(id) => {
                    pieces.push(id);
                    start = end;
                }
                None => {
                    pieces.clear();
                    pieces.push(unk);
                    break;
                }
            }
        }
        for id in pieces {
            if ids.len() + 1 >= limit {
                break 'words;
            }
            ids.push(id);
        }
    }
    ids.push(sep);
    ids
}

fn resolve_paths(explicit: Option<&Path>) -> (Option<PathBuf>, Option<PathBuf>, String) {
    let env_model = std::env::var("SABLEGRIT_EMBED_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let model = explicit.map(|p| p.to_path_buf()).or(env_model);
    let vocab_env = std::env::var("SABLEGRIT_EMBED_VOCAB")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let vocab = vocab_env.or_else(|| model.as_ref().map(|m| m.with_file_name("vocab.txt")));
    let note = if model.is_none() {
        "neural rerank not configured: pass --model or set SABLEGRIT_EMBED_MODEL to a sentence-embedding ONNX model (vocab.txt next to it)".to_string()
    } else {
        String::new()
    };
    (model, vocab, note)
}

/// Score input texts against `query` with a neural embedding model when one
/// is configured. Never fails hard: returns `scores: None` + a note instead.
pub fn score_texts(query: &str, texts: &[String], model: Option<&Path>) -> RerankOutcome {
    let (model_path, vocab_path, note) = resolve_paths(model);
    let Some(model_path) = model_path else {
        return RerankOutcome { scores: None, model: None, note };
    };
    #[cfg(not(feature = "onnx"))]
    {
        let _ = (query, texts, vocab_path);
        RerankOutcome {
            scores: None,
            model: Some(model_path.display().to_string()),
            note: "neural rerank skipped: binary built without `onnx` feature (rebuild with --features onnx)".into(),
        }
    }
    #[cfg(feature = "onnx")]
    {
        let Some(vocab_path) = vocab_path else {
            return RerankOutcome {
                scores: None,
                model: Some(model_path.display().to_string()),
                note: "vocab.txt not found next to model (set SABLEGRIT_EMBED_VOCAB)".into(),
            };
        };
        match run_onnx(&model_path, &vocab_path, query, texts) {
            Ok(scores) => RerankOutcome {
                scores: Some(scores),
                model: Some(model_path.display().to_string()),
                note: format!("neural rerank: sentence-embedding ONNX ({} texts)", texts.len()),
            },
            Err(e) => RerankOutcome {
                scores: None,
                model: Some(model_path.display().to_string()),
                note: format!("neural rerank skipped: {e:#}"),
            },
        }
    }
}

#[cfg(feature = "onnx")]
mod imp {
    use super::*;
    use anyhow::{Context, Result};
    use tract_onnx::prelude::*;
    use tract_onnx::tract_core::plan::SimplePlan;

    type Plan = Arc<SimplePlan<TypedFact, Box<dyn TypedOp>>>;

    pub struct TextEmbedder {
        plan: Plan,
        vocab: HashMap<String, i64>,
    }

    pub fn load_vocab(path: &Path) -> Result<HashMap<String, i64>> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read vocab {}", path.display()))?;
        let mut vocab = HashMap::new();
        for (i, line) in raw.lines().enumerate() {
            let tok = line.trim_end_matches('\r');
            if !tok.is_empty() {
                vocab.entry(tok.to_string()).or_insert(i as i64);
            }
        }
        if vocab.is_empty() {
            anyhow::bail!("vocab {} is empty", path.display());
        }
        Ok(vocab)
    }

    impl TextEmbedder {
        pub fn load(model: &Path, vocab: &Path) -> Result<Self> {
            let plan = tract_onnx::onnx()
                .model_for_path(model)
                .with_context(|| format!("cannot read ONNX model {}", model.display()))?
                .into_optimized()
                .context("ONNX optimisation failed")?
                .into_runnable()
                .context("ONNX model is not runnable")?;
            Ok(Self { plan, vocab: load_vocab(vocab)? })
        }

        fn input2(&self, ids: &[i64], fill: i64) -> Result<Tensor> {
            let arr = tract_ndarray::Array2::<i64>::from_shape_vec((1, ids.len()), ids.to_vec())?;
            let _ = fill;
            Ok(arr.into())
        }

        fn run_plan(&self, ids: &[i64]) -> Result<Vec<f32>> {
            let n = ids.len();
            let ones = vec![1i64; n];
            let zeros = vec![0i64; n];
            // Try 3 inputs (ids, attention_mask, token_type_ids), then 2 (ids, mask), then 1 (ids).
            let attempts: [usize; 3] = [3, 2, 1];
            let mut last_err: Option<anyhow::Error> = None;
            for arity in attempts {
                let r = match arity {
                    3 => self.plan.run(tvec!(
                        self.input2(ids, 0)?.into(),
                        self.input2(&ones, 0)?.into(),
                        self.input2(&zeros, 0)?.into()
                    )),
                    2 => self.plan.run(tvec!(self.input2(ids, 0)?.into(), self.input2(&ones, 0)?.into())),
                    _ => self.plan.run(tvec!(self.input2(ids, 0)?.into())),
                };
                match r {
                    Ok(out) => {
                        let first = out
                            .into_iter()
                            .next()
                            .context("model returned no output")?
                            .into_tensor();
                        let view = first.to_plain_array_view::<f32>()?;
                        let shape: Vec<usize> = view.shape().to_vec();
                        let data: Vec<f32> = view.iter().copied().collect();
                        if data.is_empty() {
                            anyhow::bail!("model returned empty output");
                        }
                        let pooled: Vec<f32> = match shape.len() {
                            3 if shape[1] > 0 && shape[2] > 0 => {
                                let tok = shape[1];
                                let dim = shape[2];
                                let mut sum = vec![0f32; dim];
                                for t in 0..tok {
                                    for d in 0..dim {
                                        sum[d] += data[t * dim + d];
                                    }
                                }
                                for x in &mut sum {
                                    *x /= tok as f32;
                                }
                                sum
                            }
                            2 if shape[0] > 1 && shape[1] > 0 => {
                                let rows = shape[0];
                                let dim = shape[1];
                                let mut sum = vec![0f32; dim];
                                for r in 0..rows {
                                    for d in 0..dim {
                                        sum[d] += data[r * dim + d];
                                    }
                                }
                                for x in &mut sum {
                                    *x /= rows as f32;
                                }
                                sum
                            }
                            _ => data,
                        };
                        let norm = pooled.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-9);
                        return Ok(pooled.into_iter().map(|x| x / norm).collect());
                    }
                    Err(e) => last_err = Some(anyhow::anyhow!("{e}")),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("model run failed")))
        }

        pub fn embed(&self, text: &str) -> Result<Vec<f32>> {
            let clipped: String = text.chars().take(1200).collect();
            let ids = wordpiece_ids(&self.vocab, &clipped, MAX_TOKENS);
            self.run_plan(&ids)
        }
    }

    pub(super) fn run_onnx(
        model: &Path,
        vocab: &Path,
        query: &str,
        texts: &[String],
    ) -> Result<Vec<f64>> {
        let emb = TextEmbedder::load(model, vocab)?;
        let q = emb.embed(query)?;
        let mut out = Vec::with_capacity(texts.len());
        for t in texts {
            let v = emb.embed(t)?;
            let dot: f32 = q.iter().zip(v.iter()).map(|(a, b)| a * b).sum();
            let cos = dot as f64;
            out.push(if cos.is_finite() { cos.clamp(-1.0, 1.0) } else { 0.0 });
        }
        Ok(out)
    }
}

#[cfg(feature = "onnx")]
use imp::run_onnx;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordpiece_basic_and_truncation() {
        let mut vocab = HashMap::new();
        vocab.insert("[CLS]".to_string(), 101);
        vocab.insert("[SEP]".to_string(), 102);
        vocab.insert("[UNK]".to_string(), 100);
        vocab.insert("ivan".to_string(), 5);
        vocab.insert("petrov".to_string(), 6);
        vocab.insert("мама".to_string(), 7);
        vocab.insert("##ов".to_string(), 8);
        let ids = wordpiece_ids(&vocab, "Ivan PETROV, мама!", 16);
        assert_eq!(ids.first(), Some(&101));
        assert_eq!(ids.last(), Some(&102));
        assert!(ids.contains(&5));
        assert!(ids.contains(&6));
        assert!(ids.contains(&7));
        let long = "ivan ".repeat(200);
        let ids = wordpiece_ids(&vocab, &long, 32);
        assert!(ids.len() <= 32, "len {}", ids.len());
        let unk = wordpiece_ids(&vocab, "zzz", 8);
        assert_eq!(unk, vec![101, 100, 102]);
    }

    #[test]
    fn missing_model_is_graceful() {
        let out = score_texts("query", &["doc".to_string()], None);
        if std::env::var("SABLEGRIT_EMBED_MODEL").is_err() {
            assert!(out.scores.is_none());
            assert!(!out.note.is_empty());
        }
        let out2 = score_texts("q", &["d".into()], Some(Path::new("definitely-missing-model.onnx")));
        assert!(out2.scores.is_none());
    }
}
