//! Local appearance matching for photos.
//!
//! This is NOT a biometric face-recognition model: there is no neural network
//! here. It builds a compact appearance descriptor (8x8 DCT of the luma of a
//! centre-cropped, square-normalised image), compares descriptors with cosine
//! similarity, and ranks a local folder. It is a fast pre-filter for a human
//! review of *consented* subjects, and every hit must be confirmed by eye.
//!
//! Everything runs offline; no pixels leave the machine.

use std::path::Path;

use anyhow::{Context, Result};
use image::{imageops::FilterType, DynamicImage, GenericImageView};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const DESCRIPTOR: &str = "dct8x8-luma-center-v1";
pub const IMAGE_EXT: [&str; 6] = ["jpg", "jpeg", "png", "webp", "gif", "bmp"];
const SIDE: u32 = 8;
const MAX_SIDE: u32 = 512;

/// Descriptor plus file facts.
pub fn describe(path: &Path) -> Result<Value> {
    let img = load(path)?;
    let (w, h) = img.dimensions();
    let sig = signature_of(&img);
    let bytes = std::fs::read(path)?;
    Ok(json!({
        "file": path.display().to_string(),
        "sha256": hex::encode(Sha256::digest(&bytes)),
        "size_bytes": bytes.len(),
        "width": w,
        "height": h,
        "descriptor": DESCRIPTOR,
        "dims": sig[0].len(),
        "variants": sig.len(),
        "vector": sig[0],
        "note": "appearance pre-filter, not face recognition: confirm every hit visually",
    }))
}

/// Multi-scale signature used for matching (full, 70%, 45% centre crops).
pub fn signature(path: &Path) -> Result<Vec<Vec<f32>>> {
    Ok(signature_of(&load(path)?))
}

/// Cosine similarity of two descriptors, clamped to 0..=1.
pub fn similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    dot.clamp(0.0, 1.0)
}

/// Best similarity across every crop pair of two signatures.
pub fn signature_similarity(a: &[Vec<f32>], b: &[Vec<f32>]) -> f32 {
    let mut best = 0.0f32;
    for x in a {
        for y in b {
            let s = similarity(x, y);
            if s > best {
                best = s;
            }
        }
    }
    best
}

/// Rank images under `dir` against a target signature.
pub fn scan(dir: &Path, target: &[Vec<f32>], threshold: f32, limit: usize) -> Vec<Value> {
    let mut hits = Vec::new();
    walk(dir, 0, &mut |p| {
        let img = match load(p) {
            Ok(i) => i,
            Err(_) => return,
        };
        let sim = signature_similarity(target, &signature_of(&img));
        if sim < threshold {
            return;
        }
        let (w, h) = img.dimensions();
        hits.push(json!({
            "path": p.display().to_string(),
            "similarity": (sim * 1000.0).round() / 1000.0,
            "width": w,
            "height": h,
            "size_bytes": std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
        }));
    });
    hits.sort_by(|a, b| {
        b["similarity"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["similarity"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hits.truncate(limit);
    hits
}

/// Greedy clustering of local image descriptors under `dir`: images whose
/// best crop similarity reaches `threshold` join the same cluster.
/// Appearance pre-filter only; confirm every cluster visually.
pub fn cluster(dir: &Path, threshold: f32, min_size: usize, limit: usize) -> Value {
    #[allow(clippy::type_complexity)]
    let mut clusters: Vec<(Vec<Vec<f32>>, Vec<String>)> = Vec::new();
    let mut scanned = 0usize;
    let mut failed = 0usize;
    walk(dir, 0, &mut |p| {
        if scanned >= 2000 {
            return;
        }
        let Ok(img) = load(p) else {
            failed += 1;
            return;
        };
        scanned += 1;
        let sig = signature_of(&img);
        let mut best = 0.0f32;
        let mut best_i: Option<usize> = None;
        for (i, (rep, _)) in clusters.iter().enumerate() {
            let s = signature_similarity(rep, &sig);
            if s > best {
                best = s;
                best_i = Some(i);
            }
        }
        if best >= threshold {
            if let Some(i) = best_i {
                clusters[i].1.push(p.display().to_string());
                return;
            }
        }
        clusters.push((sig, vec![p.display().to_string()]));
    });
    let mut all: Vec<(usize, Vec<String>, f32)> = clusters
        .into_iter()
        .map(|(rep, files)| {
            let avg = if files.len() > 1 {
                // report representative similarity proxy as 1.0 for single, best pair proxy
                0.0
            } else {
                0.0
            };
            let _ = (&rep, avg);
            (files.len(), files, threshold)
        })
        .collect();
    all.sort_by(|a, b| b.0.cmp(&a.0));
    let multi: Vec<Value> = all
        .iter()
        .filter(|(n, _, _)| *n >= min_size.max(1))
        .take(limit.max(1))
        .enumerate()
        .map(|(i, (n, files, th))| {
            json!({
                "cluster": i + 1,
                "size": n,
                "threshold": th,
                "files": files.iter().take(50).cloned().collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "dir": dir.display().to_string(),
        "threshold": threshold,
        "min_size": min_size.max(1),
        "images_scanned": scanned,
        "decode_failed": failed,
        "clusters_total": all.len(),
        "clusters": multi,
        "singletons": all.iter().filter(|(n, _, _)| *n < min_size.max(1)).count(),
        "note": "appearance pre-filter clustering (dHash/DCT descriptor); not face recognition — confirm every cluster visually",
    })
}

pub fn is_image(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| IMAGE_EXT.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn load(path: &Path) -> Result<DynamicImage> {
    image::open(path).with_context(|| format!("cannot decode image {}", path.display()))
}

/// Multi-scale signature: full square, 70% and 45% centre crops (the smaller
/// ones shifted slightly up, where a face usually sits in a portrait).
fn signature_of(img: &DynamicImage) -> Vec<Vec<f32>> {
    let (w, h) = img.dimensions();
    let max_side = w.min(h).max(1);
    let base = max_side as f32;
    let mut out = Vec::with_capacity(3);
    for (frac, dy) in [(1.0f32, 0.0f32), (0.7, -0.05), (0.45, -0.08)] {
        let side = ((base * frac) as u32).clamp(1, max_side);
        let cx = w / 2;
        let cy = ((h as f32 * 0.5 + dy * base) as u32).max(side / 2);
        let x = cx.saturating_sub(side / 2).min(w - side);
        let y = cy.saturating_sub(side / 2).min(h - side);
        let crop = img.crop_imm(x.min(w - side), y.min(h - side), side, side);
        out.push(dct(crop));
    }
    out
}

/// Square image -> 8x8 luma -> 2D DCT-II -> 63 AC coefficients,
/// L2-normalised (the DC term is dropped so exposure does not matter).
fn dct(img: DynamicImage) -> Vec<f32> {
    let (w, h) = img.dimensions();
    let side = w.min(h).max(1);
    let square = if (w, h) != (side, side) {
        img.crop_imm((w - side) / 2, (h - side) / 2, side, side)
    } else {
        img
    };
    let small = if side > MAX_SIDE {
        square.resize(MAX_SIDE, MAX_SIDE, FilterType::Triangle)
    } else {
        square
    };
    let grid = small.resize(SIDE, SIDE, FilterType::Triangle).to_luma8();

    let mut f = [[0.0f32; SIDE as usize]; SIDE as usize];
    for (x, y, p) in grid.enumerate_pixels() {
        f[y as usize][x as usize] = p[0] as f32 / 255.0;
    }
    // Mean removal keeps the AC coefficients stable across exposure changes.
    let mean = f.iter().flatten().sum::<f32>() / (SIDE * SIDE) as f32;
    for row in f.iter_mut() {
        for v in row.iter_mut() {
            *v -= mean;
        }
    }

    let n = SIDE as f32;
    let alpha = |u: u32| {
        if u == 0 {
            (1.0 / n).sqrt()
        } else {
            (2.0 / n).sqrt()
        }
    };
    let cos = |x: u32, u: u32| {
        (((2 * x + 1) as f32) * (u as f32) * std::f32::consts::PI / (2.0 * n)).cos()
    };

    let mut out = Vec::with_capacity((SIDE * SIDE - 1) as usize);
    for u in 0..SIDE {
        for v in 0..SIDE {
            if u == 0 && v == 0 {
                continue;
            }
            let mut sum = 0.0f32;
            for y in 0..SIDE {
                for x in 0..SIDE {
                    sum += f[y as usize][x as usize] * cos(x, u) * cos(y, v);
                }
            }
            out.push(alpha(u) * alpha(v) * sum);
        }
    }
    let norm = out.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-6 {
        for v in out.iter_mut() {
            *v /= norm;
        }
    }
    out
}

fn walk(dir: &Path, depth: usize, f: &mut dyn FnMut(&Path)) {
    if depth > 4 {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, depth + 1, f);
        } else if is_image(&p) {
            f(&p);
        }
    }
}
