//! Optional neural appearance embedding (feature `onnx`).
//!
//! Runs a 112x112 face-embedding ONNX model (SFace, ArcFace, MobileFaceNet)
//! fully locally through tract. No Python, no CUDA, no network at runtime.
//!
//! What this is not: a face detector. The model sees a centre-square crop of
//! the photo, so big scenes, group shots and off-centre faces lose accuracy.
//! Treat the cosine score as a ranked pre-filter and confirm every hit by eye.

use std::path::Path;

use anyhow::{Context, Result};
use image::imageops::FilterType;
use serde_json::{json, Value};
use tract_onnx::prelude::*;
use tract_onnx::tract_core::plan::SimplePlan;

use crate::face;

const SIDE: u32 = 112;

type Plan = Arc<SimplePlan<TypedFact, Box<dyn TypedOp>>>;

pub struct NeuralFace {
    plan: Plan,
}

impl NeuralFace {
    pub fn load(model: &Path) -> Result<Self> {
        let plan = tract_onnx::onnx()
            .model_for_path(model)
            .with_context(|| format!("cannot read ONNX model {}", model.display()))?
            .into_optimized()
            .context("ONNX optimisation failed")?
            .into_runnable()
            .context("ONNX model is not runnable")?;
        Ok(Self { plan })
    }

    /// Centre-square crop -> 112x112 RGB -> CHW, scaled to [-1, 1].
    pub fn embed(&self, image: &Path) -> Result<Vec<f32>> {
        let img = image::open(image)
            .with_context(|| format!("cannot open image {}", image.display()))?
            .to_rgb8();
        let side = img.width().min(img.height()).max(1);
        let x0 = (img.width() - side) / 2;
        let y0 = (img.height() - side) / 2;
        let crop = image::imageops::crop_imm(&img, x0, y0, side, side).to_image();
        let small = image::imageops::resize(&crop, SIDE, SIDE, FilterType::Triangle);

        let n = (SIDE * SIDE) as usize;
        let mut data = vec![0f32; n * 3];
        for y in 0..SIDE as usize {
            for x in 0..SIDE as usize {
                let p = small.get_pixel(x as u32, y as u32);
                for c in 0..3usize {
                    data[c * n + y * SIDE as usize + x] = (p[c] as f32 - 127.5) / 128.0;
                }
            }
        }

        let input: Tensor =
            tract_ndarray::Array4::from_shape_vec((1, 3, SIDE as usize, SIDE as usize), data)?
                .into();
        let out = self.plan.run(tvec!(input.into()))?;
        let first = out
            .into_iter()
            .next()
            .context("model returned no output")?
            .into_tensor();
        let view = first.to_plain_array_view::<f32>()?;
        let mut v: Vec<f32> = view.iter().copied().collect();
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-9);
        for x in &mut v {
            *x /= norm;
        }
        Ok(v)
    }

    /// Rank every image under `dir` against `target`.
    pub fn scan(
        &self,
        dir: &Path,
        target: &[f32],
        threshold: f32,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let mut hits: Vec<Value> = Vec::new();
        let mut stack = vec![(dir.to_path_buf(), 0usize)];
        while let Some((d, depth)) = stack.pop() {
            if depth > 4 {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push((path, depth + 1));
                    continue;
                }
                if !face::is_image(&path) {
                    continue;
                }
                let Ok(emb) = self.embed(&path) else {
                    continue;
                };
                let score = face::similarity(target, &emb);
                if score < threshold {
                    continue;
                }
                let (w, h, size) = image_info(&path);
                hits.push(json!({
                    "path": path.display().to_string(),
                    "similarity": (score * 1000.0).round() / 1000.0,
                    "width": w,
                    "height": h,
                    "size_bytes": size,
                }));
            }
        }
        hits.sort_by(|a, b| {
            b["similarity"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["similarity"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        hits.truncate(limit);
        Ok(hits)
    }
}

fn image_info(path: &Path) -> (u32, u32, u64) {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    match image::image_dimensions(path) {
        Ok((w, h)) => (w, h, size),
        Err(_) => (0, 0, size),
    }
}

/// Build the JSON shape the CLI/UI expect for a neural embedding run.
pub fn result(model: &Path, image: &Path, emb: &[f32]) -> Value {
    json!({
        "file": image.display().to_string(),
        "model": model.display().to_string(),
        "descriptor": "onnx-embedding",
        "dims": emb.len(),
        "embedding": emb,
        "note": "neural embedding · local only · ranked pre-filter, confirm every hit visually",
    })
}


