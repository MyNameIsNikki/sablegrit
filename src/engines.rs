//! Reverse-image and perceptual-hash engines.
//!
//! Honest scope: we never upload a face to a recognition service silently. What
//! we do locally is fingerprint the image (sha256 + aHash + dHash) and rank a
//! local folder of candidate photos by Hamming distance. Remote reverse-search
//! is opt-in and explicit (`--upload`), because it hands the image to a third
//! party — that is a decision the analyst makes, not the tool.

use anyhow::{anyhow, Result};
use image::imageops::FilterType;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

const UA: &str = "Sablegrit/0.8 (local OSINT research; passive read-only; no-exec)";
const IMG_EXT: &[&str] = &["jpg", "jpeg", "png", "webp", "gif", "bmp"];

/// 64-bit average hash: 8x8 grayscale, one bit per pixel above the mean.
pub fn ahash(path: &Path) -> Result<u64> {
    let img = image::open(path)?;
    let g = img.resize_exact(8, 8, FilterType::Triangle).to_luma8();
    let mean: f64 = g.pixels().map(|p| p[0] as f64).sum::<f64>() / 64.0;
    let mut h = 0u64;
    for (i, p) in g.pixels().enumerate() {
        if p[0] as f64 > mean {
            h |= 1 << i;
        }
    }
    Ok(h)
}

/// 64-bit difference hash: 9x8 grayscale, bit set when left pixel < right pixel.
pub fn dhash(path: &Path) -> Result<u64> {
    let img = image::open(path)?;
    let g = img.resize_exact(9, 8, FilterType::Triangle).to_luma8();
    let mut h = 0u64;
    let mut bit = 0u32;
    for y in 0..8u32 {
        for x in 0..8u32 {
            let a = g.get_pixel(x, y)[0];
            let b = g.get_pixel(x + 1, y)[0];
            if a < b {
                h |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    Ok(h)
}

pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Full local pass over one image: hashes, dimensions, EXIF, and (optionally)
/// reverse-search entry points for a *public* copy of the same image.
pub fn analyze(path: &Path, public_url: Option<&str>) -> Result<Value> {
    if !path.is_file() {
        return Err(anyhow!("not a file: {}", path.display()));
    }
    let meta = crate::meta::extract(path)?;
    let ah = ahash(path)?;
    let dh = dhash(path)?;
    let dims = image::image_dimensions(path)?;

    let mut out = json!({
        "file": path.display().to_string(),
        "sha256": meta["sha256"].clone(),
        "size_bytes": meta["size_bytes"].clone(),
        "dimensions": [dims.0, dims.1],
        "ahash": format!("{ah:016x}"),
        "dhash": format!("{dh:016x}"),
        "exif": meta["exif"].clone(),
        "gps": meta["gps"].clone(),
    });
    if let Some(url) = public_url {
        out["reverse"] = links(url);
        out["note"] = json!("points at a public copy of the image; sablegrit did not upload anything");
    } else {
        out["reverse"] = json!({
            "yandex": "https://yandex.com/images/search",
            "google_lens": "https://lens.google.com/",
            "bing_visual": "https://www.bing.com/visualsearch",
            "tineye": "https://tineye.com/",
            "pimeyes": "https://pimeyes.com/en",
            "how": "upload manually, or pass --public-url <url> if the image is already online",
        });
        out["note"] = json!("local fingerprint only — nothing left this machine");
    }
    Ok(out)
}

/// Reverse-search URLs for an already-public image URL.
pub fn links(public_url: &str) -> Value {
    let u = urlencoding(public_url);
    json!({
        "yandex": format!("https://yandex.com/images/search?rpt=imageview&url={u}"),
        "google_lens": format!("https://lens.google.com/uploadbyurl?url={u}"),
        "bing_visual": format!("https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{u}"),
        "tineye": format!("https://tineye.com/search?url={u}"),
        "saucenao": format!("https://saucenao.com/search.php?url={u}"),
        "pimeyes": "https://pimeyes.com/en".to_string(),
        "lenso": "https://lenso.ai/en".to_string(),
    })
}

/// Rank images in a folder against a query fingerprint (dHash by default).
/// Useful for "is this the same avatar?" without any cloud call.
pub fn scan_dir(dir: &Path, target_dhash: u64, limit: usize) -> Result<Value> {
    if !dir.is_dir() {
        return Err(anyhow!("not a directory: {}", dir.display()));
    }
    let mut files = Vec::new();
    walk(dir, &mut files, 0, 4);
    let mut hits = Vec::new();
    for f in files {
        let Ok(d) = dhash(&f) else { continue };
        let dist = hamming(d, target_dhash);
        if dist > 18 {
            continue;
        }
        let Ok(a) = ahash(&f) else { continue };
        hits.push(json!({
            "file": f.display().to_string(),
            "dhash_distance": dist,
            "ahash_distance": hamming(a, target_dhash),
            "similarity": ((1.0 - dist as f64 / 64.0) * 100.0).round() / 100.0,
        }));
    }
    hits.sort_by(|a, b| {
        a["dhash_distance"]
            .as_u64()
            .cmp(&b["dhash_distance"].as_u64())
    });
    hits.truncate(limit.clamp(1, 500));
    Ok(json!({
        "scanned_dir": dir.display().to_string(),
        "hits": hits,
        "method": "dhash 64-bit, threshold 18/64",
    }))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize, max: usize) {
    if depth > max {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, out, depth + 1, max);
        } else {
            let ext = p
                .extension()
                .and_then(|x| x.to_str())
                .map(|x| x.to_ascii_lowercase())
                .unwrap_or_default();
            if IMG_EXT.contains(&ext.as_str()) {
                out.push(p);
            }
        }
    }
}

/// Upload a local image to Yandex Images and return the reverse-search session.
/// Explicit, opt-in, and loud about what it does — the image leaves the machine.
pub fn yandex_upload(path: &Path) -> Result<Value> {
    let bytes = std::fs::read(path)?;
    if crate::crawl::sniff_binary(&bytes).is_some() {
        return Err(anyhow!("file is not a plain image"));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("image.jpg")
        .to_string();
    let client = reqwest::blocking::Client::builder()
        .user_agent(UA)
        .timeout(Duration::from_secs(45))
        .build()?;
    let part = reqwest::blocking::multipart::Part::bytes(bytes)
        .file_name(name)
        .mime_str("application/octet-stream")?;
    let form = reqwest::blocking::multipart::Form::new().part("upfile", part);
    let resp = client
        .post("https://yandex.com/images-apphost/image-download?cbird=111&images_avatars_size=preview")
        .multipart(form)
        .send()?;
    let status = resp.status().as_u16();
    let body = resp.text().unwrap_or_default();
    let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({ "raw": body }));
    let cbir = parsed["cbir_id"].as_str().unwrap_or("").to_string();
    let search = if cbir.is_empty() {
        Value::Null
    } else {
        json!(format!(
            "https://yandex.com/images/search?rpt=imageview&cbir_id={cbir}"
        ))
    };
    Ok(json!({
        "uploaded": status == 200 && !cbir.is_empty(),
        "status": status,
        "cbir_id": cbir,
        "yandex": search,
        "response": parsed,
        "warning": "the image was sent to yandex.com; this is not passive",
    }))
}

fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
