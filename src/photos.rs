//! Photo/media intelligence pipeline: per-file hashes, dimensions, perceptual
//! dHash, EXIF (camera, timestamps, GPS), face-region signatures, near-duplicate
//! clustering and OCR (via local tesseract). Exports JSON, GeoJSON, KML and a
//! standalone HTML report. Purely local; nothing is uploaded.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::face;
use crate::extract;

#[derive(Debug, Clone)]
pub struct ScanOpts {
    pub recursive: bool,
    pub ocr: bool,
    pub threshold: f32,
    pub max_files: usize,
}

impl Default for ScanOpts {
    fn default() -> Self {
        Self {
            recursive: true,
            ocr: false,
            threshold: 0.88,
            max_files: 5000,
        }
    }
}

fn collect_images(dir: &Path, recursive: bool, out: &mut Vec<PathBuf>, max: usize) {
    if out.len() >= max {
        return;
    }
    if dir.is_file() {
        if face::is_image(dir) || is_media(dir) {
            out.push(dir.to_path_buf());
        }
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if out.len() >= max {
            break;
        }
        if p.is_dir() {
            if recursive {
                collect_images(&p, recursive, out, max);
            }
        } else if face::is_image(&p) || is_media(&p) {
            out.push(p);
        }
    }
}

fn is_media(p: &Path) -> bool {
    matches!(
        p.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase()
            .as_str(),
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "3gp"
    )
}

/// 64-bit difference hash (horizontal gradient on a 9x8 grayscale resize).
pub fn dhash(img: &image::DynamicImage) -> u64 {
    let small = img
        .resize_exact(9, 8, image::imageops::FilterType::Triangle)
        .to_luma8();
    let mut bits = 0u64;
    let mut k = 0;
    for y in 0..8 {
        for x in 0..8 {
            let a = small.get_pixel(x, y)[0];
            let b = small.get_pixel(x + 1, y)[0];
            if a > b {
                bits |= 1u64 << k;
            }
            k += 1;
        }
    }
    bits
}

pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

fn gps_decimal(v: &exif::Value, neg: bool) -> Option<f64> {
    let rats = match v {
        exif::Value::Rational(r) => r,
        _ => return None,
    };
    if rats.is_empty() {
        return None;
    }
    let mut deg = rats[0].to_f64();
    if rats.len() > 1 {
        deg += rats[1].to_f64() / 60.0;
    }
    if rats.len() > 2 {
        deg += rats[2].to_f64() / 3600.0;
    }
    if !deg.is_finite() {
        return None;
    }
    Some(if neg { -deg } else { deg })
}

/// Parse real decimal GPS from EXIF (kamadak-exif field values).
pub fn exif_gps(exif: &exif::Exif) -> Option<(f64, f64)> {
    let lat_v = exif.get_field(exif::Tag::GPSLatitude, exif::In::PRIMARY)?.value.clone();
    let lat_ref = exif
        .get_field(exif::Tag::GPSLatitudeRef, exif::In::PRIMARY)
        .map(|f| f.display_value().to_string())
        .unwrap_or_default();
    let lon_v = exif.get_field(exif::Tag::GPSLongitude, exif::In::PRIMARY)?.value.clone();
    let lon_ref = exif
        .get_field(exif::Tag::GPSLongitudeRef, exif::In::PRIMARY)
        .map(|f| f.display_value().to_string())
        .unwrap_or_default();
    let lat = gps_decimal(&lat_v, lat_ref.trim().starts_with('S'))?;
    let lon = gps_decimal(&lon_v, lon_ref.trim().starts_with('W'))?;
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    Some((lat, lon))
}

fn exif_summary(exif: &exif::Exif) -> Value {
    let get = |tag: exif::Tag| -> Option<String> {
        exif.get_field(tag, exif::In::PRIMARY)
            .map(|f| f.display_value().with_unit(exif).to_string().trim_matches('"').to_string())
    };
    let mut o = serde_json::Map::new();
    for (name, tag) in [
        ("make", exif::Tag::Make),
        ("model", exif::Tag::Model),
        ("software", exif::Tag::Software),
        ("datetime", exif::Tag::DateTimeOriginal),
        ("artist", exif::Tag::Artist),
        ("copyright", exif::Tag::Copyright),
        ("lens", exif::Tag::LensModel),
    ] {
        if let Some(v) = get(tag) {
            if !v.is_empty() {
                o.insert(name.into(), json!(v));
            }
        }
    }
    // ultra-compact: keep the first 20 other human-readable tags
    let mut extra = 0;
    for f in exif.fields() {
        let k = f.tag.to_string();
        if o.contains_key(&k.to_lowercase()) {
            continue;
        }
        if extra >= 20 {
            break;
        }
        let v = f.display_value().with_unit(exif).to_string();
        if v.is_empty() {
            continue;
        }
        o.insert(k, json!(v));
        extra += 1;
    }
    Value::Object(o)
}

fn analyze_photo(path: &Path, ocr: bool) -> Value {
    let mut item = json!({"path": path.display().to_string()});
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    item["name"] = json!(name);
    let mut warnings: Vec<String> = Vec::new();
    match std::fs::read(path) {
        Ok(bytes) => {
            item["size"] = json!(bytes.len());
            let mut h = Sha256::new();
            h.update(&bytes);
            item["sha256"] = json!(hex::encode(h.finalize()));
        }
        Err(e) => warnings.push(format!("read: {e}")),
    }
    if face::is_image(path) {
        match image::open(path) {
            Ok(img) => {
                let (w, h) = (img.width(), img.height());
                item["width"] = json!(w);
                item["height"] = json!(h);
                item["format"] = json!(format!("{:?}", img.color()));
                item["dhash"] = json!(format!("{:016x}", dhash(&img)));
            }
            Err(e) => warnings.push(format!("decode: {e}")),
        }
        if let Ok(sig) = face::signature(path) {
            item["face_regions"] = json!(sig.len());
            if sig.is_empty() {
                warnings.push("no face-like regions detected".into());
            }
            if let Ok(d) = face::describe(path) {
                if let Some(arr) = d.get("faces").or_else(|| d.get("regions")) {
                    item["faces"] = arr.clone();
                }
            }
        }
        if let Ok(f) = std::fs::File::open(path) {
            let mut br = std::io::BufReader::new(&f);
            match exif::Reader::new().read_from_container(&mut br) {
                Ok(exif) => {
                    item["exif"] = exif_summary(&exif);
                    if let Some((lat, lon)) = exif_gps(&exif) {
                        item["gps"] = json!({"lat": (lat * 1e6).round() / 1e6, "lon": (lon * 1e6).round() / 1e6});
                    }
                }
                Err(_) => {}
            }
        }
        if ocr && extract::ocr_available() {
            match extract::ocr_image(path) {
                Ok(t) => {
                    item["ocr_chars"] = json!(t.chars().count());
                    item["ocr"] = json!(t.chars().take(4000).collect::<String>());
                }
                Err(e) => warnings.push(format!("ocr: {e}")),
            }
        }
    } else {
        // video/audio: ffprobe metadata only
        if let Ok(v) = crate::meta::extract(path) {
            if let Some(probe) = v.get("probe") {
                item["probe"] = probe.clone();
            }
        }
        item["kind"] = json!("media");
    }
    if !warnings.is_empty() {
        item["warnings"] = json!(warnings);
    }
    item
}

struct Dsu {
    p: Vec<usize>,
}
impl Dsu {
    fn new(n: usize) -> Self {
        Self { p: (0..n).collect() }
    }
    fn find(&mut self, mut x: usize) -> usize {
        while self.p[x] != x {
            self.p[x] = self.p[self.p[x]];
            x = self.p[x];
        }
        x
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.p[rb] = ra;
        }
    }
}

/// Library-free scan of photos and videos under `root`.
pub fn scan(root: &Path, opts: &ScanOpts) -> Result<Value> {
    let mut files = Vec::new();
    collect_images(root, opts.recursive, &mut files, opts.max_files);
    let total = files.len();
    let mut items: Vec<Value> = Vec::new();
    for f in &files {
        items.push(analyze_photo(f, opts.ocr));
    }

    // exact duplicate groups by sha256
    let mut by_sha: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, it) in items.iter().enumerate() {
        if let Some(s) = it.get("sha256").and_then(|v| v.as_str()) {
            by_sha.entry(s.to_string()).or_default().push(i);
        }
    }
    let exact: Vec<Vec<usize>> = by_sha.into_values().filter(|v| v.len() > 1).collect();

    // near-duplicate clusters: dhash hamming <= 10 or face signature >= threshold
    let hashes: Vec<Option<u64>> = items
        .iter()
        .map(|it| {
            it.get("dhash")
                .and_then(|v| v.as_str())
                .and_then(|s| u64::from_str_radix(s, 16).ok())
        })
        .collect();
    let sigs: Vec<Option<Vec<Vec<f32>>>> = files
        .iter()
        .map(|p| {
            if face::is_image(p) {
                face::signature(p).ok()
            } else {
                None
            }
        })
        .collect();
    let mut dsu = Dsu::new(items.len());
    let cap = items.len().min(2500);
    for i in 0..cap {
        for j in (i + 1)..cap {
            let mut linked = false;
            if let (Some(a), Some(b)) = (hashes[i], hashes[j]) {
                if hamming(a, b) <= 10 {
                    linked = true;
                }
            }
            if !linked {
                if let (Some(a), Some(b)) = (&sigs[i], &sigs[j]) {
                    if !a.is_empty() && face::signature_similarity(a, b) >= opts.threshold {
                        linked = true;
                    }
                }
            }
            if linked {
                dsu.union(i, j);
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..cap {
        groups.entry(dsu.find(i)).or_default().push(i);
    }
    let mut near: Vec<Vec<usize>> = groups.into_values().filter(|v| v.len() > 1).collect();
    near.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a[0].cmp(&b[0])));
    for (ci, c) in near.iter().enumerate() {
        for &i in c {
            items[i]["cluster"] = json!(ci);
        }
    }

    // places: group GPS to ~100 m
    let mut places: BTreeMap<(i64, i64), Vec<usize>> = BTreeMap::new();
    for (i, it) in items.iter().enumerate() {
        if let Some(g) = it.get("gps") {
            if let (Some(lat), Some(lon)) = (
                g.get("lat").and_then(|v| v.as_f64()),
                g.get("lon").and_then(|v| v.as_f64()),
            ) {
                places
                    .entry(((lat * 1000.0).round() as i64, (lon * 1000.0).round() as i64))
                    .or_default()
                    .push(i);
            }
        }
    }

    let face_photos = items.iter().filter(|it| it.get("face_regions").and_then(|v| v.as_u64()).unwrap_or(0) > 0).count();
    let with_gps = items.iter().filter(|it| it.get("gps").is_some()).count();
    let ocr_photos = items.iter().filter(|it| it.get("ocr_chars").is_some()).count();
    let files_v: Vec<Value> = items;
    let dup_count: usize = exact.iter().map(|g| g.len() - 1).sum();
    let near_dupe_count: usize = near.iter().map(|g| g.len() - 1).sum();

    Ok(json!({
        "root": root.display().to_string(),
        "photo_descriptor": face::DESCRIPTOR,
        "scanned": total,
        "stats": {
            "images": files_v.iter().filter(|it| it.get("kind").is_none()).count(),
            "media": files_v.iter().filter(|it| it.get("kind").is_some()).count(),
            "with_gps": with_gps,
            "with_faces": face_photos,
            "with_ocr": ocr_photos,
            "exact_duplicates": dup_count,
            "near_duplicates": near_dupe_count,
            "duplicate_clusters": near.len(),
        },
        "photos": files_v,
        "exact_duplicates": exact.iter().map(|g| g.iter().map(|&i| files_v[i]["path"].clone()).collect::<Vec<_>>()).collect::<Vec<_>>(),
        "near_duplicates": near.iter().map(|g| json!({
            "cluster": g.len(),
            "members": g.iter().map(|&i| files_v[i]["path"].clone()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "places": places.iter().map(|((la, lo), idx)| json!({
            "lat": *la as f64 / 1000.0,
            "lon": *lo as f64 / 1000.0,
            "photos": idx.iter().map(|&i| files_v[i]["path"].clone()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    }))
}

/// GeoJSON FeatureCollection of geotagged photos.
pub fn geojson(report: &Value) -> Value {
    let mut feats = Vec::new();
    for it in report.get("photos").and_then(|v| v.as_array()).into_iter().flatten() {
        if let Some(g) = it.get("gps") {
            let (Some(lat), Some(lon)) = (
                g.get("lat").and_then(|v| v.as_f64()),
                g.get("lon").and_then(|v| v.as_f64()),
            ) else {
                continue;
            };
            feats.push(json!({
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [lon, lat]},
                "properties": {
                    "path": it.get("path"),
                    "name": it.get("name"),
                    "sha256": it.get("sha256"),
                    "datetime": it.get("exif").and_then(|e| e.get("datetime")),
                    "camera": it.get("exif").and_then(|e| e.get("model")),
                    "cluster": it.get("cluster"),
                }
            }));
        }
    }
    json!({"type": "FeatureCollection", "features": feats})
}

fn esc_xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}
fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// KML with one Placemark per geotagged photo.
pub fn kml(report: &Value) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<kml xmlns=\"http://www.opengis.net/kml/2.2\">\n<Document>\n  <name>sablegrit photos</name>\n");
    for it in report.get("photos").and_then(|v| v.as_array()).into_iter().flatten() {
        let Some(g) = it.get("gps") else { continue };
        let (Some(lat), Some(lon)) = (
            g.get("lat").and_then(|v| v.as_f64()),
            g.get("lon").and_then(|v| v.as_f64()),
        ) else {
            continue;
        };
        let name = it.get("name").and_then(|v| v.as_str()).unwrap_or("photo");
        let path = it.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let when = it
            .get("exif")
            .and_then(|e| e.get("datetime"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        out.push_str(&format!(
            "  <Placemark>\n    <name>{}</name>\n    <description>{}</description>\n    <Point><coordinates>{lon},{lat},0</coordinates></Point>\n  </Placemark>\n",
            esc_xml(name),
            esc_xml(&format!("{path} · {when}"))
        ));
    }
    out.push_str("</Document>\n</kml>\n");
    out
}

/// Standalone HTML report (no network, images referenced via `file://` links).
pub fn html(report: &Value) -> String {
    let mut h = String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Sablegrit photo report</title><style>body{font:14px/1.45 system-ui,sans-serif;margin:24px;background:#faf8f4;color:#1c1917}h1{font-size:20px;margin:0 0 4px}.stats{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}.stat{background:#fff;border:1px solid #e7e5e4;border-radius:8px;padding:8px 12px}.stat b{display:block;font-size:18px}table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e7e5e4;border-radius:8px;overflow:hidden}td,th{padding:7px 9px;border-bottom:1px solid #f0eeeb;text-align:left;vertical-align:top;font-size:12px}th{background:#f4f1ea;position:sticky;top:0}.mono{font-family:ui-monospace,Consolas,monospace;font-size:11px;word-break:break-all}.pill{display:inline-block;border:1px solid #d6d3d1;border-radius:99px;padding:0 7px;font-size:11px;margin:1px}.dim{color:#78716c}.ocr{max-width:340px;white-space:pre-wrap}</style></head><body>",
    );
    h.push_str("<h1>Sablegrit — photo &amp; media report</h1>");
    h.push_str(&format!(
        "<div class=\"dim mono\">{}</div>",
        esc_html(report.get("root").and_then(|v| v.as_str()).unwrap_or(""))
    ));
    let st = report.get("stats").cloned().unwrap_or(Value::Null);
    h.push_str("<div class=\"stats\">");
    for (k, label) in [
        ("images", "images"),
        ("media", "media"),
        ("with_gps", "geotagged"),
        ("with_faces", "with faces"),
        ("with_ocr", "OCR text"),
        ("exact_duplicates", "exact dupes"),
        ("near_duplicates", "near dupes"),
        ("duplicate_clusters", "clusters"),
    ] {
        h.push_str(&format!(
            "<div class=\"stat\"><b>{}</b><span class=\"dim\">{label}</span></div>",
            st.get(k).and_then(|v| v.as_u64()).unwrap_or(0)
        ));
    }
    h.push_str("</div><table><thead><tr><th>file</th><th>hash / perceptual</th><th>face</th><th>EXIF / GPS to</th><th>OCR</th></tr></thead><tbody>");
    for it in report.get("photos").and_then(|v| v.as_array()).into_iter().flatten() {
        let path = it.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let name = it.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let sha = it.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        let dh = it.get("dhash").and_then(|v| v.as_str()).unwrap_or("");
        h.push_str("<tr><td><b>");
        h.push_str(&esc_html(name));
        h.push_str("</b><div class=\"mono dim\">");
        h.push_str(&esc_html(path));
        if let Some(c) = it.get("cluster").and_then(|v| v.as_u64()) {
            h.push_str(&format!("<br><span class=\"pill\">cluster #{c}</span>"));
        }
        h.push_str("</div></td><td class=\"mono\">sha256:");
        h.push_str(&esc_html(&sha[..16.min(sha.len())]));
        if !dh.is_empty() {
            h.push_str(&format!("<br>dhash:{dh}"));
        }
        if let (Some(w), Some(hh)) = (
            it.get("width").and_then(|v| v.as_u64()),
            it.get("height").and_then(|v| v.as_u64()),
        ) {
            h.push_str(&format!("<br>{w}×{hh}"));
        }
        h.push_str("</td><td>");
        if let Some(n) = it.get("face_regions").and_then(|v| v.as_u64()) {
            h.push_str(&format!("{n} region(s)"));
        }
        h.push_str("</td><td>");
        if let Some(ex) = it.get("exif").and_then(|v| v.as_object()) {
            for key in ["datetime", "make", "model", "software", "artist"] {
                if let Some(v) = ex.get(key).and_then(|v| v.as_str()) {
                    h.push_str(&format!("<span class=\"pill\">{}</span> ", esc_html(v)));
                }
            }
        }
        if let Some(g) = it.get("gps") {
            h.push_str(&format!(
                "<br><a href=\"https://www.openstreetmap.org/?mlat={}&mlon={}#map=15/{}/{}\" target=\"_blank\" rel=\"noreferrer\">{}, {}</a>",
                g.get("lat").and_then(|v| v.as_f64()).unwrap_or(0.0),
                g.get("lon").and_then(|v| v.as_f64()).unwrap_or(0.0),
                g.get("lat").and_then(|v| v.as_f64()).unwrap_or(0.0),
                g.get("lon").and_then(|v| v.as_f64()).unwrap_or(0.0),
                g.get("lat").and_then(|v| v.as_f64()).unwrap_or(0.0),
                g.get("lon").and_then(|v| v.as_f64()).unwrap_or(0.0),
            ));
        }
        h.push_str("</td><td class=\"ocr\">");
        if let Some(o) = it.get("ocr").and_then(|v| v.as_str()) {
            h.push_str(&esc_html(o));
        }
        h.push_str("</td></tr>");
    }
    h.push_str("</tbody></table><p class=\"dim\">Generated locally by Sablegrit · hashes, EXIF, OCR and face regions never leave this machine.</p></body></html>");
    h
}

/// Run scan and write any requested outputs.
pub fn run(root: &Path, opts: &ScanOpts, json_out: Option<&Path>, geo_out: Option<&Path>, kml_out: Option<&Path>, html_out: Option<&Path>) -> Result<Value> {
    let report = scan(root, opts)?;
    if let Some(p) = json_out {
        write_parent(p, &serde_json::to_string_pretty(&report)?)?;
    }
    if let Some(p) = geo_out {
        write_parent(p, &serde_json::to_string_pretty(&geojson(&report))?)?;
    }
    if let Some(p) = kml_out {
        write_parent(p, &kml(&report))?;
    }
    if let Some(p) = html_out {
        write_parent(p, &html(&report))?;
    }
    Ok(report)
}

fn write_parent(p: &Path, data: &str) -> Result<()> {
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
        }
    }
    std::fs::write(p, data).with_context(|| format!("writing {}", p.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhash_hamming_and_clustering_on_synthetic_images() {
        let dir = std::env::temp_dir().join(format!("sg-photos-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // two identical images + one visually different
        let mk = |name: &str, base: u8| {
            let mut img = image::RgbImage::new(32, 32);
            for (x, y, p) in img.enumerate_pixels_mut() {
                let v = if (x / 4 + y / 4) % 2 == 0 { base } else { base.wrapping_add(60) };
                *p = image::Rgb([v, v / 2, 255 - v]);
            }
            let p = dir.join(name);
            img.save(&p).unwrap();
            p
        };
        let a = mk("a.png", 40);
        let b = mk("b.png", 40);
        // copy bytes so exact duplicate fires
        std::fs::copy(&a, &b).unwrap();
        let _c = mk("c.png", 200);
        let rep = scan(&dir, &ScanOpts { recursive: true, ocr: false, ..Default::default() }).unwrap();
        assert_eq!(rep["scanned"], 3);
        assert_eq!(rep["stats"]["exact_duplicates"], 1);
        assert!(rep["near_duplicates"].as_array().unwrap().len() >= 1);
        assert_eq!(dhash(&image::open(&a).unwrap()), dhash(&image::open(&b).unwrap()));
        assert_eq!(hamming(0, 0), 0);
        let h = html(&rep);
        assert!(h.contains("photo &amp; media report"));
        assert!(h.contains("a.png"));
        let g = geojson(&rep);
        assert_eq!(g["type"], "FeatureCollection");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn geojson_and_kml_from_fake_report() {
        let rep = json!({
            "root": "/tmp/x",
            "stats": {"images": 1, "with_gps": 1},
            "photos": [{
                "path": "/tmp/x/IMG_1.jpg", "name": "IMG_1.jpg", "gps": {"lat": 55.75, "lon": 37.61},
                "exif": {"datetime": "2024:01:02 03:04:05", "model": "Pixel"}
            }]
        });
        let g = geojson(&rep);
        assert_eq!(g["features"][0]["geometry"]["coordinates"][0], 37.61);
        let k = kml(&rep);
        assert!(k.contains("<coordinates>37.61,55.75,0</coordinates>"));
        assert!(k.contains("IMG_1.jpg"));
    }

    #[test]
    fn gps_decimal_conversion() {
        let v = exif::Value::Rational(vec![
            exif::Rational { num: 55, denom: 1 },
            exif::Rational { num: 45, denom: 1 },
            exif::Rational { num: 0, denom: 1 },
        ]);
        let d = gps_decimal(&v, false).unwrap();
        assert!((d - 55.75).abs() < 1e-6);
        let s = gps_decimal(&v, true).unwrap();
        assert!(s < 0.0);
    }
}
