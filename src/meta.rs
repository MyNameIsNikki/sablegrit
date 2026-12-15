use anyhow::Result;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;

/// Extract file hash + EXIF (images) + ffprobe (media) into a JSON value.
pub fn extract(path: &Path) -> Result<Value> {
    let mut out = json!({
        "path": path.display().to_string(),
    });

    let bytes = std::fs::read(path)?;
    out["size_bytes"] = json!(bytes.len());
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    out["sha256"] = json!(hex::encode(hasher.finalize()));

    // EXIF for image containers (JPEG/TIFF/HEIF/PNG with eXIf chunk).
    if let Ok(file) = std::fs::File::open(path) {
        let mut br = std::io::BufReader::new(&file);
        match exif::Reader::new().read_from_container(&mut br) {
            Ok(exif) => {
                let mut fields = serde_json::Map::new();
                for f in exif.fields() {
                    let key = f.tag.to_string();
                    let val = f.display_value().with_unit(&exif).to_string();
                    fields.insert(key, Value::String(val));
                }
                out["exif"] = Value::Object(fields);
            }
            Err(_) => {
                out["exif"] = Value::Null;
            }
        }
    }

    // GPS latitude/longitude, if present, pulled into a tidy pair.
    if let Some(exif) = out.get("exif").and_then(|v| v.as_object()) {
        if let (Some(lat), Some(lon)) = (
            exif.get("GPSLatitude"),
            exif.get("GPSLongitude"),
        ) {
            out["gps"] = json!({ "raw_lat": lat, "raw_lon": lon });
        }
    }

    // ffprobe for video/audio containers — best effort, optional binary.
    if let Ok(output) = Command::new("ffprobe")
        .args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
        ])
        .arg(path)
        .output()
    {
        if output.status.success() {
            if let Ok(v) = serde_json::from_slice::<Value>(&output.stdout) {
                out["probe"] = v;
            }
        }
    }

    Ok(out)
}
