use serde::{Deserialize, Serialize};

/// Canonical normalized record pulled out of any leaked dump.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Record {
    pub email: Option<String>,
    pub phone: Option<String>,
    pub username: Option<String>,
    pub password_hash: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    pub ip: Option<String>,
    pub source: Option<String>,
    pub line_no: i64,
    pub raw: String,
}

/// Selector kinds the CLI understands: `email:`, `phone:`, `username:`, `hash:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Email,
    Phone,
    Username,
    Hash,
    Unknown,
}

impl Kind {
    pub fn parse(selector: &str) -> (Kind, &str) {
        if let Some(rest) = selector.strip_prefix("email:") {
            (Kind::Email, rest)
        } else if let Some(rest) = selector.strip_prefix("phone:") {
            (Kind::Phone, rest)
        } else if let Some(rest) = selector.strip_prefix("username:") {
            (Kind::Username, rest)
        } else if let Some(rest) = selector.strip_prefix("hash:") {
            (Kind::Hash, rest)
        } else {
            (Kind::Unknown, selector)
        }
    }

    /// Which column a kind maps to.
    pub fn column(self) -> Option<&'static str> {
        match self {
            Kind::Email => Some("email"),
            Kind::Phone => Some("phone"),
            Kind::Username => Some("username"),
            Kind::Hash => Some("password_hash"),
            Kind::Unknown => None,
        }
    }
}

/// One-line human summary of a record, used by timelines and the UI.
pub fn summarize(r: &Record) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(v) = &r.username {
        parts.push(format!("@{v}"));
    }
    if let Some(v) = &r.email {
        parts.push(v.clone());
    }
    if let Some(v) = &r.phone {
        parts.push(v.clone());
    }
    if let Some(v) = &r.name {
        parts.push(format!("\"{v}\""));
    }
    if let Some(v) = &r.password_hash {
        parts.push(format!("hash:{}", &v[..v.len().min(12)]));
    }
    if parts.is_empty() {
        r.raw.chars().take(80).collect()
    } else {
        parts.join(" · ")
    }
}
