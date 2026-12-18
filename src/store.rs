use anyhow::{Context, Result};
use rusqlite::functions::FunctionFlags;
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

use crate::models::Record;

/// Recorded legal basis for processing one subject (consent, self, contract...).
#[derive(Clone, Debug)]
pub struct Subject {
    pub entity: String,
    pub basis: String,
    pub note: Option<String>,
    pub created: String,
    pub expires: Option<String>,
}

impl Subject {
    /// True when `expires` is set and already in the past (ISO date compare).
    pub fn expired(&self, today: &str) -> bool {
        match &self.expires {
            Some(d) => d.as_str() < today,
            None => false,
        }
    }
}

/// Local SQLite-backed store: exact column lookups + an FTS5 index over the
/// text fields for full-text search. Everything stays on disk, mmap'd by SQLite.
pub struct Store {
    conn: Connection,
    fts: bool,
    path: PathBuf,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("opening database {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;

        // SQLite's built-in lower() folds ASCII only, so Cyrillic uppercase
        // would not match lowercase LIKE patterns. Register a Unicode-aware
        // replacement used by the substring search path.
        conn.create_scalar_function(
            "sg_lower",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |ctx| {
                let v: Option<String> = ctx.get(0)?;
                Ok(v.unwrap_or_default().to_lowercase())
            },
        )?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS records (
                id            INTEGER PRIMARY KEY,
                email         TEXT,
                phone         TEXT,
                username      TEXT,
                password_hash TEXT,
                name          TEXT,
                address       TEXT,
                ip            TEXT,
                source        TEXT,
                line_no       INTEGER NOT NULL DEFAULT 0,
                raw           TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_records_email    ON records(email);
            CREATE INDEX IF NOT EXISTS idx_records_phone    ON records(phone);
            CREATE INDEX IF NOT EXISTS idx_records_username ON records(username);
            CREATE INDEX IF NOT EXISTS idx_records_hash     ON records(password_hash);
            CREATE INDEX IF NOT EXISTS idx_records_source   ON records(source);
            CREATE TABLE IF NOT EXISTS ingestions (
                id         INTEGER PRIMARY KEY,
                source     TEXT NOT NULL,
                file_name  TEXT,
                format     TEXT,
                sha256     TEXT,
                size_bytes INTEGER,
                records    INTEGER,
                path       TEXT,
                created    TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ingestions_source ON ingestions(source);
            CREATE TABLE IF NOT EXISTS subjects (
                entity  TEXT PRIMARY KEY,
                basis   TEXT NOT NULL,
                note    TEXT,
                created TEXT NOT NULL,
                expires TEXT
            );
            CREATE TABLE IF NOT EXISTS watchlist (
                id           INTEGER PRIMARY KEY,
                selector     TEXT NOT NULL UNIQUE,
                note         TEXT,
                created      TEXT NOT NULL,
                last_run     TEXT,
                last_records INTEGER NOT NULL DEFAULT -1,
                last_sig     TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id       INTEGER PRIMARY KEY,
                watch_id INTEGER NOT NULL,
                created  TEXT NOT NULL,
                severity TEXT NOT NULL,
                message  TEXT NOT NULL,
                seen     INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_watch ON alerts(watch_id);
            CREATE INDEX IF NOT EXISTS idx_alerts_seen  ON alerts(seen);
            "#,
        )?;

        // FTS5 availability depends on the bundled SQLite build. Probe once.
        // The schema covers every identifier field; an older 4-column table
        // (raw, email, username, name) is rebuilt and repopulated in place.
        let fts_ok = conn
            .execute_batch(
                "CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5(
                     raw, email, username, name, phone, password_hash, address, ip, source,
                     tokenize='unicode61'
                 );",
            )
            .is_ok();
        let fts = if fts_ok {
            let has_source: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('records_fts') WHERE name = 'source'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if has_source == 0 {
                conn.execute_batch(
                    "DROP TABLE IF EXISTS records_fts;
                     CREATE VIRTUAL TABLE records_fts USING fts5(
                         raw, email, username, name, phone, password_hash, address, ip, source,
                         tokenize='unicode61'
                     );
                     INSERT INTO records_fts
                         (rowid, raw, email, username, name, phone, password_hash, address, ip, source)
                     SELECT id, COALESCE(raw,''), COALESCE(email,''), COALESCE(username,''),
                            COALESCE(name,''), COALESCE(phone,''), COALESCE(password_hash,''),
                            COALESCE(address,''), COALESCE(ip,''), COALESCE(source,'')
                     FROM records;",
                )
                .is_ok()
            } else {
                true
            }
        } else {
            false
        };

        Ok(Self {
            conn,
            fts,
            path: path.to_path_buf(),
        })
    }

    /// Path this store was opened from (used to place sibling files like web.db).
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn has_fts(&self) -> bool {
        self.fts
    }

    /// Raw connection for modules that own their own small tables (watchlist,
    /// alerts). Callers must not change the `records` schema through it.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Bulk insert inside one transaction. Returns rows written.
    pub fn insert_many<I>(&mut self, iter: I) -> Result<usize>
    where
        I: Iterator<Item = Record>,
    {
        let tx = self.conn.transaction()?;
        let mut n = 0usize;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO records
                   (email, phone, username, password_hash, name, address, ip, source, line_no, raw)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            )?;
            let mut fstmt = if self.fts {
                Some(tx.prepare(
                    "INSERT INTO records_fts
                       (rowid, raw, email, username, name, phone, password_hash, address, ip, source)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                )?)
            } else {
                None
            };

            for r in iter {
                stmt.execute(params![
                    r.email,
                    r.phone,
                    r.username,
                    r.password_hash,
                    r.name,
                    r.address,
                    r.ip,
                    r.source,
                    r.line_no,
                    r.raw
                ])?;
                let id = tx.last_insert_rowid();
                if let Some(fs) = fstmt.as_mut() {
                    fs.execute(params![
                        id,
                        r.raw,
                        r.email.unwrap_or_default(),
                        r.username.unwrap_or_default(),
                        r.name.unwrap_or_default(),
                        r.phone.as_deref().unwrap_or(""),
                        r.password_hash.as_deref().unwrap_or(""),
                        r.address.as_deref().unwrap_or(""),
                        r.ip.as_deref().unwrap_or(""),
                        r.source.as_deref().unwrap_or("")
                    ])?;
                }
                n += 1;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<Record> {
        Ok(Record {
            email: row.get(0)?,
            phone: row.get(1)?,
            username: row.get(2)?,
            password_hash: row.get(3)?,
            name: row.get(4)?,
            address: row.get(5)?,
            ip: row.get(6)?,
            source: row.get(7)?,
            line_no: row.get(8)?,
            raw: row.get(9)?,
        })
    }

    /// Exact lookup by a named column. `column` must be one of the indexed ones.
    pub fn lookup(&self, column: &str, value: &str) -> Result<Vec<Record>> {
        let sql = format!(
            "SELECT email,phone,username,password_hash,name,address,ip,source,line_no,raw
             FROM records WHERE {column} = ?1 LIMIT 5000"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![value], Self::row_to_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Full-text search. Falls back to LIKE when FTS5 was unavailable.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Record>> {
        self.search_in(query, limit, None)
    }

    /// Search, optionally restricted to one ingested source. Strong ranking via
    /// `search::smart_search` (FTS prefix + LIKE + translit + phone digits).
    pub fn search_in(&self, query: &str, limit: usize, source: Option<&str>) -> Result<Vec<Record>> {
        let res = crate::search::smart_search(self, query, limit, source)?;
        Ok(res.hits.into_iter().map(|h| h.record).collect())
    }

    /// Full structured search result with scores, match explanations and facets.
    pub fn smart_search(
        &self,
        query: &str,
        limit: usize,
        source: Option<&str>,
    ) -> Result<crate::search::SearchResult> {
        crate::search::smart_search(self, query, limit, source)
    }

    pub fn total(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))?)
    }

    pub fn sources(&self) -> Result<Vec<(String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT COALESCE(source,'?'), COUNT(*) FROM records GROUP BY source ORDER BY 2 DESC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Remember one upload/ingest run for the "your databases" panel.
    #[allow(clippy::too_many_arguments)]
    pub fn record_ingestion(
        &self,
        source: &str,
        file_name: &str,
        format: &str,
        sha256: &str,
        size_bytes: i64,
        records: i64,
        path: &str,
        created: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO ingestions
               (source, file_name, format, sha256, size_bytes, records, path, created)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![source, file_name, format, sha256, size_bytes, records, path, created],
        )?;
        Ok(())
    }

    /// Ingestions joined with the current row count per source (newest first).
    pub fn ingestions(&self) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT i.source, i.file_name, i.format, i.sha256, i.size_bytes, i.records,
                    i.path, i.created,
                    (SELECT COUNT(*) FROM records r WHERE r.source = i.source) AS live
             FROM ingestions i ORDER BY i.id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(serde_json::json!({
                "source": r.get::<_, String>(0)?,
                "file_name": r.get::<_, Option<String>>(1)?,
                "format": r.get::<_, Option<String>>(2)?,
                "sha256": r.get::<_, Option<String>>(3)?,
                "size_bytes": r.get::<_, Option<i64>>(4)?,
                "ingested_records": r.get::<_, Option<i64>>(5)?,
                "path": r.get::<_, Option<String>>(6)?,
                "created": r.get::<_, String>(7)?,
                "live_records": r.get::<_, i64>(8)?,
            }))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Remove every record (and its FTS row) plus the ingestion log for a source.
    pub fn drop_source(&mut self, source: &str) -> Result<(usize, usize)> {
        let tx = self.conn.transaction()?;
        if self.fts {
            tx.execute(
                "DELETE FROM records_fts WHERE rowid IN (SELECT id FROM records WHERE source = ?1)",
                params![source],
            )?;
        }
        let recs = tx.execute("DELETE FROM records WHERE source = ?1", params![source])?;
        let logs = tx.execute("DELETE FROM ingestions WHERE source = ?1", params![source])?;
        tx.commit()?;
        Ok((recs, logs))
    }

    /// Record (or replace) the legal basis for a subject.
    pub fn subject_set(
        &self,
        entity: &str,
        basis: &str,
        note: Option<&str>,
        expires: Option<&str>,
        created: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO subjects (entity, basis, note, created, expires)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(entity) DO UPDATE SET
                 basis = excluded.basis,
                 note  = excluded.note,
                 expires = excluded.expires",
            params![entity, basis, note, created, expires],
        )?;
        Ok(())
    }

    pub fn subject_get(&self, entity: &str) -> Result<Option<Subject>> {
        let mut stmt = self.conn.prepare(
            "SELECT entity, basis, note, created, expires FROM subjects WHERE entity = ?1",
        )?;
        let mut rows = stmt.query(params![entity])?;
        match rows.next()? {
            Some(r) => Ok(Some(Subject {
                entity: r.get(0)?,
                basis: r.get(1)?,
                note: r.get(2)?,
                created: r.get(3)?,
                expires: r.get(4)?,
            })),
            None => Ok(None),
        }
    }

    pub fn subject_list(&self) -> Result<Vec<Subject>> {
        let mut stmt = self.conn.prepare(
            "SELECT entity, basis, note, created, expires FROM subjects ORDER BY created DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Subject {
                entity: r.get(0)?,
                basis: r.get(1)?,
                note: r.get(2)?,
                created: r.get(3)?,
                expires: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn subject_remove(&self, entity: &str) -> Result<usize> {
        Ok(self
            .conn
            .execute("DELETE FROM subjects WHERE entity = ?1", params![entity])?)
    }
}
