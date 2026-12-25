//! A log in which each entry's hash covers the one before it.

use anyhow::Result;
use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, PgPool};

use crate::store::LOCK_AUDIT;

#[derive(FromRow)]
struct Entry {
    seq: i64,
    at: String,
    actor: String,
    action: String,
    target: String,
    detail: String,
    prev_hash: String,
    hash: String,
}

impl Entry {
    fn digest(&self) -> Result<String> {
        // A JSON list keeps the boundaries between fields unambiguous.
        let fields = serde_json::to_vec(&(
            self.seq,
            &self.at,
            &self.actor,
            &self.action,
            &self.target,
            &self.detail,
            &self.prev_hash,
        ))?;
        Ok(hex::encode(Sha256::digest(fields)))
    }
}

/// Runs inside the transaction that makes the change, so a change and its record
/// are saved together or not at all.
pub async fn record(
    db: &mut PgConnection,
    actor: &str,
    action: &str,
    target: &str,
    detail: Value,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_AUDIT)
        .execute(&mut *db)
        .await?;
    let last: Option<(i64, String)> =
        sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *db)
            .await?;
    let (seq, prev_hash) = last.unwrap_or_default();
    let mut entry = Entry {
        seq: seq + 1,
        at: Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true),
        actor: actor.into(),
        action: action.into(),
        target: target.into(),
        detail: detail.to_string(),
        prev_hash,
        hash: String::new(),
    };
    entry.hash = entry.digest()?;
    sqlx::query("INSERT INTO audit_log VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(entry.seq)
        .bind(entry.at)
        .bind(entry.actor)
        .bind(entry.action)
        .bind(entry.target)
        .bind(entry.detail)
        .bind(entry.prev_hash)
        .bind(entry.hash)
        .execute(db)
        .await?;
    Ok(())
}

#[derive(Debug, Default, Serialize)]
pub struct Check {
    pub ok: bool,
    pub entries: i64,
    pub head: String,
    pub problem: Option<String>,
}

/// Walks the whole chain. It cannot notice entries cut off the end, so compare
/// `head` with a copy kept somewhere else.
pub async fn verify(db: &PgPool) -> Result<Check> {
    const PAGE: i64 = 5000;
    let mut check = Check::default();
    loop {
        let page: Vec<Entry> =
            sqlx::query_as("SELECT * FROM audit_log WHERE seq > $1 ORDER BY seq LIMIT $2")
                .bind(check.entries)
                .bind(PAGE)
                .fetch_all(db)
                .await?;
        for entry in &page {
            if entry.seq != check.entries + 1
                || entry.prev_hash != check.head
                || entry.hash != entry.digest()?
            {
                check.problem = Some(format!("the chain breaks at entry {}", entry.seq));
                return Ok(check);
            }
            check.entries = entry.seq;
            check.head.clone_from(&entry.hash);
        }
        if (page.len() as i64) < PAGE {
            check.ok = true;
            return Ok(check);
        }
    }
}
