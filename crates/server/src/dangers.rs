//! Keeps a list of dangerous sites, out of lists that others publish.
//!
//! The server downloads whole lists, so nobody outside learns what anybody visits. The
//! computers get the names as marks (see [`web::mark`]) and decide on their own, because
//! asking about each site would come too late for the first visit.

use std::{collections::BTreeSet, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use proto::{
    web,
    wire::{DangersChange, DangersSeen},
};
use reqwest::{Client, StatusCode, header};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgConnection, PgExecutor, PgPool};

use crate::{
    audit::{self, SERVICE},
    error::{bad, missing},
};

/// How many changes a computer gets at once.
const PAGE: usize = 50_000;
const MAX_BYTES: usize = 100 << 20;
/// For each list. Computers hold all of it in memory.
const MAX_NAMES: usize = 2_000_000;
/// A list that suddenly loses half of its names, or has twice as many, is more likely
/// broken than better. After so many days without a good one it counts all the same.
const DOUBT: TimeDelta = TimeDelta::days(3);
/// Short lists may grow by this much at once.
const GROWTH: usize = 10_000;
/// How old the lists may get before the admin screen says so.
const STALE: TimeDelta = TimeDelta::days(2);
const IDLE: Duration = Duration::from_secs(60);

pub struct Dangers {
    db: PgPool,
    http: Client,
    sources: Vec<String>,
}

/// The marks of the names in a list with one on each line.
fn read(text: &str) -> Result<BTreeSet<i64>> {
    let lines = text.lines().map(str::trim);
    let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
    let mut marks = BTreeSet::new();
    let (mut good, mut bad) = (0, 0);
    for line in lines {
        match web::host(line) {
            Some(host) if web::site(&host).is_some() => {
                good += 1;
                if !web::is_shared(&host) {
                    marks.insert(web::mark(&host));
                }
            }
            _ => bad += 1,
        }
    }
    ensure!(good > bad, "this is not a list with one name on each line");
    ensure!(!marks.is_empty(), "there is nothing in it");
    ensure!(marks.len() <= MAX_NAMES, "it has over {MAX_NAMES} names");
    Ok(marks)
}

fn unpack(raw: &[u8]) -> impl Iterator<Item = i64> {
    raw.as_chunks()
        .0
        .iter()
        .map(|mark| i64::from_le_bytes(*mark))
}

#[derive(sqlx::FromRow)]
struct Source {
    url: String,
    version: String,
    /// How many names it had.
    names: i32,
    fetched_at: Option<DateTime<Utc>>,
}

impl Dangers {
    /// `encrypted` refuses addresses without TLS, also when a list's server leads there.
    pub fn new(db: PgPool, sources: Vec<String>, encrypted: bool) -> Result<Self> {
        let http = Client::builder()
            .user_agent("endpoint-allowlist")
            .https_only(encrypted)
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(300))
            .build()?;
        Ok(Self { db, http, sources })
    }

    /// Goes on for ever, unless there are no lists.
    pub async fn run(&self) {
        while let Err(error) = self.only_these().await {
            tracing::warn!(error = format!("{error:#}"), "old lists were not dropped");
            tokio::time::sleep(IDLE).await;
        }
        while !self.sources.is_empty() {
            match self.update_one().await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(error = format!("{error:#}"), "dangerous sites not updated");
                }
            }
            tokio::time::sleep(IDLE).await;
        }
    }

    /// Forgets lists that this server was not started with, and adds new ones.
    pub async fn only_these(&self) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let gone = sqlx::query("DELETE FROM danger_sources WHERE url <> ALL($1)")
            .bind(&self.sources)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO danger_sources (url) SELECT DISTINCT unnest($1::text[])
             ON CONFLICT DO NOTHING",
        )
        .bind(&self.sources)
        .execute(&mut *tx)
        .await?;
        if gone.rows_affected() > 0 {
            merge(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Downloads one list that is due, and returns whether there was any.
    pub async fn update_one(&self) -> Result<bool> {
        // No other server takes it in the meantime.
        let source: Option<Source> = sqlx::query_as(
            "UPDATE danger_sources SET next_try = now() + interval '10 minutes'
             WHERE url = (SELECT url FROM danger_sources
               WHERE next_try <= now() AND url = ANY($1)
               ORDER BY next_try LIMIT 1 FOR UPDATE SKIP LOCKED)
             RETURNING url, version, octet_length(marks) / 8 AS names, fetched_at",
        )
        .bind(&self.sources)
        .fetch_optional(&self.db)
        .await?;
        let Some(source) = source else {
            return Ok(false);
        };
        let new = match self.download(&source).await {
            Ok(new) => new,
            Err(error) => {
                let error = format!("{error:#}");
                tracing::warn!(url = source.url, error, "a list was not downloaded");
                sqlx::query("UPDATE danger_sources SET error = $2 WHERE url = $1")
                    .bind(&source.url)
                    .bind(&error)
                    .execute(&self.db)
                    .await?;
                return Ok(true);
            }
        };
        let mut tx = self.db.begin().await?;
        if let Some((marks, version)) = &new {
            let raw: Vec<u8> = marks.iter().flat_map(|mark| mark.to_le_bytes()).collect();
            sqlx::query("UPDATE danger_sources SET marks = $2, version = $3 WHERE url = $1")
                .bind(&source.url)
                .bind(raw)
                .bind(version)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "UPDATE danger_sources SET error = '', fetched_at = now(),
               next_try = now() + interval '1 hour' WHERE url = $1",
        )
        .bind(&source.url)
        .execute(&mut *tx)
        .await?;
        if new.is_some() {
            merge(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// `None` if the list is still the same.
    async fn download(&self, source: &Source) -> Result<Option<(BTreeSet<i64>, String)>> {
        let mut request = self.http.get(&source.url);
        if !source.version.is_empty() {
            request = request.header(header::IF_NONE_MATCH, &source.version);
        }
        let mut answer = request.send().await.context("reach the list's server")?;
        match answer.status() {
            StatusCode::NOT_MODIFIED => return Ok(None),
            StatusCode::OK => {}
            status => bail!("the list's server answered {status}"),
        }
        let version = answer.headers().get(header::ETAG);
        let version = version.and_then(|version| version.to_str().ok());
        let version = version.unwrap_or_default().to_owned();
        let mut raw = vec![];
        while let Some(part) = answer.chunk().await.context("download the list")? {
            ensure!(raw.len() + part.len() <= MAX_BYTES, "the list is too long");
            raw.extend_from_slice(&part);
        }
        let marks = read(&String::from_utf8_lossy(&raw))?;
        let before = source.names as usize;
        let trusted = source.fetched_at.is_some_and(|at| Utc::now() - at < DOUBT);
        ensure!(
            !trusted || (before / 2..=before * 2 + GROWTH).contains(&marks.len()),
            "the list went from {before} names to {}, so it was not used",
            marks.len()
        );
        Ok(Some((marks, version)))
    }
}

/// What an exception for a name takes off the lists. Lists often have a site once more
/// with `www.` in front. Other names under it stay, because a site that everybody may
/// use can still have traps under it.
fn taken_off(name: &str) -> [i64; 2] {
    [web::mark(name), web::mark(&format!("www.{name}"))]
}

/// The name that an exception goes by, which covers the one with `www.` as well.
fn without_www(name: &str) -> &str {
    let rest = name.strip_prefix("www.");
    rest.filter(|rest| web::site(rest).is_some())
        .unwrap_or(name)
}

async fn exceptions(db: impl PgExecutor<'_>) -> sqlx::Result<BTreeSet<i64>> {
    let names: Vec<(String,)> = sqlx::query_as("SELECT name FROM danger_exceptions")
        .fetch_all(db)
        .await?;
    Ok(names.iter().flat_map(|(name,)| taken_off(name)).collect())
}

/// What the lists have, whatever was taken off here.
async fn published(db: impl PgExecutor<'_>) -> sqlx::Result<BTreeSet<i64>> {
    let lists: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT marks FROM danger_sources")
        .fetch_all(db)
        .await?;
    Ok(lists.iter().flat_map(|(raw,)| unpack(raw)).collect())
}

/// Puts all lists together, and notes what is new and what is gone.
async fn merge(db: &mut PgConnection) -> Result<()> {
    // One at a time, so that a higher generation never shows before a lower one.
    let (generation,): (i64,) =
        sqlx::query_as("SELECT generation + 1 FROM dangers_state FOR UPDATE")
            .fetch_one(&mut *db)
            .await?;
    let published = published(&mut *db).await?;
    let exceptions = exceptions(&mut *db).await?;
    let all: Vec<i64> = published.difference(&exceptions).copied().collect();
    let gone = sqlx::query(
        "UPDATE dangers d SET listed = false, generation = $2, changed_at = now()
         WHERE listed AND NOT EXISTS
           (SELECT 1 FROM unnest($1::bigint[]) AS t(mark) WHERE t.mark = d.mark)",
    )
    .bind(&all)
    .bind(generation)
    .execute(&mut *db)
    .await?
    .rows_affected();
    let new = sqlx::query(
        "INSERT INTO dangers AS d (mark, listed, generation)
         SELECT t.mark, true, $2 FROM unnest($1::bigint[]) AS t(mark)
         ON CONFLICT (mark) DO UPDATE
         SET listed = true, generation = excluded.generation, changed_at = now()
         WHERE NOT d.listed",
    )
    .bind(&all)
    .bind(generation)
    .execute(&mut *db)
    .await?
    .rows_affected();
    if gone + new > 0 {
        sqlx::query("UPDATE dangers_state SET generation = $1")
            .bind(generation)
            .execute(&mut *db)
            .await?;
        tracing::info!(names = all.len(), new, gone, "dangerous sites updated");
    }
    Ok(())
}

/// What a computer has to change in its list, or `None` if it has everything.
pub async fn changes(db: &PgPool, seen: DangersSeen) -> Result<Option<DangersChange>> {
    // Read first. A generation that comes in between is then only sent twice.
    let (generation, oldest): (i64, i64) =
        sqlx::query_as("SELECT generation, oldest FROM dangers_state")
            .fetch_one(db)
            .await?;
    // What counts is what the computer may have missed, and not the row it is at: the
    // first copy goes through old generations. It may also be ahead, when the database
    // came back from a backup.
    let restart = seen.generation != 0
        && (seen.since < oldest || seen.since.max(seen.generation) > generation);
    let from = if restart {
        DangersSeen::default()
    } else {
        seen
    };
    let since = if from.generation == 0 {
        generation
    } else {
        from.since
    };
    let mut rows: Vec<(i64, i64, bool)> = sqlx::query_as(
        "SELECT generation, mark, listed FROM dangers
         WHERE (generation, mark) > ($1, $2) AND (listed OR $1 > 0)
         ORDER BY generation, mark LIMIT $3",
    )
    .bind(from.generation)
    .bind(from.mark)
    .bind(PAGE as i64 + 1)
    .fetch_all(db)
    .await?;
    let more = rows.len() > PAGE;
    rows.truncate(PAGE);
    let seen = match rows.last() {
        Some((generation, mark, _)) if more => DangersSeen {
            since,
            generation: *generation,
            mark: *mark,
        },
        _ => DangersSeen {
            since: generation,
            generation,
            mark: i64::MAX,
        },
    };
    if rows.is_empty() && !restart && seen == from {
        return Ok(None);
    }
    let pick = |wanted: bool| {
        let rows = rows.iter().filter(|(.., listed)| *listed == wanted);
        rows.map(|(_, mark, _)| *mark).collect()
    };
    Ok(Some(DangersChange {
        restart,
        added: pick(true),
        removed: pick(false),
        seen,
        more,
    }))
}

/// Names that went off the list are kept for a while, for computers that have not
/// checked in since.
pub async fn forget_old(db: &PgPool) -> crate::error::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT 1 FROM dangers_state FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "WITH gone AS (DELETE FROM dangers
           WHERE NOT listed AND changed_at < now() - interval '30 days' RETURNING generation)
         UPDATE dangers_state SET oldest = greatest(oldest, (SELECT max(generation) FROM gone))",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Serialize)]
pub struct Exception {
    name: String,
    reason: String,
    created_by: String,
    created_at: DateTime<Utc>,
    /// Whether it still makes a difference.
    on_a_list: bool,
}

pub async fn list_exceptions(db: &PgPool) -> crate::error::Result<Vec<Exception>> {
    let published = published(db).await?;
    let rows: Vec<(String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT name, reason, created_by, created_at FROM danger_exceptions ORDER BY name",
    )
    .fetch_all(db)
    .await?;
    let rows = rows.into_iter();
    let all = rows.map(|(name, reason, created_by, created_at)| Exception {
        on_a_list: taken_off(&name).iter().any(|mark| published.contains(mark)),
        name,
        reason,
        created_by,
        created_at,
    });
    Ok(all.collect())
}

/// Takes a name off the lists for all clients. A client's own rules about the site still
/// count. It works only if the site then opens as far as the lists go.
pub async fn add_exception(
    db: &PgPool,
    actor: &str,
    name: &str,
    reason: &str,
) -> crate::error::Result<()> {
    let host = web::host(name.trim())
        .filter(|name| web::site(name).is_some())
        .ok_or_else(|| bad("write a site such as example.com, without https://"))?;
    let name = without_www(&host);
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 300 || reason.chars().any(char::is_control) {
        return Err(bad("say why, in at most 300 characters and on one line"));
    }
    let mut tx = db.begin().await?;
    let published = published(&mut *tx).await?;
    let exceptions = exceptions(&mut *tx).await?;
    let is_on = |name: &&str| {
        let mark = web::mark(name);
        published.contains(&mark) && !exceptions.contains(&mark)
    };
    let above = web::covered_by(name).skip(1).filter(is_on);
    let mut above: Vec<&str> = above.map(without_www).collect();
    above.dedup();
    // In the order in which each can be allowed.
    above.reverse();
    if !above.is_empty() {
        return Err(bad(format!(
            "a list has {0}, and everything under a name counts with it. To open {name}, first \
             allow {0} here, or allow only {name} with a rule in the group",
            above.join(" and then ")
        )));
    }
    let added = sqlx::query(
        "INSERT INTO danger_exceptions (name, reason, created_by) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(name)
    .bind(reason)
    .bind(actor)
    .execute(&mut *tx)
    .await?;
    if added.rows_affected() == 0 {
        return Err(bad("that site is allowed already"));
    }
    merge(&mut tx).await?;
    let detail = json!({ "reason": reason });
    audit::record(&mut tx, SERVICE, actor, "dangerous.allow", name, detail).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn remove_exception(db: &PgPool, actor: &str, name: &str) -> crate::error::Result<()> {
    let mut tx = db.begin().await?;
    let gone = sqlx::query("DELETE FROM danger_exceptions WHERE name = $1")
        .bind(name)
        .execute(&mut *tx)
        .await?;
    if gone.rows_affected() == 0 {
        return Err(missing("that site is not allowed here"));
    }
    merge(&mut tx).await?;
    let detail = json!({});
    audit::record(
        &mut tx,
        SERVICE,
        actor,
        "dangerous.allow.remove",
        name,
        detail,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Those of the hosts that an exception opened since. A name that only left the lists
/// does not count, because the visit was to a dangerous site at the time.
pub async fn opened_since<'a>(
    db: &PgPool,
    hosts: impl Iterator<Item = &'a str> + Clone,
) -> crate::error::Result<BTreeSet<&'a str>> {
    let exceptions = exceptions(db).await?;
    let marks: Vec<i64> = hosts
        .clone()
        .flat_map(|host| web::covered_by(host).map(web::mark))
        .collect();
    let listed: Vec<(i64,)> =
        sqlx::query_as("SELECT mark FROM dangers WHERE listed AND mark = ANY($1)")
            .bind(marks)
            .fetch_all(db)
            .await?;
    let listed: BTreeSet<i64> = listed.into_iter().map(|(mark,)| mark).collect();
    let is_in = |host, set: &BTreeSet<i64>| {
        let mut names = web::covered_by(host);
        names.any(|name| set.contains(&web::mark(name)))
    };
    Ok(hosts
        .filter(|host| is_in(host, &exceptions) && !is_in(host, &listed))
        .collect())
}

/// Tells an admin what the list is worth now.
pub async fn state(db: &PgPool) -> Result<String> {
    let (lists, updated, failed): (i64, Option<DateTime<Utc>>, bool) = sqlx::query_as(
        "SELECT count(*), min(fetched_at), coalesce(bool_or(fetched_at IS NULL), false)
         FROM danger_sources",
    )
    .fetch_one(db)
    .await?;
    if lists == 0 {
        return Ok("This server has no such list, so no site counts as dangerous.".into());
    }
    let (names,): (i64,) = sqlx::query_as("SELECT count(*) FROM dangers WHERE listed")
        .fetch_one(db)
        .await?;
    let old = updated.filter(|at| Utc::now() - *at > STALE);
    Ok(match (failed, old) {
        (true, _) => format!("{names} names now. A list was never downloaded yet."),
        (_, Some(at)) => format!(
            "{names} names now. A list was last updated on {}.",
            at.format("%Y-%m-%d")
        ),
        _ => format!("{names} names now."),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lists() {
        let text = "# Names\r\n\r\nbad.com\r\nWWW.Evil.co.uk.\nbad.com\ngithub.io\nx.github.io\n10.0.0.1\ncom\n";
        let marks = ["bad.com", "www.evil.co.uk", "x.github.io"].map(web::mark);
        assert_eq!(read(text).unwrap(), marks.into());
        assert!(read("").is_err() && read("github.io").is_err());
        assert!(read("<!DOCTYPE html>\n<p>See example.com</p>\nexample.com").is_err());
    }
}
