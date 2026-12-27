//! Which websites the computers visit, and what kind of site each one is.
//!
//! A computer asks for the category of a site, and the site then waits for the
//! [`crate::sorter`]. The sorted list is shared by all clients. So that no client
//! can find out through it what another one visits, each has to wait equally long
//! for its answer, whether the site was on the list already or not.

use std::collections::BTreeSet;

use proto::{web, wire::*};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};

use crate::{dangers, error::Result};

/// How long a client waits for the category of a site that is new to it. Sorting a
/// site takes less than that, unless the sorting is off or far behind.
pub const WAIT: &str = "15 minutes";
/// How many sites that are new to its client one computer may bring in a day. The
/// client has a limit too, so that no client uses up what sorting may cost in a day,
/// and no computer what its client may bring.
const NEW_PER_COMPUTER: i64 = 250;

/// Reports about a web rule that this group does not have are dropped.
pub async fn save_browsed(
    db: &mut PgConnection,
    device: &str,
    group: &str,
    events: &[WebEvent],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let keys: Vec<Vec<u8>> = events
        .iter()
        .map(|e| {
            let parts = (e.outcome, &e.host, &e.program, &e.sid);
            Ok(Sha256::digest(serde_json::to_vec(&parts)?).to_vec())
        })
        .collect::<Result<_>>()?;
    let texts = |pick: fn(&WebEvent) -> &str| events.iter().map(pick).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO web_events
           (rule_id, device_id, key, outcome, host, category, program, person, sid,
            count, first_seen, last_seen)
         SELECT t.rule, $2, t.key, min(t.outcome), min(t.host), min(t.category), min(t.program),
           min(t.person), min(t.sid), sum(t.count)::bigint, min(t.first_seen), max(t.last_seen)
         FROM unnest($3::text[], $4::bytea[], $5::text[], $6::text[], $7::text[], $8::text[],
             $9::text[], $10::text[], $11::bigint[], $12::timestamptz[], $13::timestamptz[])
           AS t(rule, key, outcome, host, category, program, person, sid, count,
             first_seen, last_seen)
         JOIN web_rules r ON r.id = t.rule AND r.group_id = $1
         GROUP BY t.rule, t.key
         ON CONFLICT (rule_id, device_id, key) DO UPDATE
         SET count = web_events.count + excluded.count, category = excluded.category,
             last_seen = greatest(web_events.last_seen, excluded.last_seen)",
    )
    .bind(group)
    .bind(device)
    .bind(texts(|e| &e.rule_id))
    .bind(keys)
    .bind(texts(|e| e.outcome.as_str()))
    .bind(texts(|e| &e.host))
    .bind(
        events
            .iter()
            .map(|e| e.category.map(web::Category::as_str))
            .collect::<Vec<_>>(),
    )
    .bind(texts(|e| &e.program))
    .bind(texts(|e| &e.person))
    .bind(texts(|e| &e.sid))
    .bind(events.iter().map(|e| e.count).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.first_seen).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.last_seen).collect::<Vec<_>>())
    .execute(db)
    .await?;
    Ok(())
}

pub async fn save_visited(
    db: &mut PgConnection,
    device: &str,
    group: &str,
    visits: &[SiteVisits],
) -> Result<()> {
    if visits.is_empty() {
        return Ok(());
    }
    // A site that is visited all the time starts over once a month, so that its
    // count never goes back further than anything else that is kept.
    sqlx::query(
        "INSERT INTO web_visits AS v
           (group_id, device_id, site, internal, count, first_seen, last_seen)
         SELECT $1, $2, t.site, bool_or(t.internal), sum(t.count)::bigint, min(t.first_seen),
           max(t.last_seen)
         FROM unnest($3::text[], $4::boolean[], $5::bigint[], $6::timestamptz[], $7::timestamptz[])
           AS t(site, internal, count, first_seen, last_seen)
         GROUP BY t.site
         ON CONFLICT (group_id, device_id, site) DO UPDATE
         SET internal = excluded.internal,
             last_seen = greatest(v.last_seen, excluded.last_seen),
             first_seen = CASE WHEN v.first_seen < now() - interval '30 days'
               THEN excluded.first_seen ELSE v.first_seen END,
             count = excluded.count + CASE WHEN v.first_seen < now() - interval '30 days'
               THEN 0 ELSE v.count END",
    )
    .bind(group)
    .bind(device)
    .bind(visits.iter().map(|v| v.site.as_str()).collect::<Vec<_>>())
    .bind(visits.iter().map(|v| v.internal).collect::<Vec<_>>())
    .bind(visits.iter().map(|v| v.count).collect::<Vec<_>>())
    .bind(visits.iter().map(|v| v.first_seen).collect::<Vec<_>>())
    .bind(visits.iter().map(|v| v.last_seen).collect::<Vec<_>>())
    .execute(db)
    .await?;
    Ok(())
}

/// Answers a computer that asks for the categories of sites, and puts the new ones
/// on the list for sorting.
pub async fn categories(
    db: &PgPool,
    device: &str,
    client: &str,
    asked: &[String],
    per_client: i64,
) -> Result<Vec<SortedSite>> {
    // Nothing but names that somebody registered gets on the list, whatever the
    // computer says. In order, so that two check-ins never wait for each other.
    let asked: BTreeSet<&str> = asked
        .iter()
        .map(String::as_str)
        .filter(|name| web::host(name).as_deref() == Some(name) && web::site(name) == Some(name))
        .collect();
    if asked.is_empty() {
        return Ok(vec![]);
    }
    let asked: Vec<&str> = asked.into_iter().collect();
    let mut tx = db.begin().await?;
    sqlx::query(
        "UPDATE client_sites SET last_seen = now()
         WHERE (client_id, site) IN (
           SELECT client_id, site FROM client_sites
           WHERE client_id = $1 AND site = ANY($2) AND last_seen < now() - interval '12 hours'
           ORDER BY site FOR UPDATE)",
    )
    .bind(client)
    .bind(&asked)
    .execute(&mut *tx)
    .await?;
    let new: Vec<(String,)> = sqlx::query_as(
        "SELECT t.site FROM unnest($2::text[]) AS t(site)
         WHERE NOT EXISTS (SELECT 1 FROM client_sites c WHERE c.client_id = $1 AND c.site = t.site)",
    )
    .bind(client)
    .bind(&asked)
    .fetch_all(&mut *tx)
    .await?;
    if !new.is_empty() {
        // One computer of a client at a time, or together they would go over its limit.
        sqlx::query("SELECT 1 FROM clients WHERE id = $1 FOR NO KEY UPDATE")
            .bind(client)
            .execute(&mut *tx)
            .await?;
        // Sites that are sorted already count as well. Otherwise the limit would show
        // which ones other clients visit.
        sqlx::query(
            "INSERT INTO client_sites (client_id, site, device_id)
             SELECT $1, t.site, $3 FROM unnest($2::text[]) AS t(site)
             WHERE NOT EXISTS
               (SELECT 1 FROM client_sites c WHERE c.client_id = $1 AND c.site = t.site)
             ORDER BY t.site
             LIMIT greatest(0, least(
               $4 - (SELECT count(*) FROM client_sites
                 WHERE device_id = $3 AND added_at > now() - interval '1 day'),
               $5 - (SELECT count(*) FROM client_sites
                 WHERE client_id = $1 AND added_at > now() - interval '1 day')))
             ON CONFLICT DO NOTHING",
        )
        .bind(client)
        .bind(new.into_iter().map(|(site,)| site).collect::<Vec<_>>())
        .bind(device)
        .bind(NEW_PER_COMPUTER)
        .bind(per_client)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "INSERT INTO sites (name) SELECT c.site FROM client_sites c
         WHERE c.client_id = $1 AND c.site = ANY($2)
           AND NOT EXISTS (SELECT 1 FROM sites s WHERE s.name = c.site)
         ORDER BY c.site ON CONFLICT DO NOTHING",
    )
    .bind(client)
    .bind(&asked)
    .execute(&mut *tx)
    .await?;
    let known: Vec<(String, String)> = sqlx::query_as(
        "SELECT s.name, s.category FROM client_sites c JOIN sites s ON s.name = c.site
         WHERE c.client_id = $1 AND c.site = ANY($2) AND s.category IS NOT NULL
           AND c.added_at < now() - $3::text::interval
         ORDER BY s.name",
    )
    .bind(client)
    .bind(&asked)
    .bind(WAIT)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    // A newer server may have sorted some into categories that this one does not know.
    let known = known.into_iter().filter_map(|(site, category)| {
        let category = category.parse().ok()?;
        Some(SortedSite { site, category })
    });
    Ok(known.collect())
}

/// Visits are kept as long as other events. The shared list drops what nobody has
/// asked about for that long.
pub async fn forget_old(db: &PgPool) -> Result<()> {
    for sql in [
        "DELETE FROM web_visits WHERE last_seen < now() - interval '30 days'",
        "DELETE FROM client_sites WHERE last_seen < now() - interval '30 days'",
        "DELETE FROM sites s WHERE NOT EXISTS (SELECT 1 FROM client_sites c WHERE c.site = s.name)",
        "DELETE FROM sorting_days WHERE day < current_date - 400",
    ] {
        sqlx::query(sql).execute(db).await?;
    }
    dangers::forget_old(db).await
}
