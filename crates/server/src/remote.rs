//! Access without a VPN: hands out tickets, and keeps track of the connections.

use std::{collections::HashSet, sync::Arc};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, Uri},
};
use chrono::{TimeDelta, Utc};
use proto::remote::{
    ConnectAnswer, ConnectRequest, GatewayAnswer, GatewayRequest, MAX_OPEN, MAX_REPORTED, MAX_SKEW,
    PASS_LASTS, Pass, Purpose, RemoteRule, TICKET_LASTS, Ticket,
};
use serde::de::DeserializeOwned;
use sqlx::{PgPool, types::Json as Db};

use crate::{
    App,
    device_api::{Caller, clean, recognize},
    error::{Result, bad, forbidden},
};

/// How long after its last report a gateway counts as there, and a connection as open.
/// A gateway that cannot report closes everything before this is over.
const STALE: &str = "5 minutes";

/// How many refusals of one computer are written down in an hour. Port and person are
/// whatever the computer says, so it could fill the database with them.
const MAX_REFUSALS: i64 = 60;

/// Whether some rule of the same client names this computer as a gateway.
pub async fn is_gateway(db: &PgPool, device: &str, client: &str) -> Result<bool> {
    let (is,): (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM remote_rules r JOIN groups g ON g.id = r.group_id
         WHERE r.body->>'gateway' = $1 AND r.revoked_at IS NULL AND g.client_id = $2)",
    )
    .bind(device)
    .bind(client)
    .fetch_one(db)
    .await?;
    Ok(is)
}

/// What a rule needs that it cannot tell by itself. Whether this still holds is checked
/// again for every connection.
pub async fn check_rule(app: &App, group: &str, rule: &RemoteRule) -> Result<()> {
    let found: Option<(bool,)> = sqlx::query_as(
        "SELECT d.lab FROM devices d JOIN groups g ON g.id = d.group_id
         WHERE d.id = $1 AND d.revoked_at IS NULL
           AND g.client_id = (SELECT client_id FROM groups WHERE id = $2)",
    )
    .bind(&rule.gateway)
    .bind(group)
    .fetch_optional(&app.store.db)
    .await?;
    let (lab,) = found.ok_or_else(|| bad("this client has no such computer as the gateway"))?;
    if !lab {
        return Err(bad("in this version only a lab computer can be a gateway"));
    }
    // Computers would look for the relay at themselves.
    let taken = |relay: &String| {
        relay
            .rsplit_once(':')
            .is_some_and(|(host, _)| host == rule.host)
    };
    if app.relays.iter().any(taken) {
        return Err(bad("that is the name of a relay"));
    }
    Ok(())
}

/// Reads a request that carries the time instead of a counter, because many of them
/// can be on their way at once.
async fn read<T: DeserializeOwned>(
    app: &App,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(Caller, T)> {
    let caller = recognize(app, method, uri, headers, body).await?;
    if (Utc::now().timestamp() - caller.sequence).abs() > MAX_SKEW {
        return Err(bad("the clock of this computer is wrong"));
    }
    if !caller.lab {
        return Err(forbidden(
            "in this version only lab computers get access without a VPN",
        ));
    }
    let request = serde_json::from_slice(body).map_err(|_| bad("the request is not valid"))?;
    Ok((caller, request))
}

#[derive(sqlx::FromRow)]
struct Way {
    body: Db<RemoteRule>,
    key: Vec<u8>,
    /// Whether the gateway is still one that may be used.
    good: bool,
    relays: Vec<String>,
    open: i64,
}

/// Gives a computer a ticket for one connection.
pub async fn connect(
    State(app): State<Arc<App>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ConnectAnswer>> {
    let (caller, request): (_, ConnectRequest) = read(&app, &method, &uri, &headers, &body).await?;
    if request.id.len() != 32 || !request.id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("the request has a bad ID"));
    }
    let mut tx = app.store.db.begin().await?;
    // One at a time for each computer, or many at once could get past the limits.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('remote ' || $1, 0))")
        .bind(&caller.device)
        .execute(&mut *tx)
        .await?;
    // Only a rule of the computer's own group counts, and only a gateway of the same
    // client, whatever the rule says. The rule cannot change until the ticket is written
    // down.
    let way: Option<Way> = sqlx::query_as(
        "SELECT r.body, d.public_key AS key, (d.revoked_at IS NULL AND d.lab) AS good,
           CASE WHEN d.gateway_seen > now() - $4::text::interval THEN d.gateway_relays ELSE '{}' END AS relays,
           (SELECT count(*) FROM remote_events e
            WHERE e.device_id = $3 AND e.ended_at IS NULL AND e.refused = ''
              AND e.last_seen > now() - $4::text::interval
              AND (e.opened_at IS NOT NULL OR e.asked_at > now() - make_interval(secs => $5))) AS open
         FROM remote_rules r JOIN groups g ON g.id = r.group_id
           JOIN devices d ON d.id = r.body->>'gateway'
           JOIN groups h ON h.id = d.group_id AND h.client_id = g.client_id
         WHERE r.id = $1 AND r.group_id = $2 AND r.revoked_at IS NULL AND g.lab AND d.id <> $3
         FOR SHARE OF r",
    )
    .bind(&request.rule)
    .bind(&caller.group)
    .bind(&caller.device)
    .bind(STALE)
    .bind(TICKET_LASTS as f64)
    .fetch_optional(&mut *tx)
    .await?;
    let way = way.ok_or_else(|| forbidden("no rule allows this"))?;
    let rule = way.body.0;
    let relay = app.relays.iter().find(|relay| way.relays.contains(relay));
    let refused = if !rule.ports.contains(&request.port) {
        "the rule does not have this port"
    } else if !way.good {
        "the gateway was removed"
    } else if relay.is_none() {
        "the gateway is not there"
    } else if way.open >= MAX_OPEN {
        "this computer has too many connections open"
    } else {
        ""
    };
    // The same refusal once a minute is enough.
    let added = sqlx::query(
        "INSERT INTO remote_events
           (device_id, id, rule_id, made_from, gateway_id, host, port, person, sid, program, refused)
         SELECT $1,$2,$3,$3,$4,$5,$6,$7,$8,$9,$10
         WHERE $10 = '' OR (NOT EXISTS (SELECT 1 FROM remote_events e
             WHERE e.rule_id=$3 AND e.device_id=$1 AND e.port=$6 AND e.sid=$8 AND e.refused=$10
               AND e.asked_at > now() - interval '1 minute')
           AND (SELECT count(*) FROM remote_events e WHERE e.device_id=$1 AND e.refused <> ''
               AND e.asked_at > now() - interval '1 hour') < $11)
         ON CONFLICT DO NOTHING",
    )
    .bind(&caller.device)
    .bind(&request.id)
    .bind(&request.rule)
    .bind(&rule.gateway)
    .bind(&rule.host)
    .bind(i32::from(request.port))
    .bind(clean(&request.person, 255))
    .bind(clean(&request.sid, 200))
    .bind(clean(&request.program, 1024))
    .bind(refused)
    .bind(MAX_REFUSALS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(relay) = relay.filter(|_| refused.is_empty()) else {
        return Err(forbidden(refused));
    };
    if added.rows_affected() == 0 {
        return Err(bad("this ID was used before"));
    }
    let until = Utc::now() + TimeDelta::seconds(TICKET_LASTS);
    let pass = Pass {
        client: caller.client.clone(),
        computer: caller.device.clone(),
        key: caller.key.clone(),
        purpose: Purpose::Call {
            gateway: rule.gateway.clone(),
            id: request.id.clone(),
        },
        until,
    };
    let ticket = Ticket {
        id: request.id,
        client: caller.client,
        rule: rule.id,
        host: rule.host,
        address: rule.address,
        port: request.port,
        caller: caller.device,
        caller_key: caller.key,
        gateway: rule.gateway,
        until,
    };
    Ok(Json(ConnectAnswer {
        relay: relay.clone(),
        pass: app.store.key.sign_paper(&pass)?,
        ticket: app.store.key.sign_paper(&ticket)?,
        gateway_key: way.key,
    }))
}

/// Takes a gateway's report, and tells it which connections have to end.
pub async fn gateway(
    State(app): State<Arc<App>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<GatewayAnswer>> {
    let (caller, request): (_, GatewayRequest) = read(&app, &method, &uri, &headers, &body).await?;
    if request.connections.len() > MAX_REPORTED || request.relays.len() > 100 {
        return Err(bad("too many items in one report"));
    }
    let known: Vec<&String> = app
        .relays
        .iter()
        .filter(|relay| request.relays.contains(relay))
        .collect();
    let mut tx = app.store.db.begin().await?;
    sqlx::query("UPDATE devices SET gateway_seen=now(), gateway_relays=$2 WHERE id=$1")
        .bind(&caller.device)
        .bind(known)
        .execute(&mut *tx)
        .await?;
    // One statement cannot update the same row twice, and two reports must not wait for
    // each other forever.
    let mut reports = request.connections;
    reports.sort_by(|a, b| a.id.cmp(&b.id).then(b.ended.cmp(&a.ended)));
    reports.dedup_by(|next, kept| next.id == kept.id);
    // A gateway can only speak of connections that the server sent its way. A changed
    // rule ends all from before, because they may be for people who are not in it now.
    let good: Vec<(String,)> = sqlx::query_as(
        "WITH report AS (SELECT * FROM unnest($2::text[], $3::bigint[], $4::bigint[], $5::bool[])
           AS t(id, sent, received, ended)),
         done AS (UPDATE remote_events e
           SET opened_at = coalesce(e.opened_at, now()), last_seen = now(),
               ended_at = CASE WHEN t.ended THEN now() END,
               sent = greatest(e.sent, t.sent), received = greatest(e.received, t.received)
           FROM report t
           WHERE e.gateway_id = $1 AND e.id = t.id AND e.refused = '' AND e.ended_at IS NULL
           RETURNING e.id, e.made_from, e.device_id)
         SELECT done.id FROM done
           JOIN remote_rules r ON r.id = done.made_from AND r.revoked_at IS NULL
             AND r.body->>'gateway' = $1
           JOIN devices d ON d.id = done.device_id AND d.revoked_at IS NULL
             AND d.group_id = r.group_id",
    )
    .bind(&caller.device)
    .bind(reports.iter().map(|r| r.id.as_str()).collect::<Vec<_>>())
    .bind(reports.iter().map(|r| r.sent).collect::<Vec<_>>())
    .bind(reports.iter().map(|r| r.received).collect::<Vec<_>>())
    .bind(reports.iter().map(|r| r.ended).collect::<Vec<_>>())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let good: HashSet<String> = good.into_iter().map(|(id,)| id).collect();
    let close = reports
        .into_iter()
        .filter(|report| !report.ended && !good.contains(&report.id))
        .map(|report| report.id)
        .collect();
    let now = Utc::now();
    let pass = if is_gateway(&app.store.db, &caller.device, &caller.client).await? {
        Some(app.store.key.sign_paper(&Pass {
            client: caller.client.clone(),
            computer: caller.device,
            key: caller.key,
            purpose: Purpose::Wait,
            until: now + TimeDelta::seconds(PASS_LASTS),
        })?)
    } else {
        None
    };
    Ok(Json(GatewayAnswer {
        client: caller.client,
        relays: app.relays.clone(),
        pass,
        close,
        now,
    }))
}
