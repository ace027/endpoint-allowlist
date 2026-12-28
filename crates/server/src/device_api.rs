//! What computers call: enrollment and check-in.

use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use chrono::Utc;
use proto::{
    elevation::MAX_ARGUMENTS, fence::Identity, policy::Mode, sign::PublicKey, web, wire::*,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, types::Json as Db};

use crate::{
    App, audit, dangers,
    error::{Error, Result, bad, unauthorized},
    remote, sites,
    store::{hash_secret, new_id},
};

/// Makes text reported by a computer safe to store and show.
pub fn clean(text: &str, max: usize) -> String {
    let mut text: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    while text.len() > max {
        text.pop();
    }
    text
}

pub async fn enroll(
    State(app): State<Arc<App>>,
    Json(request): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>> {
    PublicKey::from_der(&request.public_key).map_err(|_| bad("the public key is not valid"))?;
    if !["windows", "macos", "linux"].contains(&request.platform.as_str()) {
        return Err(bad("unknown platform"));
    }
    let policy_key = app.store.key.public().to_der()?;
    let device_id = new_id("dev");
    let hostname = clean(&request.hostname, 255);

    let mut tx = app.store.db.begin().await?;
    // One statement checks and spends the token, so two computers cannot both
    // take its last use.
    let row: Option<(String, String, String, bool)> = sqlx::query_as(
        "UPDATE enrollment_tokens t SET uses_left = uses_left - 1 FROM groups g
         WHERE t.token_hash=$1 AND t.uses_left > 0 AND t.expires_at > now() AND g.id = t.group_id
         RETURNING t.id, t.group_id, g.client_id, g.lab",
    )
    .bind(hash_secret(&request.token))
    .fetch_optional(&mut *tx)
    .await?;
    let (token, group_id, client, lab) =
        row.ok_or_else(|| unauthorized("the enrollment token is wrong, used up or expired"))?;
    if lab != request.lab {
        return Err(bad(
            "lab computers belong in lab groups, and real computers do not",
        ));
    }
    sqlx::query(
        "INSERT INTO devices (id, group_id, hostname, platform, lab, agent_version, public_key)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&device_id)
    .bind(&group_id)
    .bind(&hostname)
    .bind(&request.platform)
    .bind(lab)
    .bind(clean(&request.agent_version, 50))
    .bind(&request.public_key)
    .execute(&mut *tx)
    .await
    .map_err(|error| match error.as_database_error() {
        Some(e) if e.is_unique_violation() => bad("this computer's key is already enrolled"),
        _ => error.into(),
    })?;
    audit::record(
        &mut tx,
        &client,
        &format!("device:{device_id}"),
        "device.enroll",
        &device_id,
        json!({"hostname": hostname, "token": token, "group": group_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(EnrollResponse {
        device_id,
        group_id,
        policy_key,
    }))
}

/// The same for an unknown computer, a revoked one and a bad signature, so the
/// answer does not help someone guess.
fn unknown_computer() -> Error {
    unauthorized("this computer is not recognized")
}

fn validate(request: &mut CheckinRequest) -> Result<()> {
    if request.events.len() > MAX_EVENTS
        || request.fenced.len() > MAX_EVENTS
        || request.stored.len() > MAX_EVENTS
        || request.connected.len() > MAX_EVENTS
        || request.elevated.len() > MAX_EVENTS
        || request.browsed.len() > MAX_EVENTS
        || request.visited.len() > MAX_EVENTS
        || request.sites.len() > MAX_SITES
        || request.requests.len() > MAX_REQUESTS
        || request.open_requests.len() > MAX_OPEN_REQUESTS
    {
        return Err(bad("too many items in one check-in"));
    }
    let now = Utc::now();
    for (index, event) in request.events.iter_mut().enumerate() {
        event
            .file
            .validate()
            .map_err(|error| bad(format!("event {index}: {error}")))?;
        if !(1..=1_000_000).contains(&event.count) {
            return Err(bad(format!("event {index}: count out of range")));
        }
        event.path = clean(&event.path, 1024);
        event.file.name = clean(&event.file.name, 255);
        // The computer's clock may be wrong.
        event.last_seen = event.last_seen.min(now);
        event.first_seen = event.first_seen.min(event.last_seen);
    }
    for (index, event) in request.fenced.iter_mut().enumerate() {
        if let Some(Identity {
            file: Some(file), ..
        }) = &event.started
        {
            file.validate()
                .map_err(|error| bad(format!("fence event {index}: {error}")))?;
        }
        if !(1..=1_000_000).contains(&event.count) {
            return Err(bad(format!("fence event {index}: count out of range")));
        }
        if let Some(started) = &mut event.started {
            started.name = clean(&started.name, 255);
        }
        event.program = clean(&event.program, 1024);
        event.target = clean(&event.target, 1024);
        event.last_seen = event.last_seen.min(now);
        event.first_seen = event.first_seen.min(event.last_seen);
    }
    for (index, event) in request.connected.iter_mut().enumerate() {
        if let Some(file) = &event.identity.file {
            file.validate()
                .map_err(|error| bad(format!("network event {index}: {error}")))?;
        }
        if !(1..=1_000_000).contains(&event.count) {
            return Err(bad(format!("network event {index}: count out of range")));
        }
        event.identity.name = clean(&event.identity.name, 255);
        event.program = clean(&event.program, 1024);
        event.last_seen = event.last_seen.min(now);
        event.first_seen = event.first_seen.min(event.last_seen);
    }
    for (index, event) in request.elevated.iter_mut().enumerate() {
        if let Some(file) = &event.identity.file {
            file.validate()
                .map_err(|error| bad(format!("elevation event {index}: {error}")))?;
        }
        if event.id.is_empty() || event.id.len() > 64 {
            return Err(bad(format!("elevation event {index}: bad id")));
        }
        event.identity.name = clean(&event.identity.name, 255);
        event.program = clean(&event.program, 1024);
        // No honest agent starts a program with more than that.
        let cut = event.arguments.len() > MAX_ARGUMENTS;
        event.arguments = clean(&event.arguments, MAX_ARGUMENTS);
        if cut {
            event.arguments += " [cut off here]";
        }
        event.person = clean(&event.person, 255);
        event.sid = clean(&event.sid, 200);
        event.reason = clean(&event.reason, 500);
        event.at = event.at.min(now);
    }
    for (index, event) in request.browsed.iter_mut().enumerate() {
        if web::host(&event.host).as_ref() != Some(&event.host) {
            return Err(bad(format!("web event {index}: bad host")));
        }
        if !(1..=1_000_000).contains(&event.count) {
            return Err(bad(format!("web event {index}: count out of range")));
        }
        event.program = clean(&event.program, 1024);
        event.person = clean(&event.person, 255);
        event.sid = clean(&event.sid, 200);
        event.last_seen = event.last_seen.min(now);
        event.first_seen = event.first_seen.min(event.last_seen);
    }
    for (index, visits) in request.visited.iter_mut().enumerate() {
        if web::host(&visits.site).as_ref() != Some(&visits.site) {
            return Err(bad(format!("visit {index}: bad site")));
        }
        if !(1..=1_000_000).contains(&visits.count) {
            return Err(bad(format!("visit {index}: count out of range")));
        }
        visits.internal |= web::is_internal(&visits.site);
        visits.last_seen = visits.last_seen.min(now);
        visits.first_seen = visits.first_seen.min(visits.last_seen);
    }
    for (index, event) in request.stored.iter_mut().enumerate() {
        if let Some(file) = &event.identity.file {
            file.validate()
                .map_err(|error| bad(format!("storage event {index}: {error}")))?;
        }
        if !(1..=1_000_000).contains(&event.count) {
            return Err(bad(format!("storage event {index}: count out of range")));
        }
        event.identity.name = clean(&event.identity.name, 255);
        event.program = clean(&event.program, 1024);
        event.target = clean(&event.target, 1024);
        event.person = clean(&event.person, 255);
        event.sid = clean(&event.sid, 200);
        if let Some(drive) = &mut event.drive {
            drive.name = clean(&drive.name, 255);
            drive.serial = clean(&drive.serial, 255);
        }
        event.last_seen = event.last_seen.min(now);
        event.first_seen = event.first_seen.min(event.last_seen);
    }
    for (index, item) in request.requests.iter_mut().enumerate() {
        item.file
            .validate()
            .map_err(|error| bad(format!("request {index}: {error}")))?;
        if let Some(wanted) = &item.elevate {
            wanted
                .validate(&item.file, &item.path)
                .map_err(|error| bad(format!("request {index}: {error}")))?;
        }
        item.file.name = clean(&item.file.name, 255);
        if !(8..=64).contains(&item.id.len()) {
            return Err(bad(format!("request {index}: bad ID")));
        }
        item.path = clean(&item.path, 1024);
        item.user = clean(&item.user, 255);
        item.reason = clean(&item.reason, 1000);
    }
    // Every check-in touches files in the same order, so two of them can never
    // wait on each other forever.
    request
        .events
        .sort_by(|a, b| (&a.file.sha256, a.outcome).cmp(&(&b.file.sha256, b.outcome)));
    // One statement cannot update the same row twice.
    request.events.dedup_by(|next, kept| {
        let same = next.file.sha256 == kept.file.sha256 && next.outcome == kept.outcome;
        if same {
            kept.count += next.count;
            kept.first_seen = kept.first_seen.min(next.first_seen);
            kept.last_seen = kept.last_seen.max(next.last_seen);
        }
        same
    });
    Ok(())
}

/// The computer that a request comes from.
pub struct Caller {
    pub device: String,
    pub group: String,
    pub client: String,
    pub lab: bool,
    pub key: Vec<u8>,
    version: i64,
    /// A counter for check-ins, and the time for everything else.
    pub sequence: i64,
}

/// Finds out who asks. Nothing in the body may be read before.
pub async fn recognize(
    app: &App,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Caller> {
    let header = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let device = header(HEADER_DEVICE).ok_or_else(unknown_computer)?;
    let sequence: i64 = header(HEADER_SEQUENCE)
        .and_then(|text| text.parse().ok())
        .filter(|sequence| *sequence > 0)
        .ok_or_else(unknown_computer)?;
    let signature = header(HEADER_SIGNATURE)
        .and_then(|text| BASE64_STANDARD.decode(text).ok())
        .ok_or_else(unknown_computer)?;

    let row: Option<(Vec<u8>, String, String, bool, i64)> = sqlx::query_as(
        "SELECT d.public_key, d.group_id, g.client_id, d.lab, g.current_version
         FROM devices d JOIN groups g ON g.id = d.group_id
         WHERE d.id=$1 AND d.revoked_at IS NULL",
    )
    .bind(device)
    .fetch_optional(&app.store.db)
    .await?;
    let (key, group, client, lab, version) = row.ok_or_else(unknown_computer)?;
    let message = signing_input(method.as_str(), uri.path(), device, sequence, body);
    if !PublicKey::from_der(&key)?.verify_request(&message, &signature) {
        return Err(unknown_computer());
    }
    Ok(Caller {
        device: device.into(),
        group,
        client,
        lab,
        key,
        version,
        sequence,
    })
}

pub async fn checkin(
    State(app): State<Arc<App>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<CheckinResponse>> {
    let Caller {
        device,
        group,
        client,
        version,
        sequence,
        ..
    } = &recognize(&app, &method, &uri, &headers, &body).await?;
    let (version, sequence) = (*version, *sequence);

    // Nothing in the body is read until the signature has been checked.
    let mut request: CheckinRequest =
        serde_json::from_slice(&body).map_err(|_| bad("the request is not valid"))?;
    validate(&mut request)?;

    let mut tx = app.store.db.begin().await?;
    // The counter check and update are one statement, so two copies of the same
    // request cannot both pass, even on different servers.
    let updated: Option<(i64,)> = sqlx::query_as(
        "UPDATE devices SET seq=$2, last_seen=now(), agent_version=$3, applied_version=$4,
           applied_mode=$5, driver=$6, last_error=$7, protection=$8,
           problem=CASE WHEN $7 = '' THEN problem ELSE $7 END,
           problem_at=CASE WHEN $7 = '' THEN problem_at ELSE now() END
         WHERE id=$1 AND seq < $2 AND revoked_at IS NULL RETURNING batch_seq",
    )
    .bind(device)
    .bind(sequence)
    .bind(clean(&request.agent_version, 50))
    .bind(request.applied_version)
    .bind(request.applied_mode.map_or("", Mode::as_str))
    .bind(clean(&request.driver, 20))
    .bind(clean(&request.error, 500))
    .bind(clean(&request.protection, 20))
    .fetch_optional(&mut *tx)
    .await?;
    let Some((last_batch,)) = updated else {
        tx.rollback().await?;
        sqlx::query("UPDATE devices SET duplicate_at=now() WHERE id=$1")
            .bind(device)
            .execute(&app.store.db)
            .await?;
        return Err(Error::User(
            StatusCode::CONFLICT,
            "this request counter was already used; the computer may have been copied".into(),
        ));
    };
    // If our last answer was lost, the agent sends the same batch again.
    let empty = request.events.is_empty()
        && request.fenced.is_empty()
        && request.stored.is_empty()
        && request.connected.is_empty()
        && request.elevated.is_empty()
        && request.browsed.is_empty()
        && request.visited.is_empty();
    if !empty && request.batch_seq > last_batch {
        save_events(&mut tx, device, client, group, &request.events).await?;
        save_fenced(&mut tx, device, group, &request.fenced).await?;
        save_stored(&mut tx, device, group, &request.stored).await?;
        save_connected(&mut tx, device, group, &request.connected).await?;
        save_elevated(&mut tx, device, group, &request.elevated).await?;
        sites::save_browsed(&mut tx, device, group, &request.browsed).await?;
        sites::save_visited(&mut tx, device, group, &request.visited).await?;
        sqlx::query("UPDATE devices SET batch_seq=$2 WHERE id=$1")
            .bind(device)
            .bind(request.batch_seq)
            .execute(&mut *tx)
            .await?;
    }
    for item in &request.requests {
        sqlx::query(
            "INSERT INTO access_requests
               (device_id, id, group_id, file, path, username, reason, elevate)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING",
        )
        .bind(device)
        .bind(&item.id)
        .bind(group)
        .bind(Db(&item.file))
        .bind(&item.path)
        .bind(&item.user)
        .bind(&item.reason)
        .bind(item.elevate.as_ref().map(Db))
        .execute(&mut *tx)
        .await?;
    }
    let mut decided = vec![];
    if !request.open_requests.is_empty() {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT id, status, note FROM access_requests
             WHERE device_id=$1 AND id = ANY($2) AND status <> 'pending'",
        )
        .bind(device)
        .bind(&request.open_requests)
        .fetch_all(&mut *tx)
        .await?;
        decided = rows
            .into_iter()
            .map(|(id, status, note)| RequestStatus { id, status, note })
            .collect();
    }
    tx.commit().await?;

    let sorted = sites::categories(
        &app.store.db,
        device,
        client,
        &request.sites,
        app.sites_per_client,
    )
    .await?;
    let dangers = match request.dangers {
        Some(seen) => dangers::changes(&app.store.db, seen).await?,
        None => None,
    };
    let gateway = remote::is_gateway(&app.store.db, device, client).await?;
    let policy = if request.applied_version == version {
        None
    } else {
        Some(app.store.policy_for(group, version, device).await?)
    };
    Ok(Json(CheckinResponse {
        policy,
        requests: decided,
        sites: sorted,
        dangers,
        gateway,
        relays: app.relays.clone(),
        poll_seconds: app.poll_seconds,
    }))
}

/// Saves a whole batch in a few statements, however many events it holds.
async fn save_events(
    db: &mut PgConnection,
    device: &str,
    client: &str,
    group: &str,
    events: &[Event],
) -> Result<()> {
    let hashes: Vec<&str> = events.iter().map(|e| e.file.sha256.as_str()).collect();
    let names: Vec<&str> = events.iter().map(|e| e.file.name.as_str()).collect();
    let paths: Vec<&str> = events.iter().map(|e| e.path.as_str()).collect();
    let signers = events
        .iter()
        .map(|e| serde_json::to_value(&e.file.signers))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // Keeps the clean-up from deleting a known file before this is saved.
    sqlx::query("SELECT 1 FROM files WHERE client_id = $1 AND sha256 = ANY($2) FOR KEY SHARE")
        .bind(client)
        .bind(&hashes)
        .execute(&mut *db)
        .await?;
    sqlx::query(
        "INSERT INTO files (client_id, sha256, signers, path, name)
         SELECT DISTINCT ON (h) $1, h, s, p, n
         FROM unnest($2::text[], $3::jsonb[], $4::text[], $5::text[]) AS t(h, s, p, n)
         ORDER BY h ON CONFLICT DO NOTHING",
    )
    .bind(client)
    .bind(&hashes)
    .bind(signers)
    .bind(&paths)
    .bind(&names)
    .execute(&mut *db)
    .await?;
    sqlx::query(
        "INSERT INTO observations (group_id, file_id, device_id, outcome, path, count, first_seen, last_seen)
         SELECT $1, f.id, $2, t.outcome, t.path, t.count, t.first_seen, t.last_seen
         FROM unnest($3::text[], $4::text[], $5::text[], $6::bigint[], $7::timestamptz[], $8::timestamptz[])
           AS t(sha256, outcome, path, count, first_seen, last_seen)
         JOIN files f ON f.client_id = $9 AND f.sha256 = t.sha256
         ON CONFLICT (group_id, file_id, device_id, outcome) DO UPDATE
         SET count = observations.count + excluded.count,
             last_seen = greatest(observations.last_seen, excluded.last_seen),
             received_on = current_date,
             path = excluded.path",
    )
    .bind(group)
    .bind(device)
    .bind(&hashes)
    .bind(events.iter().map(|e| e.outcome.as_str()).collect::<Vec<_>>())
    .bind(&paths)
    .bind(events.iter().map(|e| e.count).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.first_seen).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.last_seen).collect::<Vec<_>>())
    .bind(client)
    .execute(db)
    .await?;
    Ok(())
}

/// Reports about an elevation rule that this group does not have are dropped.
async fn save_elevated(
    db: &mut PgConnection,
    device: &str,
    group: &str,
    events: &[ElevationEvent],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let identities = events
        .iter()
        .map(|e| serde_json::to_value(&e.identity))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let texts = |pick: fn(&ElevationEvent) -> &str| events.iter().map(pick).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO elevation_events
           (rule_id, device_id, id, program, identity, arguments, person, sid, reason, last_seen)
         SELECT t.rule, $2, t.id, t.program, t.identity, t.arguments, t.person, t.sid, t.reason,
           t.at
         FROM unnest($3::text[], $4::text[], $5::text[], $6::jsonb[], $7::text[], $8::text[],
             $9::text[], $10::text[], $11::timestamptz[])
           AS t(rule, id, program, identity, arguments, person, sid, reason, at)
         JOIN elevation_rules r ON r.id = t.rule AND r.group_id = $1
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .bind(device)
    .bind(texts(|e| &e.rule_id))
    .bind(texts(|e| &e.id))
    .bind(texts(|e| &e.program))
    .bind(identities)
    .bind(texts(|e| &e.arguments))
    .bind(texts(|e| &e.person))
    .bind(texts(|e| &e.sid))
    .bind(texts(|e| &e.reason))
    .bind(events.iter().map(|e| e.at).collect::<Vec<_>>())
    .execute(db)
    .await?;
    Ok(())
}

/// Reports about a network rule that this group does not have are dropped.
async fn save_connected(
    db: &mut PgConnection,
    device: &str,
    group: &str,
    events: &[NetworkEvent],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let keys: Vec<Vec<u8>> = events
        .iter()
        .map(|e| {
            let parts = (e.direction, e.outcome, &e.program, e.address, e.port);
            Ok(Sha256::digest(serde_json::to_vec(&parts)?).to_vec())
        })
        .collect::<Result<_>>()?;
    let identities = events
        .iter()
        .map(|e| serde_json::to_value(&e.identity))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let texts = |pick: fn(&NetworkEvent) -> &str| events.iter().map(pick).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO network_events
           (rule_id, device_id, key, direction, outcome, program, identity, address, port,
            count, first_seen, last_seen)
         SELECT t.rule, $2, t.key, min(t.direction), min(t.outcome), min(t.program),
           (array_agg(t.identity))[1], min(t.address), min(t.port), sum(t.count)::bigint,
           min(t.first_seen), max(t.last_seen)
         FROM unnest($3::text[], $4::bytea[], $5::text[], $6::text[], $7::text[], $8::jsonb[],
             $9::text[], $10::integer[], $11::bigint[], $12::timestamptz[], $13::timestamptz[])
           AS t(rule, key, direction, outcome, program, identity, address, port, count,
             first_seen, last_seen)
         JOIN network_rules r ON r.id = t.rule AND r.group_id = $1
         GROUP BY t.rule, t.key
         ON CONFLICT (rule_id, device_id, key) DO UPDATE
         SET count = network_events.count + excluded.count,
             last_seen = greatest(network_events.last_seen, excluded.last_seen)",
    )
    .bind(group)
    .bind(device)
    .bind(texts(|e| &e.rule_id))
    .bind(keys)
    .bind(texts(|e| e.direction.as_str()))
    .bind(texts(|e| e.outcome.as_str()))
    .bind(texts(|e| &e.program))
    .bind(identities)
    .bind(
        events
            .iter()
            .map(|e| e.address.to_string())
            .collect::<Vec<_>>(),
    )
    .bind(events.iter().map(|e| i32::from(e.port)).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.count).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.first_seen).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.last_seen).collect::<Vec<_>>())
    .execute(db)
    .await?;
    Ok(())
}

/// Reports about a storage rule that this group does not have are dropped.
async fn save_stored(
    db: &mut PgConnection,
    device: &str,
    group: &str,
    events: &[StorageEvent],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let keys: Vec<Vec<u8>> = events
        .iter()
        .map(|e| {
            let parts = (e.access, e.outcome, &e.program, &e.sid, &e.target, &e.drive);
            Ok(Sha256::digest(serde_json::to_vec(&parts)?).to_vec())
        })
        .collect::<Result<_>>()?;
    let identities = events
        .iter()
        .map(|e| serde_json::to_value(&e.identity))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let drives = events
        .iter()
        .map(|e| e.drive.as_ref().map(serde_json::to_value).transpose())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let texts = |pick: fn(&StorageEvent) -> &str| events.iter().map(pick).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO storage_events
           (rule_id, device_id, key, access, outcome, program, identity, person, sid, target, drive,
            count, first_seen, last_seen)
         SELECT t.rule, $2, t.key, min(t.access), min(t.outcome), min(t.program),
           (array_agg(t.identity))[1], min(t.person), min(t.sid), min(t.target),
           (array_agg(t.drive))[1], sum(t.count)::bigint, min(t.first_seen), max(t.last_seen)
         FROM unnest($3::text[], $4::bytea[], $5::text[], $6::text[], $7::text[], $8::jsonb[],
             $9::text[], $10::text[], $11::text[], $12::jsonb[], $13::bigint[], $14::timestamptz[],
             $15::timestamptz[])
           AS t(rule, key, access, outcome, program, identity, person, sid, target, drive, count,
             first_seen, last_seen)
         JOIN storage_rules r ON r.id = t.rule AND r.group_id = $1
         GROUP BY t.rule, t.key
         ON CONFLICT (rule_id, device_id, key) DO UPDATE
         SET count = storage_events.count + excluded.count,
             last_seen = greatest(storage_events.last_seen, excluded.last_seen)",
    )
    .bind(group)
    .bind(device)
    .bind(texts(|e| &e.rule_id))
    .bind(keys)
    .bind(texts(|e| e.access.as_str()))
    .bind(texts(|e| e.outcome.as_str()))
    .bind(texts(|e| &e.program))
    .bind(identities)
    .bind(texts(|e| &e.person))
    .bind(texts(|e| &e.sid))
    .bind(texts(|e| &e.target))
    .bind(drives)
    .bind(events.iter().map(|e| e.count).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.first_seen).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.last_seen).collect::<Vec<_>>())
    .execute(db)
    .await?;
    Ok(())
}

/// Reports about a fence that this group does not have are dropped.
async fn save_fenced(
    db: &mut PgConnection,
    device: &str,
    group: &str,
    events: &[FenceEvent],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let keys: Vec<Vec<u8>> = events
        .iter()
        .map(|e| {
            let parts = (e.deed, e.outcome, &e.program, &e.target);
            Ok(Sha256::digest(serde_json::to_vec(&parts)?).to_vec())
        })
        .collect::<Result<_>>()?;
    let started = events
        .iter()
        .map(|e| e.started.as_ref().map(serde_json::to_value).transpose())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let texts = |pick: fn(&FenceEvent) -> &str| events.iter().map(pick).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO fence_events
           (fence_id, device_id, key, deed, outcome, program, target, started, count, first_seen, last_seen)
         SELECT t.fence, $2, t.key, min(t.deed), min(t.outcome), min(t.program), min(t.target),
           (array_agg(t.started))[1], sum(t.count)::bigint, min(t.first_seen), max(t.last_seen)
         FROM unnest($3::text[], $4::bytea[], $5::text[], $6::text[], $7::text[], $8::text[],
             $9::jsonb[], $10::bigint[], $11::timestamptz[], $12::timestamptz[])
           AS t(fence, key, deed, outcome, program, target, started, count, first_seen, last_seen)
         JOIN fences f ON f.id = t.fence AND f.group_id = $1
         GROUP BY t.fence, t.key
         ON CONFLICT (fence_id, device_id, key) DO UPDATE
         SET count = fence_events.count + excluded.count,
             last_seen = greatest(fence_events.last_seen, excluded.last_seen)",
    )
    .bind(group)
    .bind(device)
    .bind(texts(|e| &e.fence_id))
    .bind(keys)
    .bind(texts(|e| e.deed.as_str()))
    .bind(texts(|e| e.outcome.as_str()))
    .bind(texts(|e| &e.program))
    .bind(texts(|e| &e.target))
    .bind(started)
    .bind(events.iter().map(|e| e.count).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.first_seen).collect::<Vec<_>>())
    .bind(events.iter().map(|e| e.last_seen).collect::<Vec<_>>())
    .execute(db)
    .await?;
    Ok(())
}
