//! What the admin screen calls.

use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, header, request::Parts},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use proto::{
    fence::{Deed, Fence, Identity},
    policy::{File, Mode, Rule, Signer},
    sign::Purpose,
    storage::{Kind, StorageRule, Use},
    wire::Drive,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, types::Json as Db};

use crate::{
    App, audit,
    device_api::clean,
    error::{Error, Result, forbidden, missing, unauthorized},
    rule_sets,
    store::{Limit, Scope, hash_secret, new_secret},
};

const COOKIE: &str = "allowlist_session";
const SESSION_HOURS: i32 = 8;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer,
    Approver,
    Admin,
}

/// The signed-in person, holding at least role `R`.
struct Actor {
    name: String,
    role: Role,
}

impl Actor {
    fn needs(&self, role: Role) -> Result<&str> {
        if self.role < role {
            return Err(forbidden("your role does not allow that"));
        }
        Ok(&self.name)
    }
}

/// Blocks other websites from acting through an admin's browser. A page on
/// another site cannot set this header without permission that is never given.
fn check_same_site(headers: &HeaderMap) -> Result<()> {
    if headers
        .get("x-allowlist-admin")
        .is_some_and(|value| value == "1")
    {
        return Ok(());
    }
    Err(forbidden("this request did not come from the admin screen"))
}

fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

impl FromRequestParts<Arc<App>> for Actor {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self> {
        if parts.method != Method::GET {
            check_same_site(&parts.headers)?;
        }
        let secret =
            session_cookie(&parts.headers).ok_or_else(|| unauthorized("please sign in"))?;
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT a.name, a.role FROM sessions s JOIN admins a ON a.name = s.admin
             WHERE s.token_hash=$1 AND s.expires_at > now() AND NOT a.disabled",
        )
        .bind(hash_secret(secret))
        .fetch_optional(&app.store.db)
        .await?;
        let (name, role) = row.ok_or_else(|| unauthorized("please sign in again"))?;
        let role = match role.as_str() {
            "admin" => Role::Admin,
            "approver" => Role::Approver,
            _ => Role::Viewer,
        };
        Ok(Self { name, role })
    }
}

type Shared = State<Arc<App>>;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/groups", get(list_groups).post(create_group))
        .route("/groups/{id}/rules", get(list_rules).post(add_rules))
        .route("/rules/windows", get(windows_rules))
        .route("/groups/{id}/fences", get(list_fences).post(save_fence))
        .route("/fences/{id}/events", get(list_fence_events))
        .route("/fences/{id}/revoke", post(revoke_limit::<Fence>))
        .route(
            "/groups/{id}/storage",
            get(list_storage_rules).post(save_storage_rule),
        )
        .route("/storage/{id}/events", get(list_storage_events))
        .route("/storage/{id}/revoke", post(revoke_limit::<StorageRule>))
        .route("/groups/{id}/versions", get(list_versions))
        .route("/groups/{id}/unapproved", get(list_unapproved))
        .route("/groups/{id}/mode", post(set_mode))
        .route("/groups/{id}/protect", post(set_protect))
        .route("/groups/{id}/rollback", post(rollback))
        .route("/groups/{id}/tokens", post(create_token))
        .route("/rules/{id}/revoke", post(revoke_rule))
        .route("/devices", get(list_devices))
        .route("/devices/{id}/revoke", post(revoke_device))
        .route("/devices/{id}/recovery", post(recovery))
        .route("/devices/{id}/unlock", post(unlock))
        .route("/requests", get(list_requests))
        .route("/requests/{device}/{id}/decide", post(decide))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(verify_audit))
}

fn done() -> Json<Value> {
    Json(json!({"ok": true}))
}

// ---- signing in ----

#[derive(Deserialize)]
struct Login {
    token: String,
}

fn set_cookie(
    app: &App,
    value: &str,
    seconds: i32,
) -> Result<[(header::HeaderName, HeaderValue); 1]> {
    let secure = if app.secure_cookies { "; Secure" } else { "" };
    let text = format!(
        "{COOKIE}={value}; Path=/admin; Max-Age={seconds}; HttpOnly; SameSite=Strict{secure}"
    );
    Ok([(header::SET_COOKIE, HeaderValue::from_str(&text)?)])
}

async fn login(
    State(app): Shared,
    headers: HeaderMap,
    Json(input): Json<Login>,
) -> Result<impl axum::response::IntoResponse> {
    check_same_site(&headers)?;
    let (secret, hash) = new_secret();
    let mut tx = app.store.db.begin().await?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT name, role FROM admins WHERE token_hash=$1 AND NOT disabled")
            .bind(hash_secret(input.token.trim()))
            .fetch_optional(&mut *tx)
            .await?;
    let (name, role) = row.ok_or_else(|| unauthorized("that access token is not valid"))?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO sessions VALUES ($1, $2, now() + make_interval(hours => $3))")
        .bind(hash)
        .bind(&name)
        .bind(SESSION_HOURS)
        .execute(&mut *tx)
        .await?;
    audit::record(&mut tx, &name, "admin.login", &name, json!({})).await?;
    tx.commit().await?;
    Ok((
        set_cookie(&app, &secret, SESSION_HOURS * 3600)?,
        Json(json!({"name": name, "role": role})),
    ))
}

async fn logout(
    State(app): Shared,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse> {
    check_same_site(&headers)?;
    if let Some(secret) = session_cookie(&headers) {
        sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
            .bind(hash_secret(secret))
            .execute(&app.store.db)
            .await?;
    }
    Ok((set_cookie(&app, "", 0)?, done()))
}

async fn me(actor: Actor) -> Json<Value> {
    let role = match actor.role {
        Role::Viewer => "viewer",
        Role::Approver => "approver",
        Role::Admin => "admin",
    };
    Json(json!({"name": actor.name, "role": role}))
}

// ---- lists ----

/// Turns a query's rows into a JSON list of objects named by column.
macro_rules! list {
    ($app:expr, $sql:literal $(, $value:expr)*) => {{
        let (rows,): (Value,) = sqlx::query_as(concat!(
            "SELECT coalesce(json_agg(t), '[]'::json) FROM (", $sql, ") t"
        ))
        $(.bind($value))*
        .fetch_one(&$app.store.db)
        .await?;
        Ok(Json(rows))
    }};
}

async fn list_groups(State(app): Shared, _: Actor) -> Result<Json<Value>> {
    list!(
        app,
        "SELECT g.id, g.name, g.lab, g.mode, g.protect, g.current_version,
           (SELECT count(*) FROM rules r WHERE r.group_id = g.id AND r.revoked_at IS NULL) AS rules,
           (SELECT count(*) FROM fences f WHERE f.group_id = g.id AND f.revoked_at IS NULL) AS fences,
           (SELECT count(*) FROM storage_rules s WHERE s.group_id = g.id AND s.revoked_at IS NULL) AS storage_rules,
           count(d.id) AS devices,
           count(d.id) FILTER (WHERE d.applied_version = g.current_version) AS up_to_date,
           count(d.id) FILTER (WHERE d.last_seen IS NULL OR d.last_seen < now() - interval '1 day') AS silent
         FROM groups g LEFT JOIN devices d ON d.group_id = g.id AND d.revoked_at IS NULL
         GROUP BY g.id ORDER BY g.name"
    )
}

async fn list_rules(
    State(app): Shared,
    _: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    list!(
        app,
        "SELECT id, body, created_by, created_at FROM rules
         WHERE group_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC, id LIMIT 500",
        group
    )
}

async fn list_fences(
    State(app): Shared,
    _: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    list!(
        app,
        "SELECT id, body, created_by, created_at FROM fences
         WHERE group_id = $1 AND revoked_at IS NULL ORDER BY body->>'name', id",
        group
    )
}

#[derive(Serialize, FromRow)]
struct Refused {
    deed: String,
    program: String,
    target: String,
    started: Option<Db<Identity>>,
    /// Whether any computer really refused it.
    blocked: bool,
    devices: i64,
    count: i64,
    last_seen: DateTime<Utc>,
}

/// What a fence refused, or would have, as far as it still would.
async fn list_fence_events(
    State(app): Shared,
    _: Actor,
    Path(id): Path<String>,
) -> Result<Json<Vec<Refused>>> {
    let row: Option<(Db<Fence>,)> = sqlx::query_as("SELECT body FROM fences WHERE id=$1")
        .bind(&id)
        .fetch_optional(&app.store.db)
        .await?;
    let (fence,) = row.ok_or_else(|| missing("no such fence"))?;
    let mut refused: Vec<Refused> = sqlx::query_as(
        "SELECT deed, program, target, (array_agg(started))[1] AS started,
           bool_or(outcome = 'blocked') AS blocked, count(DISTINCT device_id) AS devices,
           sum(count)::bigint AS count, max(last_seen) AS last_seen
         FROM fence_events WHERE fence_id = $1
         GROUP BY deed, program, target
         ORDER BY devices DESC, count DESC, target LIMIT 2000",
    )
    .bind(&id)
    .fetch_all(&app.store.db)
    .await?;
    refused.retain(|row| {
        serde_json::from_value::<Deed>(row.deed.clone().into()).is_ok_and(|deed| {
            !fence.permits(
                deed,
                &row.target,
                row.started.as_ref().map(|started| &started.0),
            )
        })
    });
    Ok(Json(refused))
}

async fn list_storage_rules(
    State(app): Shared,
    _: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    list!(
        app,
        "SELECT id, body, created_by, created_at FROM storage_rules
         WHERE group_id = $1 AND revoked_at IS NULL ORDER BY body->>'name', id",
        group
    )
}

#[derive(Serialize, FromRow)]
struct RefusedStorage {
    access: String,
    program: String,
    identity: Db<Identity>,
    person: String,
    sid: String,
    target: String,
    drive: Option<Db<Drive>>,
    /// Whether any computer really refused it.
    blocked: bool,
    devices: i64,
    count: i64,
    last_seen: DateTime<Utc>,
}

/// What a storage rule refused, or would have, as far as it still would.
async fn list_storage_events(
    State(app): Shared,
    _: Actor,
    Path(id): Path<String>,
) -> Result<Json<Vec<RefusedStorage>>> {
    let row: Option<(Db<StorageRule>,)> =
        sqlx::query_as("SELECT body FROM storage_rules WHERE id=$1")
            .bind(&id)
            .fetch_optional(&app.store.db)
            .await?;
    let (rule,) = row.ok_or_else(|| missing("no such storage rule"))?;
    let mut refused: Vec<RefusedStorage> = sqlx::query_as(
        "SELECT access, program, (array_agg(identity))[1] AS identity, person, sid, target, drive,
           bool_or(outcome = 'blocked') AS blocked, count(DISTINCT device_id) AS devices,
           sum(count)::bigint AS count, max(last_seen) AS last_seen
         FROM storage_events WHERE rule_id = $1
         GROUP BY access, program, person, sid, target, drive
         ORDER BY devices DESC, count DESC, target LIMIT 2000",
    )
    .bind(&id)
    .fetch_all(&app.store.db)
    .await?;
    refused.retain(|row| {
        let Ok(access) = serde_json::from_value(row.access.clone().into()) else {
            return false;
        };
        let act = Use {
            on: match row.drive {
                Some(_) => Kind::Drives,
                None => Kind::Shares,
            },
            access,
            place: Some(match &row.drive {
                Some(drive) => &drive.serial,
                None => &row.target,
            }),
        };
        // Which groups the person is in is not known here.
        let is = |name: &str| {
            let name = name.trim().to_lowercase();
            (name == row.sid.to_lowercase() || name == row.person.to_lowercase()).then_some(true)
        };
        rule.refuses(act, is, &row.identity.name, || row.identity.file.as_ref())
    });
    Ok(Json(refused))
}

async fn list_versions(
    State(app): Shared,
    _: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    list!(
        app,
        "SELECT version, reason, created_by, created_at FROM policies
         WHERE group_id = $1 ORDER BY version DESC LIMIT 50",
        group
    )
}

async fn list_devices(
    State(app): Shared,
    _: Actor,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>> {
    let text = |name: &str| query.get(name).cloned().unwrap_or_default();
    let search = text("search")
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    list!(
        app,
        "SELECT d.id, d.hostname, d.platform, d.lab, d.agent_version, d.applied_version,
           d.applied_mode, d.driver, d.protection, d.last_error, d.duplicate_at, d.last_seen, d.revoked_at,
           g.name AS group_name, g.current_version
         FROM devices d JOIN groups g ON g.id = d.group_id
         WHERE d.id > $1 AND ($2 = '' OR d.group_id = $2)
           AND ($3 = '' OR d.hostname ILIKE '%' || $3 || '%')
         ORDER BY d.id LIMIT 100",
        text("after"),
        text("group"),
        search
    )
}

async fn list_requests(
    State(app): Shared,
    _: Actor,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>> {
    if query
        .get("status")
        .is_some_and(|status| status == "decided")
    {
        return list!(
            app,
            "SELECT r.*, d.hostname, g.name AS group_name
             FROM access_requests r JOIN devices d ON d.id = r.device_id
               JOIN groups g ON g.id = r.group_id
             WHERE r.status <> 'pending' ORDER BY r.decided_at DESC LIMIT 100"
        );
    }
    list!(
        app,
        "SELECT r.*, d.hostname, g.name AS group_name
         FROM access_requests r JOIN devices d ON d.id = r.device_id
           JOIN groups g ON g.id = r.group_id
         WHERE r.status = 'pending' ORDER BY r.created_at LIMIT 100"
    )
}

async fn list_audit(
    State(app): Shared,
    _: Actor,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>> {
    let before: i64 = query
        .get("before")
        .and_then(|text| text.parse().ok())
        .unwrap_or(i64::MAX);
    list!(
        app,
        "SELECT seq, at, actor, action, target, detail FROM audit_log
         WHERE seq < $1 ORDER BY seq DESC LIMIT 100",
        before
    )
}

async fn verify_audit(State(app): Shared, _: Actor) -> Result<Json<audit::Check>> {
    Ok(Json(audit::verify(&app.store.db).await?))
}

/// Ready-made rules for Windows itself. An admin picks which ones to add.
async fn windows_rules(_: Actor) -> Result<Json<Vec<Rule>>> {
    Ok(Json(rule_sets::windows()?))
}

#[derive(Serialize, FromRow)]
struct Unapproved {
    sha256: String,
    name: String,
    signers: Db<Vec<Signer>>,
    path: String,
    devices: i64,
    runs: i64,
    last_seen: DateTime<Utc>,
    /// Whether a deny rule covers it, so that no allow rule can help.
    #[sqlx(skip)]
    denied: bool,
}

/// Files seen in a group that its current policy would not allow, most
/// widespread first.
async fn list_unapproved(
    State(app): Shared,
    _: Actor,
    Path(group): Path<String>,
) -> Result<Json<Vec<Unapproved>>> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT current_version FROM groups WHERE id=$1")
        .bind(&group)
        .fetch_optional(&app.store.db)
        .await?;
    let (version,) = row.ok_or_else(|| missing("no such group"))?;
    let envelope = app.store.envelope(&group, version).await?;
    let bundle = app.store.key.public().open_policy(&envelope)?;
    let mut files: Vec<Unapproved> = sqlx::query_as(
        "SELECT f.sha256, f.name, f.signers, min(o.path) AS path, count(DISTINCT o.device_id) AS devices,
           sum(o.count)::bigint AS runs, max(o.last_seen) AS last_seen
         FROM observations o JOIN files f ON f.id = o.file_id
         WHERE o.group_id = $1 AND NOT EXISTS (
           SELECT 1 FROM rules r WHERE r.group_id = $1 AND r.revoked_at IS NULL
             AND r.body->>'kind' = 'hash' AND r.body->>'sha256' = f.sha256)
         GROUP BY f.id ORDER BY devices DESC, runs DESC, f.id LIMIT 50000",
    )
    .bind(&group)
    .fetch_all(&app.store.db)
    .await?;
    // The query already left out files with their own rule. This leaves out the
    // ones a publisher rule covers.
    files.retain_mut(|file| {
        let decision = bundle.evaluate(&File {
            sha256: file.sha256.clone(),
            name: file.name.clone(),
            signers: file.signers.0.clone(),
        });
        file.denied = !decision.allowed && decision.rule_id.is_some();
        !decision.allowed
    });
    files.truncate(1000);
    Ok(Json(files))
}

// ---- changes ----

#[derive(Deserialize)]
struct NewGroup {
    name: String,
    #[serde(default)]
    lab: bool,
}

async fn create_group(
    State(app): Shared,
    actor: Actor,
    Json(input): Json<NewGroup>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Admin)?;
    let id = app
        .store
        .create_group(actor, &input.name, input.lab)
        .await?;
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
struct NewMode {
    mode: Mode,
}

async fn set_mode(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewMode>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Admin)?;
    app.store.set_mode(actor, &group, input.mode).await?;
    Ok(done())
}

#[derive(Deserialize)]
struct NewProtect {
    protect: bool,
}

async fn set_protect(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewProtect>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Admin)?;
    app.store.set_protect(actor, &group, input.protect).await?;
    Ok(done())
}

#[derive(Deserialize)]
struct NewRules {
    rules: Vec<Rule>,
}

async fn add_rules(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewRules>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Approver)?;
    app.store.add_rules(actor, &group, input.rules).await?;
    Ok(done())
}

#[derive(Deserialize)]
struct Rollback {
    version: i64,
}

async fn rollback(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<Rollback>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Admin)?;
    app.store.rollback(actor, &group, input.version).await?;
    Ok(done())
}

#[derive(Deserialize)]
struct NewToken {
    uses: i32,
    hours: i32,
}

async fn create_token(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewToken>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Admin)?;
    let token = app
        .store
        .create_token(actor, &group, input.uses, input.hours)
        .await?;
    Ok(Json(json!({"token": token})))
}

async fn revoke_rule(
    State(app): Shared,
    actor: Actor,
    Path(rule): Path<String>,
) -> Result<Json<Value>> {
    app.store
        .revoke_rule(actor.needs(Role::Approver)?, &rule)
        .await?;
    Ok(done())
}

#[derive(Deserialize)]
struct NewFence {
    fence: Fence,
    /// The fence that this one takes the place of.
    replaces: Option<String>,
}

async fn save_fence(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewFence>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Approver)?;
    let id = app
        .store
        .save_limit(actor, &group, input.fence, input.replaces.as_deref())
        .await?;
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
struct NewStorageRule {
    rule: StorageRule,
    /// The rule that this one takes the place of.
    replaces: Option<String>,
}

async fn save_storage_rule(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewStorageRule>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Approver)?;
    let id = app
        .store
        .save_limit(actor, &group, input.rule, input.replaces.as_deref())
        .await?;
    Ok(Json(json!({"id": id})))
}

async fn revoke_limit<L: Limit>(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    app.store
        .revoke_limit::<L>(actor.needs(Role::Approver)?, &id)
        .await?;
    Ok(done())
}

async fn revoke_device(
    State(app): Shared,
    actor: Actor,
    Path(device): Path<String>,
) -> Result<Json<Value>> {
    app.store
        .revoke_device(actor.needs(Role::Admin)?, &device)
        .await?;
    Ok(done())
}

#[derive(Deserialize)]
struct Challenge {
    challenge: String,
}

async fn recovery(
    State(app): Shared,
    actor: Actor,
    Path(device): Path<String>,
    Json(input): Json<Challenge>,
) -> Result<Json<Value>> {
    code(&app, &actor, Purpose::Recovery, &device, &input).await
}

async fn unlock(
    State(app): Shared,
    actor: Actor,
    Path(device): Path<String>,
    Json(input): Json<Challenge>,
) -> Result<Json<Value>> {
    code(&app, &actor, Purpose::Unlock, &device, &input).await
}

async fn code(
    app: &App,
    actor: &Actor,
    purpose: Purpose,
    device: &str,
    input: &Challenge,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Admin)?;
    let code = app
        .store
        .code(actor, purpose, device, &input.challenge)
        .await?;
    Ok(Json(json!({ "code": code })))
}

#[derive(Deserialize)]
struct Decision {
    /// Leave out to deny.
    approve: Option<Scope>,
    #[serde(default)]
    note: String,
}

async fn decide(
    State(app): Shared,
    actor: Actor,
    Path((device, id)): Path<(String, String)>,
    Json(input): Json<Decision>,
) -> Result<Json<Value>> {
    let actor = actor.needs(Role::Approver)?;
    app.store
        .decide(actor, &device, &id, input.approve, &clean(&input.note, 500))
        .await?;
    Ok(done())
}
