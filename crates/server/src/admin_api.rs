//! What the admin screen calls.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, header, request::Parts},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use proto::{
    elevation::ElevationRule,
    fence::{Deed, Fence, Identity},
    network::{Connection, Direction, NetworkRule},
    policy::{Action, File, Match, Mode, Rule, Signer},
    remote::RemoteRule,
    sign::Purpose,
    storage::{Kind, StorageRule, Use},
    web::{self, Category, WebRule},
    wire::Drive,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, types::Json as Db};

use crate::{
    App,
    audit::{self, SERVICE},
    dangers,
    device_api::clean,
    error::{Error, Result, bad, forbidden, missing, unauthorized},
    remote, rule_sets,
    sites::WAIT,
    store::{Access, Role, Scope, hash_secret, new_secret},
};

const COOKIE: &str = "allowlist_session";
const SESSION_HOURS: i32 = 8;

/// The signed-in person.
struct Actor {
    name: String,
    access: Access,
}

/// What the routes name by an id, and the table it is in.
#[derive(Clone, Copy)]
enum Thing {
    Group,
    Rule,
    Fence,
    StorageRule,
    NetworkRule,
    ElevationRule,
    WebRule,
    RemoteRule,
    Computer,
}

impl Actor {
    /// For what is not about one client.
    fn everywhere(&self, role: Role) -> Result<&str> {
        self.enough(self.access.role, role)
    }

    fn enough(&self, has: Option<Role>, needs: Role) -> Result<&str> {
        if has < Some(needs) {
            return Err(forbidden("your role does not allow that"));
        }
        Ok(&self.name)
    }

    /// To someone with no role there, a client and all it has do not exist.
    fn at(&self, client: &str, role: Role) -> Result<&str> {
        let has = self.access.at(client);
        if has.is_none() {
            return Err(missing("no such client"));
        }
        self.enough(has, role)
    }

    /// Every route that takes an id goes through here before anything else.
    async fn on(&self, app: &App, thing: Thing, id: &str, role: Role) -> Result<&str> {
        let (table, word) = match thing {
            Thing::Group => ("groups", "group"),
            Thing::Rule => ("rules", "rule"),
            Thing::Fence => ("fences", "fence"),
            Thing::StorageRule => ("storage_rules", "storage rule"),
            Thing::NetworkRule => ("network_rules", "network rule"),
            Thing::ElevationRule => ("elevation_rules", "elevation rule"),
            Thing::WebRule => ("web_rules", "web rule"),
            Thing::RemoteRule => ("remote_rules", "remote access rule"),
            Thing::Computer => ("devices", "computer"),
        };
        let sql = match thing {
            Thing::Group => "SELECT client_id FROM groups WHERE id=$1".into(),
            _ => format!(
                "SELECT g.client_id FROM {table} t JOIN groups g ON g.id = t.group_id WHERE t.id=$1"
            ),
        };
        let row: Option<(String,)> = sqlx::query_as(&sql)
            .bind(id)
            .fetch_optional(&app.store.db)
            .await?;
        let has = row.and_then(|(client,)| self.access.at(&client));
        if has.is_none() {
            return Err(missing(format!("no such {word}")));
        }
        self.enough(has, role)
    }

    /// The clients that a list is about: the one it asks for, or else all that
    /// this person can see. `None` stands for every client.
    fn sees(&self, query: &HashMap<String, String>) -> Result<Option<Vec<String>>> {
        if let Some(client) = query.get("client").filter(|client| !client.is_empty()) {
            self.at(client, Role::Viewer)?;
            return Ok(Some(vec![client.clone()]));
        }
        Ok(match self.access.role {
            Some(_) => None,
            None => Some(self.access.clients.keys().cloned().collect()),
        })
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
        let row: Option<(String, Db<Access>)> = sqlx::query_as(
            "SELECT a.name, json_build_object('role', a.role, 'clients', coalesce(
                 (SELECT json_object_agg(r.client_id, r.role) FROM client_roles r WHERE r.admin = a.name),
                 '{}'::json)) AS access
             FROM sessions s JOIN admins a ON a.name = s.admin
             WHERE s.token_hash=$1 AND s.expires_at > now() AND NOT a.disabled",
        )
        .bind(hash_secret(secret))
        .fetch_optional(&app.store.db)
        .await?;
        let (name, Db(access)) = row.ok_or_else(|| unauthorized("please sign in again"))?;
        Ok(Self { name, access })
    }
}

type Shared = State<Arc<App>>;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/clients", get(list_clients).post(create_client))
        .route("/people", get(list_people).post(add_person))
        .route("/people/{name}/access", post(set_access))
        .route("/people/{name}/token", post(new_person_token))
        .route("/people/{name}/disable", post(disable_person))
        .route("/groups", get(list_groups).post(create_group))
        .route(
            "/groups/{id}/unapproved/{sha256}/program",
            get(preview_program).post(approve_program),
        )
        .route("/groups/{id}/rules", get(list_rules).post(add_rules))
        .route("/rules/windows", get(windows_rules))
        .route("/groups/{id}/fences", get(list_fences).post(save_fence))
        .route("/fences/{id}/events", get(list_fence_events))
        .route("/fences/{id}/revoke", post(revoke_fence))
        .route(
            "/groups/{id}/storage",
            get(list_storage_rules).post(save_storage_rule),
        )
        .route("/storage/{id}/events", get(list_storage_events))
        .route("/storage/{id}/revoke", post(revoke_storage_rule))
        .route(
            "/groups/{id}/network",
            get(list_network_rules).post(save_network_rule),
        )
        .route("/network/{id}/events", get(list_network_events))
        .route("/network/{id}/revoke", post(revoke_network_rule))
        .route(
            "/groups/{id}/elevation",
            get(list_elevation_rules).post(save_elevation_rule),
        )
        .route("/elevation/{id}/events", get(list_elevation_events))
        .route("/elevation/{id}/revoke", post(revoke_elevation_rule))
        .route("/web/categories", get(list_categories))
        .route("/dangers", get(list_dangers).post(allow_danger))
        .route("/dangers/{name}/revoke", post(revoke_danger))
        .route("/groups/{id}/web", get(list_web_rules).post(save_web_rule))
        .route("/groups/{id}/sites", get(list_sites))
        .route("/web/{id}/events", get(list_web_events))
        .route("/web/{id}/revoke", post(revoke_web_rule))
        .route(
            "/groups/{id}/remote",
            get(list_remote_rules).post(save_remote_rule),
        )
        .route("/remote/{id}/events", get(list_remote_events))
        .route("/remote/{id}/revoke", post(revoke_remote_rule))
        .route("/groups/{id}/versions", get(list_versions))
        .route("/groups/{id}/unapproved", get(list_unapproved))
        .route("/groups/{id}/macros-refused", get(macros_refused))
        .route("/groups/{id}/mode", post(set_mode))
        .route("/groups/{id}/protect", post(set_protect))
        .route("/groups/{id}/macros", post(set_macros))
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
    let row: Option<(String,)> =
        sqlx::query_as("SELECT name FROM admins WHERE token_hash=$1 AND NOT disabled")
            .bind(hash_secret(input.token.trim()))
            .fetch_optional(&mut *tx)
            .await?;
    let (name,) = row.ok_or_else(|| unauthorized("that access token is not valid"))?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO sessions VALUES ($1, $2, now() + make_interval(hours => $3))")
        .bind(hash)
        .bind(&name)
        .bind(SESSION_HOURS)
        .execute(&mut *tx)
        .await?;
    audit::record(&mut tx, SERVICE, &name, "admin.login", &name, json!({})).await?;
    tx.commit().await?;
    Ok((set_cookie(&app, &secret, SESSION_HOURS * 3600)?, done()))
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

/// Who is signed in, and the clients they can see with what they may do there.
async fn me(State(app): Shared, actor: Actor) -> Result<Json<Value>> {
    let clients: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, name FROM clients WHERE $1::text[] IS NULL OR id = ANY($1) ORDER BY name",
    )
    .bind(actor.sees(&HashMap::new())?)
    .fetch_all(&app.store.db)
    .await?;
    let clients: Vec<_> = clients
        .into_iter()
        .map(|(id, name)| json!({"role": actor.access.at(&id), "id": id, "name": name}))
        .collect();
    Ok(Json(
        json!({"name": actor.name, "role": actor.access.role, "clients": clients}),
    ))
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

async fn list_clients(State(app): Shared, actor: Actor) -> Result<Json<Value>> {
    list!(
        app,
        "SELECT c.id, c.name,
           (SELECT count(*) FROM groups g WHERE g.client_id = c.id) AS groups,
           count(d.id) AS devices,
           count(d.id) FILTER (WHERE d.last_seen IS NULL OR d.last_seen < now() - interval '1 day') AS silent,
           (SELECT count(*) FROM access_requests r JOIN groups g ON g.id = r.group_id
            WHERE g.client_id = c.id AND r.status = 'pending') AS requests
         FROM clients c LEFT JOIN groups g ON g.client_id = c.id
           LEFT JOIN devices d ON d.group_id = g.id AND d.revoked_at IS NULL
         WHERE $1::text[] IS NULL OR c.id = ANY($1)
         GROUP BY c.id ORDER BY c.name",
        actor.sees(&HashMap::new())?
    )
}

async fn list_people(State(app): Shared, actor: Actor) -> Result<Json<Value>> {
    actor.everywhere(Role::Admin)?;
    list!(
        app,
        "SELECT a.name, a.role, a.disabled, coalesce(
             (SELECT json_object_agg(r.client_id, r.role) FROM client_roles r WHERE r.admin = a.name),
             '{}'::json) AS clients
         FROM admins a ORDER BY a.name"
    )
}

async fn list_groups(
    State(app): Shared,
    actor: Actor,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>> {
    list!(
        app,
        "SELECT g.id, g.client_id, c.name AS client_name, g.name, g.lab, g.mode, g.protect, g.macros_off, g.current_version,
           (SELECT count(*) FROM rules r WHERE r.group_id = g.id AND r.revoked_at IS NULL) AS rules,
           (SELECT count(*) FROM fences f WHERE f.group_id = g.id AND f.revoked_at IS NULL) AS fences,
           (SELECT count(*) FROM storage_rules s WHERE s.group_id = g.id AND s.revoked_at IS NULL) AS storage_rules,
           (SELECT count(*) FROM network_rules n WHERE n.group_id = g.id AND n.revoked_at IS NULL) AS network_rules,
           (SELECT count(*) FROM elevation_rules e WHERE e.group_id = g.id AND e.revoked_at IS NULL) AS elevation_rules,
           (SELECT count(*) FROM web_rules w WHERE w.group_id = g.id AND w.revoked_at IS NULL) AS web_rules,
           count(d.id) AS devices,
           count(d.id) FILTER (WHERE d.applied_version = g.current_version) AS up_to_date,
           count(d.id) FILTER (WHERE d.last_seen IS NULL OR d.last_seen < now() - interval '1 day') AS silent
         FROM groups g JOIN clients c ON c.id = g.client_id
           LEFT JOIN devices d ON d.group_id = g.id AND d.revoked_at IS NULL
         WHERE $1::text[] IS NULL OR g.client_id = ANY($1)
         GROUP BY g.id, c.id ORDER BY c.name, g.name",
        actor.sees(&query)?
    )
}

async fn list_rules(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    list!(
        app,
        "SELECT id, body, created_by, created_at FROM rules
         WHERE group_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC, id LIMIT 500",
        group
    )
}

async fn list_fences(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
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
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Vec<Refused>>> {
    actor.on(&app, Thing::Fence, &id, Role::Viewer).await?;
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
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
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
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Vec<RefusedStorage>>> {
    actor
        .on(&app, Thing::StorageRule, &id, Role::Viewer)
        .await?;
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

async fn list_network_rules(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    list!(
        app,
        "SELECT id, body, created_by, created_at FROM network_rules
         WHERE group_id = $1 AND revoked_at IS NULL ORDER BY body->>'name', id",
        group
    )
}

#[derive(Serialize, FromRow)]
struct RefusedConnection {
    direction: String,
    program: String,
    identity: Db<Identity>,
    address: String,
    port: i32,
    /// Whether any computer really refused it.
    blocked: bool,
    devices: i64,
    count: i64,
    last_seen: DateTime<Utc>,
}

/// What a network rule refused, or would have, as far as it still would.
async fn list_network_events(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Vec<RefusedConnection>>> {
    actor
        .on(&app, Thing::NetworkRule, &id, Role::Viewer)
        .await?;
    let row: Option<(Db<NetworkRule>,)> =
        sqlx::query_as("SELECT body FROM network_rules WHERE id=$1")
            .bind(&id)
            .fetch_optional(&app.store.db)
            .await?;
    let (rule,) = row.ok_or_else(|| missing("no such network rule"))?;
    let mut refused: Vec<RefusedConnection> = sqlx::query_as(
        "SELECT direction, program, (array_agg(identity))[1] AS identity, address, port,
           bool_or(outcome = 'blocked') AS blocked, count(DISTINCT device_id) AS devices,
           sum(count)::bigint AS count, max(last_seen) AS last_seen
         FROM network_events WHERE rule_id = $1
         GROUP BY direction, program, address, port
         ORDER BY devices DESC, count DESC, address, port LIMIT 2000",
    )
    .bind(&id)
    .fetch_all(&app.store.db)
    .await?;
    refused.retain(|row| {
        let (Ok(address), Ok(port)) = (row.address.parse(), u16::try_from(row.port)) else {
            return false;
        };
        let connection = Connection {
            direction: if row.direction == Direction::In.as_str() {
                Direction::In
            } else {
                Direction::Out
            },
            address,
            port,
        };
        rule.refuses(&connection, &row.identity.name, || {
            row.identity.file.as_ref()
        })
    });
    Ok(Json(refused))
}

async fn list_elevation_rules(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    list!(
        app,
        "SELECT id, body, created_by, created_at FROM elevation_rules
         WHERE group_id = $1 AND revoked_at IS NULL ORDER BY body->>'name', id",
        group
    )
}

/// Who started something with administrator rights under a rule.
async fn list_elevation_events(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    actor
        .on(&app, Thing::ElevationRule, &id, Role::Viewer)
        .await?;
    list!(
        app,
        "SELECT e.program, e.identity, e.arguments, e.person, e.sid, e.reason, d.hostname,
           e.last_seen AS at
         FROM elevation_events e JOIN devices d ON d.id = e.device_id
         WHERE e.rule_id = $1 ORDER BY e.last_seen DESC, e.id LIMIT 1000",
        id
    )
}

async fn list_categories(State(app): Shared, _: Actor) -> Result<Json<Value>> {
    let dangers = dangers::state(&app.store.db).await?;
    let all = Category::ALL.iter().map(|one| {
        let about = match one {
            Category::Dangerous => format!("{}. {dangers}", one.about()),
            _ => one.about().into(),
        };
        json!({"id": one, "about": about})
    });
    Ok(Json(all.collect()))
}

/// What was taken off the lists of dangerous sites. This is about all clients, so only
/// staff for all of them get to see or change it.
async fn list_dangers(State(app): Shared, actor: Actor) -> Result<Json<Value>> {
    actor.everywhere(Role::Viewer)?;
    let state = dangers::state(&app.store.db).await?;
    let exceptions = dangers::list_exceptions(&app.store.db).await?;
    Ok(Json(json!({"state": state, "exceptions": exceptions})))
}

#[derive(Deserialize)]
struct AllowDanger {
    name: String,
    reason: String,
}

async fn allow_danger(
    State(app): Shared,
    actor: Actor,
    Json(body): Json<AllowDanger>,
) -> Result<Json<Value>> {
    let actor = actor.everywhere(Role::Admin)?;
    dangers::add_exception(&app.store.db, actor, &body.name, &body.reason).await?;
    Ok(Json(json!({})))
}

async fn revoke_danger(
    State(app): Shared,
    actor: Actor,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor.everywhere(Role::Admin)?;
    dangers::remove_exception(&app.store.db, actor, &name).await?;
    Ok(Json(json!({})))
}

async fn list_web_rules(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    list!(
        app,
        "SELECT id, body, created_by, created_at FROM web_rules
         WHERE group_id = $1 AND revoked_at IS NULL ORDER BY body->>'name', id",
        group
    )
}

/// The sites that this group's computers visited. A category that this client has
/// to wait for looks the same as one that nobody knows.
async fn list_sites(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    list!(
        app,
        "SELECT v.site, bool_or(v.internal) AS internal, min(s.category) AS category,
           count(*) AS devices, sum(v.count)::bigint AS count, max(v.last_seen) AS last_seen
         FROM web_visits v JOIN groups g ON g.id = v.group_id
         LEFT JOIN client_sites c ON c.client_id = g.client_id AND c.site = v.site
           AND c.added_at < now() - $2::text::interval
         LEFT JOIN sites s ON s.name = c.site
         WHERE v.group_id = $1 GROUP BY v.site
         ORDER BY devices DESC, count DESC, v.site LIMIT 2000",
        group,
        WAIT
    )
}

#[derive(FromRow, Serialize)]
struct RefusedSite {
    host: String,
    category: Option<String>,
    person: String,
    program: String,
    blocked: bool,
    devices: i64,
    count: i64,
    last_seen: DateTime<Utc>,
}

/// What a web rule refused, or would have refused, and still would.
async fn list_web_events(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Vec<RefusedSite>>> {
    actor.on(&app, Thing::WebRule, &id, Role::Viewer).await?;
    let row: Option<(Db<WebRule>,)> = sqlx::query_as("SELECT body FROM web_rules WHERE id=$1")
        .bind(&id)
        .fetch_optional(&app.store.db)
        .await?;
    let (rule,) = row.ok_or_else(|| missing("no such web rule"))?;
    let mut refused: Vec<RefusedSite> = sqlx::query_as(
        "SELECT host, max(category) AS category, max(person) AS person, program,
           bool_or(outcome = 'blocked') AS blocked, count(DISTINCT device_id) AS devices,
           sum(count)::bigint AS count, max(last_seen) AS last_seen
         FROM web_events WHERE rule_id = $1 GROUP BY host, sid, program
         ORDER BY devices DESC, count DESC, host, person LIMIT 2000",
    )
    .bind(&id)
    .fetch_all(&app.store.db)
    .await?;
    let dangerous = |row: &&RefusedSite| row.category.as_deref() == Some("dangerous");
    let hosts = refused
        .iter()
        .filter(dangerous)
        .map(|row| row.host.as_str());
    let opened = dangers::opened_since(&app.store.db, hosts).await?;
    let opened: BTreeSet<String> = opened.into_iter().map(String::from).collect();
    // Nothing inside the network has a category or is refused for the lack of one.
    refused.retain(|row| {
        let category = row.category.as_deref().and_then(|text| text.parse().ok());
        rule.is_about(&web::Visit {
            host: &row.host,
            category: category.filter(|one| *one != Category::Dangerous),
            dangerous: category == Some(Category::Dangerous) && !opened.contains(&row.host),
            internal: web::is_internal(&row.host),
        })
    });
    Ok(Json(refused))
}

async fn list_remote_rules(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    list!(
        app,
        "SELECT r.id, r.body, r.created_by, r.created_at, d.hostname AS gateway,
           d.revoked_at IS NULL AND d.gateway_seen > now() - interval '5 minutes'
             AND d.gateway_relays <> '{}' AS ready
         FROM remote_rules r LEFT JOIN devices d ON d.id = r.body->>'gateway'
         WHERE r.group_id = $1 AND r.revoked_at IS NULL ORDER BY r.body->>'name', r.id",
        group
    )
}

/// Who connected under a remote access rule, or asked to.
async fn list_remote_events(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::RemoteRule, &id, Role::Viewer).await?;
    list!(
        app,
        "SELECT e.person, e.sid, e.program, d.hostname, e.host, e.port, e.refused, e.asked_at,
           e.opened_at, e.ended_at, e.sent, e.received,
           e.ended_at IS NULL AND e.last_seen < now() - interval '5 minutes' AS lost
         FROM remote_events e JOIN devices d ON d.id = e.device_id
         WHERE e.rule_id = $1 ORDER BY e.asked_at DESC, e.id LIMIT 1000",
        id
    )
}

async fn list_versions(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    list!(
        app,
        "SELECT version, reason, created_by, created_at FROM policies
         WHERE group_id = $1 ORDER BY version DESC LIMIT 50",
        group
    )
}

async fn list_devices(
    State(app): Shared,
    actor: Actor,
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
           d.applied_mode, d.driver, d.protection, d.last_error, d.problem, d.problem_at, d.duplicate_at, d.last_seen, d.revoked_at,
           g.name AS group_name, g.current_version, g.client_id, c.name AS client_name
         FROM devices d JOIN groups g ON g.id = d.group_id JOIN clients c ON c.id = g.client_id
         WHERE d.id > $1 AND ($2 = '' OR d.group_id = $2)
           AND ($3 = '' OR d.hostname ILIKE '%' || $3 || '%')
           AND ($4::text[] IS NULL OR g.client_id = ANY($4))
         ORDER BY d.id LIMIT 100",
        text("after"),
        text("group"),
        search,
        actor.sees(&query)?
    )
}

async fn list_requests(
    State(app): Shared,
    actor: Actor,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>> {
    let sees = actor.sees(&query)?;
    if query
        .get("status")
        .is_some_and(|status| status == "decided")
    {
        return list!(
            app,
            "SELECT r.*, d.hostname, g.name AS group_name, g.client_id, c.name AS client_name
             FROM access_requests r JOIN devices d ON d.id = r.device_id
               JOIN groups g ON g.id = r.group_id JOIN clients c ON c.id = g.client_id
             WHERE r.status <> 'pending' AND ($1::text[] IS NULL OR g.client_id = ANY($1))
             ORDER BY r.decided_at DESC LIMIT 100",
            sees
        );
    }
    list!(
        app,
        "SELECT r.*, d.hostname, g.name AS group_name, g.client_id, c.name AS client_name
         FROM access_requests r JOIN devices d ON d.id = r.device_id
           JOIN groups g ON g.id = r.group_id JOIN clients c ON c.id = g.client_id
         WHERE r.status = 'pending' AND ($1::text[] IS NULL OR g.client_id = ANY($1))
         ORDER BY r.created_at LIMIT 100",
        sees
    )
}

/// The client whose log this is about, or else the service's own log.
fn which_log<'a>(actor: &Actor, query: &'a HashMap<String, String>) -> Result<&'a str> {
    match query.get("client").filter(|client| !client.is_empty()) {
        Some(client) => actor.at(client, Role::Viewer).map(|_| client.as_str()),
        None => actor.everywhere(Role::Viewer).map(|_| SERVICE),
    }
}

async fn list_audit(
    State(app): Shared,
    actor: Actor,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>> {
    let client = which_log(&actor, &query)?;
    let before: i64 = query
        .get("before")
        .and_then(|text| text.parse().ok())
        .unwrap_or(i64::MAX);
    list!(
        app,
        "SELECT seq, at, actor, action, target, detail FROM audit_log
         WHERE client_id = $1 AND seq < $2 ORDER BY seq DESC LIMIT 100",
        client,
        before
    )
}

async fn verify_audit(
    State(app): Shared,
    actor: Actor,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<audit::Check>> {
    let client = which_log(&actor, &query)?;
    Ok(Json(audit::verify(&app.store.db, client).await?))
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

/// How many files the query below hands over to be judged.
const MAX_JUDGED: usize = 50_000;

#[derive(Deserialize)]
struct WhichFiles {
    /// Part of the path, recorded name, hash or publisher.
    #[serde(default)]
    search: String,
    #[serde(default)]
    skip: usize,
    #[serde(default = "WhichFiles::usual")]
    limit: usize,
}

impl WhichFiles {
    fn usual() -> usize {
        1000
    }
}

#[derive(Serialize)]
struct UnapprovedPage {
    files: Vec<Unapproved>,
    /// How many there are, also on other pages.
    total: usize,
    /// Whether there may be even more, less widespread ones.
    more: bool,
    /// After how many days without a run a file leaves the list, or 0 for never.
    kept_days: u32,
}

async fn list_unapproved(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Query(which): Query<WhichFiles>,
) -> Result<Json<UnapprovedPage>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    let (files, more) = find_unapproved(&app, &group, which.search.trim()).await?;
    let total = files.len();
    let files = files
        .into_iter()
        .skip(which.skip)
        .take(which.limit.min(10_000))
        .collect();
    Ok(Json(UnapprovedPage {
        files,
        total,
        more,
        kept_days: app.keep_files_days,
    }))
}

/// Files seen in a group that its current policy would not allow, most widespread
/// first, and whether that may not be all.
async fn find_unapproved(app: &App, group: &str, search: &str) -> Result<(Vec<Unapproved>, bool)> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT current_version FROM groups WHERE id=$1")
        .bind(group)
        .fetch_optional(&app.store.db)
        .await?;
    let (version,) = row.ok_or_else(|| missing("no such group"))?;
    let bundle = app.store.bundle(group, version).await?;
    let mut files: Vec<Unapproved> = sqlx::query_as(
        // Counting each computer once in a step of its own takes half the time of
        // count(DISTINCT) when there are millions of entries.
        "SELECT f.sha256, f.name, f.signers, o.path, o.devices, o.runs, o.last_seen
         FROM (
           SELECT file_id, min(path) AS path, count(*) AS devices, sum(runs)::bigint AS runs,
             max(last_seen) AS last_seen
           FROM (
             SELECT file_id, min(path) AS path, sum(count) AS runs, max(last_seen) AS last_seen
             FROM observations WHERE group_id = $1 GROUP BY file_id, device_id) computer
           GROUP BY file_id) o
         JOIN files f ON f.id = o.file_id
         WHERE NOT EXISTS (
           SELECT 1 FROM rules r WHERE r.group_id = $1 AND r.revoked_at IS NULL
             AND r.body->>'kind' = 'hash' AND r.body->>'sha256' = f.sha256)
           AND ($2 = '' OR strpos(lower(concat_ws(E'\\n', o.path, f.name, f.sha256,
             (SELECT string_agg(s->>'publisher', E'\\n') FROM jsonb_array_elements(f.signers) s))),
             lower($2)) > 0)
         ORDER BY o.devices DESC, o.runs DESC, f.id LIMIT $3",
    )
    .bind(group)
    .bind(search)
    .bind(MAX_JUDGED as i64)
    .fetch_all(&app.store.db)
    .await?;
    let more = files.len() == MAX_JUDGED;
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
    Ok((files, more))
}

/// The rule for a file's first signer and exact recorded name. It goes by what is stored
/// about the file, so that nobody can put together a signer and a name of two files.
async fn program_rule(app: &App, group: &str, sha256: &str) -> Result<Rule> {
    let file: Option<(String, Db<Vec<Signer>>)> = sqlx::query_as(
        "SELECT f.name, f.signers FROM files f WHERE f.sha256 = $2
           AND EXISTS (SELECT 1 FROM observations o WHERE o.group_id = $1 AND o.file_id = f.id)",
    )
    .bind(group)
    .bind(sha256)
    .fetch_optional(&app.store.db)
    .await?;
    let (name, signers) = file.ok_or_else(|| missing("no such file in this group"))?;
    let signer = signers.0.into_iter().next();
    let signer = signer.ok_or_else(|| bad("that file is not signed"))?;
    if name.ends_with('*') {
        return Err(bad("that name would cover other names too"));
    }
    let rule = Rule {
        id: String::new(),
        action: Action::Allow,
        matches: Match::Program { signer, name },
        note: String::new(),
    };
    rule.validate().map_err(|error| bad(error.to_string()))?;
    Ok(rule)
}

/// What approving a program by its publisher and recorded name would let in now.
async fn preview_program(
    State(app): Shared,
    actor: Actor,
    Path((group, sha256)): Path<(String, String)>,
) -> Result<Json<Value>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    let rule = program_rule(&app, &group, &sha256).await?;
    let Match::Program { signer, name } = &rule.matches else {
        return Err(bad("not a program"));
    };
    // Narrows the search down to what the rule may cover. The database looks past the
    // case of plain letters only.
    let search = name.trim().to_lowercase();
    let search = search.strip_suffix(".mui").unwrap_or(&search);
    let search = if name.is_ascii() { search } else { "" };
    let (mut files, more) = find_unapproved(&app, &group, search).await?;
    files.retain(|file| {
        !file.denied
            && rule.covers(&File {
                sha256: file.sha256.clone(),
                name: file.name.clone(),
                signers: file.signers.0.clone(),
            })
    });
    let paths: Vec<_> = files.iter().take(10).map(|file| &file.path).collect();
    Ok(Json(json!({
        "name": name, "publisher": signer.publisher, "files": files.len(), "more": more, "paths": paths,
    })))
}

async fn approve_program(
    State(app): Shared,
    actor: Actor,
    Path((group, sha256)): Path<(String, String)>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::Group, &group, Role::Approver).await?;
    let rule = program_rule(&app, &group, &sha256).await?;
    app.store.add_rules(actor, &group, vec![rule]).await?;
    Ok(done())
}

#[derive(Serialize, FromRow)]
struct MacrosRefused {
    devices: i64,
    times: i64,
    last_seen: Option<DateTime<Utc>>,
}

/// How often computers refused the library that runs Office macros. The agent counts a
/// file as that library by its name or by the one its maker recorded, and so does this.
async fn macros_refused(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
) -> Result<Json<MacrosRefused>> {
    actor.on(&app, Thing::Group, &group, Role::Viewer).await?;
    let refused = sqlx::query_as(
        r"SELECT count(DISTINCT o.device_id) AS devices,
           coalesce(sum(o.count), 0)::bigint AS times, max(o.last_seen) AS last_seen
         FROM observations o JOIN files f ON f.id = o.file_id
         WHERE o.group_id = $1 AND o.outcome = 'blocked'
           AND (lower(f.name) = 'vbe7.dll' OR lower(o.path) LIKE '%\\vbe7.dll')",
    )
    .bind(&group)
    .fetch_one(&app.store.db)
    .await?;
    Ok(Json(refused))
}

// ---- changes ----

#[derive(Deserialize)]
struct NewClient {
    name: String,
}

async fn create_client(
    State(app): Shared,
    actor: Actor,
    Json(input): Json<NewClient>,
) -> Result<Json<Value>> {
    let actor = actor.everywhere(Role::Admin)?;
    let id = app.store.create_client(actor, &input.name).await?;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
struct NewPerson {
    name: String,
    access: Access,
}

async fn add_person(
    State(app): Shared,
    actor: Actor,
    Json(input): Json<NewPerson>,
) -> Result<Json<Value>> {
    let actor = actor.everywhere(Role::Admin)?;
    let token = app
        .store
        .add_person(actor, &input.name, &input.access)
        .await?;
    Ok(Json(json!({ "token": token })))
}

/// Keeps the last admin from locking everyone out by mistake.
fn someone_else<'a>(actor: &'a Actor, name: &str) -> Result<&'a str> {
    let me = actor.everywhere(Role::Admin)?;
    if me == name {
        return Err(bad("another admin has to change your own access"));
    }
    Ok(me)
}

async fn set_access(
    State(app): Shared,
    actor: Actor,
    Path(name): Path<String>,
    Json(access): Json<Access>,
) -> Result<Json<Value>> {
    let actor = someone_else(&actor, &name)?;
    app.store.set_access(actor, &name, &access).await?;
    Ok(done())
}

async fn new_person_token(
    State(app): Shared,
    actor: Actor,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    let actor = someone_else(&actor, &name)?;
    let token = app.store.new_person_token(actor, &name).await?;
    Ok(Json(json!({ "token": token })))
}

#[derive(Deserialize)]
struct Disable {
    disabled: bool,
}

async fn disable_person(
    State(app): Shared,
    actor: Actor,
    Path(name): Path<String>,
    Json(input): Json<Disable>,
) -> Result<Json<Value>> {
    let actor = someone_else(&actor, &name)?;
    app.store
        .disable_person(actor, &name, input.disabled)
        .await?;
    Ok(done())
}

#[derive(Deserialize)]
struct NewGroup {
    client: String,
    name: String,
    #[serde(default)]
    lab: bool,
}

async fn create_group(
    State(app): Shared,
    actor: Actor,
    Json(input): Json<NewGroup>,
) -> Result<Json<Value>> {
    let actor = actor.at(&input.client, Role::Admin)?;
    let id = app
        .store
        .create_group(actor, &input.client, &input.name, input.lab)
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
    let actor = actor.on(&app, Thing::Group, &group, Role::Admin).await?;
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
    let actor = actor.on(&app, Thing::Group, &group, Role::Admin).await?;
    app.store.set_protect(actor, &group, input.protect).await?;
    Ok(done())
}

#[derive(Deserialize)]
struct NewMacros {
    off: bool,
}

async fn set_macros(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewMacros>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::Group, &group, Role::Admin).await?;
    app.store.set_macros(actor, &group, input.off).await?;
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
    let actor = actor.on(&app, Thing::Group, &group, Role::Approver).await?;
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
    let actor = actor.on(&app, Thing::Group, &group, Role::Admin).await?;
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
    let actor = actor.on(&app, Thing::Group, &group, Role::Admin).await?;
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
    let actor = actor.on(&app, Thing::Rule, &rule, Role::Approver).await?;
    app.store.revoke_rule(actor, &rule).await?;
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
    let actor = actor.on(&app, Thing::Group, &group, Role::Approver).await?;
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
    let actor = actor.on(&app, Thing::Group, &group, Role::Approver).await?;
    let id = app
        .store
        .save_limit(actor, &group, input.rule, input.replaces.as_deref())
        .await?;
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
struct NewNetworkRule {
    rule: NetworkRule,
    /// The rule that this one takes the place of.
    replaces: Option<String>,
}

async fn save_network_rule(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewNetworkRule>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::Group, &group, Role::Approver).await?;
    let id = app
        .store
        .save_limit(actor, &group, input.rule, input.replaces.as_deref())
        .await?;
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
struct NewElevationRule {
    rule: ElevationRule,
    /// The rule that this one takes the place of.
    replaces: Option<String>,
}

/// These rules hand out administrator rights, so approvers cannot make them.
async fn save_elevation_rule(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewElevationRule>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::Group, &group, Role::Admin).await?;
    let id = app
        .store
        .save_limit(actor, &group, input.rule, input.replaces.as_deref())
        .await?;
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
struct NewWebRule {
    rule: WebRule,
    /// The rule that this one takes the place of.
    replaces: Option<String>,
}

async fn save_web_rule(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewWebRule>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::Group, &group, Role::Approver).await?;
    let id = app
        .store
        .save_limit(actor, &group, input.rule, input.replaces.as_deref())
        .await?;
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
struct NewRemoteRule {
    rule: RemoteRule,
    /// The rule that this one takes the place of.
    replaces: Option<String>,
}

/// These rules open a way into the network, so approvers cannot make them.
async fn save_remote_rule(
    State(app): Shared,
    actor: Actor,
    Path(group): Path<String>,
    Json(input): Json<NewRemoteRule>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::Group, &group, Role::Admin).await?;
    remote::check_rule(&app, &group, &input.rule).await?;
    let id = app
        .store
        .save_limit(actor, &group, input.rule, input.replaces.as_deref())
        .await?;
    Ok(Json(json!({"id": id})))
}

async fn revoke_fence(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::Fence, &id, Role::Approver).await?;
    app.store.revoke_limit::<Fence>(actor, &id).await?;
    Ok(done())
}

async fn revoke_storage_rule(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor
        .on(&app, Thing::StorageRule, &id, Role::Approver)
        .await?;
    app.store.revoke_limit::<StorageRule>(actor, &id).await?;
    Ok(done())
}

async fn revoke_network_rule(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor
        .on(&app, Thing::NetworkRule, &id, Role::Approver)
        .await?;
    app.store.revoke_limit::<NetworkRule>(actor, &id).await?;
    Ok(done())
}

async fn revoke_elevation_rule(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor
        .on(&app, Thing::ElevationRule, &id, Role::Approver)
        .await?;
    app.store.revoke_limit::<ElevationRule>(actor, &id).await?;
    Ok(done())
}

async fn revoke_web_rule(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor.on(&app, Thing::WebRule, &id, Role::Approver).await?;
    app.store.revoke_limit::<WebRule>(actor, &id).await?;
    Ok(done())
}

async fn revoke_remote_rule(
    State(app): Shared,
    actor: Actor,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor
        .on(&app, Thing::RemoteRule, &id, Role::Approver)
        .await?;
    app.store.revoke_limit::<RemoteRule>(actor, &id).await?;
    Ok(done())
}

async fn revoke_device(
    State(app): Shared,
    actor: Actor,
    Path(device): Path<String>,
) -> Result<Json<Value>> {
    let actor = actor
        .on(&app, Thing::Computer, &device, Role::Admin)
        .await?;
    app.store.revoke_device(actor, &device).await?;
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
    let actor = actor.on(app, Thing::Computer, device, Role::Admin).await?;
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
    /// Whether a program that gets administrator rights may start others with them.
    #[serde(default)]
    children: bool,
    #[serde(default)]
    note: String,
}

async fn decide(
    State(app): Shared,
    actor: Actor,
    Path((device, id)): Path<(String, String)>,
    Json(input): Json<Decision>,
) -> Result<Json<Value>> {
    // Only admins hand out administrator rights. Approvers can still say no.
    let role = match input.approve {
        Some(scope) if scope.gives_rights() => Role::Admin,
        _ => Role::Approver,
    };
    let actor = actor.on(&app, Thing::Computer, &device, role).await?;
    let note = clean(&input.note, 500);
    app.store
        .decide(actor, &device, &id, input.approve, input.children, &note)
        .await?;
    Ok(done())
}
