//! Everything that changes groups, rules, policies, computers and admins.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Context;
use chrono::{TimeDelta, Utc};
use proto::{
    elevation::{ElevationRule, Wanted},
    fence::{Fence, Program},
    network::NetworkRule,
    policy::{Action, Bundle, File, Match, Mode, Rule, SCHEMA},
    random_hex,
    remote::RemoteRule,
    sign::{Envelope, PrivateKey, Purpose},
    storage::StorageRule,
    web::WebRule,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, postgres::PgPoolOptions, types::Json};

use crate::{
    audit::{self, SERVICE},
    device_api::clean,
    error::{Result, bad, missing},
    sites,
};

// Any fixed numbers work here; they only have to differ from each other.
const LOCK_SCHEMA: i64 = 7_214_001;
pub const LOCK_AUDIT: i32 = 7_214_002;

const CACHED_POLICIES: usize = 256;

pub struct Store {
    pub db: PgPool,
    pub key: PrivateKey,
    /// Published policies never change, so they can be cached without expiry.
    policies: Mutex<HashMap<(String, i64), Arc<Published>>>,
}

struct Published {
    envelope: Envelope,
    /// Only if it has rules that are for a single computer.
    split: Option<Bundle>,
}

pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", random_hex(10))
}

/// Returns a secret and the form of it that is stored.
pub fn new_secret() -> (String, Vec<u8>) {
    let secret = random_hex(32);
    let hash = hash_secret(&secret);
    (secret, hash)
}

/// Secrets are 256 random bits, so a plain hash is enough. Slow password hashing
/// only helps with secrets that people choose.
pub fn hash_secret(secret: &str) -> Vec<u8> {
    Sha256::digest(secret).to_vec()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Hash,
    Publisher,
    /// Administrator rights for the next 24 hours.
    Day,
    /// Administrator rights until somebody takes them away.
    Always,
}

impl Scope {
    pub fn gives_rights(self) -> bool {
        matches!(self, Self::Day | Self::Always)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Approver,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Approver => "approver",
            Self::Admin => "admin",
        }
    }
}

/// What a person may do.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    /// For every client, also ones that are added later.
    pub role: Option<Role>,
    /// For single clients, by their id. The higher of the two roles counts.
    #[serde(default)]
    pub clients: BTreeMap<String, Role>,
}

impl Access {
    pub fn at(&self, client: &str) -> Option<Role> {
        self.role.max(self.clients.get(client).copied())
    }
}

/// What a group can have besides rules: fences, and storage, network, elevation, web
/// and remote access rules. They are kept in the same way, each in tables of their own.
pub trait Limit: Serialize + DeserializeOwned + Send + Sync + Unpin + 'static {
    const TABLE: &str;
    /// Where the things it refused or allowed are, and the column there that names it.
    const EVENTS: (&str, &str);
    /// Starts its ids and its entries in the audit log.
    const KIND: &str;
    /// What people call it.
    const WORD: &str;
    /// How long to keep those events.
    const KEEP: &str = "30 days";
    const LAB_ONLY: bool = false;

    /// Checks it and gives it its id.
    fn prepare(&mut self, id: &str) -> anyhow::Result<()>;
    fn name(&self) -> &str;
}

impl Limit for Fence {
    const TABLE: &str = "fences";
    const EVENTS: (&str, &str) = ("fence_events", "fence_id");
    const KIND: &str = "fence";
    const WORD: &str = "fence";

    fn prepare(&mut self, id: &str) -> anyhow::Result<()> {
        self.id = id.into();
        self.validate()
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Limit for StorageRule {
    const TABLE: &str = "storage_rules";
    const EVENTS: (&str, &str) = ("storage_events", "rule_id");
    const KIND: &str = "storage";
    const WORD: &str = "storage rule";

    fn prepare(&mut self, id: &str) -> anyhow::Result<()> {
        self.id = id.into();
        self.validate()
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Limit for NetworkRule {
    const TABLE: &str = "network_rules";
    const EVENTS: (&str, &str) = ("network_events", "rule_id");
    const KIND: &str = "network";
    const WORD: &str = "network rule";

    fn prepare(&mut self, id: &str) -> anyhow::Result<()> {
        self.id = id.into();
        self.validate()
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Limit for ElevationRule {
    const TABLE: &str = "elevation_rules";
    const EVENTS: (&str, &str) = ("elevation_events", "rule_id");
    const KIND: &str = "elevation";
    const WORD: &str = "elevation rule";
    const KEEP: &str = "1 year";
    const LAB_ONLY: bool = true;

    fn prepare(&mut self, id: &str) -> anyhow::Result<()> {
        self.id = id.into();
        self.validate()
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Limit for WebRule {
    const TABLE: &str = "web_rules";
    const EVENTS: (&str, &str) = ("web_events", "rule_id");
    const KIND: &str = "web";
    const WORD: &str = "web rule";

    fn prepare(&mut self, id: &str) -> anyhow::Result<()> {
        self.id = id.into();
        self.validate()
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Limit for RemoteRule {
    const TABLE: &str = "remote_rules";
    const EVENTS: (&str, &str) = ("remote_events", "rule_id");
    const KIND: &str = "remote";
    const WORD: &str = "remote access rule";
    const KEEP: &str = "1 year";
    const LAB_ONLY: bool = true;

    fn prepare(&mut self, id: &str) -> anyhow::Result<()> {
        self.id = id.into();
        self.validate()
    }

    fn name(&self) -> &str {
        &self.name
    }
}

/// Gives it an id, and leaves the rest to do: an entry in the audit log and a new
/// version of the policy.
async fn insert_limit<L: Limit>(
    db: &mut PgConnection,
    actor: &str,
    group: &str,
    locked: &Group,
    limit: &mut L,
) -> Result<String> {
    let id = new_id(L::KIND);
    limit.prepare(&id).map_err(|error| bad(error.to_string()))?;
    if L::LAB_ONLY && !locked.lab {
        return Err(bad(format!(
            "in this version only lab groups can have {}s",
            L::WORD
        )));
    }
    sqlx::query(&format!(
        "INSERT INTO {} (id, group_id, body, created_by) VALUES ($1,$2,$3,$4)",
        L::TABLE
    ))
    .bind(&id)
    .bind(group)
    .bind(Json(&*limit))
    .bind(actor)
    .execute(db)
    .await?;
    Ok(id)
}

async fn record_limit<L: Limit>(
    db: &mut PgConnection,
    actor: &str,
    group: &str,
    locked: &Group,
    id: &str,
    limit: &L,
    replaces: Option<&str>,
) -> Result<()> {
    audit::record(
        db,
        &locked.client,
        actor,
        &format!("{}.save", L::KIND),
        id,
        json!({"group": group, (L::KIND): limit, "replaces": replaces}),
    )
    .await?;
    Ok(())
}

/// Leaves the group with exactly these.
async fn restore<L: Limit>(db: &mut PgConnection, group: &str, ids: Vec<&String>) -> Result<()> {
    sqlx::query(&format!(
        "UPDATE {} SET revoked_at =
           CASE WHEN id = ANY($2) THEN NULL ELSE coalesce(revoked_at, now()) END
         WHERE group_id=$1",
        L::TABLE
    ))
    .bind(group)
    .bind(ids)
    .execute(db)
    .await?;
    Ok(())
}

/// Takes away what the group did not have back then, and gives nothing back.
async fn withdraw<L: Limit>(db: &mut PgConnection, group: &str, ids: Vec<&String>) -> Result<()> {
    sqlx::query(&format!(
        "UPDATE {} SET revoked_at=now()
         WHERE group_id=$1 AND revoked_at IS NULL AND id <> ALL($2)",
        L::TABLE
    ))
    .bind(group)
    .bind(ids)
    .execute(db)
    .await?;
    Ok(())
}

fn check_name<'a>(name: &'a str, what: &str) -> Result<&'a str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
        return Err(bad(format!("the {what} name must be 1 to 100 characters")));
    }
    Ok(name)
}

#[derive(sqlx::FromRow)]
struct Asked {
    group_id: String,
    file: Json<File>,
    status: String,
    path: String,
    username: String,
    elevate: Option<Json<Wanted>>,
}

struct Group {
    client: String,
    mode: Mode,
    protect: bool,
    macros_off: bool,
    lab: bool,
}

fn parse_mode(text: &str) -> anyhow::Result<Mode> {
    Ok(serde_json::from_value(json!(text))?)
}

/// Makes changes to one group happen one at a time, so versions never repeat.
async fn lock_group(db: &mut PgConnection, id: &str) -> Result<Group> {
    let row: Option<(String, String, bool, bool, bool)> = sqlx::query_as(
        "SELECT client_id, mode, protect, macros_off, lab FROM groups WHERE id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    let (client, mode, protect, macros_off, lab) = row.ok_or_else(|| missing("no such group"))?;
    Ok(Group {
        client,
        mode: parse_mode(&mode)?,
        protect,
        macros_off,
        lab,
    })
}

async fn insert_rule(
    db: &mut PgConnection,
    actor: &str,
    client: &str,
    group: &str,
    mut rule: Rule,
) -> Result<String> {
    rule.validate().map_err(|error| bad(error.to_string()))?;
    rule.id = new_id("rule");
    sqlx::query("INSERT INTO rules (id, group_id, body, created_by) VALUES ($1,$2,$3,$4)")
        .bind(&rule.id)
        .bind(group)
        .bind(Json(&rule))
        .bind(actor)
        .execute(&mut *db)
        .await?;
    audit::record(
        db,
        client,
        actor,
        "rule.add",
        &rule.id,
        json!({"group": group, "rule": rule}),
    )
    .await?;
    Ok(rule.id)
}

impl Store {
    pub async fn open(url: &str, key: PrivateKey, connections: u32) -> anyhow::Result<Self> {
        let db = PgPoolOptions::new()
            .max_connections(connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect(url)
            .await
            .context("connect to the database")?;
        let mut tx = db.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(LOCK_SCHEMA)
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("schema.sql"))
            .execute(&mut *tx)
            .await
            .context("prepare the database")?;
        tx.commit().await?;
        Ok(Self {
            db,
            key,
            policies: Mutex::default(),
        })
    }

    // ---- clients, groups and policies ----

    pub async fn create_client(&self, actor: &str, name: &str) -> Result<String> {
        let name = check_name(name, "client")?;
        let id = new_id("client");
        let mut tx = self.db.begin().await?;
        let added = sqlx::query(
            "INSERT INTO clients (id, name) VALUES ($1,$2) ON CONFLICT (name) DO NOTHING",
        )
        .bind(&id)
        .bind(name)
        .execute(&mut *tx)
        .await?;
        if added.rows_affected() == 0 {
            return Err(bad("a client with that name already exists"));
        }
        audit::record(
            &mut tx,
            SERVICE,
            actor,
            "client.create",
            &id,
            json!({ "name": name }),
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn create_group(
        &self,
        actor: &str,
        client: &str,
        name: &str,
        lab: bool,
    ) -> Result<String> {
        let name = check_name(name, "group")?;
        let id = new_id("grp");
        let mut tx = self.db.begin().await?;
        let added = sqlx::query(
            "INSERT INTO groups (id, client_id, name, lab) VALUES ($1,$2,$3,$4)
             ON CONFLICT (client_id, name) DO NOTHING",
        )
        .bind(&id)
        .bind(client)
        .bind(name)
        .bind(lab)
        .execute(&mut *tx)
        .await?;
        if added.rows_affected() == 0 {
            return Err(bad("a group with that name already exists"));
        }
        audit::record(
            &mut tx,
            client,
            actor,
            "group.create",
            &id,
            json!({"name": name, "lab": lab}),
        )
        .await?;
        self.publish(&mut tx, actor, &id, "group created").await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Signs the group's active rules as its next version.
    async fn publish(
        &self,
        db: &mut PgConnection,
        actor: &str,
        group: &str,
        reason: &str,
    ) -> Result<()> {
        let Group {
            client,
            mode,
            protect,
            macros_off,
            ..
        } = lock_group(db, group).await?;
        let rules: Vec<(Json<Rule>,)> = sqlx::query_as(
            "SELECT body FROM rules WHERE group_id=$1 AND revoked_at IS NULL ORDER BY id",
        )
        .bind(group)
        .fetch_all(&mut *db)
        .await?;
        let (version,): (i64,) = sqlx::query_as(
            "UPDATE groups SET current_version = current_version + 1 WHERE id=$1
             RETURNING current_version",
        )
        .bind(group)
        .fetch_one(&mut *db)
        .await?;
        let fences: Vec<(Json<Fence>,)> = sqlx::query_as(
            "SELECT body FROM fences WHERE group_id=$1 AND revoked_at IS NULL ORDER BY id",
        )
        .bind(group)
        .fetch_all(&mut *db)
        .await?;
        let storage: Vec<(Json<StorageRule>,)> = sqlx::query_as(
            "SELECT body FROM storage_rules WHERE group_id=$1 AND revoked_at IS NULL ORDER BY id",
        )
        .bind(group)
        .fetch_all(&mut *db)
        .await?;
        let network: Vec<(Json<NetworkRule>,)> = sqlx::query_as(
            "SELECT body FROM network_rules WHERE group_id=$1 AND revoked_at IS NULL ORDER BY id",
        )
        .bind(group)
        .fetch_all(&mut *db)
        .await?;
        // Those that have ended would only take up room.
        sqlx::query(
            "UPDATE elevation_rules SET revoked_at=now()
             WHERE group_id=$1 AND revoked_at IS NULL AND (body->>'until')::timestamptz <= now()",
        )
        .bind(group)
        .execute(&mut *db)
        .await?;
        let elevation: Vec<(Json<ElevationRule>,)> = sqlx::query_as(
            "SELECT body FROM elevation_rules WHERE group_id=$1 AND revoked_at IS NULL ORDER BY id",
        )
        .bind(group)
        .fetch_all(&mut *db)
        .await?;
        let web: Vec<(Json<WebRule>,)> = sqlx::query_as(
            "SELECT body FROM web_rules WHERE group_id=$1 AND revoked_at IS NULL ORDER BY id",
        )
        .bind(group)
        .fetch_all(&mut *db)
        .await?;
        let remote: Vec<(Json<RemoteRule>,)> = sqlx::query_as(
            "SELECT body FROM remote_rules WHERE group_id=$1 AND revoked_at IS NULL ORDER BY id",
        )
        .bind(group)
        .fetch_all(&mut *db)
        .await?;
        let bundle = Bundle {
            schema: SCHEMA,
            group_id: group.into(),
            version,
            mode,
            protect,
            macros_off,
            issued_at: Utc::now(),
            rules: rules.into_iter().map(|(rule,)| rule.0).collect(),
            fences: fences.into_iter().map(|(fence,)| fence.0).collect(),
            storage: storage.into_iter().map(|(rule,)| rule.0).collect(),
            network: network.into_iter().map(|(rule,)| rule.0).collect(),
            elevation: elevation.into_iter().map(|(rule,)| rule.0).collect(),
            web: web.into_iter().map(|(rule,)| rule.0).collect(),
            remote: remote.into_iter().map(|(rule,)| rule.0).collect(),
        };
        let envelope = self.key.sign_policy(serde_json::to_vec(&bundle)?)?;
        // Read it back the way an agent will, so a policy that agents would
        // refuse is never published.
        self.key
            .public()
            .open_policy(&envelope)
            .map_err(|error| bad(format!("{error:#}")))?;
        sqlx::query(
            "INSERT INTO policies (group_id, version, envelope, reason, created_by)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(group)
        .bind(version)
        .bind(Json(&envelope))
        .bind(reason)
        .bind(actor)
        .execute(&mut *db)
        .await?;
        audit::record(
            db,
            &client,
            actor,
            "policy.publish",
            group,
            json!({"version": version, "mode": mode, "protect": protect, "macros_off": macros_off, "rules": bundle.rules.len(), "fences": bundle.fences.len(), "storage": bundle.storage.len(), "network": bundle.network.len(), "elevation": bundle.elevation.len(), "web": bundle.web.len(), "remote": bundle.remote.len(), "reason": reason}),
        )
        .await?;
        Ok(())
    }

    /// The policy for one computer. The rules for other single computers are left out,
    /// so that nobody can read there who has administrator rights where.
    pub async fn policy_for(&self, group: &str, version: i64, device: &str) -> Result<Envelope> {
        let published = self.published(group, version).await?;
        let Some(all) = &published.split else {
            return Ok(published.envelope.clone());
        };
        let mut own = all.clone();
        own.elevation
            .retain(|rule| rule.computer.as_deref().is_none_or(|only| only == device));
        Ok(self.key.sign_policy(serde_json::to_vec(&own)?)?)
    }

    /// Everything the group's policy says.
    pub async fn bundle(&self, group: &str, version: i64) -> Result<Bundle> {
        let published = self.published(group, version).await?;
        Ok(self.key.public().open_policy(&published.envelope)?)
    }

    async fn published(&self, group: &str, version: i64) -> Result<Arc<Published>> {
        let key = (group.to_owned(), version);
        if let Some(found) = self.policies.lock().expect("not poisoned").get(&key) {
            return Ok(found.clone());
        }
        let (envelope,): (Json<Envelope>,) =
            sqlx::query_as("SELECT envelope FROM policies WHERE group_id=$1 AND version=$2")
                .bind(group)
                .bind(version)
                .fetch_one(&self.db)
                .await?;
        let envelope = envelope.0;
        let bundle: Bundle = serde_json::from_slice(&envelope.payload)?;
        let single = bundle.elevation.iter().any(|rule| rule.computer.is_some());
        let published = Arc::new(Published {
            envelope,
            split: single.then_some(bundle),
        });
        let mut policies = self.policies.lock().expect("not poisoned");
        if policies.len() >= CACHED_POLICIES {
            policies.clear();
        }
        policies.insert(key, published.clone());
        Ok(published)
    }

    pub async fn set_mode(&self, actor: &str, group: &str, mode: Mode) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let old = lock_group(&mut tx, group).await?;
        if mode == Mode::Enforce && !old.lab {
            return Err(bad(
                "this version can only block in a lab group, never on a real computer",
            ));
        }
        if old.mode == mode {
            return Ok(());
        }
        sqlx::query("UPDATE groups SET mode=$2 WHERE id=$1")
            .bind(group)
            .bind(mode.as_str())
            .execute(&mut *tx)
            .await?;
        audit::record(
            &mut tx,
            &old.client,
            actor,
            "group.mode",
            group,
            json!({"from": old.mode, "to": mode}),
        )
        .await?;
        let reason = format!(
            "mode changed from {} to {}",
            old.mode.as_str(),
            mode.as_str()
        );
        self.publish(&mut tx, actor, group, &reason).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_protect(&self, actor: &str, group: &str, protect: bool) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let old = lock_group(&mut tx, group).await?;
        if protect && !old.lab {
            return Err(bad(
                "this version can only protect the agent in a lab group, never on a real computer",
            ));
        }
        if old.protect == protect {
            return Ok(());
        }
        sqlx::query("UPDATE groups SET protect=$2 WHERE id=$1")
            .bind(group)
            .bind(protect)
            .execute(&mut *tx)
            .await?;
        audit::record(
            &mut tx,
            &old.client,
            actor,
            "group.protect",
            group,
            json!({ "protect": protect }),
        )
        .await?;
        let reason = format!(
            "tamper protection turned {}",
            if protect { "on" } else { "off" }
        );
        self.publish(&mut tx, actor, group, &reason).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_macros(&self, actor: &str, group: &str, off: bool) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let old = lock_group(&mut tx, group).await?;
        if off && !old.lab {
            return Err(bad(
                "this version can only turn macros off in a lab group, never on a real computer",
            ));
        }
        if old.macros_off == off {
            return Ok(());
        }
        sqlx::query("UPDATE groups SET macros_off=$2 WHERE id=$1")
            .bind(group)
            .bind(off)
            .execute(&mut *tx)
            .await?;
        let detail = json!({ "off": off });
        audit::record(&mut tx, &old.client, actor, "group.macros", group, detail).await?;
        let reason = if off {
            "Office macros turned off"
        } else {
            "Office macros left as they are"
        };
        self.publish(&mut tx, actor, group, reason).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Adds every rule in one new policy version, or none of them.
    pub async fn add_rules(&self, actor: &str, group: &str, rules: Vec<Rule>) -> Result<()> {
        if rules.is_empty() || rules.len() > 1000 {
            return Err(bad("send 1 to 1000 rules"));
        }
        let mut tx = self.db.begin().await?;
        let client = lock_group(&mut tx, group).await?.client;
        let reason = format!("{} rules added", rules.len());
        for rule in rules {
            insert_rule(&mut tx, actor, &client, group, rule).await?;
        }
        self.publish(&mut tx, actor, group, &reason).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn revoke_rule(&self, actor: &str, rule: &str) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let row: Option<(String,)> = sqlx::query_as("SELECT group_id FROM rules WHERE id=$1")
            .bind(rule)
            .fetch_optional(&mut *tx)
            .await?;
        let (group,) = row.ok_or_else(|| missing("no such rule"))?;
        let client = lock_group(&mut tx, &group).await?.client;
        let removed =
            sqlx::query("UPDATE rules SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL")
                .bind(rule)
                .execute(&mut *tx)
                .await?;
        if removed.rows_affected() == 0 {
            return Err(bad("that rule is already removed"));
        }
        audit::record(
            &mut tx,
            &client,
            actor,
            "rule.revoke",
            rule,
            json!({"group": group}),
        )
        .await?;
        self.publish(&mut tx, actor, &group, "rule removed").await?;
        tx.commit().await?;
        Ok(())
    }

    /// Adds a fence or another limit, in place of an older one if `replaces` names it.
    pub async fn save_limit<L: Limit>(
        &self,
        actor: &str,
        group: &str,
        mut limit: L,
        replaces: Option<&str>,
    ) -> Result<String> {
        let mut tx = self.db.begin().await?;
        let locked = lock_group(&mut tx, group).await?;
        let id = insert_limit(&mut tx, actor, group, &locked, &mut limit).await?;
        if let Some(old) = replaces {
            let removed = sqlx::query(&format!(
                "UPDATE {} SET revoked_at=now()
                 WHERE id=$1 AND group_id=$2 AND revoked_at IS NULL",
                L::TABLE
            ))
            .bind(old)
            .bind(group)
            .execute(&mut *tx)
            .await?;
            if removed.rows_affected() == 0 {
                return Err(bad(format!(
                    "that {} was changed or removed in the meantime",
                    L::WORD
                )));
            }
            // What was seen still tells whether the new limits fit.
            let (events, column) = L::EVENTS;
            sqlx::query(&format!(
                "UPDATE {events} SET {column}=$2 WHERE {column}=$1"
            ))
            .bind(old)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        }
        record_limit(&mut tx, actor, group, &locked, &id, &limit, replaces).await?;
        let done = if replaces.is_some() {
            "changed"
        } else {
            "added"
        };
        let reason = format!("{} {} {done}", L::WORD, limit.name());
        self.publish(&mut tx, actor, group, &reason).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn revoke_limit<L: Limit>(&self, actor: &str, id: &str) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let row: Option<(String, Json<L>)> = sqlx::query_as(&format!(
            "SELECT group_id, body FROM {} WHERE id=$1",
            L::TABLE
        ))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let (group, body) = row.ok_or_else(|| missing(format!("no such {}", L::WORD)))?;
        let client = lock_group(&mut tx, &group).await?.client;
        let removed = sqlx::query(&format!(
            "UPDATE {} SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL",
            L::TABLE
        ))
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if removed.rows_affected() == 0 {
            return Err(bad(format!("that {} is already removed", L::WORD)));
        }
        audit::record(
            &mut tx,
            &client,
            actor,
            &format!("{}.revoke", L::KIND),
            id,
            json!({ "group": group }),
        )
        .await?;
        let reason = format!("{} {} removed", L::WORD, body.name());
        self.publish(&mut tx, actor, &group, &reason).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn forget_old_events(&self) -> Result<()> {
        for ((events, _), keep) in [
            (Fence::EVENTS, Fence::KEEP),
            (StorageRule::EVENTS, StorageRule::KEEP),
            (NetworkRule::EVENTS, NetworkRule::KEEP),
            (ElevationRule::EVENTS, ElevationRule::KEEP),
            (WebRule::EVENTS, WebRule::KEEP),
            (RemoteRule::EVENTS, RemoteRule::KEEP),
        ] {
            sqlx::query(&format!(
                "DELETE FROM {events} WHERE last_seen < now() - interval '{keep}'"
            ))
            .execute(&self.db)
            .await?;
        }
        sites::forget_old(&self.db).await
    }

    /// Forgets which computers ran a file when they did not report it for this many days,
    /// and files that no computer has reported since. It goes in small steps, so that
    /// check-ins do not wait. Rules stay, and a file that runs again is listed again.
    pub async fn forget_old_files(&self, days: u32) -> Result<()> {
        const STEP: i64 = 5000;
        loop {
            let gone = sqlx::query(
                "DELETE FROM observations WHERE ctid = ANY(ARRAY(
                   SELECT ctid FROM observations WHERE received_on < current_date - $1
                   LIMIT $2 FOR UPDATE SKIP LOCKED))",
            )
            .bind(i32::try_from(days).unwrap_or(i32::MAX))
            .bind(STEP)
            .execute(&self.db)
            .await?;
            if gone.rows_affected() == 0 {
                break;
            }
        }
        loop {
            // A report that is being saved holds on to its files, and those are passed over.
            let gone = sqlx::query(
                "DELETE FROM files WHERE id = ANY(ARRAY(
                   SELECT f.id FROM files f
                   WHERE NOT EXISTS (SELECT 1 FROM observations o WHERE o.file_id = f.id)
                   LIMIT $1 FOR UPDATE SKIP LOCKED))",
            )
            .bind(STEP)
            .execute(&self.db)
            .await?;
            if gone.rows_affected() == 0 {
                return Ok(());
            }
        }
    }

    /// Republishes an older rule set under a new, higher version, because agents
    /// refuse to go back to a lower one. It never makes a group stricter than it
    /// is now: people roll back in a hurry, and that must not start blocking.
    /// Nor does it give back administrator rights or remote access that were taken away.
    pub async fn rollback(&self, actor: &str, group: &str, version: i64) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let now = lock_group(&mut tx, group).await?;
        let row: Option<(Json<Envelope>,)> =
            sqlx::query_as("SELECT envelope FROM policies WHERE group_id=$1 AND version=$2")
                .bind(group)
                .bind(version)
                .fetch_optional(&mut *tx)
                .await?;
        let (envelope,) = row.ok_or_else(|| missing("no such version"))?;
        let old = self.key.public().open_policy(&envelope)?;
        let ids: Vec<String> = old.rules.iter().map(|rule| rule.id.clone()).collect();
        sqlx::query(
            "UPDATE rules SET revoked_at =
               CASE WHEN id = ANY($2) THEN NULL ELSE coalesce(revoked_at, now()) END
             WHERE group_id=$1",
        )
        .bind(group)
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
        restore::<Fence>(
            &mut tx,
            group,
            old.fences.iter().map(|fence| &fence.id).collect(),
        )
        .await?;
        restore::<StorageRule>(
            &mut tx,
            group,
            old.storage.iter().map(|rule| &rule.id).collect(),
        )
        .await?;
        restore::<NetworkRule>(
            &mut tx,
            group,
            old.network.iter().map(|rule| &rule.id).collect(),
        )
        .await?;
        restore::<WebRule>(
            &mut tx,
            group,
            old.web.iter().map(|rule| &rule.id).collect(),
        )
        .await?;
        // Rights and ways in that somebody took away stay away.
        withdraw::<ElevationRule>(
            &mut tx,
            group,
            old.elevation.iter().map(|rule| &rule.id).collect(),
        )
        .await?;
        withdraw::<RemoteRule>(
            &mut tx,
            group,
            old.remote.iter().map(|rule| &rule.id).collect(),
        )
        .await?;
        let mode = now.mode.min(old.mode);
        sqlx::query("UPDATE groups SET mode=$2 WHERE id=$1")
            .bind(group)
            .bind(mode.as_str())
            .execute(&mut *tx)
            .await?;
        audit::record(
            &mut tx,
            &now.client,
            actor,
            "policy.rollback",
            group,
            json!({"to_version": version, "mode": mode}),
        )
        .await?;
        let reason = format!("rolled back to version {version}");
        self.publish(&mut tx, actor, group, &reason).await?;
        tx.commit().await?;
        Ok(())
    }

    // ---- approvals ----

    /// Settles a request. Approving adds a rule and publishes it at once. `children`
    /// is only about administrator rights.
    pub async fn decide(
        &self,
        actor: &str,
        device: &str,
        id: &str,
        approve: Option<Scope>,
        children: bool,
        note: &str,
    ) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let row: Option<Asked> = sqlx::query_as(
            "SELECT group_id, file, status, path, username, elevate FROM access_requests
             WHERE device_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(device)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Asked {
            group_id: group,
            file: Json(file),
            status,
            path,
            username,
            elevate,
        } = row.ok_or_else(|| missing("no such request"))?;
        if status != "pending" {
            return Err(bad(format!("that request was already {status}")));
        }
        let locked = lock_group(&mut tx, &group).await?;
        let client = &locked.client;
        let mut rule_id = None;
        if let Some(scope) = approve {
            if scope.gives_rights() != elevate.is_some() {
                return Err(bad(if elevate.is_some() {
                    "this request is about administrator rights"
                } else {
                    "nobody asked for administrator rights here"
                }));
            }
            let denied: Vec<(Json<Rule>,)> = sqlx::query_as(
                "SELECT body FROM rules
                 WHERE group_id=$1 AND revoked_at IS NULL AND body->>'action' = 'deny'",
            )
            .bind(&group)
            .fetch_all(&mut *tx)
            .await?;
            if denied.iter().any(|(rule,)| rule.covers(&file)) {
                return Err(bad(
                    "a deny rule covers this file, so remove that rule first or deny the request",
                ));
            }
            rule_id = Some(if let Some(Json(wanted)) = &elevate {
                let program = path.rsplit(['\\', '/']).next().unwrap_or_default();
                let mut rule = ElevationRule {
                    id: String::new(),
                    name: clean(&format!("{program} for {username}"), 100),
                    program: Program {
                        sha256: Some(file.sha256.clone()),
                        ..Program::default()
                    },
                    arguments: Some(wanted.arguments.clone()),
                    people: vec![wanted.sid.clone()],
                    children,
                    ask_reason: false,
                    // The computer says who asks. If it lies, it only harms itself.
                    computer: Some(device.into()),
                    until: (scope == Scope::Day).then(|| Utc::now() + TimeDelta::days(1)),
                };
                let id = insert_limit(&mut tx, actor, &group, &locked, &mut rule).await?;
                record_limit(&mut tx, actor, &group, &locked, &id, &rule, None).await?;
                id
            } else {
                let matches = match scope {
                    Scope::Publisher => Match::Publisher {
                        signer: file.signers.first().cloned().ok_or_else(|| {
                            bad("this file has no publisher, so approve just this file")
                        })?,
                    },
                    _ => Match::Hash {
                        sha256: file.sha256.clone(),
                    },
                };
                let rule = Rule {
                    id: String::new(),
                    action: Action::Allow,
                    matches,
                    note: format!("approved request for {path}"),
                };
                insert_rule(&mut tx, actor, client, &group, rule).await?
            });
        }
        let status = if approve.is_some() {
            "approved"
        } else {
            "denied"
        };
        sqlx::query(
            "UPDATE access_requests
             SET status=$3, note=$4, decided_at=now(), decided_by=$5, rule_id=$6
             WHERE device_id=$1 AND id=$2",
        )
        .bind(device)
        .bind(id)
        .bind(status)
        .bind(note)
        .bind(actor)
        .bind(&rule_id)
        .execute(&mut *tx)
        .await?;
        audit::record(
            &mut tx,
            client,
            actor,
            &format!("request.{status}"),
            id,
            json!({"device": device, "path": path, "sha256": file.sha256, "elevate": elevate, "rule": rule_id, "note": note}),
        )
        .await?;
        if approve.is_some() {
            self.publish(&mut tx, actor, &group, "request approved")
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ---- computers and admins ----

    pub async fn create_token(
        &self,
        actor: &str,
        group: &str,
        uses: i32,
        hours: i32,
    ) -> Result<String> {
        if !(1..=100_000).contains(&uses) || !(1..=24 * 30).contains(&hours) {
            return Err(bad(
                "a token needs 1 to 100000 uses and must expire within 30 days",
            ));
        }
        let (secret, hash) = new_secret();
        let id = new_id("tok");
        let mut tx = self.db.begin().await?;
        let client = lock_group(&mut tx, group).await?.client;
        sqlx::query(
            "INSERT INTO enrollment_tokens (id, token_hash, group_id, uses_left, expires_at, created_by)
             VALUES ($1,$2,$3,$4, now() + make_interval(hours => $5), $6)",
        )
        .bind(&id)
        .bind(hash)
        .bind(group)
        .bind(uses)
        .bind(hours)
        .bind(actor)
        .execute(&mut *tx)
        .await?;
        audit::record(
            &mut tx,
            &client,
            actor,
            "token.create",
            &id,
            json!({"group": group, "uses": uses, "hours": hours}),
        )
        .await?;
        tx.commit().await?;
        Ok(secret)
    }

    pub async fn revoke_device(&self, actor: &str, id: &str) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let revoked: Option<(String,)> = sqlx::query_as(
            "UPDATE devices d SET revoked_at=now() FROM groups g
             WHERE d.id=$1 AND d.revoked_at IS NULL AND g.id = d.group_id RETURNING g.client_id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let (client,) = revoked.ok_or_else(|| missing("no active computer with that ID"))?;
        audit::record(&mut tx, &client, actor, "device.revoke", id, json!({})).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Makes a one-time code for a person at one computer.
    pub async fn code(
        &self,
        actor: &str,
        purpose: Purpose,
        id: &str,
        challenge: &str,
    ) -> Result<String> {
        let challenge = challenge.trim();
        if !(8..=64).contains(&challenge.len()) {
            return Err(bad("the challenge does not look right"));
        }
        let mut tx = self.db.begin().await?;
        let known: Option<(String,)> = sqlx::query_as(
            "SELECT g.client_id FROM devices d JOIN groups g ON g.id = d.group_id
             WHERE d.id=$1 AND d.revoked_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let (client,) = known.ok_or_else(|| missing("no active computer with that ID"))?;
        audit::record(
            &mut tx,
            &client,
            actor,
            match purpose {
                Purpose::Recovery => "device.recovery_code",
                Purpose::Unlock => "device.unlock_code",
            },
            id,
            json!({"challenge": challenge}),
        )
        .await?;
        tx.commit().await?;
        Ok(self.key.sign_code(purpose, id, challenge))
    }

    // ---- people ----

    /// Creates someone who may do this for every client, or gives them a new token
    /// and that role. This is how the first admin comes to be.
    pub async fn set_admin(&self, actor: &str, name: &str, role: &str) -> Result<String> {
        let name = check_name(name, "admin's")?;
        let role: Role = serde_json::from_value(json!(role))
            .map_err(|_| bad("a role is viewer, approver or admin"))?;
        let (secret, hash) = new_secret();
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO admins (name, token_hash, role) VALUES ($1,$2,$3)
             ON CONFLICT (name) DO UPDATE SET token_hash=$2, role=$3, disabled=false",
        )
        .bind(name)
        .bind(hash)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await?;
        sign_out(&mut tx, name).await?;
        let detail = json!({ "role": role });
        audit::record(&mut tx, SERVICE, actor, "admin.set", name, detail).await?;
        tx.commit().await?;
        Ok(secret)
    }

    pub async fn add_person(&self, actor: &str, name: &str, access: &Access) -> Result<String> {
        let name = check_name(name, "person's")?;
        let (secret, hash) = new_secret();
        let mut tx = self.db.begin().await?;
        let added = sqlx::query(
            "INSERT INTO admins (name, token_hash) VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(name)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
        if added.rows_affected() == 0 {
            return Err(bad("someone with that name already exists"));
        }
        write_access(&mut tx, name, access).await?;
        let detail = json!({ "access": access });
        audit::record(&mut tx, SERVICE, actor, "person.add", name, detail).await?;
        tx.commit().await?;
        Ok(secret)
    }

    pub async fn set_access(&self, actor: &str, name: &str, access: &Access) -> Result<()> {
        let mut tx = self.db.begin().await?;
        write_access(&mut tx, name, access).await?;
        let detail = json!({ "access": access });
        audit::record(&mut tx, SERVICE, actor, "person.access", name, detail).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Gives someone a new access token in place of the old one.
    pub async fn new_person_token(&self, actor: &str, name: &str) -> Result<String> {
        let (secret, hash) = new_secret();
        let mut tx = self.db.begin().await?;
        let found = sqlx::query("UPDATE admins SET token_hash=$2 WHERE name=$1")
            .bind(name)
            .bind(hash)
            .execute(&mut *tx)
            .await?;
        if found.rows_affected() == 0 {
            return Err(missing("no such person"));
        }
        sign_out(&mut tx, name).await?;
        audit::record(&mut tx, SERVICE, actor, "person.token", name, json!({})).await?;
        tx.commit().await?;
        Ok(secret)
    }

    pub async fn disable_person(&self, actor: &str, name: &str, disabled: bool) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let found = sqlx::query("UPDATE admins SET disabled=$2 WHERE name=$1")
            .bind(name)
            .bind(disabled)
            .execute(&mut *tx)
            .await?;
        if found.rows_affected() == 0 {
            return Err(missing("no such person"));
        }
        sign_out(&mut tx, name).await?;
        let detail = json!({ "disabled": disabled });
        audit::record(&mut tx, SERVICE, actor, "person.disable", name, detail).await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn sign_out(db: &mut PgConnection, name: &str) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE admin=$1")
        .bind(name)
        .execute(db)
        .await?;
    Ok(())
}

/// Leaves someone with exactly this access.
async fn write_access(db: &mut PgConnection, name: &str, access: &Access) -> Result<()> {
    let found = sqlx::query("UPDATE admins SET role=$2 WHERE name=$1")
        .bind(name)
        .bind(access.role.map(Role::as_str))
        .execute(&mut *db)
        .await?;
    if found.rows_affected() == 0 {
        return Err(missing("no such person"));
    }
    sqlx::query("DELETE FROM client_roles WHERE admin=$1")
        .bind(name)
        .execute(&mut *db)
        .await?;
    let (clients, roles): (Vec<&str>, Vec<&str>) = access
        .clients
        .iter()
        .map(|(client, role)| (client.as_str(), role.as_str()))
        .unzip();
    let added = sqlx::query(
        "INSERT INTO client_roles (admin, client_id, role)
         SELECT $1, c.id, t.role FROM unnest($2::text[], $3::text[]) AS t(client, role)
           JOIN clients c ON c.id = t.client",
    )
    .bind(name)
    .bind(&clients)
    .bind(&roles)
    .execute(db)
    .await?;
    if added.rows_affected() != clients.len() as u64 {
        return Err(missing("no such client"));
    }
    Ok(())
}
