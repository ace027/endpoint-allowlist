//! Everything that changes groups, rules, policies, computers and admins.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Context;
use chrono::Utc;
use proto::{
    fence::Fence,
    policy::{Action, Bundle, File, Match, Mode, Rule, SCHEMA},
    random_hex,
    sign::{Envelope, PrivateKey, Purpose},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, postgres::PgPoolOptions, types::Json};

use crate::{
    audit,
    error::{Result, bad, missing},
};

// Any fixed numbers work here; they only have to differ from each other.
const LOCK_SCHEMA: i64 = 7_214_001;
pub const LOCK_AUDIT: i64 = 7_214_002;

const CACHED_POLICIES: usize = 256;

pub struct Store {
    pub db: PgPool,
    pub key: PrivateKey,
    /// Published policies never change, so they can be cached without expiry.
    policies: Mutex<HashMap<(String, i64), Arc<Envelope>>>,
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
}

struct Group {
    mode: Mode,
    protect: bool,
    lab: bool,
}

fn parse_mode(text: &str) -> anyhow::Result<Mode> {
    Ok(serde_json::from_value(json!(text))?)
}

/// Makes changes to one group happen one at a time, so versions never repeat.
async fn lock_group(db: &mut PgConnection, id: &str) -> Result<Group> {
    let row: Option<(String, bool, bool)> =
        sqlx::query_as("SELECT mode, protect, lab FROM groups WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(db)
            .await?;
    let (mode, protect, lab) = row.ok_or_else(|| missing("no such group"))?;
    Ok(Group {
        mode: parse_mode(&mode)?,
        protect,
        lab,
    })
}

async fn insert_rule(
    db: &mut PgConnection,
    actor: &str,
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

    // ---- groups and policies ----

    pub async fn create_group(&self, actor: &str, name: &str, lab: bool) -> Result<String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 100 {
            return Err(bad("the group name must be 1 to 100 characters"));
        }
        let id = new_id("grp");
        let mut tx = self.db.begin().await?;
        let added = sqlx::query(
            "INSERT INTO groups (id, name, lab) VALUES ($1,$2,$3) ON CONFLICT (name) DO NOTHING",
        )
        .bind(&id)
        .bind(name)
        .bind(lab)
        .execute(&mut *tx)
        .await?;
        if added.rows_affected() == 0 {
            return Err(bad("a group with that name already exists"));
        }
        audit::record(
            &mut tx,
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
        let Group { mode, protect, .. } = lock_group(db, group).await?;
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
        let bundle = Bundle {
            schema: SCHEMA,
            group_id: group.into(),
            version,
            mode,
            protect,
            issued_at: Utc::now(),
            rules: rules.into_iter().map(|(rule,)| rule.0).collect(),
            fences: fences.into_iter().map(|(fence,)| fence.0).collect(),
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
            actor,
            "policy.publish",
            group,
            json!({"version": version, "mode": mode, "protect": protect, "rules": bundle.rules.len(), "fences": bundle.fences.len(), "reason": reason}),
        )
        .await?;
        Ok(())
    }

    pub async fn envelope(&self, group: &str, version: i64) -> Result<Arc<Envelope>> {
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
        let envelope = Arc::new(envelope.0);
        let mut policies = self.policies.lock().expect("not poisoned");
        if policies.len() >= CACHED_POLICIES {
            policies.clear();
        }
        policies.insert(key, envelope.clone());
        Ok(envelope)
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

    /// Adds every rule in one new policy version, or none of them.
    pub async fn add_rules(&self, actor: &str, group: &str, rules: Vec<Rule>) -> Result<()> {
        if rules.is_empty() || rules.len() > 1000 {
            return Err(bad("send 1 to 1000 rules"));
        }
        let mut tx = self.db.begin().await?;
        lock_group(&mut tx, group).await?;
        let reason = format!("{} rules added", rules.len());
        for rule in rules {
            insert_rule(&mut tx, actor, group, rule).await?;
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
        lock_group(&mut tx, &group).await?;
        let removed =
            sqlx::query("UPDATE rules SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL")
                .bind(rule)
                .execute(&mut *tx)
                .await?;
        if removed.rows_affected() == 0 {
            return Err(bad("that rule is already removed"));
        }
        audit::record(&mut tx, actor, "rule.revoke", rule, json!({"group": group})).await?;
        self.publish(&mut tx, actor, &group, "rule removed").await?;
        tx.commit().await?;
        Ok(())
    }

    /// Adds a fence, in place of an older one if `replaces` names it.
    pub async fn save_fence(
        &self,
        actor: &str,
        group: &str,
        mut fence: Fence,
        replaces: Option<&str>,
    ) -> Result<String> {
        fence.validate().map_err(|error| bad(error.to_string()))?;
        fence.id = new_id("fence");
        let mut tx = self.db.begin().await?;
        lock_group(&mut tx, group).await?;
        sqlx::query("INSERT INTO fences (id, group_id, body, created_by) VALUES ($1,$2,$3,$4)")
            .bind(&fence.id)
            .bind(group)
            .bind(Json(&fence))
            .bind(actor)
            .execute(&mut *tx)
            .await?;
        if let Some(old) = replaces {
            let removed = sqlx::query(
                "UPDATE fences SET revoked_at=now()
                 WHERE id=$1 AND group_id=$2 AND revoked_at IS NULL",
            )
            .bind(old)
            .bind(group)
            .execute(&mut *tx)
            .await?;
            if removed.rows_affected() == 0 {
                return Err(bad("that fence was changed or removed in the meantime"));
            }
            // What was seen still tells whether the new limits fit.
            sqlx::query("UPDATE fence_events SET fence_id=$2 WHERE fence_id=$1")
                .bind(old)
                .bind(&fence.id)
                .execute(&mut *tx)
                .await?;
        }
        audit::record(
            &mut tx,
            actor,
            "fence.save",
            &fence.id,
            json!({"group": group, "fence": fence, "replaces": replaces}),
        )
        .await?;
        let done = if replaces.is_some() {
            "changed"
        } else {
            "added"
        };
        let reason = format!("fence {} {done}", fence.name);
        self.publish(&mut tx, actor, group, &reason).await?;
        tx.commit().await?;
        Ok(fence.id)
    }

    pub async fn revoke_fence(&self, actor: &str, fence: &str) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let row: Option<(String, Json<Fence>)> =
            sqlx::query_as("SELECT group_id, body FROM fences WHERE id=$1")
                .bind(fence)
                .fetch_optional(&mut *tx)
                .await?;
        let (group, body) = row.ok_or_else(|| missing("no such fence"))?;
        lock_group(&mut tx, &group).await?;
        let removed =
            sqlx::query("UPDATE fences SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL")
                .bind(fence)
                .execute(&mut *tx)
                .await?;
        if removed.rows_affected() == 0 {
            return Err(bad("that fence is already removed"));
        }
        audit::record(
            &mut tx,
            actor,
            "fence.revoke",
            fence,
            json!({ "group": group }),
        )
        .await?;
        let reason = format!("fence {} removed", body.name);
        self.publish(&mut tx, actor, &group, &reason).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn forget_old_fence_events(&self) -> Result<()> {
        sqlx::query("DELETE FROM fence_events WHERE last_seen < now() - interval '30 days'")
            .execute(&self.db)
            .await?;
        Ok(())
    }

    /// Republishes an older rule set under a new, higher version, because agents
    /// refuse to go back to a lower one. It never makes a group stricter than it
    /// is now: people roll back in a hurry, and that must not start blocking.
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
        let fences: Vec<String> = old.fences.iter().map(|fence| fence.id.clone()).collect();
        sqlx::query(
            "UPDATE fences SET revoked_at =
               CASE WHEN id = ANY($2) THEN NULL ELSE coalesce(revoked_at, now()) END
             WHERE group_id=$1",
        )
        .bind(group)
        .bind(&fences)
        .execute(&mut *tx)
        .await?;
        let mode = now.mode.min(old.mode);
        sqlx::query("UPDATE groups SET mode=$2 WHERE id=$1")
            .bind(group)
            .bind(mode.as_str())
            .execute(&mut *tx)
            .await?;
        audit::record(
            &mut tx,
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

    /// Settles a request. Approving adds a rule and publishes it at once.
    pub async fn decide(
        &self,
        actor: &str,
        device: &str,
        id: &str,
        approve: Option<Scope>,
        note: &str,
    ) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let row: Option<(String, Json<File>, String, String)> = sqlx::query_as(
            "SELECT group_id, file, status, path FROM access_requests
             WHERE device_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(device)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let (group, Json(file), status, path) = row.ok_or_else(|| missing("no such request"))?;
        if status != "pending" {
            return Err(bad(format!("that request was already {status}")));
        }
        let mut rule_id = None;
        if let Some(scope) = approve {
            let matches = match scope {
                Scope::Hash => Match::Hash {
                    sha256: file.sha256.clone(),
                },
                Scope::Publisher => Match::Publisher {
                    signer: file.signers.first().cloned().ok_or_else(|| {
                        bad("this file has no publisher, so approve just this file")
                    })?,
                },
            };
            let rule = Rule {
                id: String::new(),
                action: Action::Allow,
                matches,
                note: format!("approved request for {path}"),
            };
            lock_group(&mut tx, &group).await?;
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
            rule_id = Some(insert_rule(&mut tx, actor, &group, rule).await?);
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
            actor,
            &format!("request.{status}"),
            id,
            json!({"device": device, "path": path, "sha256": file.sha256, "rule": rule_id, "note": note}),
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
        lock_group(&mut tx, group).await?;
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
        let revoked =
            sqlx::query("UPDATE devices SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        if revoked.rows_affected() == 0 {
            return Err(missing("no active computer with that ID"));
        }
        audit::record(&mut tx, actor, "device.revoke", id, json!({})).await?;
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
        let (known,): (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM devices WHERE id=$1 AND revoked_at IS NULL)",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if !known {
            return Err(missing("no active computer with that ID"));
        }
        audit::record(
            &mut tx,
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

    /// Creates an admin, or gives an existing one a new token and role.
    pub async fn set_admin(&self, actor: &str, name: &str, role: &str) -> Result<String> {
        if name.is_empty() || name.len() > 100 || !["viewer", "approver", "admin"].contains(&role) {
            return Err(bad(
                "an admin needs a name and a role of viewer, approver or admin",
            ));
        }
        let (secret, hash) = new_secret();
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO admins (name, token_hash, role) VALUES ($1,$2,$3)
             ON CONFLICT (name) DO UPDATE SET token_hash=$2, role=$3, disabled=false",
        )
        .bind(name)
        .bind(hash)
        .bind(role)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM sessions WHERE admin=$1")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        audit::record(&mut tx, actor, "admin.set", name, json!({"role": role})).await?;
        tx.commit().await?;
        Ok(secret)
    }
}
