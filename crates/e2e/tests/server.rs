//! What the server accepts from computers and admins.

use chrono::Utc;
use e2e::Server;
use proto::{
    policy::File,
    wire::{CheckinRequest, Event, Outcome},
};
use reqwest::StatusCode;
use serde_json::json;

fn event(hash: char, count: i64) -> Event {
    Event {
        file: File {
            sha256: hash.to_string().repeat(64),
            signers: vec![],
        },
        path: "/bin/x\u{7}".into(),
        outcome: Outcome::Learned,
        count,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
    }
}

#[tokio::test]
async fn replayed_changed_and_unknown_requests_are_refused() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let computer = server
        .raw_computer(&admin.token(&group, 1).await, false)
        .await;
    let request = CheckinRequest::default();

    let (status, answer) = computer.check_in(5, &request).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer["policy"].is_object());
    for sequence in [5, 4] {
        let (status, _) = computer.check_in(sequence, &request).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    assert!(admin.get("devices").await[0]["duplicate_at"].is_string());

    let body = serde_json::to_vec(&request).unwrap();
    let other = body.iter().copied().chain(*b" ").collect::<Vec<_>>();
    let (changed, message) = computer.send(6, &body, &other).await;
    assert_eq!(changed, StatusCode::UNAUTHORIZED);

    admin
        .post(&format!("devices/{}/revoke", computer.id), json!({}))
        .await;
    let (revoked, same_message) = computer.check_in(7, &request).await;
    assert_eq!(revoked, StatusCode::UNAUTHORIZED);
    assert_eq!(message, same_message, "the answer must not say which");
}

#[tokio::test]
async fn a_resent_batch_counts_once() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let computer = server
        .raw_computer(&admin.token(&group, 1).await, false)
        .await;
    let request = CheckinRequest {
        batch_seq: 1,
        events: vec![event('b', 2), event('a', 1), event('b', 1)],
        ..Default::default()
    };
    for sequence in 1..=3 {
        assert_eq!(computer.check_in(sequence, &request).await.0, 200);
    }
    let seen = admin.get(&format!("groups/{group}/unapproved")).await;
    let runs: Vec<_> = seen
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["runs"])
        .collect();
    assert_eq!(runs, [3, 1]);
    assert_eq!(seen[0]["path"], "/bin/x ", "control characters are removed");

    let bad = CheckinRequest {
        batch_seq: 2,
        events: vec![event('X', 1)],
        ..Default::default()
    };
    assert_eq!(computer.check_in(4, &bad).await.0, 400);
}

#[tokio::test]
async fn real_computers_can_never_be_set_to_block() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let office = admin.group("Office", false).await;
    let lab = admin.group("Lab", true).await;

    let path = format!("groups/{office}/mode");
    let (status, _) = admin.try_post(&path, json!({"mode": "enforce"})).await;
    assert_eq!(status, 400);
    // The database refuses too, even without the server's own check.
    let forced = sqlx::query("UPDATE groups SET mode='enforce' WHERE id=$1")
        .bind(&office)
        .execute(&server.db)
        .await;
    assert!(forced.is_err());

    // Tamper protection is for lab groups only, like blocking.
    let path = format!("groups/{office}/protect");
    let (status, _) = admin.try_post(&path, json!({"protect": true})).await;
    assert_eq!(status, 400);
    let forced = sqlx::query("UPDATE groups SET protect=true WHERE NOT lab");
    assert!(forced.execute(&server.db).await.is_err());
    admin.protect(&lab, true).await;

    // A real computer cannot join a lab group, nor the reverse.
    for (group, lab) in [(&lab, false), (&office, true)] {
        let request = json!({
            "token": admin.token(group, 1).await, "hostname": "x", "platform": "windows",
            "lab": lab, "agent_version": "1",
            "public_key": public_key(),
        });
        let answer = server
            .client
            .post(format!("{}/v1/enroll", server.url))
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 400);
    }
}

fn public_key() -> String {
    use base64::{Engine, prelude::BASE64_STANDARD};
    let key = proto::sign::PrivateKey::generate();
    BASE64_STANDARD.encode(key.public().to_der().unwrap())
}

#[tokio::test]
async fn a_token_cannot_be_used_more_often_than_allowed() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let token = admin.token(&group, 3).await;
    let attempts: Vec<_> = (0..12)
        .map(|_| {
            let request = server
                .client
                .post(format!("{}/v1/enroll", server.url))
                .json(&json!({
                    "token": token, "hostname": "x", "platform": "linux", "lab": false,
                    "agent_version": "1", "public_key": public_key(),
                }));
            tokio::spawn(async move { request.send().await.unwrap().status() })
        })
        .collect();
    let mut enrolled = 0;
    for attempt in attempts {
        match attempt.await.unwrap() {
            StatusCode::OK => enrolled += 1,
            status => assert_eq!(status, StatusCode::UNAUTHORIZED),
        }
    }
    assert_eq!(enrolled, 3);
}

#[tokio::test]
async fn changing_the_audit_log_shows() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    admin.group("Office", false).await;
    assert_eq!(admin.get("audit/verify").await["ok"], true);
    sqlx::query("UPDATE audit_log SET actor='someone else' WHERE seq=2")
        .execute(&server.db)
        .await
        .unwrap();
    let check = admin.get("audit/verify").await;
    assert_eq!(check["ok"], false);
    assert_eq!(check["problem"], "the chain breaks at entry 2");
}

#[tokio::test]
async fn admins_can_only_do_what_their_role_allows() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let viewer = server.sign_in("vic", "viewer").await;
    let approver = server.sign_in("app", "approver").await;
    let rules = format!("groups/{group}/rules");
    let rule = json!({"rules": [{"action": "allow", "kind": "hash", "sha256": "a".repeat(64)}]});

    viewer.get("groups").await;
    assert_eq!(viewer.try_post(&rules, rule.clone()).await.0, 403);
    approver.post(&rules, rule).await;
    let mode = format!("groups/{group}/mode");
    assert_eq!(
        approver.try_post(&mode, json!({"mode": "audit"})).await.0,
        403
    );
    assert_eq!(admin.from_another_site("logout").await, 403);
    assert_eq!(admin.from_another_site(&rules).await, 403);

    let anonymous = server
        .client
        .get(format!("{}/admin/api/groups", server.url))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 401);
    // A new token signs out the old one.
    server
        .app
        .store
        .set_admin("test", "ann", "admin")
        .await
        .unwrap();
    assert_eq!(admin.try_post(&mode, json!({"mode": "audit"})).await.0, 401);
}
