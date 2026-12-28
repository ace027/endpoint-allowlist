//! What the server accepts from computers and admins.

use chrono::Utc;
use e2e::Server;
use proto::{
    fence::{Deed, Identity},
    network::Direction,
    policy::{File, Signer},
    storage::Access,
    wire::{
        CheckinRequest, Drive, ElevationEvent, Event, FenceEvent, NetworkEvent, Outcome,
        StorageEvent,
    },
};
use reqwest::StatusCode;
use serde_json::{Value, json};

fn event(hash: char, count: i64) -> Event {
    Event {
        file: File {
            sha256: hash.to_string().repeat(64),
            name: String::new(),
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
    let seen = admin.get(&format!("groups/{group}/unapproved")).await["files"].clone();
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
async fn refused_macros_are_counted() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let token = admin.token(&group, 2).await;
    let path = format!("groups/{group}/macros-refused");
    let nothing = admin.get(&path).await;
    assert_eq!(
        (&nothing["times"], &nothing["devices"]),
        (&json!(0), &json!(0))
    );

    let refused = |letter, count| Event {
        outcome: Outcome::Blocked,
        ..event(letter, count)
    };
    let mut by_path = refused('a', 2);
    by_path.path = r"\Device\X\VBA7.1\Vbe7.dll".into();
    let mut by_name = refused('b', 3);
    by_name.file.name = "VBE7.DLL".into();
    let mut similar = refused('c', 1);
    similar.path = r"\Device\X\notvbe7.dll".into();
    let mut only_seen = event('d', 1);
    only_seen.path = by_path.path.clone();
    for _ in 0..2 {
        let computer = server.raw_computer(&token, false).await;
        let request = CheckinRequest {
            batch_seq: 1,
            events: vec![
                by_path.clone(),
                by_name.clone(),
                similar.clone(),
                only_seen.clone(),
            ],
            ..Default::default()
        };
        assert_eq!(computer.check_in(1, &request).await.0, 200);
    }
    let told = admin.get(&path).await;
    assert_eq!((&told["times"], &told["devices"]), (&json!(10), &json!(2)));
    assert!(told["last_seen"].is_string());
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

    // So is the switch for macros in Office.
    let path = format!("groups/{office}/macros");
    let (status, _) = admin.try_post(&path, json!({"off": true})).await;
    assert_eq!(status, 400);
    let forced = sqlx::query("UPDATE groups SET macros_off=true WHERE NOT lab");
    assert!(forced.execute(&server.db).await.is_err());
    let version = async || {
        let groups = admin.get("groups").await;
        let mut all = groups.as_array().unwrap().iter();
        all.find(|group| group["id"] == *lab).unwrap()["current_version"]
            .as_i64()
            .unwrap()
    };
    let before = version().await;
    admin.macros(&lab, true).await;
    admin.macros(&lab, true).await;
    assert_eq!(version().await, before + 1, "nothing new the second time");
    admin.macros(&lab, false).await;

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

#[tokio::test]
async fn fences_change_and_forget_what_they_now_allow() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let computer = server
        .raw_computer(&admin.token(&group, 1).await, false)
        .await;
    let path = format!("groups/{group}/fences");
    let mut fence = json!({
        "name": "Word",
        "programs": [{"name": "WinWord.exe"}],
        "start": {"except": [{"name": "cmd.exe"}, {"name": "powershell.exe"}]},
        "write": {"only": [r"C:\Users\*\Documents"]},
    });
    for (field, bad) in [
        ("write", json!({"only": ["Documents"]})),
        ("programs", json!([])),
        ("clipboard", json!({"only": []})),
    ] {
        let mut broken = fence.clone();
        broken[field] = bad;
        let (status, _) = admin.try_post(&path, json!({ "fence": broken })).await;
        assert!(status.is_client_error(), "{field}: {status}");
    }
    let id = admin.post(&path, json!({ "fence": fence })).await["id"].clone();
    let id = id.as_str().unwrap();

    let seen = |deed, target: &str, started: Option<&str>| FenceEvent {
        fence_id: id.into(),
        deed,
        outcome: Outcome::WouldBlock,
        program: r"C:\Office\WINWORD.EXE".into(),
        target: target.into(),
        started: started.map(|name| Identity {
            name: name.into(),
            file: None,
        }),
        count: 2,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
    };
    let write = seen(Deed::Write, r"D:\a.txt", None);
    let mut unknown = write.clone();
    unknown.fence_id = "fence_of_someone_else".into();
    let request = CheckinRequest {
        batch_seq: 1,
        fenced: vec![
            write.clone(),
            write,
            seen(Deed::Start, r"C:\Windows\System32\cmd.exe", Some("Cmd.Exe")),
            unknown,
        ],
        ..Default::default()
    };
    // Sent twice, as after a lost answer.
    let (status, answer) = computer.check_in(1, &request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(computer.check_in(2, &request).await.0, 200);
    let events = admin.get(&format!("fences/{id}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 2, "{events}");
    assert_eq!(
        (&events[0]["count"], &events[0]["target"]),
        (&json!(4), &json!(r"D:\a.txt"))
    );

    // Allowing the folder keeps the other event and drops this one.
    fence["write"] = json!({"only": [r"C:\Users\*\Documents", "D:\\"]});
    let change = json!({"fence": fence, "replaces": id});
    let new = admin.post(&path, change.clone()).await["id"].clone();
    let events = admin
        .get(&format!("fences/{}/events", new.as_str().unwrap()))
        .await;
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["deed"], "start");
    let (status, _) = admin.try_post(&path, change).await;
    assert_eq!(status, 400, "two people cannot change the same one");

    // Going back brings the old one back.
    let versions = admin.get(&format!("groups/{group}/versions")).await;
    assert_eq!(versions[0]["reason"], "fence Word changed");
    admin
        .post(&format!("groups/{group}/rollback"), json!({"version": 2}))
        .await;
    let fences = admin.get(&path).await;
    assert_eq!(fences.as_array().unwrap().len(), 1);
    assert_eq!(fences[0]["id"], id);
    admin.post(&format!("fences/{id}/revoke"), json!({})).await;
    assert_eq!(admin.get(&path).await, json!([]));
}

#[tokio::test]
async fn the_windows_rules_sort_what_was_seen() {
    let server = Server::start().await;
    let ann = server.sign_in("ann", "admin").await;
    let group = ann.group("Office", false).await;
    let computer = server
        .raw_computer(&ann.token(&group, 1).await, false)
        .await;
    let rules = ann.get("rules/windows").await;
    let windows: Signer = serde_json::from_value(rules[0]["signer"].clone()).unwrap();
    assert_eq!(windows.publisher, "Microsoft Windows");

    let mut part = event('a', 1);
    part.file.signers = vec![windows.clone()];
    let mut tool = event('b', 1);
    tool.file.signers = vec![windows];
    // Neither another case nor an unprintable letter hides the name.
    tool.file.name = "msbuild.EXE\u{7}".into();
    let request = CheckinRequest {
        batch_seq: 1,
        events: vec![part, tool, event('c', 1)],
        ..Default::default()
    };
    computer.check_in(1, &request).await;
    let list = format!("groups/{group}/unapproved");
    assert_eq!(ann.get(&list).await["total"], 3);

    ann.post(&format!("groups/{group}/rules"), json!({ "rules": rules }))
        .await;
    let left = ann.get(&list).await["files"].clone();
    let left: Vec<_> = left
        .as_array()
        .unwrap()
        .iter()
        .map(|file| (file["sha256"].as_str().unwrap(), &file["denied"]))
        .collect();
    let (b, c) = ("b".repeat(64), "c".repeat(64));
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(left.contains(&(&b, &json!(true))), "{left:?}");
    assert!(left.contains(&(&c, &json!(false))), "{left:?}");
}

#[tokio::test]
async fn storage_rules_change_and_forget_what_they_now_allow() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let computer = server
        .raw_computer(&admin.token(&group, 1).await, false)
        .await;
    let path = format!("groups/{group}/storage");
    let mut rule = json!({"name": "No sticks", "on": "drives", "refuse": "changes"});
    for (field, bad) in [("on", json!("floppies")), ("except", json!([{}]))] {
        let mut broken = rule.clone();
        broken[field] = bad;
        let (status, _) = admin.try_post(&path, json!({ "rule": broken })).await;
        assert!(status.is_client_error(), "{field}: {status}");
    }
    let id = admin.post(&path, json!({ "rule": rule })).await["id"].clone();
    let id = id.as_str().unwrap();

    let seen = |person: &str, serial: &str| StorageEvent {
        rule_id: id.into(),
        access: Access::Write,
        outcome: Outcome::WouldBlock,
        program: r"C:\Windows\explorer.exe".into(),
        identity: Identity::default(),
        person: person.into(),
        sid: "S-1-5-21-1-2-3-1001".into(),
        target: r"E:\a.txt".into(),
        drive: Some(Drive {
            name: "Test stick".into(),
            serial: serial.into(),
        }),
        count: 2,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
    };
    let mut unknown = seen("ann", "1");
    unknown.rule_id = "storage_of_someone_else".into();
    let request = CheckinRequest {
        batch_seq: 1,
        stored: vec![
            seen("ann", "1"),
            seen("ann", "2"),
            seen("bob", "2"),
            unknown,
        ],
        ..Default::default()
    };
    // Sent twice, as after a lost answer.
    let (status, answer) = computer.check_in(1, &request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(computer.check_in(2, &request).await.0, 200);
    let events = admin.get(&format!("storage/{id}/events")).await;
    let events = events.as_array().unwrap();
    // The same SID with another name is still the same person.
    assert_eq!(events.len(), 2, "{events:#?}");
    assert!(
        events
            .iter()
            .any(|e| e["drive"]["serial"] == "1" && e["count"] == 2)
    );

    // What was seen moves over to the changed rule.
    rule["except"] = json!([{"place": "1"}, {"place": "2", "person": "Nobody"}]);
    let answer = admin
        .post(&path, json!({"rule": rule, "replaces": id}))
        .await;
    let changed = answer["id"].as_str().unwrap();
    let events = admin.get(&format!("storage/{changed}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 1, "{events}");
    assert_eq!(events[0]["drive"]["serial"], "2");
    let (status, _) = admin
        .try_post(&path, json!({"rule": rule, "replaces": id}))
        .await;
    assert!(status.is_client_error());

    // An older policy version brings the old rule back.
    let versions = admin.get(&format!("groups/{group}/versions")).await;
    let version = versions[1]["version"].clone();
    admin
        .post(
            &format!("groups/{group}/rollback"),
            json!({ "version": version }),
        )
        .await;
    let rules = admin.get(&path).await;
    assert_eq!(rules.as_array().unwrap().len(), 1);
    assert_eq!(rules[0]["id"], id);
    admin.post(&format!("storage/{id}/revoke"), json!({})).await;
    assert_eq!(admin.get(&path).await, json!([]));
}

#[tokio::test]
async fn network_rules_change_and_forget_what_they_now_allow() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Office", false).await;
    let computer = server
        .raw_computer(&admin.token(&group, 1).await, false)
        .await;
    let path = format!("groups/{group}/network");
    let mut rule = json!({"name": "Closed", "direction": "in", "targets": ["*:3389", "*:445"]});
    for (field, bad) in [
        ("direction", json!("up")),
        ("targets", json!(["server.example.com"])),
        ("except", json!([{}])),
        // More than the driver has room for.
        ("targets", json!(vec!["10.0.0.1"; 1001])),
        (
            "except",
            json!(vec![json!({"program": {"name": "a.exe"}}); 65]),
        ),
    ] {
        let mut broken = rule.clone();
        broken[field] = bad;
        let (status, _) = admin.try_post(&path, json!({ "rule": broken })).await;
        assert!(status.is_client_error(), "{field}: {status}");
    }
    let id = admin.post(&path, json!({ "rule": rule })).await["id"].clone();
    let id = id.as_str().unwrap();

    let seen = |address: &str, port: u16| NetworkEvent {
        rule_id: id.into(),
        direction: Direction::In,
        outcome: Outcome::WouldBlock,
        program: r"C:\Windows\System32\svchost.exe".into(),
        identity: Identity::default(),
        address: address.parse().unwrap(),
        port,
        count: 2,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
    };
    let mut unknown = seen("10.0.0.1", 445);
    unknown.rule_id = "network_of_someone_else".into();
    let request = CheckinRequest {
        batch_seq: 1,
        connected: vec![
            seen("10.0.0.1", 3389),
            seen("2001:db8::1", 3389),
            seen("10.0.0.1", 445),
            unknown,
        ],
        ..Default::default()
    };
    // Sent twice, as after a lost answer.
    let (status, answer) = computer.check_in(1, &request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(computer.check_in(2, &request).await.0, 200);
    let events = admin.get(&format!("network/{id}/events")).await;
    let events = events.as_array().unwrap();
    assert_eq!(events.len(), 3, "{events:#?}");
    assert!(events.iter().all(|event| event["count"] == 2));

    rule["except"] = json!([{"target": "10.0.0.0/8:3389"}, {"target": "2001:db8::/32"}]);
    let answer = admin
        .post(&path, json!({"rule": rule, "replaces": id}))
        .await;
    let changed = answer["id"].as_str().unwrap();
    let events = admin.get(&format!("network/{changed}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 1, "{events}");
    assert_eq!(events[0]["port"], 445);

    // An older policy version brings the old rule back.
    let versions = admin.get(&format!("groups/{group}/versions")).await;
    let version = json!({"version": versions[1]["version"]});
    admin
        .post(&format!("groups/{group}/rollback"), version)
        .await;
    let rules = admin.get(&path).await;
    assert_eq!(rules.as_array().unwrap().len(), 1);
    assert_eq!(rules[0]["id"], id);
    admin.post(&format!("network/{id}/revoke"), json!({})).await;
    assert_eq!(admin.get(&path).await, json!([]));
}

#[tokio::test]
async fn elevation_rules_and_who_used_them() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let approver = server.sign_in("bob", "approver").await;
    let real = admin.group("Office", false).await;
    let group = admin.group("Lab", true).await;
    let computer = server
        .raw_computer(&admin.token(&group, 1).await, true)
        .await;
    let path = format!("groups/{group}/elevation");
    let rule = json!({"name": "Printer setup", "program": {"sha256": "a".repeat(64)}});
    for (field, bad) in [
        // Anyone can name a file like this.
        ("program", json!({"name": "setup.exe"})),
        ("people", json!([""])),
        ("name", json!("")),
    ] {
        let mut broken = rule.clone();
        broken[field] = bad;
        let (status, _) = admin.try_post(&path, json!({ "rule": broken })).await;
        assert!(status.is_client_error(), "{field}: {status}");
    }
    let (status, _) = approver.try_post(&path, json!({ "rule": rule })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only admins hand out rights");
    let outside = format!("groups/{real}/elevation");
    let (status, _) = admin.try_post(&outside, json!({ "rule": rule })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "only in a lab group");
    let id = admin.post(&path, json!({ "rule": rule })).await["id"].clone();
    let id = id.as_str().unwrap();

    let start = |event: &str, rule: &str| ElevationEvent {
        id: event.into(),
        rule_id: rule.into(),
        program: r"C:\Users\sue\setup.exe".into(),
        identity: Identity::default(),
        arguments: "/quiet".into(),
        person: r"CORP\sue".into(),
        sid: "S-1-5-21-1".into(),
        reason: "new printer".into(),
        at: Utc::now(),
    };
    let mut long = start("2", id);
    long.arguments = " ".repeat(5000) + "/evil";
    let mut request = CheckinRequest {
        batch_seq: 1,
        elevated: vec![
            start("1", id),
            long,
            start("3", "elevation_of_someone_else"),
        ],
        ..Default::default()
    };
    let (status, answer) = computer.check_in(1, &request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let policy = answer["policy"].to_string();
    assert!(!policy.is_empty(), "{answer}");
    // One comes again in a later batch.
    request.batch_seq = 2;
    assert_eq!(computer.check_in(2, &request).await.0, 200);
    let events = admin.get(&format!("elevation/{id}/events")).await;
    let events = events.as_array().unwrap();
    assert_eq!(events.len(), 2, "every start once: {events:#?}");
    assert_eq!(events[0]["reason"], "new printer");
    let cut = |event: &Value| {
        event["arguments"]
            .as_str()
            .unwrap()
            .ends_with("[cut off here]")
    };
    assert_eq!(events.iter().filter(|event| cut(event)).count(), 1);

    // They stay on record for a year.
    for (id, age) in [("1", "360 days"), ("2", "370 days")] {
        let sql =
            format!("UPDATE elevation_events SET last_seen = now() - interval '{age}' WHERE id=$1");
        sqlx::query(&sql)
            .bind(id)
            .execute(&server.db)
            .await
            .unwrap();
    }
    server.app.store.forget_old_events().await.unwrap();
    let events = admin.get(&format!("elevation/{id}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 1);

    // An approver can take rights away, though not give them.
    approver
        .post(&format!("elevation/{id}/revoke"), json!({}))
        .await;
    assert_eq!(admin.get(&path).await, json!([]));

    // Going back to when the rule was there does not bring it back, but going back
    // to before a newer one takes that one away.
    let kept = admin.post(&path, json!({ "rule": rule })).await["id"].clone();
    admin.post(&path, json!({ "rule": rule })).await;
    let versions = admin.get(&format!("groups/{group}/versions")).await;
    let version = |at: usize| json!({"version": versions[at]["version"]});
    let rollback = format!("groups/{group}/rollback");
    admin.post(&rollback, version(1)).await;
    let rules = admin.get(&path).await;
    assert_eq!(rules.as_array().unwrap().len(), 1);
    assert_eq!(rules[0]["id"], kept);
    admin.post(&rollback, version(3)).await;
    assert_eq!(admin.get(&path).await, json!([]));
}

#[tokio::test]
async fn files_without_a_rule_are_found_and_approved_by_program() {
    let server = Server::start().await;
    let ann = server.sign_in("ann", "admin").await;
    let group = ann.group("Office", false).await;
    let computer = server
        .raw_computer(&ann.token(&group, 1).await, false)
        .await;
    let signer = |publisher: &str| Signer {
        issuer_tbs: "1".repeat(64),
        publisher: publisher.into(),
    };
    let file = |hash: char, path: &str, name: &str, signers: &[&str]| {
        let mut event = event(hash, 1);
        event.path = path.into();
        event.file.name = name.into();
        event.file.signers = signers.iter().map(|name| signer(name)).collect();
        event
    };
    let request = CheckinRequest {
        batch_seq: 1,
        events: vec![
            file('a', r"C:\Tool\one.exe", "Tool.exe", &["Maker"]),
            file('b', r"C:\Tool\two.exe", "TOOL.EXE.MUI", &["Maker"]),
            file('c', r"C:\Tool\help.exe", "Help.exe", &["Maker"]),
            file('d', r"C:\Fake\tool.exe", "Tool.exe", &["Someone"]),
            file('e', r"C:\100%_real\x.exe", "", &[]),
            file('f', r"C:\Star\x.exe", "Tool*", &["Maker"]),
        ],
        ..Default::default()
    };
    assert_eq!(computer.check_in(1, &request).await.0, 200);

    let list = format!("groups/{group}/unapproved");
    let found = async |query: &str| {
        let page = ann.get(&format!("{list}?{query}")).await;
        let mut files: Vec<String> = page["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["sha256"].as_str().unwrap()[..1].into())
            .collect();
        files.sort();
        (files.concat(), page["total"].as_u64().unwrap())
    };
    for (query, files, total) in [
        ("", "abcdef", 6),
        // By publisher, name, path and hash. A sign that means something to the
        // database is only a sign, and neither is the name of a field a match.
        ("search=mAKER", "abcf", 4),
        ("search=help.exe", "c", 1),
        ("search=fake", "d", 1),
        ("search=%25_", "e", 1),
        ("search=issuer_tbs", "", 0),
        ("search=dddddddd", "d", 1),
        ("limit=0", "", 6),
        ("skip=6", "", 6),
    ] {
        assert_eq!(found(query).await, (files.into(), total), "{query}");
    }
    // Every page has others.
    let mut all = String::new();
    for skip in [0, 2, 4] {
        all += &found(&format!("limit=2&skip={skip}")).await.0;
    }
    let mut all: Vec<_> = all.chars().collect();
    all.sort_unstable();
    assert_eq!(all, ['a', 'b', 'c', 'd', 'e', 'f']);

    let program = |hash: &str| format!("{list}/{}/program", hash.repeat(64));
    let preview = ann.get(&program("a")).await;
    assert_eq!(
        (&preview["name"], &preview["files"]),
        (&json!("Tool.exe"), &json!(2))
    );
    assert_eq!(ann.get(&program("b")).await["files"], 2);
    let paths = preview["paths"].to_string();
    assert!(
        paths.contains("one.exe") && paths.contains("two.exe"),
        "{paths}"
    );
    // Not signed, a name that would cover others, and a file that nobody saw.
    for (hash, status) in [("e", 400), ("f", 400), ("0", 404)] {
        assert_eq!(
            ann.try_post(&program(hash), json!({})).await.0,
            status,
            "{hash}"
        );
    }
    let bob = server.sign_in("bob", "viewer").await;
    assert_eq!(bob.try_post(&program("a"), json!({})).await.0, 403);
    ann.post(&program("a"), json!({})).await;
    assert_eq!(found("").await, ("cdef".into(), 4));
    let rules = ann.get(&format!("groups/{group}/rules")).await;
    assert_eq!(rules[0]["body"]["kind"], "program");
    assert_eq!(rules[0]["body"]["signer"]["publisher"], "Maker");
}

#[tokio::test]
async fn files_that_no_computer_reports_are_forgotten() {
    let server = Server::start().await;
    let ann = server.sign_in("ann", "admin").await;
    let group = ann.group("Office", false).await;
    let computer = server
        .raw_computer(&ann.token(&group, 1).await, false)
        .await;
    let mut request = CheckinRequest {
        batch_seq: 1,
        events: vec![event('a', 1), event('b', 1)],
        ..Default::default()
    };
    // What a computer with a wrong clock says of the time does not count.
    request.events[0].last_seen = Utc::now() - chrono::Duration::days(400);
    request.events[0].first_seen = request.events[0].last_seen;
    assert_eq!(computer.check_in(1, &request).await.0, 200);
    let list = format!("groups/{group}/unapproved");
    let forget = async || {
        server.app.store.forget_old_files(180).await.unwrap();
        ann.get(&list).await["total"].as_u64().unwrap()
    };
    assert_eq!(forget().await, 2);

    let age = async |hash: char, days: i32| {
        sqlx::query(
            "UPDATE observations SET received_on = current_date - $1
             WHERE file_id = (SELECT id FROM files WHERE sha256 = $2)",
        )
        .bind(days)
        .bind(hash.to_string().repeat(64))
        .execute(&server.db)
        .await
        .unwrap();
    };
    age('a', 181).await;
    age('b', 180).await;
    assert_eq!(forget().await, 1);
    let (files,): (i64,) = sqlx::query_as("SELECT count(*) FROM files")
        .fetch_one(&server.db)
        .await
        .unwrap();
    assert_eq!(files, 1);

    // Both run again. The one that was forgotten is new, and the other stays.
    age('b', 181).await;
    request.batch_seq = 2;
    assert_eq!(computer.check_in(2, &request).await.0, 200);
    assert_eq!(forget().await, 2);
}
