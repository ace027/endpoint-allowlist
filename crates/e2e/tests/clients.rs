//! Client companies share one server and must not notice each other.

use chrono::Utc;
use e2e::{Admin, RawComputer, Server};
use proto::{
    fence::{Deed, Identity},
    network::Direction,
    policy::{File, Signer},
    remote::{ConnectRequest, PATH_CONNECT},
    storage::Access,
    wire::{
        AccessRequest, CheckinRequest, ElevationEvent, Event, FenceEvent, NetworkEvent, Outcome,
        SiteVisits, StorageEvent, WebEvent,
    },
};
use serde_json::{Value, json};

/// Everything one client can have, by the names that the routes use.
struct Client<'a> {
    id: String,
    group: String,
    rule: String,
    fence: String,
    storage: String,
    network: String,
    elevation: String,
    web: String,
    remote: String,
    request: String,
    computer: RawComputer<'a>,
}

fn file(publisher: &str) -> File {
    File {
        // The same program at both clients.
        sha256: "a".repeat(64),
        name: format!("{publisher}.exe"),
        signers: vec![Signer {
            publisher: publisher.into(),
            issuer_tbs: "b".repeat(64),
        }],
    }
}

/// Every text that could give a client away has its name in it.
async fn set_up<'a>(server: &'a Server, staff: &Admin<'_>, name: &str) -> Client<'a> {
    let id = staff.client(name).await;
    // The same group name at both.
    let group = staff.group_of(&id, "Office", true).await;
    let text = |answer: Value, key: &str| answer[key].as_str().unwrap().to_owned();
    let base = format!("groups/{group}");
    let rule = json!({"action": "deny", "kind": "name", "name": "bad.exe", "note": name});
    staff
        .post(&format!("{base}/rules"), json!({ "rules": [rule] }))
        .await;
    let rule = text(staff.get(&format!("{base}/rules")).await[0].clone(), "id");
    let fence =
        json!({"name": name, "programs": [{"name": "word.exe"}], "write": {"only": ["C:\\"]}});
    let fence = staff
        .post(&format!("{base}/fences"), json!({ "fence": fence }))
        .await;
    let fence = text(fence, "id");
    let storage = json!({"name": name, "on": "shares", "refuse": "changes"});
    let storage = staff
        .post(&format!("{base}/storage"), json!({ "rule": storage }))
        .await;
    let storage = text(storage, "id");
    let network = json!({"name": name, "direction": "out"});
    let network = staff
        .post(&format!("{base}/network"), json!({ "rule": network }))
        .await;
    let network = text(network, "id");
    let elevation = json!({"name": name, "program": {"sha256": "e".repeat(64)}});
    let elevation = staff
        .post(&format!("{base}/elevation"), json!({ "rule": elevation }))
        .await;
    let elevation = text(elevation, "id");
    let web = json!({"name": name, "action": "deny", "sites": ["*"], "watch": true});
    let web = staff
        .post(&format!("{base}/web"), json!({ "rule": web }))
        .await;
    let web = text(web, "id");
    let computer = server
        .raw_computer(&staff.token(&group, 1).await, true)
        .await;
    let remote = json!({"name": name, "host": format!("{}.example.com", name.to_lowercase()),
        "ports": [443], "gateway": computer.id});
    let remote = staff
        .post(&format!("{base}/remote"), json!({ "rule": remote }))
        .await;
    let remote = text(remote, "id");
    // Its gateway is not there, which leaves an entry.
    let caller = server
        .raw_computer(&staff.token(&group, 1).await, true)
        .await;
    let ask = ConnectRequest {
        id: "0".repeat(32),
        rule: remote.clone(),
        port: 443,
        person: name.into(),
        sid: String::new(),
        program: String::new(),
    };
    assert_eq!(caller.call(PATH_CONNECT, &ask).await.0, 403);
    let request = format!("request-{}", name.to_lowercase());
    let now = Utc::now();
    let (status, answer) = computer
        .check_in(
            1,
            &activity(
                name,
                [&fence, &storage, &network, &elevation, &web],
                &request,
                now,
            ),
        )
        .await;
    assert_eq!(status, 200, "{answer}");
    Client {
        id,
        group,
        rule,
        fence,
        storage,
        network,
        elevation,
        web,
        remote,
        request,
        computer,
    }
}

fn activity(
    name: &str,
    [fence, storage, network, elevation, web]: [&str; 5],
    request: &str,
    now: chrono::DateTime<Utc>,
) -> CheckinRequest {
    let place = format!(r"D:\{name}\a.txt");
    CheckinRequest {
        batch_seq: 1,
        events: vec![Event {
            file: file(name),
            path: place.clone(),
            outcome: Outcome::Learned,
            count: 1,
            first_seen: now,
            last_seen: now,
        }],
        fenced: vec![FenceEvent {
            fence_id: fence.into(),
            deed: Deed::Write,
            outcome: Outcome::WouldBlock,
            program: "word.exe".into(),
            target: place.clone(),
            started: None,
            count: 1,
            first_seen: now,
            last_seen: now,
        }],
        stored: vec![StorageEvent {
            rule_id: storage.into(),
            access: Access::Write,
            outcome: Outcome::WouldBlock,
            program: "word.exe".into(),
            identity: Identity::default(),
            person: name.into(),
            sid: "S-1-5-21-1".into(),
            target: format!(r"\\server\{name}\a.txt"),
            drive: None,
            count: 1,
            first_seen: now,
            last_seen: now,
        }],
        connected: vec![NetworkEvent {
            rule_id: network.into(),
            direction: Direction::Out,
            outcome: Outcome::WouldBlock,
            program: format!("{name}.exe"),
            identity: Identity::default(),
            address: [10, 0, 0, 1].into(),
            port: 443,
            count: 1,
            first_seen: now,
            last_seen: now,
        }],
        elevated: vec![ElevationEvent {
            id: request.into(),
            rule_id: elevation.into(),
            program: format!("{name}.exe"),
            identity: Identity::default(),
            arguments: String::new(),
            person: "someone".into(),
            sid: "S-1-5-21-1".into(),
            reason: String::new(),
            at: now,
        }],
        browsed: vec![WebEvent {
            rule_id: web.into(),
            outcome: Outcome::WouldBlock,
            host: format!("{}.example.com", name.to_lowercase()),
            category: None,
            program: format!("{name}.exe"),
            person: name.into(),
            sid: "S-1-5-21-1".into(),
            count: 1,
            first_seen: now,
            last_seen: now,
        }],
        visited: vec![SiteVisits {
            site: format!("{}.com", name.to_lowercase()),
            internal: false,
            count: 1,
            first_seen: now,
            last_seen: now,
        }],
        sites: vec![format!("{}.com", name.to_lowercase())],
        requests: vec![AccessRequest {
            id: request.into(),
            file: file(name),
            path: place,
            user: name.into(),
            reason: name.into(),
            elevate: None,
        }],
        ..Default::default()
    }
}

/// Adds someone who has only this access.
async fn person<'a>(server: &'a Server, staff: &Admin<'_>, name: &str, access: Value) -> Admin<'a> {
    let answer = staff
        .post("people", json!({"name": name, "access": access}))
        .await;
    server.sign_in_with(answer["token"].as_str().unwrap()).await
}

/// The routes in the server's code, as (method, path).
fn routes() -> Vec<(&'static str, String)> {
    let code = include_str!("../../server/src/admin_api.rs");
    let code = code.split_once("pub fn routes()").unwrap().1;
    let code = code.split_once("\n}\n").unwrap().0;
    let mut routes = vec![];
    for route in code.split(".route(").skip(1) {
        let path = route.split('"').nth(1).unwrap();
        for method in ["get", "post"] {
            if route.contains(&format!("{method}(")) {
                routes.push((method, path.trim_start_matches('/').to_owned()));
            }
        }
    }
    assert!(routes.len() > 30, "{routes:?}");
    routes
}

#[tokio::test]
async fn no_route_reaches_another_client() {
    let server = Server::start().await;
    let staff = server.sign_in("ann", "admin").await;
    let north = set_up(&server, &staff, "North").await;
    let south = set_up(&server, &staff, "South").await;
    let own = json!({"clients": {&south.id: "admin"}});
    let sue = person(&server, &staff, "sue", own).await;

    let fence = json!({"name": "x", "programs": [{"name": "x.exe"}], "start": {"only": []}});
    let storage = json!({"name": "x", "on": "drives", "refuse": "changes"});
    let body = |path: &str| match path.rsplit('/').next().unwrap() {
        "rules" => json!({"rules": [{"action": "deny", "kind": "name", "name": "x.exe"}]}),
        "fences" => json!({ "fence": fence }),
        "storage" => json!({ "rule": storage }),
        "network" => json!({"rule": {"name": "x", "direction": "in"}}),
        "elevation" => json!({"rule": {"name": "x", "program": {"sha256": "f".repeat(64)}}}),
        "web" => json!({"rule": {"name": "x", "action": "deny", "sites": ["x.com"]}}),
        "remote" => {
            json!({"rule": {"name": "x", "host": "x.example.com", "ports": [1], "gateway": north.computer.id}})
        }
        "mode" => json!({"mode": "audit"}),
        "protect" => json!({"protect": false}),
        "macros" => json!({"off": false}),
        "rollback" => json!({"version": 1}),
        "tokens" => json!({"uses": 1, "hours": 1}),
        "recovery" | "unlock" => json!({"challenge": "12345678"}),
        "decide" => json!({"approve": "hash"}),
        "groups" => json!({"client": north.id, "name": "x"}),
        "clients" => json!({"name": "x"}),
        "people" => json!({"name": "x", "access": {"role": "admin"}}),
        "access" => json!({"role": "admin", "clients": {}}),
        "disable" => json!({"disabled": true}),
        "dangers" => json!({"name": "x.com", "reason": "x"}),
        "token" | "revoke" | "program" => json!({}),
        other => panic!("say here what to send to {other}"),
    };
    // Bodies that would do for the client's own things, so that a refusal below
    // is about whose they are.
    let named = |path: &str, whose: &Client| {
        let id = match path.split('/').next().unwrap() {
            "groups" => &whose.group,
            "rules" => &whose.rule,
            "fences" => &whose.fence,
            "storage" => &whose.storage,
            "network" => &whose.network,
            "elevation" => &whose.elevation,
            "web" => &whose.web,
            "remote" => &whose.remote,
            "devices" => &whose.computer.id,
            "people" => "ann",
            "dangers" => "x.com",
            _ => "",
        };
        path.replace(
            "{device}/{id}",
            &format!("{}/{}", whose.computer.id, whose.request),
        )
        .replace("{id}", id)
        .replace("{name}", id)
        .replace("{sha256}", &file("").sha256)
    };
    let before = staff.get(&format!("audit?client={}", north.id)).await;
    for (method, route) in routes() {
        // These are about whoever asks, or the same for everyone.
        if ["login", "logout", "me", "rules/windows", "web/categories"].contains(&route.as_str()) {
            continue;
        }
        let path = named(&route, &north);
        assert!(!path.contains('{'), "say here what {route} means");
        let for_all = route.starts_with("people") || route.starts_with("dangers");
        let about_one = route.contains('{') && !for_all;
        if method == "post" {
            let (status, answer) = sue.try_post(&path, body(&route)).await;
            let wanted = if about_one || route == "groups" {
                404
            } else {
                403
            };
            assert_eq!(status, wanted, "POST {path}: {answer}");
        } else if about_one {
            assert_eq!(sue.try_get(&path).await.0, 404, "GET {path}");
        } else {
            // Lists show her own client alone, and refuse to show another.
            let (status, _) = sue.try_get(&format!("{path}?client={}", north.id)).await;
            let narrowed = ["groups", "devices", "requests", "audit", "audit/verify"];
            if narrowed.contains(&route.as_str()) {
                assert_eq!(status, 404, "GET {path}");
            }
            for query in ["", "?status=decided"] {
                let (_, answer) = sue.try_get(&format!("{path}{query}")).await;
                let text = answer.to_string();
                assert!(
                    !text.to_lowercase().contains("north") && !text.contains(&north.id),
                    "{path}: {text}"
                );
            }
        }
    }
    let after = staff.get(&format!("audit?client={}", north.id)).await;
    assert_eq!(before, after, "nothing at North changed");

    // What was refused above works on her own client.
    for list in [
        "rules",
        "fences",
        "storage",
        "network",
        "elevation",
        "web",
        "remote",
        "sites",
        "versions",
    ] {
        let list = sue.get(&format!("groups/{}/{list}", south.group)).await;
        assert!(!list.as_array().unwrap().is_empty());
    }
    let list = sue.get(&format!("groups/{}/unapproved", south.group)).await;
    assert_eq!(list["total"], 1);
    for path in [
        format!("fences/{}/events", south.fence),
        format!("storage/{}/events", south.storage),
        format!("network/{}/events", south.network),
        format!("elevation/{}/events", south.elevation),
        format!("web/{}/events", south.web),
        format!("remote/{}/events", south.remote),
        "devices".into(),
        "requests".into(),
        "groups".into(),
        "clients".into(),
        format!("audit?client={}", south.id),
    ] {
        let list = sue.get(&path).await;
        assert!(!list.as_array().unwrap().is_empty(), "{path}");
    }
    let decide = format!("requests/{}/{}/decide", south.computer.id, south.request);
    sue.post(&decide, json!({"approve": "publisher"})).await;
    let verify = format!("audit/verify?client={}", south.id);
    assert_eq!(sue.get(&verify).await["ok"], true);
    // A fence of one client cannot take the place of another's.
    let replace = json!({"fence": fence, "replaces": north.fence});
    let path = format!("groups/{}/fences", south.group);
    assert_eq!(sue.try_post(&path, replace).await.0, 400);
}

#[tokio::test]
async fn a_computer_cannot_mislead_another_client() {
    let server = Server::start().await;
    let staff = server.sign_in("ann", "admin").await;
    let north = set_up(&server, &staff, "North").await;
    let south = set_up(&server, &staff, "South").await;

    // Both saw the same file. Each is shown what its own computer said of it.
    for (client, name) in [(&north, "North"), (&south, "South")] {
        let seen = staff
            .get(&format!("groups/{}/unapproved", client.group))
            .await["files"]
            .clone();
        assert_eq!(seen.as_array().unwrap().len(), 1);
        assert_eq!(seen[0]["signers"][0]["publisher"], name);
        assert_eq!(seen[0]["devices"], 1);
        let program = format!(
            "groups/{}/unapproved/{}/program",
            client.group,
            file("").sha256
        );
        assert_eq!(staff.get(&program).await["publisher"], name);
    }
    // Reports about another client's fence and other limits are dropped.
    let mut report = activity(
        "South",
        [
            &north.fence,
            &north.storage,
            &north.network,
            &north.elevation,
            &north.web,
        ],
        "request-2",
        Utc::now(),
    );
    report.batch_seq = 2;
    assert_eq!(south.computer.check_in(2, &report).await.0, 200);
    for path in [
        format!("fences/{}/events", north.fence),
        format!("storage/{}/events", north.storage),
        format!("network/{}/events", north.network),
        format!("elevation/{}/events", north.elevation),
        format!("web/{}/events", north.web),
    ] {
        let events = staff.get(&path).await;
        assert_eq!(events.as_array().unwrap().len(), 1);
        assert!(!events.to_string().contains("South"));
    }
    // Each computer gets the policy of its own client.
    for (client, sequence) in [(&north, 5), (&south, 5)] {
        let (_, answer) = client
            .computer
            .check_in(sequence, &CheckinRequest::default())
            .await;
        let envelope = serde_json::from_value(answer["policy"].clone()).unwrap();
        let policy = server
            .app
            .store
            .key
            .public()
            .open_policy(&envelope)
            .unwrap();
        assert_eq!(policy.group_id, client.group);
        assert_eq!(policy.fences[0].id, client.fence);
    }
}

#[tokio::test]
async fn staff_can_work_for_all_or_some_clients() {
    let server = Server::start().await;
    let staff = server.sign_in("ann", "admin").await;
    let north = set_up(&server, &staff, "North").await;
    let south = set_up(&server, &staff, "South").await;
    let mixed = json!({"role": "viewer", "clients": {&north.id: "approver"}});
    let bob = person(&server, &staff, "bob", mixed).await;

    let me = bob.get("me").await;
    assert_eq!(me["role"], "viewer");
    assert_eq!(me["clients"][0]["role"], "approver");
    assert_eq!(me["clients"][1]["role"], "viewer");
    assert_eq!(bob.get("requests").await.as_array().unwrap().len(), 2);
    let only = bob.get(&format!("requests?client={}", south.id)).await;
    assert_eq!(only.as_array().unwrap().len(), 1);
    assert_eq!(only[0]["client_name"], "South");
    let decide = |c: &Client| format!("requests/{}/{}/decide", c.computer.id, c.request);
    assert_eq!(bob.try_post(&decide(&south), json!({})).await.0, 403);
    bob.post(&decide(&north), json!({})).await;
    assert_eq!(bob.try_get("people").await.0, 403);
    assert_eq!(bob.try_post("clients", json!({"name": "x"})).await.0, 403);

    // A change counts at once, without signing in again.
    let less = json!({"clients": {&south.id: "viewer"}});
    staff.post("people/bob/access", less).await;
    assert_eq!(bob.get("clients").await.as_array().unwrap().len(), 1);
    assert_eq!(bob.try_get("audit").await.0, 403);
    let unknown = json!({"clients": {"client_x": "admin"}});
    assert_eq!(staff.try_post("people/bob/access", unknown).await.0, 404);
    assert_eq!(bob.get("clients").await.as_array().unwrap().len(), 1);

    // Someone without any access can sign in and sees nothing.
    let nobody = person(&server, &staff, "nobody", json!({})).await;
    for list in ["clients", "groups", "devices", "requests"] {
        assert_eq!(nobody.get(list).await, json!([]), "{list}");
    }

    let again = json!({"name": "bob", "access": {"role": "admin"}});
    assert_eq!(staff.try_post("people", again).await.0, 400);
    for change in ["access", "token", "disable"] {
        let body = json!({"disabled": true, "role": null});
        let body = if change == "access" { json!({}) } else { body };
        let (status, _) = staff.try_post(&format!("people/ann/{change}"), body).await;
        assert_eq!(status, 400, "nobody can lock themselves out");
    }
    staff
        .post("people/bob/disable", json!({"disabled": true}))
        .await;
    assert_eq!(bob.try_get("me").await.0, 401);
    let token = staff.post("people/bob/token", json!({})).await["token"].clone();
    staff
        .post("people/bob/disable", json!({"disabled": false}))
        .await;
    let bob = server.sign_in_with(token.as_str().unwrap()).await;
    assert_eq!(bob.get("me").await["clients"][0]["name"], "South");
    assert_eq!(staff.get("audit/verify").await["ok"], true);
}

#[tokio::test]
async fn moving_an_entry_to_another_clients_log_shows() {
    let server = Server::start().await;
    let staff = server.sign_in("ann", "admin").await;
    let north = staff.client("North").await;
    let south = staff.client("South").await;
    staff.group_of(&north, "Office", false).await;
    let path = |client: &str| format!("audit/verify?client={client}");
    assert_eq!(staff.get(&path(&north)).await["ok"], true);
    sqlx::query("UPDATE audit_log SET client_id=$1 WHERE client_id=$2")
        .bind(&south)
        .bind(&north)
        .execute(&server.db)
        .await
        .unwrap();
    assert_eq!(staff.get(&path(&south)).await["ok"], false);
}

/// A database from before there were clients keeps all it had.
#[tokio::test]
async fn an_older_database_gets_a_first_client() {
    let server = Server::start().await;
    sqlx::raw_sql("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .execute(&server.db)
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("before_clients.sql"))
        .execute(&server.db)
        .await
        .unwrap();
    // Twice, because every start prepares the database.
    for _ in 0..2 {
        sqlx::raw_sql(include_str!("../../server/src/schema.sql"))
            .execute(&server.db)
            .await
            .unwrap();
    }
    let staff = server.sign_in("ann", "admin").await;
    let clients = staff.get("clients").await;
    assert_eq!(clients.as_array().unwrap().len(), 1);
    assert_eq!(clients[0]["name"], "First client");
    let groups = staff.get("groups").await;
    assert_eq!(groups[0]["name"], "Office");
    assert_eq!(groups[0]["client_id"], clients[0]["id"]);
    let check = staff.get("audit/verify").await;
    assert_eq!(check["ok"], true, "{check}");
    // The same names are possible at another client now.
    let other = staff.client("Other").await;
    staff.group_of(&other, "Office", false).await;
}
