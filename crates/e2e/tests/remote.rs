//! Tickets for access without a VPN: who gets one, and what takes it away again.

use std::time::Duration;

use chrono::Utc;
use e2e::{Admin, RawComputer, Server, until};
use proto::{
    random_hex,
    remote::{
        ConnectAnswer, ConnectRequest, GatewayAnswer, GatewayRequest, PATH_CONNECT, PATH_GATEWAY,
        Pass, Purpose, Report, Ticket,
    },
    sign::PublicKey,
    wire::CheckinRequest,
};
use serde_json::{Value, json};

const RELAY: &str = "localhost:1";

fn ask(rule: &str, port: u16) -> ConnectRequest {
    ConnectRequest {
        id: random_hex(16),
        rule: rule.into(),
        port,
        person: "CORP\\sue".into(),
        sid: "S-1-5-21-1-2-3-1001".into(),
        program: "browser".into(),
    }
}

fn report(id: &str, ended: bool) -> Report {
    Report {
        id: id.into(),
        sent: 10,
        received: 20,
        ended,
    }
}

async fn waits(gateway: &RawComputer<'_>, connections: Vec<Report>) -> GatewayAnswer {
    let request = GatewayRequest {
        relays: vec![RELAY.into(), "relay.of.somebody.else:443".into()],
        connections,
    };
    let (status, answer) = gateway.call(PATH_GATEWAY, &request).await;
    assert_eq!(status, 200, "{answer}");
    serde_json::from_value(answer).unwrap()
}

async fn ticket(caller: &RawComputer<'_>, rule: &str) -> ConnectAnswer {
    let (status, answer) = caller.call(PATH_CONNECT, &ask(rule, 443)).await;
    assert_eq!(status, 200, "{answer}");
    serde_json::from_value(answer).unwrap()
}

/// Asks in vain, and returns the reason.
async fn refused(caller: &RawComputer<'_>, request: &ConnectRequest) -> String {
    let (status, answer) = caller.call(PATH_CONNECT, request).await;
    assert!(status == 403 || status == 400, "{status} {answer}");
    answer["error"].as_str().unwrap().into()
}

fn rule(gateway: &str) -> Value {
    json!({"name": "Files", "host": "files.corp.example", "address": "10.0.0.5",
        "ports": [443, 445], "gateway": gateway})
}

async fn save(admin: &Admin<'_>, group: &str, rule: Value, replaces: Option<&str>) -> String {
    let body = json!({"rule": rule, "replaces": replaces});
    let answer = admin.post(&format!("groups/{group}/remote"), body).await;
    answer["id"].as_str().unwrap().into()
}

#[tokio::test]
async fn a_ticket_says_exactly_what_the_rule_does() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Laptops", true).await;
    let inside = admin.group("Servers", true).await;
    let caller = server
        .raw_computer(&admin.token(&group, 1).await, true)
        .await;
    let gateway = server
        .raw_computer(&admin.token(&inside, 1).await, true)
        .await;
    let (_, before) = gateway.check_in(1, &CheckinRequest::default()).await;
    assert_eq!(before["gateway"], false);
    assert!(waits(&gateway, vec![]).await.pass.is_none());
    sqlx::query("UPDATE devices SET gateway_seen = NULL")
        .execute(&server.db)
        .await
        .unwrap();

    let id = save(&admin, &group, rule(&gateway.id), None).await;
    let (_, after) = gateway.check_in(2, &CheckinRequest::default()).await;
    assert_eq!(after["gateway"], true);
    let (_, after) = caller.check_in(1, &CheckinRequest::default()).await;
    assert_eq!(after["gateway"], false);
    let key = server.app.store.key.public();
    let policy = key
        .open_policy(&serde_json::from_value(after["policy"].clone()).unwrap())
        .unwrap();
    assert_eq!(policy.remote[0].id, id);

    let path = format!("groups/{group}/remote");
    assert_ne!(admin.get(&path).await[0]["ready"], true);
    let why = refused(&caller, &ask(&id, 443)).await;
    assert_eq!(why, "the gateway is not there");
    refused(&caller, &ask(&id, 443)).await;

    let answer = waits(&gateway, vec![]).await;
    assert_eq!(answer.relays, [RELAY]);
    let own_key = gateway.key.public().to_der().unwrap();
    let pass: Pass = key.open_paper(&answer.pass.unwrap()).unwrap();
    assert_eq!(pass.purpose, Purpose::Wait);
    assert_eq!(pass.computer, gateway.id);
    pass.check(&own_key, answer.now).unwrap();
    assert_eq!(admin.get(&path).await[0]["ready"], true);

    let answer = ticket(&caller, &id).await;
    assert_eq!(answer.relay, RELAY);
    assert_eq!(answer.gateway_key, own_key);
    let caller_key = caller.key.public().to_der().unwrap();
    let paper: Ticket = key.open_paper(&answer.ticket).unwrap();
    assert_eq!(
        (paper.host.as_str(), paper.port),
        ("files.corp.example", 443)
    );
    assert_eq!(paper.address, Some([10, 0, 0, 5].into()));
    assert_eq!(paper.caller, caller.id);
    paper
        .check(&gateway.id, &pass.client, &caller_key, Utc::now())
        .unwrap();
    // The relay learns who wants to talk to whom, and not where that leads.
    let call: Pass = key.open_paper(&answer.pass).unwrap();
    call.check(&caller_key, Utc::now()).unwrap();
    // Names every field, so that a new one has to be looked at here.
    let Pass {
        client,
        computer,
        key: for_key,
        purpose,
        until: _,
    } = call;
    assert_eq!((client, computer), (pass.client, caller.id.clone()));
    assert_eq!(for_key, caller_key);
    assert_eq!(
        purpose,
        Purpose::Call {
            gateway: gateway.id.clone(),
            id: paper.id.clone(),
        }
    );

    assert_eq!(
        refused(&caller, &ask(&id, 80)).await,
        "the rule does not have this port"
    );
    assert_eq!(
        refused(&caller, &ask("remote_x", 443)).await,
        "no rule allows this"
    );
    // The gateway's own group has no such rule.
    assert_eq!(
        refused(&gateway, &ask(&id, 443)).await,
        "no rule allows this"
    );
    let mut again = ask(&id, 443);
    again.id = paper.id.clone();
    assert_eq!(refused(&caller, &again).await, "this ID was used before");
    let late = Utc::now().timestamp() - 3600;
    let (status, _) = caller.call_at(PATH_CONNECT, &ask(&id, 443), late).await;
    assert_eq!(status, 400, "an old request");
    // Someone else's signature.
    let mut pretender = server
        .raw_computer(&admin.token(&group, 1).await, true)
        .await;
    pretender.id.clone_from(&caller.id);
    let (status, _) = pretender.call(PATH_CONNECT, &ask(&id, 443)).await;
    assert_eq!(status, 401);

    let events = admin.get(&format!("remote/{id}/events")).await;
    let events = events.as_array().unwrap();
    // The same refusal counts once a minute.
    assert_eq!(events.len(), 3, "{events:#?}");
    assert_eq!(events[0]["refused"], "the rule does not have this port");
    assert_eq!(events[1]["person"], "CORP\\sue");
    assert_eq!(events[1]["opened_at"], Value::Null);
    assert_eq!(events[2]["refused"], "the gateway is not there");
}

#[tokio::test]
async fn taking_access_away_ends_connections() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Laptops", true).await;
    let token = admin.token(&group, 3).await;
    let caller = server.raw_computer(&token, true).await;
    let gateway = server.raw_computer(&token, true).await;
    let other = server.raw_computer(&token, true).await;
    let id = save(&admin, &group, rule(&gateway.id), None).await;
    waits(&gateway, vec![]).await;
    let key: PublicKey = server.app.store.key.public();
    let open = async |id: &str| {
        let answer = ticket(&caller, id).await;
        key.open_paper::<Ticket>(&answer.ticket).unwrap().id
    };

    let first = open(&id).await;
    let made_up = random_hex(16);
    let answer = waits(
        &gateway,
        vec![report(&first, false), report(&made_up, false)],
    )
    .await;
    assert_eq!(answer.close, [made_up]);
    let events = admin.get(&format!("remote/{id}/events")).await;
    assert_ne!(events[0]["opened_at"], Value::Null);
    assert_eq!(events[0]["ended_at"], Value::Null);
    assert_eq!(
        (&events[0]["sent"], &events[0]["received"]),
        (&json!(10), &json!(20))
    );
    // Another computer cannot speak for this connection.
    let answer = waits(&other, vec![report(&first, true)]).await;
    assert!(answer.pass.is_none());
    let events = admin.get(&format!("remote/{id}/events")).await;
    assert_eq!(events[0]["ended_at"], Value::Null);
    waits(&gateway, vec![report(&first, true)]).await;
    let events = admin.get(&format!("remote/{id}/events")).await;
    assert_ne!(events[0]["ended_at"], Value::Null);

    // A change may leave out whoever is connected now.
    let second = open(&id).await;
    assert!(
        waits(&gateway, vec![report(&second, false)])
            .await
            .close
            .is_empty()
    );
    let mut narrower = rule(&gateway.id);
    narrower["people"] = json!(["CORP\\bob"]);
    let id = save(&admin, &group, narrower, Some(&id)).await;
    let answer = waits(&gateway, vec![report(&second, false)]).await;
    assert_eq!(answer.close, [second]);

    // So does removing the rule, also when the computer is no gateway afterwards.
    let third = open(&id).await;
    let approver = server.sign_in("bob", "approver").await;
    approver
        .post(&format!("remote/{id}/revoke"), json!({}))
        .await;
    let answer = waits(&gateway, vec![report(&third, false)]).await;
    assert_eq!(answer.close, [third]);
    assert!(answer.pass.is_none());
    assert_eq!(
        refused(&caller, &ask(&id, 443)).await,
        "no rule allows this"
    );

    // A rollback does not bring it back.
    let versions = admin.get(&format!("groups/{group}/versions")).await;
    let version = versions[1]["version"].clone();
    admin
        .post(
            &format!("groups/{group}/rollback"),
            json!({"version": version}),
        )
        .await;
    let rules = admin.get(&format!("groups/{group}/remote")).await;
    assert_eq!(rules, json!([]));

    // And so does removing the computer.
    let id = save(&admin, &group, rule(&gateway.id), None).await;
    let fourth = open(&id).await;
    admin
        .post(&format!("devices/{}/revoke", caller.id), json!({}))
        .await;
    let answer = waits(&gateway, vec![report(&fourth, false)]).await;
    assert_eq!(answer.close, [fourth]);
    let (status, _) = caller.call(PATH_CONNECT, &ask(&id, 443)).await;
    assert_eq!(status, 401);
}

/// A ticket that is given out while its rule is being changed is still one of the old
/// rule's.
#[tokio::test]
async fn a_change_ends_tickets_given_out_meanwhile() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Laptops", true).await;
    let token = admin.token(&group, 2).await;
    let caller = server.raw_computer(&token, true).await;
    let gateway = server.raw_computer(&token, true).await;
    let id = save(&admin, &group, rule(&gateway.id), None).await;
    waits(&gateway, vec![]).await;

    // The change has begun, and waits for its turn.
    let mut turn = server.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM groups WHERE id=$1 FOR UPDATE")
        .bind(&group)
        .execute(&mut *turn)
        .await
        .unwrap();
    let mut other = rule(&gateway.id);
    other["host"] = json!("other.corp.example");
    other["people"] = json!(["CORP\\bob"]);
    let change = save(&admin, &group, other, Some(&id));
    let meanwhile = async {
        until("the change waits", Duration::from_secs(10), async || {
            let (waits,): (bool,) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&server.db)
            .await
            .unwrap();
            waits
        })
        .await;
        let answer = ticket(&caller, &id).await;
        turn.commit().await.unwrap();
        let key = server.app.store.key.public();
        key.open_paper::<Ticket>(&answer.ticket).unwrap().id
    };
    let (new, old) = tokio::join!(change, meanwhile);
    for _ in 0..2 {
        let answer = waits(&gateway, vec![report(&old, false)]).await;
        assert_eq!(answer.close, std::slice::from_ref(&old));
    }
    // The new rule's page still shows it.
    let events = admin.get(&format!("remote/{new}/events")).await;
    assert_eq!(events[0]["host"], "files.corp.example");
}

#[tokio::test]
async fn a_computer_cannot_fill_the_list_of_refusals() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Laptops", true).await;
    let token = admin.token(&group, 2).await;
    let caller = server.raw_computer(&token, true).await;
    let gateway = server.raw_computer(&token, true).await;
    let id = save(&admin, &group, rule(&gateway.id), None).await;
    for port in 1000..1100 {
        let mut request = ask(&id, port);
        request.sid = format!("S-1-{port}");
        refused(&caller, &request).await;
    }
    let events = admin.get(&format!("remote/{id}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 60);
    // What is allowed still works, and is written down.
    waits(&gateway, vec![]).await;
    ticket(&caller, &id).await;
    let events = admin.get(&format!("remote/{id}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 61);
}

#[tokio::test]
async fn nothing_leads_from_one_client_to_another() {
    let server = Server::start().await;
    let staff = server.sign_in("ann", "admin").await;
    let mut sides = vec![];
    for name in ["North", "South"] {
        let client = staff.client(name).await;
        let group = staff.group_of(&client, "Lab", true).await;
        let token = staff.token(&group, 2).await;
        let caller = server.raw_computer(&token, true).await;
        let gateway = server.raw_computer(&token, true).await;
        let id = save(&staff, &group, rule(&gateway.id), None).await;
        waits(&gateway, vec![]).await;
        sides.push((group, caller, gateway, id));
    }
    let [north, south] = &sides[..] else {
        panic!("two clients")
    };

    ticket(&north.1, &north.3).await;
    assert_eq!(
        refused(&south.1, &ask(&north.3, 443)).await,
        "no rule allows this"
    );
    let path = format!("groups/{}/remote", south.0);
    let body = json!({"rule": rule(&north.2.id)});
    let (status, answer) = staff.try_post(&path, body).await;
    assert_eq!(status, 400, "{answer}");
    // Not even if such a rule gets into the database some other way.
    sqlx::query(
        "UPDATE remote_rules SET body = jsonb_set(body, '{gateway}', to_jsonb($2::text)) WHERE id=$1",
    )
    .bind(&south.3)
    .bind(&north.2.id)
    .execute(&server.db)
    .await
    .unwrap();
    assert_eq!(
        refused(&south.1, &ask(&south.3, 443)).await,
        "no rule allows this"
    );
    let (_, answer) = south.2.check_in(1, &CheckinRequest::default()).await;
    assert_eq!(answer["gateway"], false);
}

#[tokio::test]
async fn only_admins_make_these_rules_and_only_in_labs() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let approver = server.sign_in("bob", "approver").await;
    let lab = admin.group("Lab", true).await;
    let real = admin.group("Real", false).await;
    let gateway = server.raw_computer(&admin.token(&lab, 1).await, true).await;
    let outside = server
        .raw_computer(&admin.token(&real, 1).await, false)
        .await;
    let path = format!("groups/{lab}/remote");
    let good = json!({"rule": rule(&gateway.id)});
    assert_eq!(approver.try_post(&path, good.clone()).await.0, 403);
    let real = format!("groups/{real}/remote");
    for (path, change) in [
        (&real, json!({})),
        (&path, json!({"gateway": outside.id})),
        (&path, json!({"gateway": "dev_x"})),
        (&path, json!({"host": "localhost"})),
        (&path, json!({"address": "127.0.0.1"})),
        (&path, json!({"ports": []})),
    ] {
        let mut bad = good.clone();
        for (key, value) in change.as_object().unwrap() {
            bad["rule"][key] = value.clone();
        }
        let (status, answer) = admin.try_post(path, bad).await;
        assert_eq!(status, 400, "{change}: {answer}");
    }
    let (status, _) = outside.call(PATH_GATEWAY, &GatewayRequest::default()).await;
    assert_eq!(status, 403);
    admin.post(&path, good).await;
}
