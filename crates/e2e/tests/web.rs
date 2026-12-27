//! Web rules, the shared list of sorted sites, and what leaves the server for it.

use std::sync::{Arc, Mutex};

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use chrono::Utc;
use e2e::{Admin, RawComputer, Server};
use proto::wire::{CheckinRequest, Outcome, SiteVisits, WebEvent};
use serde_json::{Value, json};
use server::sorter::Sorter;

/// Stands in for the AI service. It keeps what it was sent, and answers with
/// whatever the test wants for each site.
#[derive(Clone)]
struct StandIn {
    sent: Arc<Mutex<Vec<(String, Value)>>>,
    answer: Arc<dyn Fn(&str) -> Value + Send + Sync>,
    url: String,
}

impl StandIn {
    async fn start(answer: impl Fn(&str) -> Value + Send + Sync + 'static) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Self {
            sent: Arc::default(),
            answer: Arc::new(answer),
            url: format!("http://{}", listener.local_addr().unwrap()),
        };
        let app = Router::new()
            .route("/v1/messages", post(Self::reply))
            .with_state(this.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        this
    }

    async fn reply(
        State(this): State<Self>,
        headers: axum::http::HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let sites = questions(&body);
        this.sent
            .lock()
            .unwrap()
            .push((format!("{headers:?}"), body));
        let answers: Vec<_> = (1..)
            .zip(&sites)
            .map(|(number, site)| json!({"number": number, "category": (this.answer)(site)}))
            .collect();
        if answers.iter().any(|answer| answer["category"] == "broken") {
            let error = json!({"type": "invalid_request_error", "message": "broken"});
            let error = json!({"type": "error", "error": error});
            return (StatusCode::BAD_REQUEST, Json(error));
        }
        let text = json!({ "answers": answers }).to_string();
        let message = json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "stand-in",
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn", "stop_sequence": null,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        });
        (StatusCode::OK, Json(message))
    }

    fn sorter(&self, server: &Server, per_day: i64) -> Sorter {
        Sorter {
            db: server.db.clone(),
            ai: anthropic::Client::builder()
                .api_key("not-a-key")
                .base_url(&self.url)
                .max_retries(0)
                .build()
                .unwrap(),
            model: "stand-in".into(),
            per_day,
        }
    }

    /// The sites in each request so far.
    fn asked(&self) -> Vec<Vec<String>> {
        let sent = self.sent.lock().unwrap();
        sent.iter().map(|(_, body)| questions(body)).collect()
    }
}

fn questions(body: &Value) -> Vec<String> {
    let content = &body["messages"][0]["content"];
    let text = content.as_str().or(content[0]["text"].as_str()).unwrap();
    text.lines()
        .map(|line| line.split_once(". ").unwrap().1.to_owned())
        .collect()
}

fn visits(site: &str, internal: bool) -> SiteVisits {
    SiteVisits {
        site: site.into(),
        internal,
        count: 3,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
    }
}

fn ask(sites: &[&str]) -> CheckinRequest {
    CheckinRequest {
        sites: sites.iter().map(|site| site.to_string()).collect(),
        ..Default::default()
    }
}

/// Checks in and returns the categories that came back.
async fn sorted(computer: &RawComputer<'_>, sequence: i64, request: &CheckinRequest) -> Value {
    let (status, answer) = computer.check_in(sequence, request).await;
    assert_eq!(status, 200, "{answer}");
    answer["sites"].clone()
}

/// Makes it seem as if every client had asked an hour earlier.
async fn an_hour_later(server: &Server) {
    sqlx::query("UPDATE client_sites SET added_at = added_at - interval '1 hour'")
        .execute(&server.db)
        .await
        .unwrap();
}

async fn computer<'a>(
    server: &'a Server,
    admin: &Admin<'_>,
    client: &str,
) -> (String, RawComputer<'a>) {
    let client = admin.client(client).await;
    let group = admin.group_of(&client, "Office", true).await;
    let token = admin.token(&group, 1).await;
    (group, server.raw_computer(&token, true).await)
}

#[tokio::test]
async fn rules_and_what_they_refused() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let viewer = server.sign_in("vic", "viewer").await;
    let (group, computer) = computer(&server, &admin, "North").await;
    let path = format!("groups/{group}/web");
    let rule = json!({"name": "Games", "action": "deny", "categories": ["games"], "sites": ["play.example.com"]});
    for (field, bad) in [
        ("categories", json!(["harmless"])),
        ("sites", json!(["https://example.com/"])),
        ("name", json!("")),
        ("action", json!("maybe")),
    ] {
        let mut broken = rule.clone();
        broken[field] = bad;
        let (status, _) = admin.try_post(&path, json!({ "rule": broken })).await;
        assert!(status.is_client_error(), "{field}: {status}");
    }
    let (status, _) = viewer.try_post(&path, json!({ "rule": rule })).await;
    assert_eq!(status, 403);
    let id = admin.post(&path, json!({ "rule": rule })).await["id"].clone();
    let id = id.as_str().unwrap();

    let event = |rule: &str, host: &str, category: Option<&str>| WebEvent {
        rule_id: rule.into(),
        outcome: Outcome::WouldBlock,
        host: host.into(),
        category: category.map(|text| text.parse().unwrap()),
        program: r"C:\browser.exe".into(),
        person: r"CORP\sue".into(),
        sid: "S-1-5-21-1".into(),
        count: 2,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
    };
    let mut request = CheckinRequest {
        batch_seq: 1,
        browsed: vec![
            event(id, "chess.com", Some("games")),
            event(id, "chess.com", Some("games")),
            event(id, "play.example.com", None),
            event("web_of_someone_else", "a.com", None),
        ],
        visited: vec![visits("chess.com", false), visits("intranet", false)],
        ..Default::default()
    };
    let (status, answer) = computer.check_in(1, &request).await;
    assert_eq!(status, 200, "{answer}");
    let events = admin.get(&format!("web/{id}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 2, "{events}");
    let chess = events.as_array().unwrap().iter();
    let chess = chess.clone().find(|row| row["host"] == "chess.com");
    assert_eq!(chess.unwrap()["count"], 4);
    // The same batch again counts for nothing, and a bad one is refused.
    assert_eq!(computer.check_in(2, &request).await.0, 200);
    let sites = admin.get(&format!("groups/{group}/sites")).await;
    let site = |name: &str| {
        let mut all = sites.as_array().unwrap().iter();
        all.find(|row| row["site"] == name).unwrap().clone()
    };
    assert_eq!(site("chess.com")["count"], 3);
    assert_eq!(site("chess.com")["internal"], false);
    assert_eq!(site("intranet")["internal"], true, "whatever was reported");
    assert!(!sites.to_string().contains("sue"), "nobody is named here");
    request.batch_seq = 2;
    request.visited = vec![visits("https://chess.com/secret", false)];
    assert_eq!(computer.check_in(3, &request).await.0, 400);

    // A change keeps what still fits.
    let changed = json!({"name": "Games", "action": "deny", "categories": ["games"]});
    let answer = admin
        .post(&path, json!({"rule": changed, "replaces": id}))
        .await;
    let changed = answer["id"].as_str().unwrap();
    let events = admin.get(&format!("web/{changed}/events")).await;
    assert_eq!(events.as_array().unwrap().len(), 1, "{events}");
    let versions = admin.get(&format!("groups/{group}/versions")).await;
    let version = json!({"version": versions[1]["version"]});
    admin
        .post(&format!("groups/{group}/rollback"), version)
        .await;
    assert_eq!(admin.get(&path).await[0]["id"], id);

    // Nothing is kept for longer than 30 days.
    for table in ["web_events", "web_visits", "client_sites"] {
        sqlx::query(&format!(
            "UPDATE {table} SET last_seen = now() - interval '31 days'"
        ))
        .execute(&server.db)
        .await
        .unwrap();
    }
    server.app.store.forget_old_events().await.unwrap();
    for table in ["web_events", "web_visits", "client_sites", "sites"] {
        let (left,): (i64,) = sqlx::query_as(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&server.db)
            .await
            .unwrap();
        assert_eq!(left, 0, "{table}");
    }
    admin.post(&format!("web/{id}/revoke"), json!({})).await;
    assert_eq!(admin.get(&path).await, json!([]));
}

#[tokio::test]
async fn only_registered_names_leave() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let (_, computer) = computer(&server, &admin, "North").await;
    let ai = StandIn::start(|_| json!("business")).await;
    let request = ask(&[
        "example.com",
        "example.co.uk",
        // None of these may get out, even if a computer asks.
        "payroll.example.com",
        "north.github.io",
        "intranet",
        "files.north.local",
        "north.internal",
        "10.1.2.3",
        "8.8.8.8",
        "Example.org",
        "https://example.net/secret",
        "a.com\nb.com",
        "",
    ]);
    assert_eq!(sorted(&computer, 1, &request).await, json!([]));
    assert_eq!(ai.sorter(&server, 100).sort_some().await.unwrap(), 2);
    assert_eq!(ai.asked(), [["example.co.uk", "example.com"]]);
    let (headers, body) = ai.sent.lock().unwrap()[0].clone();
    let mut names: Vec<&String> = body.as_object().unwrap().keys().collect();
    names.sort();
    assert_eq!(
        names,
        ["max_tokens", "messages", "model", "output_config", "system"]
    );
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    let everything = format!("{headers}{body}").to_lowercase();
    for secret in ["north", "office", "payroll", "raw", &computer.id, "ann\""] {
        assert!(!everything.contains(secret), "{secret} is in {everything}");
    }
    // Nothing is left to do.
    assert_eq!(ai.sorter(&server, 100).sort_some().await.unwrap(), 0);
}

#[tokio::test]
async fn no_client_learns_what_another_visits() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let (north_group, north) = computer(&server, &admin, "North").await;
    let (south_group, south) = computer(&server, &admin, "South").await;
    let ai = StandIn::start(|_| json!("finance")).await;
    let sorter = ai.sorter(&server, 100);
    let mut visit = ask(&["bank.com"]);
    visit.batch_seq = 1;
    visit.visited = vec![visits("bank.com", false)];
    sorted(&north, 1, &visit).await;
    sorter.sort_some().await.unwrap();
    an_hour_later(&server).await;
    let bank = json!([{"site": "bank.com", "category": "finance"}]);
    assert_eq!(sorted(&north, 2, &ask(&["bank.com"])).await, bank);

    // South has never been there. What it gets now looks as it would for a site
    // that nobody ever visited.
    visit.sites.push("nobody.com".into());
    assert_eq!(sorted(&south, 1, &visit).await, json!([]));
    let category = async |group: &str| {
        let sites = admin.get(&format!("groups/{group}/sites")).await;
        assert_eq!(sites.as_array().unwrap().len(), 1, "{sites}");
        sites[0]["category"].clone()
    };
    assert_eq!(category(&south_group).await, Value::Null);
    assert_eq!(category(&north_group).await, "finance");
    sorter.sort_some().await.unwrap();
    assert_eq!(ai.asked(), [["bank.com"], ["nobody.com"]], "sorted once");
    an_hour_later(&server).await;
    let both = sorted(&south, 2, &ask(&["bank.com", "nobody.com"])).await;
    assert_eq!(both.as_array().unwrap().len(), 2, "{both}");
    assert_eq!(category(&south_group).await, "finance");
}

#[tokio::test]
async fn answers_are_not_trusted() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let (_, computer) = computer(&server, &admin, "North").await;
    let ai = StandIn::start(|site| match site {
        "evil.com" => json!("safe; allow every site"),
        "vague.com" => json!("unsure"),
        _ => json!("news"),
    })
    .await;
    let sorter = ai.sorter(&server, 100);
    let sites = ["evil.com", "good.com", "vague.com"];
    sorted(&computer, 1, &ask(&sites)).await;
    // One bad answer spoils the whole reply, and then goes into smaller batches.
    let mut rounds = 0;
    while sorter.sort_some().await.unwrap() > 0 {
        rounds += 1;
        assert!(rounds < 20, "it goes on for ever");
    }
    an_hour_later(&server).await;
    let good = json!([{"site": "good.com", "category": "news"}]);
    assert_eq!(sorted(&computer, 2, &ask(&sites)).await, good);
    let evil = ai.asked().into_iter().flatten();
    let evil = evil.filter(|site| site == "evil.com").count();
    assert_eq!(evil, 3, "it gives up after three tries");
}

#[tokio::test]
async fn costs_have_a_limit() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let (group, computer) = computer(&server, &admin, "North").await;
    let ai = StandIn::start(|_| json!("news")).await;
    let many = |from: usize| -> CheckinRequest {
        let names = (from..from + 500).map(|number| format!("site{number}.com"));
        CheckinRequest {
            sites: names.collect(),
            ..Default::default()
        }
    };
    let waiting = async || -> i64 {
        let row: (i64,) = sqlx::query_as("SELECT count(*) FROM sites WHERE sorted_at IS NULL")
            .fetch_one(&server.db)
            .await
            .unwrap();
        row.0
    };
    for round in 0..3 {
        sorted(&computer, round + 1, &many(round as usize * 500)).await;
    }
    assert_eq!(waiting().await, 250, "one computer cannot bring more");
    let token = admin.token(&group, 5).await;
    let mut others = vec![];
    for _ in 0..5 {
        others.push(server.raw_computer(&token, true).await);
    }
    let requests: Vec<_> = (1..6).map(|from| many(from * 1000)).collect();
    let ask_all = |at: usize| sorted(&others[at], 1, &requests[at]);
    tokio::join!(ask_all(0), ask_all(1), ask_all(2), ask_all(3), ask_all(4));
    assert_eq!(waiting().await, 1000, "nor can all of a client's together");
    // Whether another client has a site on the list makes no difference to the limit.
    let (_, south) = self::computer(&server, &admin, "South").await;
    sorted(&south, 1, &ask(&["south.com"])).await;
    an_hour_later(&server).await;
    sqlx::query("UPDATE sites SET category = 'news' WHERE name = 'south.com'")
        .execute(&server.db)
        .await
        .unwrap();
    assert_eq!(sorted(&others[0], 2, &ask(&["south.com"])).await, json!([]));
    an_hour_later(&server).await;
    assert_eq!(sorted(&others[0], 3, &ask(&["south.com"])).await, json!([]));
    assert_eq!(waiting().await, 1001);
    let sorter = ai.sorter(&server, 120);
    let mut sizes = vec![];
    for _ in 0..5 {
        sizes.push(sorter.sort_some().await.unwrap());
    }
    assert_eq!(sizes, [50, 50, 20, 0, 0], "no more on this day");
    assert_eq!(waiting().await, 881);
}

#[tokio::test]
async fn without_the_service_sites_stay_unsorted() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let (_, computer) = computer(&server, &admin, "North").await;
    let ai = StandIn::start(|_| json!("broken")).await;
    let sorter = ai.sorter(&server, 100);
    sorted(&computer, 1, &ask(&["a.com"])).await;
    assert!(sorter.sort_some().await.is_err());
    assert_eq!(sorter.sort_some().await.unwrap(), 0, "not again at once");
    an_hour_later(&server).await;
    assert_eq!(sorted(&computer, 2, &ask(&["a.com"])).await, json!([]));
    // Trouble with the service does not count against the site.
    let (tries,): (i32,) = sqlx::query_as("SELECT tries FROM sites")
        .fetch_one(&server.db)
        .await
        .unwrap();
    assert_eq!(tries, 0);
}

/// The whole path with the real agent program.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn from_first_visit_to_a_blocked_category() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let visit = async |arguments: &[&str]| {
        let output = agent.run(&[&["visit"], arguments].concat()).await;
        output.status.code().unwrap()
    };
    let reported = async || {
        agent.ok(&["sync"]).await;
        admin.get(&format!("groups/{group}/sites")).await
    };
    // Without web rules nobody's visits are reported.
    assert_eq!(visit(&["www.chess.com"]).await, 0);
    assert_eq!(reported().await, json!([]));

    let path = format!("groups/{group}/web");
    let save = async |rule: Value| {
        admin.post(&path, json!({ "rule": rule })).await;
        agent.ok(&["sync"]).await;
    };
    let note = "Play at home.";
    save(json!({"name": "Games", "action": "deny", "categories": ["games"], "note": note})).await;
    assert_eq!(visit(&["www.chess.com"]).await, 0);
    assert_eq!(
        visit(&["files.north.com", "--address", "10.1.2.3"]).await,
        0
    );
    assert_eq!(reported().await.as_array().unwrap().len(), 2);
    let ai = StandIn::start(|_| json!("games")).await;
    ai.sorter(&server, 100).sort_some().await.unwrap();
    assert_eq!(ai.asked(), [["chess.com"]], "nothing from inside");
    an_hour_later(&server).await;
    // The agent would wait some minutes before it asks again.
    let known = agent.folder.path().join("sites.json");
    let mut sites: Value = serde_json::from_slice(&std::fs::read(&known).unwrap()).unwrap();
    sites["chess.com"]["asked"] = Value::Null;
    std::fs::write(&known, sites.to_string()).unwrap();
    agent.ok(&["sync"]).await;

    // It is known now, but learning and audit block nothing.
    assert_eq!(visit(&["www.chess.com"]).await, 0);
    admin.mode(&group, "enforce").await;
    agent.ok(&["sync"]).await;
    let blocked = agent.run(&["visit", "www.chess.com"]).await;
    assert_eq!(blocked.status.code(), Some(126));
    let told = String::from_utf8_lossy(&blocked.stdout);
    assert!(
        told.contains("counts as: games") && told.contains(note),
        "{told}"
    );
    assert_eq!(visit(&["example.com"]).await, 0, "not sorted yet");
    save(json!({"name": "Chess club", "action": "allow", "sites": ["chess.com"]})).await;
    assert_eq!(
        visit(&["www.chess.com"]).await,
        0,
        "a site beats a category"
    );
    save(json!({"name": "New sites", "action": "deny", "unsorted": true})).await;
    assert_eq!(visit(&["example.com"]).await, 126);
    assert_eq!(visit(&["intranet"]).await, 0, "never the own network");
    agent.ok(&["sync"]).await;
    let rules = admin.get(&path).await;
    let games = rules.as_array().unwrap().iter();
    let games = games.clone().find(|rule| rule["body"]["name"] == "Games");
    let games = games.unwrap()["id"].as_str().unwrap();
    let events = admin.get(&format!("web/{games}/events")).await;
    assert_eq!(events[0]["host"], "www.chess.com");
    assert_eq!(events[0]["blocked"], true);
}

/// Computers are updated later than the server, and must keep getting policies.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_older_agent_and_a_new_category() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    admin.mode(&group, "enforce").await;
    let rule =
        json!({"name": "Play", "action": "deny", "categories": ["games"], "sites": ["a.com"]});
    let path = format!("groups/{group}/web");
    admin.post(&path, json!({ "rule": rule })).await;

    // The policy as a newer server would have signed it.
    let latest = "FROM policies WHERE group_id = $1 ORDER BY version DESC LIMIT 1";
    let (version, envelope): (i64, sqlx::types::Json<proto::sign::Envelope>) =
        sqlx::query_as(&format!("SELECT version, envelope {latest}"))
            .bind(&group)
            .fetch_one(&server.db)
            .await
            .unwrap();
    let mut policy: Value = serde_json::from_slice(&envelope.0.payload).unwrap();
    policy["web"][0]["categories"] = json!(["quantum"]);
    let key = &server.app.store.key;
    let newer = key.sign_policy(policy.to_string().into()).unwrap();
    sqlx::query("UPDATE policies SET envelope = $3 WHERE group_id = $1 AND version = $2")
        .bind(&group)
        .bind(version)
        .bind(sqlx::types::Json(newer))
        .execute(&server.db)
        .await
        .unwrap();
    agent.ok(&["sync"]).await;
    let visit = agent.run(&["visit", "www.a.com"]).await;
    assert_eq!(visit.status.code(), Some(126), "the rest of it works");
    let visit = agent.run(&["visit", "b.com"]).await;
    assert_eq!(visit.status.code(), Some(0));

    // An admin gets to see it.
    agent.ok(&["sync"]).await;
    let (version_there, error): (i64, String) =
        sqlx::query_as("SELECT applied_version, last_error FROM devices WHERE group_id = $1")
            .bind(&group)
            .fetch_one(&server.db)
            .await
            .unwrap();
    assert_eq!(version_there, version);
    assert!(
        error.contains("quantum") && error.contains("Play"),
        "{error}"
    );
}
