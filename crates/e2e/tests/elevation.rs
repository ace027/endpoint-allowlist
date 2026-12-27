//! Asking for administrator rights, from the real agent program to an admin's answer
//! and back.
#![cfg(unix)]

use e2e::{Admin, Agent, Server};
use proto::{
    elevation::Wanted,
    policy::{Bundle, File},
    sign::Envelope,
    wire::{AccessRequest, CheckinRequest},
};
use serde_json::{Value, json};

const NO: i32 = 126;
const SUE: &str = "S-1-5-21-1-2-3-1001";

async fn elevate(agent: &Agent, program: &str, sid: &str, more: &[&str]) -> i32 {
    let arguments = [&["elevate", program, "--sid", sid], more].concat();
    agent.run(&arguments).await.status.code().unwrap()
}

/// How many rules about administrator rights are in the policy on the computer.
fn rights(agent: &Agent) -> usize {
    let policy = std::fs::read(agent.folder.path().join("policy.json")).unwrap();
    let policy: Envelope = serde_json::from_slice(&policy).unwrap();
    let policy: Bundle = serde_json::from_slice(&policy.payload).unwrap();
    policy.elevation.len()
}

/// Sends what is waiting, and returns the path that decides about it.
async fn asked(agent: &Agent, admin: &Admin<'_>) -> (Value, String) {
    agent.ok(&["sync"]).await;
    let requests = admin.get("requests").await;
    assert_eq!(requests.as_array().unwrap().len(), 1, "{requests}");
    let id = requests[0]["id"].as_str().unwrap();
    let decide = format!("requests/{}/{id}/decide", agent.id());
    (requests[0].clone(), decide)
}

#[tokio::test(flavor = "multi_thread")]
async fn ask_approve_and_expire() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let approver = server.sign_in("bob", "approver").await;
    let group = admin.group("Lab", true).await;
    let token = admin.token(&group, 2).await;
    let agent = server.computer(&token, true).await;
    let other = server.computer(&token, true).await;
    let (program, quiet) = ("/usr/bin/true", ["--arguments", "/quiet"]);
    let ask = ["--arguments", "/quiet", "--reason", "new printer"];

    assert_eq!(elevate(&agent, program, SUE, &ask).await, NO);
    let (request, decide) = asked(&agent, &admin).await;
    assert_eq!(request["elevate"]["arguments"], "/quiet");
    assert_eq!(request["elevate"]["sid"], SUE);
    assert_eq!(request["reason"], "new printer");

    // Only an admin gives rights, and only the kind that was asked for.
    let day = json!({"approve": "day", "note": "ok"});
    assert_eq!(approver.try_post(&decide, day.clone()).await.0, 403);
    for wrong in ["hash", "publisher"] {
        let answer = admin.try_post(&decide, json!({ "approve": wrong })).await;
        assert_eq!(answer.0, 400, "{wrong}");
    }
    admin.post(&decide, day).await;
    let rules = admin.get(&format!("groups/{group}/elevation")).await;
    let rule = &rules[0]["body"];
    assert_eq!(
        rule["name"],
        format!("true for {}", request["username"].as_str().unwrap())
    );
    assert_eq!(rule["children"], false);

    agent.ok(&["sync"]).await;
    other.ok(&["sync"]).await;
    assert!(agent.ok(&["status"]).await.contains("approved"));
    // Only this computer hears of it.
    assert_eq!((rights(&agent), rights(&other)), (1, 0));
    assert_eq!(elevate(&agent, program, SUE, &quiet).await, 0);
    // Nothing beyond what was asked for.
    assert_eq!(elevate(&agent, program, SUE, &[]).await, NO);
    assert_eq!(
        elevate(&agent, program, SUE, &["--arguments", "/quiet /x"]).await,
        NO
    );
    assert_eq!(elevate(&agent, "/usr/bin/false", SUE, &quiet).await, NO);
    assert_eq!(
        elevate(&agent, program, "S-1-5-21-1-2-3-1002", &quiet).await,
        NO
    );
    assert_eq!(
        elevate(&other, program, SUE, &quiet).await,
        NO,
        "another computer"
    );

    // A day later it is gone from the next policy.
    let sql = "UPDATE elevation_rules SET body = jsonb_set(body, '{until}', to_jsonb(now() - interval '1 second'))";
    sqlx::query(sql).execute(&server.db).await.unwrap();
    admin.mode(&group, "audit").await;
    assert_eq!(
        admin.get(&format!("groups/{group}/elevation")).await,
        json!([])
    );
    agent.ok(&["sync"]).await;
    assert_eq!(elevate(&agent, program, SUE, &ask).await, NO);

    // An approver can say no.
    let (_, decide) = asked(&agent, &admin).await;
    approver
        .post(&decide, json!({"note": "use the shared printer"}))
        .await;
    agent.ok(&["sync"]).await;
    assert!(agent.ok(&["status"]).await.contains("denied"));
    assert_eq!(elevate(&agent, program, SUE, &ask).await, NO);

    // For good, and with other programs.
    let (_, decide) = asked(&agent, &admin).await;
    admin
        .post(&decide, json!({"approve": "always", "children": true}))
        .await;
    let rules = admin.get(&format!("groups/{group}/elevation")).await;
    let rule = &rules[0]["body"];
    assert_eq!(
        (&rule["children"], &rule["until"]),
        (&json!(true), &Value::Null)
    );
    agent.ok(&["sync"]).await;
    assert_eq!(elevate(&agent, program, SUE, &quiet).await, 0);
    assert_eq!(admin.get("audit/verify").await["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_asked_for() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let program = "/usr/bin/true";
    // A group, and arguments that an admin would not see as they are.
    for (sid, arguments) in [
        ("S-1-1-0", ""),
        (SUE, "/quiet\n/evil"),
        (SUE, "\u{202e}teiuq/"),
    ] {
        let more = ["--reason", "please", "--arguments", arguments];
        assert_eq!(
            elevate(&agent, program, sid, &more).await,
            1,
            "{sid} {arguments:?}"
        );
    }
    agent.ok(&["sync"]).await;
    assert_eq!(admin.get("requests").await, json!([]));

    let shell = ["--reason", "please", "--arguments", "/tmp/a.sh"];
    assert_eq!(elevate(&agent, "/bin/bash", SUE, &shell).await, 1);
    agent.ok(&["sync"]).await;
    assert_eq!(admin.get("requests").await, json!([]));

    // The server does not count on the agent for that.
    let raw = server
        .raw_computer(&admin.token(&group, 1).await, true)
        .await;
    let long = format!("{}/setup.exe", "a".repeat(1100));
    for (at, name, path, sid) in [
        (1, "", "setup.exe", "S-1-1-0"),
        (2, "", "setup.exe", "S-1-5-21-1-2-3-513"),
        (3, "", "C:\\msiexec.exe", SUE),
        (4, "msiexec.exe", "setup.exe", SUE),
        (5, "", "\u{202e}exe.putes", SUE),
        (6, "", &long, SUE),
        (7, "", "setup.exe", SUE),
    ] {
        let request = CheckinRequest {
            requests: vec![AccessRequest {
                id: "12345678".into(),
                file: File {
                    sha256: "a".repeat(64),
                    name: name.into(),
                    signers: vec![],
                },
                path: path.into(),
                user: "sue".into(),
                reason: "please".into(),
                elevate: Some(Wanted {
                    arguments: String::new(),
                    sid: sid.into(),
                }),
            }],
            ..Default::default()
        };
        let wanted = if at == 7 { 200 } else { 400 };
        let (status, answer) = raw.check_in(at, &request).await;
        assert_eq!(status, wanted, "{path} {name} {sid}: {answer}");
    }
    let requests = admin.get("requests").await;
    let decide = format!("requests/{}/12345678/decide", raw.id);
    assert_eq!(requests.as_array().unwrap().len(), 1);
    admin.post(&decide, json!({})).await;

    // An ordinary request gives no administrator rights.
    agent.ok(&["request", program, "--reason", "please"]).await;
    let (request, decide) = asked(&agent, &admin).await;
    assert_eq!(request["elevate"], Value::Null);
    assert_eq!(
        admin.try_post(&decide, json!({"approve": "day"})).await.0,
        400
    );

    // A program that must not run gets no rights either.
    admin.post(&decide, json!({})).await;
    assert_eq!(
        elevate(&agent, program, SUE, &["--reason", "please"]).await,
        NO
    );
    let (request, decide) = asked(&agent, &admin).await;
    let deny =
        json!({"rules": [{"action": "deny", "kind": "hash", "sha256": request["file"]["sha256"]}]});
    admin.post(&format!("groups/{group}/rules"), deny).await;
    assert_eq!(
        admin.try_post(&decide, json!({"approve": "day"})).await.0,
        400
    );
    assert_eq!(
        admin.get(&format!("groups/{group}/elevation")).await,
        json!([])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_crowds_out_the_others() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let ask = async |sid: &str, arguments: &str| {
        let more = ["--reason", "please", "--arguments", arguments];
        elevate(&agent, "/usr/bin/true", sid, &more).await
    };
    let waiting = async || {
        agent.ok(&["sync"]).await;
        admin.get("requests").await.as_array().unwrap().len()
    };
    for number in 1..=5 {
        assert_eq!(ask(SUE, &number.to_string()).await, NO);
    }
    assert_eq!(ask(SUE, "6").await, 1);
    assert_eq!(waiting().await, 5);
    // Sending them makes no room. An answer does.
    assert_eq!(ask(SUE, "6").await, 1);
    // The same again is not a new one.
    assert_eq!(ask(SUE, "5").await, NO);
    assert_eq!(ask("S-1-5-21-1-2-3-1002", "6").await, NO);
    assert_eq!(waiting().await, 6);

    let id = admin.get("requests").await[0]["id"].clone();
    let decide = format!("requests/{}/{}/decide", agent.id(), id.as_str().unwrap());
    admin.post(&decide, json!({})).await;
    assert_eq!(waiting().await, 5);
    let free = async || {
        let mut free = 0;
        for sid in [SUE, "S-1-5-21-1-2-3-1002"] {
            free += usize::from(ask(sid, "7").await == NO);
        }
        free
    };
    assert_eq!(free().await, 2);
}
