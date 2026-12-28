//! The whole path from an unknown program to a blocked or approved one, using
//! the real agent program.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

use e2e::{Agent, Server};
use serde_json::json;

const BLOCKED: i32 = 126;

/// Makes a small program that exits with `code`, so each has its own hash.
fn program(agent: &Agent, name: &str, code: i32) -> PathBuf {
    let path = agent.folder.path().join(name);
    fs::write(&path, format!("#!/bin/sh\nexit {code}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread")]
async fn learn_request_approve_block_and_recover() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let token = admin.token(&group, 1).await;
    let agent = server.computer(&token, true).await;
    let (tool, game) = (program(&agent, "tool", 7), program(&agent, "game", 8));
    let unapproved = format!("groups/{group}/unapproved");

    // Learning: everything runs and is reported.
    assert_eq!(agent.exec(&tool).await, 7);
    assert_eq!(agent.exec(&tool).await, 7);
    assert_eq!(agent.exec(&game).await, 8);
    agent.ok(&["sync"]).await;
    let seen = admin.get(&unapproved).await["files"].clone();
    assert_eq!(seen.as_array().unwrap().len(), 2);
    let tool_row = seen.as_array().unwrap().iter();
    let tool_row = tool_row
        .clone()
        .find(|r| r["path"] == tool.to_str().unwrap());
    assert_eq!(tool_row.unwrap()["runs"], 2);

    // The server forgets a file after a long time. The computer reports it again.
    sqlx::query("UPDATE observations SET received_on = received_on - 200 WHERE path = $1")
        .bind(game.to_str().unwrap())
        .execute(&server.db)
        .await
        .unwrap();
    server.app.store.forget_old_files(180).await.unwrap();
    assert_eq!(admin.get(&unapproved).await["total"], 1);
    assert_eq!(agent.exec(&game).await, 8);
    agent.ok(&["sync"]).await;
    assert_eq!(admin.get(&unapproved).await["total"], 2);

    // A person asks, and an approver says yes to that file only.
    let path = tool.to_str().unwrap();
    agent.ok(&["request", path, "--reason", "I need it"]).await;
    agent.ok(&["sync"]).await;
    let requests = admin.get("requests").await;
    assert_eq!(requests[0]["reason"], "I need it");
    let id = requests[0]["id"].as_str().unwrap();
    let decide = format!("requests/{}/{id}/decide", agent.id());
    admin
        .post(&decide, json!({"approve": "hash", "note": "fine"}))
        .await;
    let (status, _) = admin.try_post(&decide, json!({"approve": null})).await;
    assert_eq!(status, 400, "a request is decided once");
    agent.ok(&["sync"]).await;
    assert!(agent.ok(&["status"]).await.contains("approved"));
    assert_eq!(admin.get(&unapproved).await["total"], 1);

    // Audit: still blocks nothing.
    admin.mode(&group, "audit").await;
    agent.ok(&["sync"]).await;
    assert_eq!(agent.exec(&game).await, 8);

    // Enforce: the approved program runs and the other does not.
    admin.mode(&group, "enforce").await;
    agent.ok(&["sync"]).await;
    assert_eq!(agent.exec(&tool).await, 7);
    assert_eq!(agent.exec(&game).await, BLOCKED);
    fs::write(&tool, "#!/bin/sh\nexit 9\n").unwrap();
    assert_eq!(agent.exec(&tool).await, BLOCKED, "a changed file is new");

    // Offline recovery: a code turns blocking off without the server.
    let shown = agent.ok(&["challenge"]).await;
    let challenge = shown.rsplit(' ').next().unwrap().trim();
    let path = format!("devices/{}/recovery", agent.id());
    let answer = admin.post(&path, json!({"challenge": challenge})).await;
    let code = answer["code"].as_str().unwrap();
    let unlock = admin.code(&agent.id(), "unlock", challenge).await;
    assert!(
        !agent.run(&["recover", &unlock]).await.status.success(),
        "an unlock code does not stop blocking"
    );
    agent.ok(&["recover", code]).await;
    assert_eq!(agent.exec(&game).await, 8);
    assert!(
        !agent.run(&["recover", code]).await.status.success(),
        "a code works once"
    );
    agent.ok(&["sync"]).await;
    assert_eq!(agent.exec(&game).await, 8, "recovery outlasts a check-in");

    // The next policy ends the recovery.
    let deny = json!({"rules": [{"action": "deny", "kind": "hash", "sha256": "0".repeat(64)}]});
    admin.post(&format!("groups/{group}/rules"), deny).await;
    agent.ok(&["sync"]).await;
    assert_eq!(agent.exec(&game).await, BLOCKED);

    // Rolling back to the first version brings back its rules, in a mode that is
    // no stricter than either.
    let rollback = format!("groups/{group}/rollback");
    admin.post(&rollback, json!({"version": 1})).await;
    agent.ok(&["sync"]).await;
    assert_eq!(agent.exec(&game).await, 8);
    let groups = admin.get("groups").await;
    assert_eq!(
        (&groups[0]["mode"], &groups[0]["rules"]),
        (&json!("learning"), &json!(0))
    );
    admin.post(&rollback, json!({"version": 4})).await;
    let groups = admin.get("groups").await;
    assert_eq!(
        groups[0]["mode"], "learning",
        "rollback must not start blocking"
    );

    let check = admin.get("audit/verify").await;
    assert_eq!(check["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_refuses_changed_and_old_policies() {
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let game = program(&agent, "game", 8);
    let policy = agent.folder.path().join("policy.json");
    let old = fs::read(&policy).unwrap();

    admin.mode(&group, "enforce").await;
    agent.ok(&["sync"]).await;
    assert_eq!(agent.exec(&game).await, BLOCKED);

    // Putting back the older policy, though validly signed, does not count.
    fs::write(&policy, &old).unwrap();
    assert!(agent.ok(&["status"]).await.contains("already accepted"));
    // Nor does one with changed contents.
    let mut changed: serde_json::Value = serde_json::from_slice(&old).unwrap();
    changed["payload"] = json!("e30=");
    fs::write(&policy, changed.to_string()).unwrap();
    assert!(agent.ok(&["status"]).await.contains("not valid"));

    // The next check-in reports it and fetches a good copy.
    agent.ok(&["sync"]).await;
    assert_eq!(agent.exec(&game).await, BLOCKED);
    let told = |computers: &serde_json::Value, which: &str| {
        let text = computers[0][which].as_str().unwrap();
        text.contains("not valid")
    };
    let computers = admin.get("devices").await;
    assert!(told(&computers, "last_error") && told(&computers, "problem"));

    // It says so only once, and the server keeps it.
    agent.ok(&["sync"]).await;
    let later = admin.get("devices").await;
    assert_eq!(later[0]["last_error"], "");
    assert!(told(&later, "problem"));
    assert_eq!(later[0]["problem_at"], computers[0]["problem_at"]);
}
