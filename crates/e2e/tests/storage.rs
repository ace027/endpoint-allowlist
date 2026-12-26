//! Storage rules on network shares, on a real Windows. Rules about USB drives
//! are tested in `restart.rs`, where drives can be plugged in.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
#![cfg(windows)]

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
    time::{Duration, Instant},
};

use e2e::{Lab, Server};
use proto::random_hex;
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const USER: &str = "storage-test";
const TEAM: &str = "storage-team";

/// A copy with a few bytes added, which makes it a different program.
fn variant(folder: &Path, name: &str) -> PathBuf {
    let path = folder.join(name);
    fs::copy(env!("CARGO_BIN_EXE_fenced"), &path).unwrap();
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(name.as_bytes()).unwrap();
    path
}

/// What went wrong so far. The test goes on, because one run tells more that way.
static FAULTS: Mutex<Vec<String>> = Mutex::new(vec![]);

fn fault(what: String) {
    println!("  WRONG: {what}");
    FAULTS.lock().unwrap().push(what);
}

fn attempt(program: &Path, arguments: &[&str], expected: i32) {
    // The password is of no use after the test, but need not be in the log.
    let shown = match arguments {
        ["as", user, _, rest @ ..] => format!("as {user} {rest:?}"),
        all => format!("{all:?}"),
    };
    let mut child = Command::new(program).args(arguments).spawn().unwrap();
    let started = Instant::now();
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        if started.elapsed() > PATIENCE {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    if code == Some(expected) {
        println!("  as expected, {expected}: {shown}");
    } else {
        fault(format!("{shown}: {code:?} instead of {expected}"));
    }
}

fn may(program: &Path, arguments: &[&str]) {
    attempt(program, arguments, 0);
}

fn may_not(program: &Path, arguments: &[&str]) {
    attempt(program, arguments, 5);
}

fn works(program: &str, arguments: &[&str]) {
    let output = Command::new(program).args(arguments).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{program}: {error}");
}

async fn save(lab: &Lab<'_>, rule: &Value, replaces: Option<&str>) -> String {
    let path = format!("groups/{}/storage", lab.group);
    let body = json!({"rule": rule, "replaces": replaces});
    let answer = lab.admin.post(&path, body).await;
    answer["id"].as_str().unwrap().into()
}

async fn events(lab: &Lab<'_>, rule: &str) -> Vec<Value> {
    // The agent reports within a few seconds.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let events = lab.admin.get(&format!("storage/{rule}/events")).await;
    events.as_array().unwrap().clone()
}

fn has(events: &[Value], access: &str, target: &str, person: &str, blocked: bool) {
    let found = events.iter().any(|event| {
        let ends = |field: &str, end: &str| {
            let text = event[field].as_str().unwrap().to_lowercase();
            text.ends_with(&end.to_lowercase())
        };
        event["access"] == access
            && event["blocked"] == blocked
            && ends("target", target)
            && ends("person", person)
    });
    if !found {
        fault(format!(
            "no {access} of {target} by {person} in {events:#?}"
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn a_storage_rule_guards_network_shares() {
    let throwaway = std::env::var("ALLOWLIST_THROWAWAY_COMPUTER");
    assert_eq!(
        throwaway.as_deref(),
        Ok("yes"),
        "only for a throwaway computer"
    );

    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let lab = Lab {
        admin: &admin,
        group,
        patience: PATIENCE,
    };
    let temporary = tempfile::tempdir().unwrap();
    let folder = fs::canonicalize(temporary.path()).unwrap();
    let folder = PathBuf::from(folder.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
    let person = variant(&folder, "person.exe");
    let backup = variant(&folder, "backup.exe");
    let me = std::env::var("USERNAME").unwrap();

    let password = format!("Aa1-{}", random_hex(8));
    // The test runs twice on the same computer.
    for arguments in [
        &["user", USER, "/delete"][..],
        &["localgroup", TEAM, "/delete"],
    ] {
        drop(Command::new("net.exe").args(arguments).output());
    }
    works("net.exe", &["user", USER, &password, "/add", "/y"]);
    works("net.exe", &["localgroup", TEAM, "/add"]);
    works("net.exe", &["localgroup", TEAM, USER, "/add"]);
    let shares = [
        format!("one{}", random_hex(3)),
        format!("two{}", random_hex(3)),
    ];
    for share in &shares {
        let place = folder.join(share);
        fs::create_dir(&place).unwrap();
        for name in ["a.txt", "b.txt"] {
            fs::write(place.join(name), "text").unwrap();
        }
        let place = place.to_str().unwrap();
        works("icacls.exe", &[place, "/grant", "*S-1-1-0:(OI)(CI)F"]);
        let shared = format!("{share}={place}");
        works("net.exe", &["share", &shared, "/grant:Everyone,FULL"]);
    }
    let one = |name: &str| format!(r"\\localhost\{}\{name}", shares[0]);
    let two = |name: &str| format!(r"\\localhost\{}\{name}", shares[1]);
    let local = folder.join("local.txt").to_str().unwrap().to_owned();

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    may(&person, &["write", &one("a.txt")]);
    may(&backup, &["write", &one("a.txt")]);
    may(&person, &["as", USER, &password, "write", &one("a.txt")]);
    // Windows itself does not offer this on a share, also without any rule.
    attempt(&person, &["read-by-number", &one("a.txt")], 1);
    lab.learn_postgres().await;
    for name in ["person.exe", "backup.exe"] {
        lab.sees(name).await;
    }
    let seen = lab.unapproved().await;
    let hash = seen
        .iter()
        .find(|file| file["path"].as_str().unwrap().ends_with("backup.exe"))
        .unwrap()["sha256"]
        .clone();
    lab.approve_all().await;

    println!("Only watching");
    let mut rule = json!({
        "name": "No changes on shares",
        "on": "shares",
        "refuse": "changes",
        "except": [{"program": {"sha256": hash}}],
        "watch": true,
    });
    let id = save(&lab, &rule, None).await;
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    may(&person, &["read", &one("a.txt")]);
    may(&person, &["write", &one("a.txt")]);
    may(&backup, &["write", &one("b.txt")]);
    let seen = events(&lab, &id).await;
    has(&seen, "write", &one("a.txt"), &me, false);
    if seen.iter().any(|event| event["target"] == one("b.txt")) {
        fault(format!("the backup program is in {seen:#?}"));
    }

    println!("No changes, except by one program");
    rule["watch"] = json!(false);
    let id = save(&lab, &rule, Some(&id)).await;
    lab.settled("blocking").await;
    may(&person, &["read", &one("a.txt")]);
    may(&person, &["list", &one("")]);
    may(&person, &["write", &local]);
    may(&person, &["open", r"\\localhost\pipe\srvsvc"]);
    may(&backup, &["write", &one("a.txt")]);
    for arguments in [
        &["write", &one("a.txt")][..],
        &["write", &one("a.txt:hidden")],
        &["write", &one("new.txt")],
        &["folder", &one("new")],
        &["delete", &one("a.txt")],
        &["move", &one("a.txt"), &one("c.txt")],
        &["link", &one("a.txt"), &one("c.txt")],
        &["as", USER, &password, "write", &one("a.txt")],
    ] {
        may_not(&person, arguments);
    }
    let seen = events(&lab, &id).await;
    has(&seen, "write", &one("new.txt"), &me, true);
    has(&seen, "write", &one("a.txt"), USER, true);

    println!("One share is off limits");
    let off_limits = json!({
        "name": "Private",
        "on": "shares",
        "refuse": "everything",
        "places": [format!(r"\\localhost\{}", shares[0])],
        "except": [{"person": TEAM}],
    });
    let id = save(&lab, &off_limits, Some(&id)).await;
    lab.settled("blocking").await;
    may(&person, &["write", &two("a.txt")]);
    may_not(&person, &["read", &one("a.txt")]);
    attempt(&person, &["read-by-number", &one("a.txt")], 1);
    may_not(&person, &["write", &one("a.txt")]);
    // The group is found by the person that a thread acts for.
    may(&person, &["as", USER, &password, "read", &one("a.txt")]);
    may(&person, &["as", USER, &password, "write", &one("a.txt")]);
    let seen = events(&lab, &id).await;
    has(&seen, "read", &one("a.txt"), &me, true);

    println!("A rule for one person");
    let for_one = json!({
        "name": "One person",
        "on": "shares",
        "refuse": "everything",
        "people": [USER],
        "except": [{"place": format!(r"\\localhost\{}", shares[1]), "person": USER}],
    });
    let id = save(&lab, &for_one, Some(&id)).await;
    lab.settled("blocking").await;
    may(&person, &["write", &one("a.txt")]);
    may(&person, &["as", USER, &password, "read", &two("a.txt")]);
    may_not(&person, &["as", USER, &password, "read", &one("a.txt")]);

    println!("Built-in drives are not USB drives");
    let drives = json!({
        "name": "No drives",
        "on": "drives",
        "refuse": "everything",
    });
    let drives = save(&lab, &drives, None).await;
    lab.settled("blocking").await;
    may(&person, &["write", &local]);
    may(&person, &["read", &local]);
    println!("  events: {:#?}", events(&lab, &drives).await);

    println!("No rule");
    for id in [id, drives] {
        admin.post(&format!("storage/{id}/revoke"), json!({})).await;
    }
    lab.settled("blocking").await;
    may(&person, &["as", USER, &password, "write", &one("a.txt")]);

    println!("  last error: {}", lab.computer().await["last_error"]);
    drop(running);
    for share in &shares {
        works("net.exe", &["share", share, "/delete", "/y"]);
    }
    works("net.exe", &["user", USER, "/delete"]);
    works("net.exe", &["localgroup", TEAM, "/delete"]);
    let faults = FAULTS.lock().unwrap();
    assert!(faults.is_empty(), "{faults:#?}");
}
