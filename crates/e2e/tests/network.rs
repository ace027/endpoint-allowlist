//! Rules about which other computers this one may talk to, on a real Windows.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
//! No rule here is about more than one address, because the computer also has to
//! talk to whoever runs this test. The restart test has the wide ones.
#![cfg(windows)]

use std::{
    fs,
    io::Write,
    net::{TcpListener, ToSocketAddrs, UdpSocket},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use e2e::{Lab, Server, until};
use serde_json::{Value, json};

const WORKED: Option<i32> = Some(0);
const REFUSED: Option<i32> = Some(5);

/// A copy with a few bytes added, which makes it a different program.
fn variant(folder: &Path, name: &str) -> PathBuf {
    let path = folder.join(name);
    fs::copy(env!("CARGO_BIN_EXE_fenced"), &path).unwrap();
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(name.as_bytes()).unwrap();
    path
}

/// Waits until the driver has the latest rules, which shows in what this does. The
/// agent sends them last, and may read every running program before.
async fn turns(program: &Path, arguments: &[&str], expected: Option<i32>) {
    let what = format!("{program:?} {arguments:?} ends with {expected:?}");
    until(&what, Duration::from_secs(60), async || {
        let status = Command::new(program).args(arguments).status().unwrap();
        status.code() == expected
    })
    .await;
}

#[track_caller]
fn expect(program: &Path, arguments: &[&str], expected: Option<i32>) {
    let status = Command::new(program).args(arguments).status().unwrap();
    assert_eq!(status.code(), expected, "{program:?} {arguments:?}");
    println!("  {expected:?} as expected: {program:?} {arguments:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn network_rules_refuse_connections() {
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
        patience: Duration::from_secs(60),
    };
    let save = async |rule: &Value, replaces: Option<&str>, driver: &str| {
        let path = format!("groups/{}/network", lab.group);
        let body = json!({"rule": rule, "replaces": replaces});
        let answer = lab.admin.post(&path, body).await;
        lab.settled(driver).await;
        answer["id"].as_str().unwrap().to_owned()
    };
    let events = async |rule: &str| {
        // The agent reports within a few seconds.
        tokio::time::sleep(Duration::from_secs(8)).await;
        let events = lab.admin.get(&format!("network/{rule}/events")).await;
        events.as_array().unwrap().clone()
    };
    let temporary = tempfile::tempdir().unwrap();
    let one = variant(temporary.path(), "one.exe");
    let two = variant(temporary.path(), "two.exe");

    // Some other computer that listens on two ports.
    let there = "github.com:443".to_socket_addrs().unwrap();
    let there = there.into_iter().find(|address| address.is_ipv4()).unwrap();
    let address = there.ip().to_string();
    let (web, plain) = (format!("{address}:443"), format!("{address}:80"));

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    for program in [&one, &two] {
        for target in [&web, &plain] {
            expect(program, &["connect", target], WORKED);
        }
    }
    lab.learn_postgres().await;
    lab.sees("one.exe").await;
    lab.sees("two.exe").await;
    let seen = lab.unapproved().await;
    let two_hash = seen
        .iter()
        .find(|file| file["path"].as_str().unwrap().ends_with("two.exe"))
        .unwrap()["sha256"]
        .clone();
    lab.approve_all().await;

    println!("A rule before blocking is on");
    let mut rule = json!({"name": "One address", "direction": "out", "targets": [web]});
    let id = save(&rule, None, "watching").await;
    // Nothing shows from outside when a rule that only watches is there.
    tokio::time::sleep(Duration::from_secs(3)).await;
    expect(&one, &["connect", &web], WORKED);
    let seen = events(&id).await;
    println!("  {seen:#?}");
    let found = seen.iter().find(|event| {
        event["address"] == *address
            && event["port"] == 443
            && event["program"].as_str().unwrap().ends_with("one.exe")
    });
    assert_eq!(found.expect("not reported")["blocked"], false);

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    turns(&one, &["connect", &web], REFUSED).await;
    for program in [&one, &two] {
        expect(program, &["connect", &web], REFUSED);
        expect(program, &["connect", &plain], WORKED);
    }
    let seen = events(&id).await;
    assert!(
        seen.iter().any(|event| event["blocked"] == true),
        "{seen:#?}"
    );

    println!("Except one program");
    rule["targets"] = json!([address]);
    rule["except"] = json!([{"target": "*:443", "program": {"sha256": two_hash}}]);
    let id = save(&rule, Some(&id), "blocking").await;
    turns(&one, &["connect", &plain], REFUSED).await;
    expect(&one, &["connect", &web], REFUSED);
    expect(&two, &["connect", &web], WORKED);
    expect(&two, &["connect", &plain], REFUSED);
    // What a program starts does not get its exception.
    let inner = one.to_str().unwrap();
    expect(&two, &["start", inner, "connect", &web], REFUSED);

    println!("Inside the computer");
    let own = UdpSocket::bind("0.0.0.0:0").unwrap();
    own.connect(there).unwrap();
    let own = own.local_addr().unwrap().ip();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let inside = json!({
        "name": "Inside",
        "direction": "out",
        // The last one only shows when the rule has arrived.
        "targets": ["127.0.0.0/8", own.to_string(), web],
    });
    let inside_id = save(&inside, None, "blocking").await;
    turns(&two, &["connect", &web], REFUSED).await;
    for address in ["127.0.0.1".to_owned(), own.to_string()] {
        expect(&one, &["connect", &format!("{address}:{port}")], WORKED);
    }

    println!("Removed, and only watching");
    let revoke = async |id: &str| {
        admin.post(&format!("network/{id}/revoke"), json!({})).await;
        lab.settled("blocking").await;
    };
    revoke(&inside_id).await;
    turns(&two, &["connect", &web], WORKED).await;
    expect(&one, &["connect", &web], REFUSED);
    rule["watch"] = json!(true);
    let id = save(&rule, Some(&id), "blocking").await;
    turns(&one, &["connect", &web], WORKED).await;
    revoke(&id).await;
    expect(&one, &["connect", &web], WORKED);
    drop(running);
}
