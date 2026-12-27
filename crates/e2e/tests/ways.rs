//! Access without a VPN on a real Windows: who may use it, and whether fences and network
//! rules still count. `reach` tests the rest on Linux.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer: it needs
//! `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
#![cfg(windows)]

use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use e2e::{Lab, Server, echo, own_address, until};
use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};

const HOST: &str = "files.corp.example";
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

async fn status(program: &Path, arguments: &[&str]) -> Option<i32> {
    let mut command = Command::new(program);
    command.args(arguments);
    // The relay and the service are in this program, and have to go on.
    let run = move || command.status().unwrap().code();
    tokio::task::spawn_blocking(run).await.unwrap()
}

/// Waits until the agent has the latest rules, which shows in what this does.
async fn turns(program: &Path, arguments: &[&str], expected: Option<i32>) {
    let what = format!("{program:?} {arguments:?} ends with {expected:?}");
    until(&what, Duration::from_secs(60), async || {
        status(program, arguments).await == expected
    })
    .await;
}

async fn expect(program: &Path, arguments: &[&str], expected: Option<i32>) {
    let code = status(program, arguments).await;
    assert_eq!(code, expected, "{program:?} {arguments:?}");
    println!("  {expected:?} as expected: {program:?} {arguments:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn fences_and_network_rules_count_on_the_way_to_a_service() {
    let throwaway = std::env::var("ALLOWLIST_THROWAWAY_COMPUTER");
    assert_eq!(
        throwaway.as_deref(),
        Ok("yes"),
        "only for a throwaway computer"
    );
    let server = Server::start_with_relay(relay::Limits::default()).await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let inside = admin.group("Servers", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let gateway = server.computer(&admin.token(&inside, 1).await, true).await;
    let lab = Lab {
        admin: &admin,
        group,
        patience: Duration::from_secs(60),
    };
    let temporary = tempfile::tempdir().unwrap();
    let one = variant(temporary.path(), "one.exe");
    let two = variant(temporary.path(), "two.exe");
    let save = async |kind: &str, rule: &Value, replaces: Option<&str>| {
        let path = format!("groups/{}/{kind}", lab.group);
        let name = if kind == "fences" { "fence" } else { "rule" };
        let answer = lab
            .admin
            .post(&path, json!({name: rule, "replaces": replaces}))
            .await;
        answer["id"].as_str().unwrap().to_owned()
    };

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    // The driver answers to one agent only, which is the first. On a real gateway this
    // would be another computer.
    let other = gateway.start();
    let service = echo(own_address()).await;
    let mut rule = json!({"name": "Files", "host": HOST, "address": service.ip(),
        "ports": [service.port()], "gateway": gateway.id()});
    let mut id = save("remote", &rule, None).await;
    let path = format!("groups/{}/remote", lab.group);
    until(
        "the gateway is ready",
        Duration::from_secs(60),
        async || admin.get(&path).await[0]["ready"] == true,
    )
    .await;
    lab.settled("watching").await;
    let shown = agent.ok(&["status"]).await;
    let line = shown.lines().find(|line| line.contains(HOST)).unwrap();
    let place: SocketAddr = line.rsplit(' ').next().unwrap().parse().unwrap();
    let address = place.to_string();
    let talk = &["talk", &address][..];
    turns(&one, talk, WORKED).await;
    expect(&two, talk, WORKED).await;
    let events = admin.get(&format!("remote/{id}/events")).await;
    println!("  {}", events[0]);
    let name = Command::new("whoami.exe").output().unwrap().stdout;
    let name = String::from_utf8(name).unwrap().trim().to_owned();
    let person = events[0]["person"].as_str().unwrap();
    assert!(person.eq_ignore_ascii_case(&name), "{person} is not {name}");
    assert!(events[0]["program"].as_str().unwrap().ends_with("two.exe"));

    println!("Nobody else can listen there");
    let thief = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    thief.set_reuse_address(true).unwrap();
    thief.bind(&place.into()).unwrap_err();

    println!("Blocking");
    lab.learn_postgres().await;
    lab.sees("one.exe").await;
    lab.sees("two.exe").await;
    let seen = lab.unapproved().await;
    let hash = |name: &str| {
        let found = seen
            .iter()
            .find(|file| file["path"].as_str().unwrap().ends_with(name));
        found.unwrap()["sha256"].clone()
    };
    let (one_hash, two_hash) = (hash("one.exe"), hash("two.exe"));
    lab.approve_all().await;
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    turns(&one, talk, WORKED).await;

    println!("Only for some people");
    rule["people"] = json!(["S-1-5-21-1-2-3-1001"]);
    id = save("remote", &rule, Some(&id)).await;
    turns(&one, talk, REFUSED).await;
    rule["people"] = json!(["S-1-5-21-1-2-3-1001", name]);
    id = save("remote", &rule, Some(&id)).await;
    turns(&one, talk, WORKED).await;

    println!("A network rule, except for one program");
    let network = json!({"name": "Service", "direction": "out", "targets": [service.to_string()],
        "except": [{"program": {"sha256": two_hash}}]});
    let network = save("network", &network, None).await;
    turns(&one, talk, REFUSED).await;
    expect(&two, talk, WORKED).await;
    until("it is reported", Duration::from_secs(60), async || {
        let events = admin.get(&format!("network/{network}/events")).await;
        events.as_array().unwrap().iter().any(|event| {
            event["blocked"] == true && event["program"].as_str().unwrap().ends_with("one.exe")
        })
    })
    .await;
    admin
        .post(&format!("network/{network}/revoke"), json!({}))
        .await;
    turns(&one, talk, WORKED).await;

    println!("A fence, also around what the program starts");
    let mut fence = json!({"name": "Service", "programs": [{"sha256": two_hash}],
        "network": {"except": [service.to_string()]}});
    let fenced = save("fences", &fence, None).await;
    turns(&two, talk, REFUSED).await;
    expect(&one, talk, WORKED).await;
    let inner = one.to_str().unwrap();
    expect(&two, &["start", inner, "talk", talk[1]], REFUSED).await;
    fence["programs"] = json!([{"sha256": one_hash}]);
    // The first step goes to the address inside, which is not for free.
    fence["network"] = json!({"only": [service.to_string()]});
    let fenced = save("fences", &fence, Some(&fenced)).await;
    turns(&two, talk, WORKED).await;
    expect(&one, talk, REFUSED).await;
    fence["network"] = json!({"only": [service.to_string(), address]});
    save("fences", &fence, Some(&fenced)).await;
    turns(&one, talk, WORKED).await;

    println!("Gone with the rule");
    admin.post(&format!("remote/{id}/revoke"), json!({})).await;
    until("the address is gone", Duration::from_secs(60), async || {
        tokio::net::TcpStream::connect(place).await.is_err()
    })
    .await;
    drop((running, other));
}
