//! Rules about websites, on a real Windows with real websites.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
//! The restart test has the rule against all websites next to the agent's own server.
#![cfg(windows)]

use std::{
    io::{BufRead, BufReader},
    net::ToSocketAddrs,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use e2e::{Lab, Server, until};
use serde_json::{Value, json};

const FENCED: &str = env!("CARGO_BIN_EXE_fenced");
const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
const WORKED: Option<i32> = Some(0);
const REFUSED: Option<i32> = Some(5);

fn fenced(arguments: &[&str]) -> Option<i32> {
    let status = Command::new(FENCED).args(arguments).status().unwrap();
    status.code()
}

#[track_caller]
fn expect(arguments: &[&str], expected: Option<i32>) {
    assert_eq!(fenced(arguments), expected, "{arguments:?}");
    println!("  {expected:?} as expected: {arguments:?}");
}

/// Whether Windows' own tool gets a page. Looking up whether the certificate was taken
/// back would mean visiting other websites.
fn curl(address: &str) -> bool {
    let output = Command::new(r"C:\Windows\System32\curl.exe")
        .args(["-sS", "--ssl-no-revoke", "--max-time", "30", "-o", "NUL"])
        .arg(address)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    println!(
        "  curl {address}: {:?} {}",
        output.status.code(),
        said.trim()
    );
    output.status.success()
}

/// The page as a real browser sees it.
fn browse(address: &str) -> String {
    browse_with(address, &[])
}

fn browse_with(address: &str, options: &[&str]) -> String {
    let profile = tempfile::tempdir().unwrap();
    let started = Instant::now();
    let mut browser = Command::new(CHROME)
        .args(["--headless=new", "--disable-gpu", "--no-first-run"])
        .args(["--timeout=20000", "--dump-dom"])
        .args(options)
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg(address)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let output = browser.stdout.take().unwrap();
    let page = std::thread::spawn(move || std::io::read_to_string(output).unwrap());
    while browser.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(60) {
            browser.kill().unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let page = page.join().unwrap();
    println!(
        "  Chrome at {address}: {} characters in {:.1} s",
        page.len(),
        started.elapsed().as_secs_f32()
    );
    page
}

/// How many of so many visits at once get an answer.
fn many(count: usize, name: &str, address: &str) -> usize {
    let output = Command::new(FENCED)
        .args(["many", &count.to_string(), name, address])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    println!("  {count} at once to {name}: {}", said.trim());
    said.split(' ').next().unwrap().parse().unwrap()
}

fn find(name: &str, port: u16) -> String {
    let mut all = (name, port).to_socket_addrs().unwrap();
    all.find(|address| address.is_ipv4()).unwrap().to_string()
}

fn driver(command: &str) {
    let output = Command::new("fltmc.exe")
        .args([command, "allowlist"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{command}: {said}");
}

/// A connection that stays open until there is a file.
fn keep_open(address: &str, file: &str) -> Child {
    let mut child = Command::new(FENCED)
        .args(["keep", "example.org", address, file])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    output.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    child
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn web_rules_refuse_websites() {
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
        let path = format!("groups/{}/web", lab.group);
        let body = json!({"rule": rule, "replaces": replaces});
        let answer = lab.admin.post(&path, body).await;
        lab.settled(driver).await;
        // The rules go to the driver just after its mode.
        tokio::time::sleep(Duration::from_secs(3)).await;
        answer["id"].as_str().unwrap().to_owned()
    };
    let events = async |rule: &str| {
        // The agent reports within a few seconds.
        tokio::time::sleep(Duration::from_secs(8)).await;
        let events = lab.admin.get(&format!("web/{rule}/events")).await;
        events.as_array().unwrap().clone()
    };
    let has = |events: &[Value], host: &str, program: &str, blocked: bool| {
        events.iter().any(|event| {
            event["host"] == host
                && event["blocked"] == blocked
                && event["program"].as_str().unwrap().ends_with(program)
        })
    };
    let com = find("example.com", 443);
    let org = find("example.org", 443);
    let plain = find("example.com", 80);
    let plain_org = find("example.org", 80);
    let google = find("www.google.com", 443);

    println!("Learning, without a web rule");
    let running = agent.start();
    lab.settled("watching").await;
    for (name, address) in [("example.com", &com), ("example.org", &org)] {
        expect(&["tls", name, address], WORKED);
        expect(&["tls-slow", name, address], WORKED);
        assert!(curl(&format!("https://{name}/")));
        assert!(browse(&format!("https://{name}/")).contains("Example Domain"));
    }
    expect(&["http", "example.com", &plain], WORKED);
    let has_quic = fenced(&["quic", &google]) == WORKED;
    println!("  HTTP/3 works here: {has_quic}");
    lab.learn_postgres().await;
    lab.sees("fenced.exe").await;
    lab.sees("chrome.exe").await;
    lab.sees("curl.exe").await;
    let sites = admin.get(&format!("groups/{}/sites", lab.group)).await;
    assert_eq!(sites.as_array().unwrap().len(), 0, "{sites}");

    println!("A rule before blocking is on");
    let mut rule = json!({"name": "One site", "action": "deny", "sites": ["example.com"]});
    let id = save(&rule, None, "watching").await;
    // Rules that only watch miss visits over HTTP/3, and Chrome chooses freely.
    let page = browse_with("https://example.com/", &["--disable-quic"]);
    assert!(page.contains("Example Domain"));
    assert!(curl("https://www.example.com/"));
    expect(&["tls-slow", "example.com", &com], WORKED);
    expect(&["http", "example.com", &plain], WORKED);
    let seen = events(&id).await;
    println!("  {seen:#?}");
    assert!(has(&seen, "example.com", "chrome.exe", false));
    assert!(has(&seen, "www.example.com", "curl.exe", false));
    assert!(has(&seen, "example.com", "fenced.exe", false));
    let person = seen[0]["person"].as_str().unwrap();
    let me = std::env::var("USERNAME").unwrap();
    assert!(person.ends_with(&me), "{person}");
    let count = async || {
        let seen = events(&id).await;
        let mut chrome = seen.iter().filter(|event| {
            event["host"] == "example.com"
                && event["program"].as_str().unwrap().ends_with("chrome.exe")
        });
        chrome
            .next()
            .map_or(0, |event| event["count"].as_u64().unwrap())
    };
    let mut before = count().await;
    for options in [&["--disable-quic"][..], &[][..]] {
        // Four at a time, each with its own profile and log.
        let quic: Vec<bool> = std::thread::scope(|scope| {
            let all: Vec<_> = (0..4)
                .map(|n| {
                    scope.spawn(move || {
                        let log = std::env::temp_dir().join(format!("net{n}.json"));
                        let _ = std::fs::remove_file(&log);
                        let log_to = format!("--log-net-log={}", log.display());
                        let mut options = options.to_vec();
                        options.push(&log_to);
                        let page = browse_with("https://example.com/", &options);
                        assert!(page.contains("Example Domain"));
                        let text = std::fs::read_to_string(&log).unwrap();
                        let net: Value = serde_json::from_str(&text).unwrap();
                        let kinds = &net["constants"]["logEventTypes"];
                        let times = |kind: &str| {
                            assert!(kinds[kind].is_number(), "{kind}");
                            let all = net["events"].as_array().unwrap().iter();
                            all.filter(|event| {
                                event["type"] == kinds[kind]
                                    && event["params"].to_string().contains("example.com")
                            })
                            .count()
                        };
                        let (quic, h2) = (times("QUIC_SESSION"), times("HTTP2_SESSION"));
                        println!("  DIAG quic {quic} h2 {h2}");
                        h2 == 0 && quic > 0
                    })
                })
                .collect();
            all.into_iter().map(|one| one.join().unwrap()).collect()
        });
        let after = count().await;
        let ordinary = quic.iter().filter(|quic| !**quic).count() as u64;
        println!(
            "  DIAG {options:?} ordinary {ordinary} seen {}",
            after - before
        );
        assert!(
            after - before >= ordinary,
            "ordinary visits that nobody saw"
        );
        before = after;
    }
    let sites = admin.get(&format!("groups/{}/sites", lab.group)).await;
    let mut all = sites.as_array().unwrap().iter();
    assert!(all.any(|site| site["site"] == "example.com"), "{sites}");

    println!("Blocking");
    lab.approve_all().await;
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    until("the site is refused", Duration::from_secs(60), async || {
        fenced(&["tls", "example.com", &com]) == REFUSED
    })
    .await;
    expect(&["tls", "www.example.com", &com], REFUSED);
    expect(&["tls-slow", "example.com", &com], REFUSED);
    expect(&["http", "example.com", &plain], REFUSED);
    // It goes by the name and not by the address.
    expect(&["tls", "example.org", &org], WORKED);
    expect(&["tls-slow", "example.org", &org], WORKED);
    assert!(!curl("https://example.com/"));
    assert!(!curl("http://example.com/"));
    assert!(curl("https://example.org/"));
    assert!(!browse("https://example.com/").contains("Example Domain"));
    assert!(browse("https://example.org/").contains("Example Domain"));
    if has_quic {
        expect(&["quic", &google], REFUSED);
    }
    assert_eq!(many(100, "example.com", &com), 0);
    assert_eq!(many(100, "example.org", &org), 100);
    let seen = events(&id).await;
    assert!(has(&seen, "example.com", "chrome.exe", true), "{seen:#?}");
    assert!(has(&seen, "example.com", "curl.exe", true), "{seen:#?}");

    println!("Only for some people");
    // Guests, and then administrators.
    rule["people"] = json!(["S-1-5-32-546"]);
    let id = save(&rule, Some(&id), "blocking").await;
    expect(&["tls", "example.com", &com], WORKED);
    rule["people"] = json!(["S-1-5-32-544"]);
    let id = save(&rule, Some(&id), "blocking").await;
    expect(&["tls", "example.com", &com], REFUSED);

    println!("All but one");
    let all = json!({"name": "All", "action": "deny", "sites": ["*"]});
    let all_id = save(&all, None, "blocking").await;
    let one = json!({"name": "But one", "action": "allow", "sites": ["example.org"]});
    let one_id = save(&one, None, "blocking").await;
    expect(&["tls", "example.org", &org], WORKED);
    expect(&["tls", "example.com", &com], REFUSED);
    expect(&["tls", "-", &org], REFUSED);
    assert!(!curl("https://www.iana.org/"));

    println!("Only watching again");
    let revoke = async |id: &str| {
        admin.post(&format!("web/{id}/revoke"), json!({})).await;
        lab.settled("blocking").await;
        tokio::time::sleep(Duration::from_secs(3)).await;
    };
    revoke(&all_id).await;
    revoke(&one_id).await;
    rule["watch"] = json!(true);
    rule["people"] = json!([]);
    let id = save(&rule, Some(&id), "blocking").await;
    expect(&["tls", "example.com", &com], WORKED);
    if has_quic {
        expect(&["quic", &google], WORKED);
    }

    println!("The driver goes away while connections are open");
    rule["watch"] = json!(false);
    save(&rule, Some(&id), "blocking").await;
    expect(&["tls", "example.com", &com], REFUSED);
    let temporary = tempfile::tempdir().unwrap();
    let file = temporary.path().join("go");
    let kept: Vec<_> = (0..5)
        .map(|_| keep_open(&plain_org, file.to_str().unwrap()))
        .collect();
    std::thread::scope(|scope| {
        let busy = scope.spawn(|| (many(50, "example.com", &com), many(50, "example.org", &org)));
        std::thread::sleep(Duration::from_millis(100));
        driver("unload");
        println!("  unloaded; answered meanwhile: {:?}", busy.join().unwrap());
    });
    std::fs::write(&file, "").unwrap();
    for mut child in kept {
        assert_eq!(child.wait().unwrap().code(), WORKED);
    }
    expect(&["tls", "example.com", &com], WORKED);
    drop(running);
    driver("load");
}
