//! Windows Defender gets new virus definitions while Windows blocks, with no more than
//! the ready-made Windows rules.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded. The
//! definitions come from Microsoft.
#![cfg(windows)]

use std::{process::Command, time::Duration};

use e2e::{Lab, Server, until};
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const LONG: Duration = Duration::from_secs(15 * 60);
const DEFENDER: &str = r"C:\Program Files\Windows Defender\MpCmdRun.exe";
const SYSTEM: &str = r"C:\Windows\System32";
/// Microsoft's address for all definitions in one program, for computers without
/// Windows Update.
const WHOLE: &str = "https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64";

/// Whether it ran and ended well.
fn works(program: &str, arguments: &[&str]) -> bool {
    match Command::new(program).args(arguments).output() {
        Ok(output) => {
            println!("  {program} {arguments:?}: {}", output.status);
            println!("{}", String::from_utf8_lossy(&output.stdout).trim());
            output.status.success()
        }
        Err(error) => {
            println!("  {program} {arguments:?}: {error}");
            false
        }
    }
}

/// Which definitions Defender uses, such as `[1, 467, 204, 0]`.
fn version() -> Vec<u32> {
    let key = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates";
    let shown = Command::new(format!(r"{SYSTEM}\reg.exe"))
        .args(["query", key, "/v", "AVSignatureVersion"])
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&shown.stdout);
    let version = shown.split_whitespace().last().unwrap_or_default();
    version.split('.').filter_map(|n| n.parse().ok()).collect()
}

/// Back to the definitions that Defender had before its last update.
fn forget() -> Vec<u32> {
    assert!(works(DEFENDER, &["-RemoveDefinitions", "-All"]));
    let old = version();
    println!("Defender uses {old:?}");
    old
}

/// Tries again, because Microsoft's servers may have a bad moment, and Windows installs
/// one update at a time. Defender also starts one by itself when it has no definitions.
async fn updates() {
    until("Defender updates itself", LONG, async || {
        if works(DEFENDER, &["-SignatureUpdate"]) || !version().is_empty() {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(20)).await;
        false
    })
    .await;
}

/// Its updates unpack their files in the folder for temporary files of whoever starts them.
fn is_from_defender(path: &str) -> bool {
    let name = path.rsplit('\\').next().unwrap().to_lowercase();
    name.starts_with("am_") || name.starts_with("mp")
}

/// How often Defender's updates were started, or refused.
fn starts(files: &[Value]) -> i64 {
    let files = files.iter();
    let updates = files.filter(|file| file["path"].as_str().unwrap().contains(r"\AM_"));
    updates.map(|file| file["runs"].as_i64().unwrap()).sum()
}

fn is_update_rule(rule: &Value) -> bool {
    rule["note"] == "Updates of Windows Defender"
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn defender_updates_itself_while_blocking() {
    let throwaway = std::env::var("ALLOWLIST_THROWAWAY_COMPUTER");
    assert_eq!(
        throwaway.as_deref(),
        Ok("yes"),
        "only for a throwaway computer"
    );
    // GitHub switches Windows Update off on some of its computers.
    // Other updates would be in the way of Defender's.
    let policy = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    let registry = format!(r"{SYSTEM}\reg.exe");
    let off = [
        "add",
        policy,
        "/v",
        "NoAutoUpdate",
        "/t",
        "REG_DWORD",
        "/d",
        "1",
        "/f",
    ];
    assert!(works(&registry, &off));
    let services = format!(r"{SYSTEM}\sc.exe");
    assert!(works(
        &services,
        &["config", "wuauserv", "start=", "demand"]
    ));

    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let lab = Lab {
        admin: &admin,
        group,
        patience: PATIENCE,
    };
    let rules = admin.get("rules/windows").await;
    let (rules_for_updates, rest): (Vec<Value>, Vec<Value>) = rules
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .partition(is_update_rule);
    assert!(!rules_for_updates.is_empty());
    lab.add(rest).await;
    let _running = agent.start();
    lab.settled("watching").await;
    lab.learn_postgres().await;
    println!("Learning what the updates start");
    let folder = tempfile::tempdir().unwrap();
    let whole = folder.path().join("mpam-fe.exe");
    let whole = whole.to_str().unwrap();
    let curl = format!(r"{SYSTEM}\curl.exe");
    let fetch = [
        "-sSfL",
        "--retry",
        "8",
        "--retry-all-errors",
        "-o",
        whole,
        WHOLE,
    ];
    assert!(works(&curl, &fetch));
    forget();
    updates().await;
    let newest = version();
    println!("Defender uses {newest:?}");
    forget();
    assert!(works(whole, &["-q"]));
    // It goes on after its program has ended.
    until("Defender uses them", PATIENCE, async || version() >= newest).await;
    lab.sees("mpam-fe.exe").await;
    lab.sees("MpSigStub.exe").await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let before = lab.unapproved().await;
    // Nothing of Defender or Windows, which is for the ready-made rules.
    let own: Vec<Value> = before
        .iter()
        .filter(|file| file["denied"] == false)
        .filter(|file| {
            let path = file["path"].as_str().unwrap().to_lowercase();
            !path.contains(r"\windows\")
                && !path.contains("windows defender")
                && !is_from_defender(&path)
        })
        .map(|file| json!({"action": "allow", "kind": "hash", "sha256": file["sha256"]}))
        .collect();
    lab.add(own.clone()).await;

    println!("Blocking, without the rules for updates");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    let old = forget();
    until("the update is refused and reported", LONG, async || {
        let updated = works(DEFENDER, &["-SignatureUpdate"]);
        assert!(!updated, "updated without a rule");
        tokio::time::sleep(Duration::from_secs(20)).await;
        starts(&lab.unapproved().await) > starts(&before)
    })
    .await;
    assert_eq!(version(), old);

    println!("With them, which let through:");
    lab.add(rules_for_updates).await;
    lab.settled("blocking").await;
    let after = lab.unapproved().await;
    let is_after = |file: &&Value| after.iter().any(|other| other["sha256"] == file["sha256"]);
    let is_own = |file: &&Value| own.iter().any(|rule| rule["sha256"] == file["sha256"]);
    let mut names: Vec<String> = vec![];
    for file in before
        .iter()
        .filter(|file| !is_after(file) && !is_own(file))
    {
        println!("  {} at {} {}", file["name"], file["path"], file["signers"]);
        names.push(file["name"].as_str().unwrap().to_lowercase());
    }
    for name in ["am_", "mpam-", "mpsigstub.exe"] {
        assert!(names.iter().any(|other| other.starts_with(name)), "{name}");
    }
    updates().await;
    println!("Defender uses {:?}", version());
    assert!(version() >= newest && newest > old);

    println!("All definitions in one program");
    assert!(forget() < newest);
    assert!(works(whole, &["-q"]));
    until("Defender uses them", PATIENCE, async || version() >= newest).await;

    println!("Without a rule at the end:");
    let mut wrong = vec![];
    for file in lab.unapproved().await {
        let path = file["path"].as_str().unwrap();
        println!("  {path} {}", file["signers"]);
        // Seen before the rules came, so it is still in the list if they do not cover it.
        if is_from_defender(path) {
            wrong.push(path.to_owned());
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
