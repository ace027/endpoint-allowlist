//! Installs Microsoft's newest updates in a real Windows while the driver blocks.
//!
//! Needs the same virtual machine as the test `restart`, and an hour or more. The updates
//! come from Microsoft, so each month brings others.
#![cfg(target_os = "linux")]

use std::{path::PathBuf, time::Duration};

use e2e::{
    Lab, Server, until,
    vm::{AGENT, BOOT, RAN, Windows, heard_from, text},
};

/// Installing can take long, and so can the restart that finishes it.
const PATIENCE: Duration = Duration::from_secs(100 * 60);

/// Such as `10.0.20348.169`.
fn version(windows: &Windows) -> String {
    let shown = windows.works("cmd.exe /c ver");
    let version = shown.split("Version ").nth(1).unwrap();
    version.trim_end().trim_end_matches(']').into()
}

/// Tamper protection is on, also as Windows itself sees it.
async fn is_protected(lab: &Lab<'_>, windows: &Windows) {
    assert_eq!(lab.computer().await["protection"], "on");
    windows.fails("sc.exe stop allowlist-agent");
    windows.fails("fltmc.exe unload allowlist");
}

async fn finished(windows: &Windows, task: &str, file: &str) {
    windows.works(&format!("schtasks.exe /run /tn {task}"));
    let mut shown = String::new();
    until(&format!("the task {task} is done"), PATIENCE, async || {
        // Not more often, because each look starts programs in Windows.
        tokio::time::sleep(Duration::from_secs(10)).await;
        shown = text(&windows.run(&format!(r"type C:\lab\{file}")));
        shown.lines().any(|line| line.ends_with(" done")) || shown.contains("failed: ")
    })
    .await;
    println!("{shown}");
    assert!(!shown.contains("failed: "));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Windows virtual machine; see the top of this file"]
async fn windows_updates_itself_while_blocking_and_protected() {
    let windows = Windows::from_environment();
    let files = PathBuf::from(
        std::env::var_os("ALLOWLIST_WINDOWS_FILES").expect("set ALLOWLIST_WINDOWS_FILES"),
    );
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let lab = Lab {
        admin: &admin,
        group,
        patience: Duration::from_secs(120),
    };
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/vm/update.ps1");
    until("Windows can be reached", BOOT, async || {
        windows.started().is_some()
    })
    .await;
    windows.copy(&[
        files.join("allowlist-agent.exe"),
        files.join("allowlist.sys"),
        files.join("sample.exe"),
        files.join("fenced.exe"),
        server.folder.path().join("ca.pem"),
        script.into(),
    ]);
    let old = version(&windows);
    println!("Windows {old}");

    let port = server.url.rsplit(':').next().unwrap();
    let token = admin.token(&lab.group, 1).await;
    windows.works(&format!(
        r"{AGENT} install --lab --server https://10.0.2.2:{port} --ca C:\lab\ca.pem --token {token}"
    ));
    lab.settled("watching").await;

    println!("Learning, and only looking for updates");
    let make = |task: &str, more: &str| {
        let line = format!(
            r"powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\lab\update.ps1{more}"
        );
        windows.works(&format!(
            r#"schtasks.exe /create /f /tn {task} /ru SYSTEM /sc once /st 00:00 /tr "{line}""#
        ));
    };
    make("look", "");
    make("update", " -Install");
    windows.restart_politely().await;
    heard_from(&lab, "watching").await;
    assert_eq!(windows.start(r"C:\lab\sample.exe"), RAN);
    // The test itself uses this one later.
    windows.works("fltmc.exe filters");
    finished(&windows, "look", "found.txt").await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    lab.add_windows_rules().await;
    lab.approve_all().await;

    println!("Updating while blocking");
    admin.protect(&lab.group, true).await;
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    is_protected(&lab, &windows).await;
    let refused = windows.start(r"C:\lab\fenced.exe");
    assert!(refused.contains("Access is denied"), "{refused}");
    finished(&windows, "update", "installed.txt").await;
    // The log starts anew with the service.
    println!("{}", windows.agent_log());
    let before = windows.started();
    assert!(before.is_some());
    windows.works("shutdown.exe /r /t 0 /f");
    let mut now = String::new();
    until("Windows is back with a new version", PATIENCE, async || {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if windows.started().is_none_or(|now| Some(now) == before) {
            return false;
        }
        now = version(&windows);
        now != old
    })
    .await;
    println!("Windows {now}");
    heard_from(&lab, "blocking").await;
    is_protected(&lab, &windows).await;
    assert_eq!(windows.start(r"C:\lab\sample.exe"), RAN);

    println!("One more restart");
    windows.restart_politely().await;
    heard_from(&lab, "blocking").await;
    assert_eq!(windows.start(r"C:\lab\sample.exe"), RAN);
    let refused = windows.start(r"C:\lab\fenced.exe");
    assert!(refused.contains("Access is denied"), "{refused}");
    is_protected(&lab, &windows).await;
    for service in ["allowlist", "allowlist-agent", "wuauserv"] {
        println!("  {service} is {}", windows.state(service));
    }
    assert_eq!(version(&windows), now);
    println!("{}", windows.agent_log());
    println!("Refused, or without a rule:");
    for file in lab.unapproved().await {
        println!("  {} {}", file["path"], file["signers"][0]["publisher"]);
    }
}
