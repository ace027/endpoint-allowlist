//! Macros in Office while programs are blocked. Office itself is not needed: a library
//! with the name of the one that runs its macros stands in for it.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
#![cfg(windows)]

use std::{fs, path::Path, process::Command};

use e2e::{Lab, Server, program, shell::PATIENCE, until};

const WORKED: Option<i32> = Some(0);
const REFUSED: Option<i32> = Some(5);

#[track_caller]
fn loads(library: &Path, expected: Option<i32>) {
    let status = Command::new(program("fenced"))
        .arg("load")
        .arg(library)
        .status()
        .unwrap();
    assert_eq!(status.code(), expected, "{}", library.display());
    println!("  {expected:?} as expected: {}", library.display());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn the_library_that_runs_macros_is_refused() {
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

    // Any library will do. Both have the same contents, so the same rule allows them.
    let folder = tempfile::tempdir().unwrap();
    let engine = folder.path().join("Vbe7.dll");
    let other = folder.path().join("other.dll");
    for copy in [&engine, &other] {
        fs::copy(r"C:\Windows\System32\version.dll", copy).unwrap();
    }

    println!("Learning, with macros off");
    let running = agent.start();
    admin.macros(&lab.group, true).await;
    lab.settled("watching").await;
    loads(&engine, WORKED);
    loads(&other, WORKED);
    lab.learn_postgres().await;
    lab.sees("fenced.exe").await;
    lab.approve_all().await;

    println!("Blocking, with macros off");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    loads(&other, WORKED);
    loads(&engine, REFUSED);

    println!("Blocking, with macros on");
    admin.macros(&lab.group, false).await;
    lab.settled("blocking").await;
    loads(&engine, WORKED);

    println!("Off again");
    admin.macros(&lab.group, true).await;
    lab.settled("blocking").await;
    loads(&engine, REFUSED);

    let refused = format!("groups/{}/macros-refused", lab.group);
    until("the server knows of both refusals", PATIENCE, async || {
        let refused = admin.get(&refused).await;
        refused["devices"] == 1 && refused["times"] == 2
    })
    .await;
    drop(running);
}
