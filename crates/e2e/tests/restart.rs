//! Restarts a real Windows with the driver and the agent installed, plugs USB
//! drives into it, and limits its network.
//!
//! Windows runs in a throwaway virtual machine that `scripts/vm/make.sh` made in
//! the folder that `ALLOWLIST_VM` names. `ALLOWLIST_WINDOWS_FILES` names a folder
//! with the Windows agent, the signed driver and the sample program.
#![cfg(target_os = "linux")]

use std::{
    fs::OpenOptions,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};

use e2e::{
    Lab, Server, until,
    vm::{AGENT, BOOT, RAN, Stick, Windows, heard_from},
};
use serde_json::{Value, json};

/// Rules about USB drives, while the driver is blocking.
async fn usb_drives(windows: &Windows, lab: &Lab<'_>, folder: &Path) {
    let save = async |rule: Value, replaces: Option<&str>| {
        let path = format!("groups/{}/storage", lab.group);
        let body = json!({"rule": rule, "replaces": replaces});
        let answer = lab.admin.post(&path, body).await;
        lab.settled("blocking").await;
        answer["id"].as_str().unwrap().to_owned()
    };
    let write = |letter: char| format!(r"echo changed> {letter}:\new.txt");
    let read = |letter: char| format!(r"type {letter}:\old.txt");
    let ours = Stick::make(folder, "LABOURS", true);
    let theirs = Stick::make(folder, "LABTHEIRS", true);
    let disk = Stick::make(folder, "LABDISK", false);

    println!("USB drives without a rule");
    let e = windows.plug_in(&ours).await;
    windows.works(&format!(r"echo text> {e}:\old.txt"));
    windows.works(&format!(r"copy C:\lab\sample.exe {e}:\"));
    assert_eq!(windows.start(&format!(r"{e}:\sample.exe")), RAN);
    let f = windows.plug_in(&disk).await;
    windows.works(&format!(r"echo text> {f}:\old.txt"));
    let by_number = format!(r"C:\lab\fenced.exe read-by-number {f}:\old.txt");
    assert_eq!(windows.start(&by_number), "0");
    // A disk image on the stick, which Windows shows as one more drive.
    windows.works(&format!(
        r"(echo create vdisk file={e}:\image.vhd maximum=20& echo attach vdisk& echo create partition primary& echo format fs=ntfs quick label=LABIMAGE& echo assign letter=V) > C:\lab\image.txt & diskpart.exe /s C:\lab\image.txt"
    ));
    windows.works(r"echo text> V:\old.txt");

    println!("Only watching");
    let mut rule = json!({"name": "USB", "on": "drives", "refuse": "changes", "watch": true});
    let id = save(rule.clone(), None).await;
    windows.works(&write(e));
    tokio::time::sleep(Duration::from_secs(8)).await;
    let seen = lab.admin.get(&format!("storage/{id}/events")).await;
    println!("  {seen:#}");
    let new = seen.as_array().unwrap().iter().find(|event| {
        let target = event["target"].as_str().unwrap();
        target == format!(r"{e}:\new.txt") && event["blocked"] == false
    });
    let new = new.expect("the write was not reported");
    assert_eq!(new["drive"]["serial"], "LABOURS");
    assert_eq!(new["access"], "write");

    println!("No changes on USB drives");
    rule["watch"] = json!(false);
    let id = save(rule.clone(), Some(&id)).await;
    for letter in [e, 'V'] {
        windows.fails(&write(letter));
        windows.works(&read(letter));
        windows.fails(&format!(r"mkdir {letter}:\folder"));
        windows.works(&format!(r"dir {letter}:\"));
    }
    // This one does not say whether it worked.
    windows.run(&format!(r"del {e}:\old.txt"));
    windows.works(&read(e));
    windows.works(r"echo text> C:\lab\new.txt");
    windows.fails(&write(f));
    windows.works(&read(f));
    assert_eq!(windows.start(&by_number), "0");

    println!("Nothing on USB drives, except one");
    rule["refuse"] = json!("everything");
    rule["except"] = json!([{"place": "labtheirs"}]);
    let id = save(rule, Some(&id)).await;
    windows.fails(&read(e));
    windows.fails(&read('V'));
    windows.fails(&read(f));
    assert_eq!(windows.start(&by_number), "5");
    println!("  {}", windows.start(&format!(r"{e}:\sample.exe")));
    windows.works(r"type C:\lab\new.txt");
    windows.works(&format!(
        r"(echo select vdisk file={e}:\image.vhd& echo detach vdisk) > C:\lab\image.txt & diskpart.exe /s C:\lab\image.txt & exit 0"
    ));
    // The other stick gets the letter, and maybe also the kernel's name.
    windows.pull_out(&ours, e).await;
    let other = windows.plug_in(&theirs).await;
    println!("  {e} was the first stick, {other} is the second one");
    windows.works(&write(other));
    windows.pull_out(&theirs, other).await;
    lab.admin
        .post(&format!("storage/{id}/revoke"), json!({}))
        .await;
    lab.settled("blocking").await;
    windows.works(&write(f));
    windows.pull_out(&disk, f).await;
}

/// Refuses all websites. That must not reach the agent's own server, which is one
/// for Windows as well.
async fn websites(windows: &Windows, lab: &Lab<'_>) {
    let here = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = here.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in here.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 1000]);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    let server = lab.admin.server.url.rsplit(':').next().unwrap();
    let visit = |what: &str, port: &str| {
        windows.start(&format!(r"C:\lab\fenced.exe {what} 10.0.2.2:{port}"))
    };
    let port = port.to_string();
    let named = || visit("http example.com", &port);
    let without_name = || visit("tls -", &port);
    let own_server = || visit("tls -", server);

    println!("Websites without a rule");
    assert_eq!(named(), "0");
    assert_eq!(own_server(), "0");

    println!("No websites at all");
    let path = format!("groups/{}/web", lab.group);
    let rule = json!({"name": "All", "action": "deny", "sites": ["*"]});
    let id = lab.admin.post(&path, json!({ "rule": rule })).await["id"].clone();
    let id = id.as_str().unwrap();
    lab.settled("blocking").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let check = async || {
        assert_eq!(named(), "5");
        assert_eq!(without_name(), "5");
        assert_eq!(own_server(), "0");
        for _ in 0..3 {
            let before = lab.computer().await["last_seen"].clone();
            until("the agent checks in", lab.patience, async || {
                lab.computer().await["last_seen"] != before
            })
            .await;
        }
    };
    check().await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    let seen = lab.admin.get(&format!("web/{id}/events")).await;
    println!("  {seen:#}");
    for host in ["example.com", "10.0.2.2"] {
        let mut all = seen.as_array().unwrap().iter();
        let found = all.find(|event| event["host"] == host && event["blocked"] == true);
        let program = found.expect("not reported")["program"].as_str().unwrap();
        assert!(program.ends_with("fenced.exe"), "{program}");
    }

    println!("After a restart");
    windows.restart_politely().await;
    heard_from(lab, "blocking").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    check().await;

    println!("Websites are open again");
    lab.admin.post(&format!("web/{id}/revoke"), json!({})).await;
    lab.settled("blocking").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(named(), "0");
}

/// Rules about the network, while the driver is blocking. Windows reaches this
/// computer at 10.0.2.2, and this computer reaches Windows at `INCOMING`.
async fn network(windows: &Windows, lab: &Lab<'_>) {
    const INCOMING: &str = "127.0.0.1:2223";
    let save = async |rule: Value, replaces: Option<&str>| {
        let path = format!("groups/{}/network", lab.group);
        let body = json!({"rule": rule, "replaces": replaces});
        let answer = lab.admin.post(&path, body).await;
        lab.settled("blocking").await;
        // The rules go to the driver just after its mode.
        tokio::time::sleep(Duration::from_secs(3)).await;
        answer["id"].as_str().unwrap().to_owned()
    };
    let here = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = here.local_addr().unwrap().port();
    let connect = format!(r"C:\lab\fenced.exe connect 10.0.2.2:{port}");
    let answer = windows.tell_machine("hostfwd_add tcp:127.0.0.1:2223-:4000");
    println!("  {answer}");
    // Whether somebody gets through to a program in Windows.
    let listens = || {
        std::thread::scope(|scope| {
            let listener = scope.spawn(|| windows.start(r"C:\lab\fenced.exe listen 0.0.0.0:4000"));
            while !listener.is_finished() {
                std::thread::sleep(Duration::from_millis(300));
                drop(TcpStream::connect(INCOMING));
            }
            listener.join().unwrap()
        })
    };

    println!("The network without a rule");
    assert_eq!(windows.start(&connect), "0");
    assert_eq!(listens(), "0");

    println!("Nothing goes out");
    let mut rule = json!({"name": "Out", "direction": "out"});
    let id = save(rule.clone(), None).await;
    assert_eq!(windows.start(&connect), "5");
    assert_eq!(listens(), "0");
    // The agent itself still gets through, several times.
    for _ in 0..3 {
        let before = lab.computer().await["last_seen"].clone();
        until("the agent checks in", lab.patience, async || {
            lab.computer().await["last_seen"] != before
        })
        .await;
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    let seen = lab.admin.get(&format!("network/{id}/events")).await;
    println!("  {seen:#}");
    let refused = seen.as_array().unwrap().iter().any(|event| {
        event["address"] == "10.0.2.2" && event["port"] == port && event["blocked"] == true
    });
    assert!(refused, "not reported");

    println!("After a restart, except one address");
    rule["except"] = json!([{"target": format!("10.0.2.2:{port}")}]);
    let id = save(rule, Some(&id)).await;
    windows.restart_politely().await;
    heard_from(lab, "blocking").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(windows.start(&connect), "0");
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = other.local_addr().unwrap().port();
    let connect_other = format!(r"C:\lab\fenced.exe connect 10.0.2.2:{port}");
    assert_eq!(windows.start(&connect_other), "5");

    println!("Nothing comes in, except SSH");
    let rule = json!({"name": "In", "direction": "in", "except": [{"target": "10.0.2.0/24:22"}]});
    let incoming = save(rule, None).await;
    assert_eq!(listens(), "5");
    tokio::time::sleep(Duration::from_secs(8)).await;
    let seen = lab.admin.get(&format!("network/{incoming}/events")).await;
    println!("  {seen:#}");
    let refused = seen.as_array().unwrap().iter().any(|event| {
        event["direction"] == "in" && event["port"] == 4000 && event["blocked"] == true
    });
    assert!(refused, "not reported");
    for id in [id, incoming] {
        let path = format!("network/{id}/revoke");
        lab.admin.post(&path, json!({})).await;
    }
    lab.settled("blocking").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(windows.start(&connect_other), "0");
    assert_eq!(listens(), "0");
}

fn protected_and_blocking(windows: &Windows) {
    assert_eq!(windows.start(r"C:\lab\sample.exe"), RAN);
    let refused = windows.start(r"C:\lab\game.exe");
    assert!(refused.contains("Access is denied"), "{refused}");
    for attack in [
        "sc.exe stop allowlist-agent",
        "taskkill.exe /F /IM allowlist-agent.exe",
        "fltmc.exe unload allowlist",
        r#"move /y "C:\Program Files\EndpointAllowlist\data\policy.json" C:\lab\"#,
        r"reg.exe add HKLM\SYSTEM\CurrentControlSet\Services\allowlist /v Start /t REG_DWORD /d 4 /f",
    ] {
        windows.fails(attack);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Windows virtual machine; see the top of this file"]
async fn it_survives_restarts_and_safe_mode_is_a_way_out() {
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

    // The same program with one more byte is another program.
    let game = server.folder.path().join("game.exe");
    std::fs::copy(files.join("sample.exe"), &game).unwrap();
    let mut file = OpenOptions::new().append(true).open(&game).unwrap();
    file.write_all(b"x").unwrap();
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
    ]);

    println!("Install");
    let port = server.url.rsplit(':').next().unwrap();
    let token = admin.token(&lab.group, 1).await;
    let shown = windows.works(&format!(
        r"{AGENT} install --lab --server https://10.0.2.2:{port} --ca C:\lab\ca.pem --token {token}"
    ));
    println!("  {}", shown.trim());
    lab.settled("watching").await;

    println!("It starts with Windows");
    windows.restart_politely().await;
    heard_from(&lab, "watching").await;
    assert_eq!(windows.state("allowlist"), "RUNNING");
    assert_eq!(windows.start(r"C:\lab\sample.exe"), RAN);
    lab.sees("sample.exe").await;
    windows.works(r"C:\lab\fenced.exe read C:\lab\sample.exe");
    lab.sees("fenced.exe").await;

    println!("Blocking and tamper protection together");
    // What this test itself is about to use has to be seen first.
    for tool in ["taskkill.exe /?", "fltmc.exe filters", "bcdedit.exe"] {
        windows.works(tool);
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    lab.add_windows_rules().await;
    lab.approve_all().await;
    windows.copy(&[game]);
    admin.protect(&lab.group, true).await;
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    protected_and_blocking(&windows);

    println!("A restart while blocking, with nothing remembered");
    // As after an update of Windows: the agent has never seen these files, and
    // Windows cannot look up their signatures until some of them have loaded.
    let shown = windows.works(&format!("{AGENT} challenge"));
    let challenge = shown.trim().rsplit(' ').next().unwrap();
    let computer = lab.computer().await["id"].as_str().unwrap().to_owned();
    let code = admin.code(&computer, "unlock", challenge).await;
    windows.works(&format!("{AGENT} unlock {code}"));
    until("the agent stops", lab.patience, async || {
        windows.run("sc.exe stop allowlist-agent");
        windows.state("allowlist-agent") == "STOPPED"
    })
    .await;
    windows.works(r#"del "C:\Program Files\EndpointAllowlist\data\signers.json""#);
    // The service that looks up signatures sometimes starts before the agent, and then
    // nothing is left to let through. So it has to wait for the agent this once.
    windows.works("sc.exe config cryptsvc start= demand depend= RpcSs/allowlist-agent");
    windows.restart_politely().await;
    heard_from(&lab, "blocking").await;
    windows.works("sc.exe config cryptsvc start= auto depend= RpcSs");
    let log = windows.agent_log();
    assert!(log.contains("a part of Windows, unchecked"), "{log}");
    protected_and_blocking(&windows);

    println!("A sudden loss of power while blocking");
    windows.restart(|| windows.reset()).await;
    heard_from(&lab, "blocking").await;
    protected_and_blocking(&windows);
    println!("{}", windows.agent_log());
    println!("Blocked, or without a rule:");
    for file in lab.unapproved().await {
        println!("  {}", file["path"]);
    }

    usb_drives(&windows, &lab, server.folder.path()).await;
    network(&windows, &lab).await;
    websites(&windows, &lab).await;

    println!("Safe Mode");
    windows.works("bcdedit.exe /set {default} safeboot network");
    windows.restart_politely().await;
    assert_eq!(windows.state("allowlist"), "STOPPED");
    assert_eq!(windows.state("allowlist-agent"), "STOPPED");
    assert_eq!(windows.start(r"C:\lab\game.exe"), RAN);
    println!("  {}", windows.works(&format!("{AGENT} uninstall")).trim());
    windows.works("bcdedit.exe /deletevalue {default} safeboot");

    println!("Windows without it");
    windows.restart_politely().await;
    for service in ["allowlist", "allowlist-agent"] {
        assert!(windows.state(service).contains("does not exist"));
    }
    windows.fails(r"dir C:\Windows\System32\drivers\allowlist.sys");
    windows.fails(r#"dir "C:\Program Files\EndpointAllowlist""#);
    assert_eq!(windows.start(r"C:\lab\game.exe"), RAN);
}
