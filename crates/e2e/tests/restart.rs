//! Restarts a real Windows with the driver and the agent installed.
//!
//! Windows runs in a throwaway virtual machine that `scripts/vm/make.sh` made in
//! the folder that `ALLOWLIST_VM` names. `ALLOWLIST_WINDOWS_FILES` names a folder
//! with the Windows agent, the signed driver and the sample program.
#![cfg(target_os = "linux")]

use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Command, Output},
    time::Duration,
};

use e2e::{Lab, Server, until};

const BOOT: Duration = Duration::from_secs(400);
const AGENT: &str = r"C:\lab\allowlist-agent.exe";
/// `sample.exe` exits with this when it is allowed to run.
const RAN: &str = "7";

struct Windows {
    folder: PathBuf,
}

impl Windows {
    fn ssh(&self, program: &str, port: &str) -> Command {
        let mut command = Command::new("timeout");
        command.args(["120", program, "-q", port, "2222", "-i"]);
        command.arg(self.folder.join("key")).args([
            "-oStrictHostKeyChecking=no",
            "-oUserKnownHostsFile=/dev/null",
            "-oConnectTimeout=5",
            "-oServerAliveInterval=5",
            "-oServerAliveCountMax=3",
        ]);
        command
    }

    fn run(&self, line: &str) -> Output {
        self.ssh("ssh", "-p")
            .args(["Administrator@127.0.0.1", line])
            .output()
            .unwrap()
    }

    #[track_caller]
    fn works(&self, line: &str) -> String {
        let output = self.run(line);
        assert!(output.status.success(), "{line}: {}", text(&output));
        text(&output)
    }

    #[track_caller]
    fn fails(&self, line: &str) {
        let output = self.run(line);
        // 255 is SSH itself failing, which would prove nothing.
        assert!(
            !matches!(output.status.code(), Some(0 | 124 | 255) | None),
            "{line}: {:?} {}",
            output.status,
            text(&output)
        );
    }

    fn copy(&self, from: &[PathBuf]) {
        let output = self
            .ssh("scp", "-P")
            .args(from)
            .arg("Administrator@127.0.0.1:C:/lab/")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output));
    }

    /// What `cmd.exe` makes of starting a program: its exit code, or why not.
    fn start(&self, program: &str) -> String {
        let shown = text(&self.run(&format!(
            r"cmd.exe /v:on /c {program} ^& echo code !errorlevel!"
        )));
        match shown.trim().rsplit_once("code ") {
            Some((_, code)) if !shown.contains("Access is denied") => code.trim().into(),
            _ => shown.trim().into(),
        }
    }

    /// When Windows last started. `None` while it cannot be reached.
    fn started(&self) -> Option<String> {
        let output = self.run(
            "powershell.exe -NoProfile -Command \"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')\"",
        );
        if !output.status.success() {
            println!("  no answer, {}: {}", output.status, text(&output).trim());
        }
        output.status.success().then(|| text(&output).trim().into())
    }

    /// Restarts Windows with `how` and waits until it can be reached again.
    async fn restart(&self, how: impl FnOnce()) {
        // Windows may be too busy to answer right after it started.
        let mut before = None;
        until("Windows answers", Duration::from_secs(60), async || {
            before = self.started();
            before.is_some()
        })
        .await;
        how();
        let mut now = None;
        until("Windows is back", BOOT, async || {
            now = self.started().filter(|now| Some(now) != before.as_ref());
            now.is_some()
        })
        .await;
        println!("  Windows started at {}", now.unwrap());
    }

    async fn restart_politely(&self) {
        self.restart(|| {
            self.works("shutdown.exe /r /t 0 /f");
        })
        .await;
    }

    /// Like pressing the reset button.
    fn reset(&self) {
        let mut monitor = UnixStream::connect(self.folder.join("monitor")).unwrap();
        monitor
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        monitor.write_all(b"system_reset\n").unwrap();
        // The monitor drops commands from a client that leaves too early.
        drop(monitor.read_to_end(&mut vec![]));
    }

    fn agent_log(&self) -> String {
        text(&self.run(r#"type "C:\Program Files\EndpointAllowlist\data\agent.log""#))
    }

    fn state(&self, service: &str) -> String {
        let shown = text(&self.run(&format!("sc.exe query {service}")));
        let line = shown.lines().find(|line| line.contains("STATE"));
        let state = line.and_then(|line| line.split_whitespace().last());
        state.unwrap_or(shown.trim()).into()
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Waits for a check-in that was made after the computer's last restart.
async fn heard_from(lab: &Lab<'_>, driver: &str) {
    let before = lab.computer().await["last_seen"].clone();
    until("the agent checks in", BOOT, async || {
        lab.computer().await["last_seen"] != before
    })
    .await;
    lab.settled(driver).await;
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
    let windows = Windows {
        folder: std::env::var_os("ALLOWLIST_VM")
            .expect("set ALLOWLIST_VM")
            .into(),
    };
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
    windows.restart_politely().await;
    heard_from(&lab, "blocking").await;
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
