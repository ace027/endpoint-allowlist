//! The ready-made rules for Windows, on a real Windows that blocks.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
#![cfg(windows)]

use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use e2e::{Lab, Server};
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const SYSTEM: &str = r"C:\Windows\System32";
const NET: &str = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319";

const SHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
/// Uses many parts of Windows and .NET, and shows whether Defender is well.
const POWERSHELL: &str = "-NoProfile -Command $ErrorActionPreference = 'Stop'; Get-CimInstance Win32_OperatingSystem; Get-Service EventLog; Get-NetIPAddress; Get-WinEvent -LogName System -MaxEvents 1; Get-MpComputerStatus";

/// The exit code, or `None` when Windows refused to start the program. One that
/// stays open is stopped.
fn run(program: &str, arguments: &str) -> Option<i32> {
    use std::os::windows::process::CommandExt;
    let started = Command::new(program)
        .raw_arg(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Set by PowerShell 7 for itself, and wrong for the older one.
        .env_remove("PSModulePath")
        .spawn();
    let mut child = match started {
        Ok(child) => child,
        Err(error) if error.raw_os_error() == Some(5) => return None,
        Err(error) => panic!("{program}: {error}"),
    };
    let started = Instant::now();
    while started.elapsed() < PATIENCE {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status.code().unwrap());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    Some(-1)
}

fn path(file: &Value) -> &str {
    file["path"].as_str().unwrap()
}

/// Files that Windows brings, apart from what each computer makes for itself:
/// .NET compiles its libraries ahead, and does without when that is refused.
fn is_part_of_windows(file: &Value) -> bool {
    let path = path(file).to_lowercase();
    let windows = [
        r"\windows\",
        r"\programdata\microsoft\windows defender\",
        r"\program files\windows defender",
    ];
    windows.iter().any(|folder| path.contains(folder)) && !path.contains(r"\nativeimages_")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn windows_works_and_its_risky_tools_do_not() {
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
    lab.add_windows_rules().await;

    println!("Learning what is not a part of Windows");
    let ordinary = [
        (format!(r"{SYSTEM}\cmd.exe"), "/c exit"),
        (r"C:\Windows\SysWOW64\cmd.exe".into(), "/c exit"),
        (format!(r"{SYSTEM}\ipconfig.exe"), "/all"),
        (format!(r"{SYSTEM}\whoami.exe"), "/all"),
        (format!(r"{SYSTEM}\systeminfo.exe"), ""),
        (format!(r"{SYSTEM}\certutil.exe"), "-store root"),
        (format!(r"{SYSTEM}\net.exe"), "start"),
        (format!(r"{SYSTEM}\schtasks.exe"), "/query"),
        (format!(r"{SYSTEM}\dism.exe"), "/online /get-features"),
        (
            format!(r"{SYSTEM}\cscript.exe"),
            r"//nologo C:\Windows\System32\slmgr.vbs /dli",
        ),
        (SHELL.into(), POWERSHELL),
    ];
    let running = agent.start();
    lab.settled("watching").await;
    // What is typed into PowerShell needs a rule of its own.
    for (program, arguments) in &ordinary {
        let started = Instant::now();
        let code = run(program, arguments);
        println!("  {program}: {code:?} after {:.1?}", started.elapsed());
    }
    lab.sees(POWERSHELL).await;
    lab.learn_postgres().await;
    let extra: Vec<Value> = lab
        .unapproved()
        .await
        .iter()
        .filter(|file| file["denied"] == false)
        .inspect(|file| println!("  {} {}", path(file), file["signers"]))
        .filter(|file| !is_part_of_windows(file) && !path(file).contains("NativeImages_"))
        .map(|file| json!({"action": "allow", "kind": "hash", "sha256": file["sha256"]}))
        .collect();
    lab.add(extra).await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    let mut wrong = vec![];
    for (program, arguments) in &ordinary {
        let started = Instant::now();
        let code = run(program, arguments);
        println!("  {program}: {code:?} after {:.1?}", started.elapsed());
        if code != Some(0) {
            wrong.push(format!("{program} {arguments}: {code:?}"));
        }
    }

    println!("Refused tools, and under another name");
    let folder = tempfile::tempdir().unwrap();
    for tool in [
        &*format!(r"{NET}\MSBuild.exe"),
        &*format!(r"{NET}\InstallUtil.exe"),
        &*format!(r"{NET}\RegAsm.exe"),
        &*format!(r"{NET}\RegSvcs.exe"),
        &*format!(r"{NET}\AddInProcess.exe"),
        &*format!(r"{NET}\aspnet_compiler.exe"),
        &*format!(r"{SYSTEM}\mshta.exe"),
        r"C:\Windows\SysWOW64\mshta.exe",
        &*format!(r"{SYSTEM}\wbem\WMIC.exe"),
        &*format!(r"{SYSTEM}\cmstp.exe"),
        &*format!(r"{SYSTEM}\mavinject.exe"),
        &*format!(r"{SYSTEM}\InfDefaultInstall.exe"),
    ] {
        let renamed = folder.path().join("notes.exe");
        fs::copy(tool, &renamed).unwrap();
        for program in [Path::new(tool), &renamed] {
            let code = run(program.to_str().unwrap(), "/?");
            println!("  {tool} as {}: {code:?}", program.display());
            if code.is_some() {
                wrong.push(format!("{tool} ran as {}", program.display()));
            }
        }
    }

    // Services of Windows itself go on working in the meantime.
    tokio::time::sleep(Duration::from_secs(20)).await;
    println!("Without a rule at the end:");
    for file in lab.unapproved().await {
        println!(
            "  denied {} {} {}",
            file["denied"],
            path(&file),
            file["signers"]
        );
        if file["denied"] == false && is_part_of_windows(&file) {
            wrong.push(format!("no rule covers {}", path(&file)));
        }
    }
    drop(running);
    for fault in &wrong {
        println!("WRONG: {fault}");
    }
    assert!(wrong.is_empty());
}
