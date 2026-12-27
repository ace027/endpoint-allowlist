//! Installs the agent the way a person would, and lets an ordinary user start programs
//! with administrator rights through it.
//!
//! It runs only on a throwaway computer: it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes`,
//! and `ALLOWLIST_SIGNED_DRIVER` to name the signed driver file. It adds a user.
#![cfg(windows)]

use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};

use e2e::{Admin, Lab, Server, agent_program, until};
use proto::random_hex;
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const USER: &str = "rightstest";

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run(program: impl AsRef<Path>, arguments: &[&str]) -> Output {
    Command::new(program.as_ref())
        .args(arguments)
        // Newer versions of PowerShell name folders here that the older one cannot use.
        .env_remove("PSModulePath")
        .output()
        .unwrap()
}

#[track_caller]
fn works(program: impl AsRef<Path>, arguments: &[&str]) -> String {
    let output = run(&program, arguments);
    let shown = program.as_ref().display();
    assert!(output.status.success(), "{shown}: {}", text(&output));
    text(&output)
}

fn powershell(script: &str) -> String {
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    works("powershell.exe", &["-NoProfile", "-Command", &script])
}

/// An ordinary user, who is no administrator.
struct User {
    password: String,
    folder: PathBuf,
}

impl User {
    fn add(folder: &Path) -> Self {
        let password = format!("Aa1!{}", random_hex(12));
        let user = Self {
            password,
            folder: folder.into(),
        };
        // Through a variable, so that the password is on no command line.
        user.powershell(&format!(
            "New-LocalUser {USER} -Password (ConvertTo-SecureString $env:SECRET -AsPlainText -Force) | Out-Null;
             Add-LocalGroupMember Users {USER} -ErrorAction SilentlyContinue"
        ));
        user
    }

    fn powershell(&self, script: &str) -> String {
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", script])
            .env("SECRET", &self.password)
            .env_remove("PSModulePath")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output));
        text(&output)
    }

    /// What this user gets to see from `allowlist-agent admin`.
    fn asks(&self, program: &Path, arguments: &str, reason: &str) -> String {
        let agent = installed().join("allowlist-agent.exe");
        let mut line = format!(r#"admin "{}""#, program.display());
        for (name, value) in [("arguments", arguments), ("reason", reason)] {
            if !value.is_empty() {
                line += &format!(r#" --{name} "{}""#, value.replace('"', r#"\""#));
            }
        }
        self.runs(&agent, &line)
    }

    fn runs(&self, program: &Path, line: &str) -> String {
        let (out, err) = (self.folder.join("out"), self.folder.join("err"));
        self.powershell(&format!(
            "$secret = ConvertTo-SecureString $env:SECRET -AsPlainText -Force;
             $who = New-Object Management.Automation.PSCredential('{USER}', $secret);
             $env:SECRET = '';
             Start-Process -Wait -Credential $who -WorkingDirectory C:\\ -FilePath '{}' -ArgumentList '{line}' -RedirectStandardOutput '{}' -RedirectStandardError '{}'",
            program.display(),
            out.display(),
            err.display()
        ));
        let answer = [out, err].map(|file| fs::read_to_string(file).unwrap());
        let answer = answer.concat().trim().to_owned();
        println!("  {line}\n    {answer}");
        answer
    }
}

fn installed() -> PathBuf {
    Path::new(&std::env::var("ProgramFiles").unwrap()).join("EndpointAllowlist")
}

/// Everything that runs under a temporary account, as `name process`.
fn elevated() -> Vec<String> {
    let found = powershell(
        "Get-CimInstance Win32_Process | ForEach-Object {
           $sid = (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction SilentlyContinue).Sid;
           if ($sid -like 'S-1-5-110-*') { \"$($_.Name) $($_.ProcessId)\" } }",
    );
    found.lines().map(|line| line.trim().to_owned()).collect()
}

fn read(report: &Path, what: &str) -> String {
    let all = fs::read_to_string(report).unwrap();
    let line = all.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name == what).then_some(value)
    });
    line.unwrap().to_owned()
}

/// Waits until the elevated program has written what it could do.
async fn reports(report: &Path) {
    let started = Instant::now();
    while !report.exists() {
        if started.elapsed() > PATIENCE {
            let draft = fs::read_to_string(format!("{}.draft", report.display()));
            panic!("no report. Its draft: {draft:?}, running: {:?}", elevated());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Makes the elevated program end, and checks that nothing is left of its account.
async fn end(report: &Path) {
    fs::write(format!("{}.end", report.display()), "").unwrap();
    until("the program and its account are gone", PATIENCE, async || {
        let profiles = powershell(
            r"(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').PSChildName -like 'S-1-5-110-*'; (Get-ChildItem C:\Users -Filter run_*).Name",
        );
        let copies = installed().with_file_name("EndpointAllowlist Elevated");
        let copies = fs::read_dir(copies).map_or(0, Iterator::count);
        elevated().is_empty() && profiles.trim().is_empty() && copies == 0
    })
    .await;
}

async fn allow(admin: &Admin<'_>, lab: &Lab<'_>, rule: Value) -> String {
    let path = format!("groups/{}/elevation", lab.group);
    let id = admin.post(&path, json!({ "rule": rule })).await["id"].clone();
    lab.settled("watching").await;
    id.as_str().unwrap().into()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "installs a kernel driver and adds a user; see the top of this file"]
async fn an_ordinary_user_starts_one_program_as_an_administrator() {
    let throwaway = std::env::var("ALLOWLIST_THROWAWAY_COMPUTER");
    assert_eq!(
        throwaway.as_deref(),
        Ok("yes"),
        "only for a throwaway computer"
    );
    let signed = std::env::var("ALLOWLIST_SIGNED_DRIVER").expect("set ALLOWLIST_SIGNED_DRIVER");
    // Everybody can change what is in a folder made here.
    let open = tempfile::tempdir_in(r"C:\").unwrap();
    let open = open.path();
    works(
        "icacls.exe",
        &[open.to_str().unwrap(), "/grant", "*S-1-5-32-545:(OI)(CI)M"],
    );
    fs::write(
        open.join("mark.cmd"),
        format!("echo x > {}\r\n", open.join("ran.txt").display()),
    )
    .unwrap();
    for name in ["note.txt", "mark.msc", "page.html"] {
        fs::write(open.join(name), "x").unwrap();
    }
    let program = open.join("tool.exe");
    fs::copy(env!("CARGO_BIN_EXE_elevated"), &program).unwrap();
    let report = |name: &str| open.join(name);
    let told = |name: &str| format!("{} {}", report(name).display(), open.display());

    let server = Server::start().await;
    let admin: Admin<'_> = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let token = admin.token(&group, 1).await;
    let ca = server.folder.path().join("ca.pem");
    let ca = ca.to_str().unwrap();
    works(
        agent_program(),
        &[
            "install",
            "--server",
            &server.url,
            "--ca",
            ca,
            "--driver",
            &signed,
            "--token",
            &token,
            "--lab",
        ],
    );
    let lab = Lab {
        admin: &admin,
        group: group.clone(),
        patience: PATIENCE,
    };
    let user = User::add(open);

    let uac = r"(Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System).EnableLUA";
    println!("EnableLUA is {}", powershell(uac).trim());

    println!("Without a rule");
    let no = user.asks(&program, &told("one"), "");
    assert!(no.contains("no rule gives"), "{no}");
    let asked = user.asks(&program, &told("one"), "a test");
    assert!(asked.contains("waits for an admin"), "{asked}");
    // The same again is the same request, before and after it was sent.
    assert_eq!(user.asks(&program, &told("one"), "please"), asked);
    until("the request arrives", PATIENCE, async || {
        !admin.get("requests").await.as_array().unwrap().is_empty()
    })
    .await;
    let request = admin.get("requests").await[0].clone();
    assert_eq!(user.asks(&program, &told("one"), "please"), asked);
    assert_eq!(admin.get("requests").await.as_array().unwrap().len(), 1);
    let sid = powershell(&format!("(Get-LocalUser {USER}).SID.Value"));
    assert_eq!(request["elevate"]["sid"], sid.trim());
    assert_eq!(request["elevate"]["arguments"], told("one"));
    assert!(!report("one").exists() && elevated().is_empty());

    println!("After a yes, for exactly that");
    let decide = format!(
        "requests/{}/{}/decide",
        lab.computer().await["id"].as_str().unwrap(),
        request["id"].as_str().unwrap()
    );
    admin.post(&decide, json!({"approve": "day"})).await;
    lab.settled("watching").await;
    let other = user.asks(&program, &told("two"), "");
    assert!(other.contains("no rule gives"), "{other}");
    let yes = user.asks(&program, &told("one"), "");
    assert!(yes.contains("started"), "{yes}");
    reports(&report("one")).await;
    println!("{}", fs::read_to_string(report("one")).unwrap());
    assert_eq!(read(&report("one"), "administrator"), "true");
    assert_eq!(read(&report("one"), "starts"), "false");
    // High, so the user's own programs cannot type into its windows.
    assert_eq!(read(&report("one"), "integrity"), "0x3000");
    // From a folder that the user can change, a copy runs somewhere else.
    let ran = read(&report("one"), "program");
    assert!(ran.contains("EndpointAllowlist Elevated"), "{ran}");
    // Windows gives the short form of the folder's name, RUN_20~1.
    let temp = read(&report("one"), "temp").to_lowercase();
    assert!(temp.contains(r"\run_"), "{temp}");
    // Nor did anything else start it on the program's behalf.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let running = elevated();
    println!("  running: {running:?}");
    assert!(!report("ran.txt").exists(), "a script ran");
    let others = running.iter().filter(|one| !one.starts_with("tool.exe "));
    assert!(
        others.clone().all(|one| one.starts_with("conhost.exe ")),
        "{running:?}"
    );
    end(&report("one")).await;
    assert!(
        run("net.exe", &["localgroup", "Administrators"])
            .status
            .success()
    );
    let members = works("net.exe", &["localgroup", "Administrators"]);
    assert!(!members.contains(USER), "{members}");

    println!("A changed file, and one that somebody can still change");
    let mut changed = fs::read(&program).unwrap();
    let good = changed.clone();
    changed.push(0);
    fs::write(&program, changed).unwrap();
    let no = user.asks(&program, &told("one"), "");
    assert!(no.contains("no rule gives"), "{no}");
    fs::write(&program, good).unwrap();
    let writing = OpenOptions::new().append(true).open(&program).unwrap();
    let no = user.asks(&program, &told("one"), "");
    assert!(no.contains("error"), "{no}");
    drop(writing);

    println!("With other programs, from a folder that only administrators can change");
    let hash = request["file"]["sha256"].as_str().unwrap();
    let rule = json!({"name": "tool", "program": {"sha256": hash}, "children": true,
        "ask_reason": true, "people": [USER], "arguments": told("three")});
    let rule = allow(&admin, &lab, rule).await;
    let closed = installed().with_file_name("Rights test");
    fs::create_dir(&closed).unwrap();
    let tool = closed.join("tool.exe");
    fs::copy(&program, &tool).unwrap();
    let no = user.asks(&tool, &told("three"), "");
    assert!(no.contains("say why"), "{no}");
    let yes = user.asks(&tool, &told("three"), "for the printer");
    assert!(yes.contains("started"), "{yes}");
    reports(&report("three")).await;
    println!("{}", fs::read_to_string(report("three")).unwrap());
    assert_eq!(read(&report("three"), "program"), tool.to_str().unwrap());
    // So the same attempts work when the rule lets them.
    assert_eq!(read(&report("three"), "starts"), "true");
    until("the script ran", PATIENCE, async || {
        report("ran.txt").exists()
    })
    .await;
    for one in elevated() {
        if !one.starts_with("tool.exe ") {
            let process = one.rsplit(' ').next().unwrap();
            run("taskkill.exe", &["/F", "/PID", process]);
        }
    }
    end(&report("three")).await;
    until("the start is on record", PATIENCE, async || {
        let events = admin.get(&format!("elevation/{rule}/events")).await;
        events.as_array().unwrap().len() == 1
    })
    .await;
    let event = &admin.get(&format!("elevation/{rule}/events")).await[0];
    assert_eq!(event["sid"], sid.trim());
    assert_eq!(event["reason"], "for the printer");
    assert_eq!(event["program"], tool.to_str().unwrap());

    // The same folder once the user can add files to it.
    let shown = closed.to_str().unwrap();
    works("icacls.exe", &[shown, "/grant", "*S-1-5-32-545:(WD)"]);
    fs::remove_file(report("three")).unwrap();
    fs::remove_file(report("three.end")).unwrap();
    let yes = user.asks(&tool, &told("three"), "again");
    assert!(yes.contains("started"), "{yes}");
    reports(&report("three")).await;
    let ran = read(&report("three"), "program");
    assert!(ran.contains("EndpointAllowlist Elevated"), "{ran}");
    for one in elevated() {
        if !one.starts_with("tool.exe ") {
            let process = one.rsplit(' ').next().unwrap();
            run("taskkill.exe", &["/F", "/PID", process]);
        }
    }
    end(&report("three")).await;

    println!("Places that only look as if nobody could change them");
    let rule = json!({"name": "places", "program": {"sha256": hash}, "arguments": told("four")});
    allow(&admin, &lab, rule).await;
    // The user makes a folder, and then takes the rights to it from its owner.
    let planted = Path::new(r"C:\Planted");
    let steps = open.join("plant.cmd");
    let all =
        "/grant *S-1-5-18:(OI)(CI)F /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-5-32-545:(OI)(CI)RX";
    fs::write(
        &steps,
        format!(
            "mkdir {0}\r\ncopy {1} {0}\\tool.exe\r\necho x > {0}\\version.txt\r\nicacls {0} /inheritance:r {all} /grant *S-1-3-4:(OI)(CI)RX\r\n",
            planted.display(),
            program.display()
        ),
    )
    .unwrap();
    let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
    println!("{}", user.runs(cmd, &format!("/c {}", steps.display())));
    assert!(planted.join("version.txt").exists());
    println!("{}", works("icacls.exe", &[r"C:\Planted", "/t"]));
    // What the agent used to ask Windows, as the user: may I change this?
    let tries = format!("/c echo x > {}\\new.txt", planted.display());
    user.runs(cmd, &tries);
    assert!(!planted.join("new.txt").exists(), "the user can write");

    // Folders that an administrator made, but not quite right.
    let made = |name: &str| {
        let folder = installed().with_file_name(name);
        fs::create_dir(&folder).unwrap();
        fs::copy(&program, folder.join("tool.exe")).unwrap();
        fs::write(folder.join("helper.dll"), "x").unwrap();
        works(
            "icacls.exe",
            &[folder.to_str().unwrap(), "/setowner", "*S-1-5-32-544", "/t"],
        );
        folder
    };
    let (good, others) = (made("Rights good"), made("Rights others"));
    let (writable, below) = (made("Rights writable"), made("Rights below"));
    works(
        "icacls.exe",
        &[others.to_str().unwrap(), "/setowner", "Guest"],
    );
    let library = writable.join("helper.dll");
    works(
        "icacls.exe",
        &[library.to_str().unwrap(), "/grant", "*S-1-5-32-545:M"],
    );
    fs::create_dir(below.join("plugins")).unwrap();
    let plugins = below.join("plugins");
    works(
        "icacls.exe",
        &[plugins.to_str().unwrap(), "/grant", "*S-1-5-32-545:(WD)"],
    );
    for (folder, copied) in [
        (planted, true),
        (&good, false),
        (&others, true),
        (&writable, true),
        (&below, true),
    ] {
        let tool = folder.join("tool.exe");
        let yes = user.asks(&tool, &told("four"), "");
        assert!(yes.contains("started"), "{yes}");
        reports(&report("four")).await;
        let ran = read(&report("four"), "program");
        println!("  {} ran as {ran}", tool.display());
        assert_eq!(ran.contains("EndpointAllowlist Elevated"), copied);
        assert_eq!(ran == tool.to_str().unwrap(), !copied);
        end(&report("four")).await;
        fs::remove_file(report("four")).unwrap();
        fs::remove_file(report("four.end")).unwrap();
        fs::remove_dir_all(folder).unwrap();
    }

    println!("Too many requests");
    for number in 0..5 {
        let asked = user.asks(&program, &format!("other {number}"), "a test");
        assert!(asked.contains("waits for an admin"), "{asked}");
    }
    let no = user.asks(&program, "other 5", "a test");
    assert!(no.contains("5 of your requests are waiting"), "{no}");

    println!("A program with a window");
    let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
    let hash = works(agent_program(), &["check", notepad.to_str().unwrap()]);
    let hash = hash.split_whitespace().nth(1).unwrap();
    let rule = json!({"name": "notepad", "program": {"sha256": hash}, "arguments": ""});
    allow(&admin, &lab, rule).await;
    let yes = user.asks(notepad, "", "");
    assert!(yes.contains("started"), "{yes}");
    tokio::time::sleep(Duration::from_secs(5)).await;
    // Without the user's desktop it would have ended at once.
    let running = elevated();
    println!("  running: {running:?}");
    let copies = installed().with_file_name("EndpointAllowlist Elevated");
    let copies = fs::read_dir(copies).map_or(0, Iterator::count);
    assert_eq!(
        copies, 0,
        "a copy lacks the files that Windows keeps next to it"
    );
    let process = running
        .iter()
        .find_map(|one| {
            one.to_lowercase()
                .strip_prefix("notepad.exe ")
                .map(str::to_owned)
        })
        .expect("it is still running");
    works("taskkill.exe", &["/F", "/PID", &process]);
    end(&report("window")).await;

    works(agent_program(), &["uninstall"]);
    fs::remove_dir_all(closed).unwrap();
    works("net.exe", &["user", USER, "/delete"]);
}
