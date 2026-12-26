//! Shows on a throwaway Windows computer what works, with pictures.
#![cfg(windows)]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::Duration,
};

use e2e::{Lab, Server};
use serde_json::{Value, json};

const DEMO: &str = r"C:\demo";
const DENIED: &str = "Access is denied";

fn variant(name: &str) -> PathBuf {
    let path = Path::new(DEMO).join(name);
    fs::copy(env!("CARGO_BIN_EXE_hello"), &path).unwrap();
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(name.as_bytes()).unwrap();
    path
}

struct Pictures {
    folder: PathBuf,
}

impl Pictures {
    fn line(commands: &[&str]) -> String {
        let steps: Vec<_> = commands
            .iter()
            .map(|command| {
                let shown = command.replace('^', "^^").replace('>', "^>");
                format!(r"echo C:\demo^>{shown}& {command}& echo.")
            })
            .collect();
        steps.join("& ")
    }

    /// Runs the commands twice: once to check what they say, and once in a window
    /// for the picture. `expected` has one text for each command.
    fn scene(&self, name: &str, commands: &[&str], expected: &[&str]) {
        println!("== {name}");
        for (command, expected) in commands.iter().zip(expected) {
            let output = Command::new("cmd.exe")
                .raw_arg(format!("/s /c \"{command}\""))
                .current_dir(DEMO)
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            println!("C:\\demo>{command}\n{}", text.trim());
            assert!(text.contains(expected), "expected {expected:?}");
        }
        self.window(name, commands);
    }

    fn window(&self, name: &str, commands: &[&str]) {
        const NEW_CONSOLE: u32 = 0x10;
        let line = Self::line(commands);
        let mut window = Command::new(format!(r"{DEMO}\approved.exe"))
            .arg("window")
            .env(
                "DEMO_WINDOW",
                format!(
                    "/s /c \"@echo off& title Endpoint allowlist demo& mode con: cols=90 lines=24& color 0F& {line}& ping -n 16 127.0.0.1 >nul\""
                ),
            )
            .current_dir(DEMO)
            .creation_flags(NEW_CONSOLE)
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_secs(9));
        self.screen(name);
        window.wait().unwrap();
    }

    fn screen(&self, name: &str) {
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(format!(r"{DEMO}\shot.ps1"))
            .arg(self.folder.join(format!("{name}.png")))
            .output()
            .unwrap();
        if !output.status.success() || !output.stderr.is_empty() {
            println!("NO PICTURE: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
}

struct Browser {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Browser {
    fn open(url: &str, token: &str, folder: &Path) -> Self {
        let mut child = Command::new("node.exe")
            .arg("browser.js")
            .args([url, token])
            .arg(folder)
            .current_dir(DEMO)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut browser = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        };
        browser.answer("sign in");
        browser
    }

    fn answer(&mut self, what: &str) {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ok", "{what}");
    }

    fn does(&mut self, what: &str) {
        writeln!(self.input, "{what}").unwrap();
        self.answer(what);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "only for a throwaway computer"]
async fn demo() {
    assert_eq!(
        std::env::var("ALLOWLIST_THROWAWAY_COMPUTER").as_deref(),
        Ok("yes")
    );
    let folder = PathBuf::from(std::env::var_os("DEMO_PICTURES").unwrap());
    let pictures = Pictures {
        folder: folder.clone(),
    };
    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let token = server
        .app
        .store
        .set_admin("test", "demo", "admin")
        .await
        .unwrap();
    let group = admin.group("Demo computers", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let page = format!("groups/{group}");
    let lab = Lab {
        admin: &admin,
        group,
        patience: Duration::from_secs(120),
    };
    for name in ["approved.exe", "word.exe"] {
        variant(name);
    }
    fs::write(format!(r"{DEMO}\secret.txt"), "the secret plan").unwrap();
    fs::write(format!(r"{DEMO}\page.hta"), "<script>close()</script>").unwrap();
    fs::copy(
        r"C:\Windows\System32\mshta.exe",
        format!(r"{DEMO}\harmless.exe"),
    )
    .unwrap();
    let script = |name: &str| {
        let text = format!("Write-Output 'The script {name} is running.'");
        fs::write(format!(r"{DEMO}\{name}"), text).unwrap();
    };
    script("approved.ps1");

    println!("Learning what this computer runs");
    let running = agent.start();
    lab.settled("watching").await;
    let powershell = "powershell -NoProfile -ExecutionPolicy Bypass -File";
    let approved_script = format!("{powershell} approved.ps1");
    pictures.window(
        "warm-up",
        &[
            "approved.exe",
            r"word.exe read C:\demo\secret.txt",
            "word.exe start cmd.exe",
            &approved_script,
            "whoami",
            "copy approved.exe warm-up.exe",
        ],
    );
    let mut browser = Browser::open(&server.url, &token, &folder);
    browser.does(&format!("open|{page}"));
    browser.does("shot|warm-up-page");
    lab.learn_postgres().await;
    for name in ["approved.exe", "word.exe", "approved.ps1"] {
        lab.sees(name).await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    let seen = lab.unapproved().await;
    let word = seen
        .iter()
        .find(|file| file["path"].as_str().unwrap().ends_with("word.exe"));
    let word = word.unwrap()["sha256"].clone();
    lab.add_windows_rules().await;
    lab.approve_all().await;

    // These two come after the approval, so nobody has approved them.
    variant("newapp.exe");
    variant("game.exe");
    script("unknown.ps1");
    lab.settled("watching").await;
    pictures.scene("01-learning", &["newapp.exe"], &["I am running"]);
    lab.sees("newapp.exe").await;
    browser.does(&format!("open|{page}"));
    browser.does("shot|02-learning-page");

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    pictures.scene(
        "03-blocking",
        &[
            "approved.exe",
            "newapp.exe",
            "copy /y newapp.exe approved2.exe",
            "approved2.exe",
        ],
        &["I am running", DENIED, "1 file(s) copied", DENIED],
    );

    println!("A request and its approval");
    let request = agent
        .ok(&[
            "request",
            r"C:\demo\newapp.exe",
            "--reason",
            "I need this for my work",
        ])
        .await;
    println!("{request}");
    let mut requests = Value::Null;
    e2e::until("the request arrives", lab.patience, async || {
        requests = admin.get("requests").await;
        requests.as_array().is_some_and(|list| !list.is_empty())
    })
    .await;
    browser.does("open|requests");
    browser.does("shot|04-request-page");
    browser.does("click|text=Approve this file");
    browser.does("click|dialog button.main");
    browser.does("shot|05-approved-page");
    lab.settled("blocking").await;
    pictures.scene(
        "06-after-approval",
        &["newapp.exe", "game.exe"],
        &["I am running", DENIED],
    );

    println!("Scripts");
    let unknown_script = format!("{powershell} unknown.ps1");
    pictures.scene(
        "07-scripts",
        &[&approved_script, &unknown_script],
        &["approved.ps1 is running", ""],
    );

    println!("Windows itself, and its risky tools");
    pictures.scene(
        "08-windows-tools",
        &["whoami", "mshta.exe page.hta", "harmless.exe page.hta"],
        &["\\", DENIED, DENIED],
    );

    println!("A fence");
    let fence = json!({"fence": {
        "name": "Word stays away from secrets",
        "programs": [{"sha256": word}],
        "start": {"except": [{"name": "cmd.exe"}]},
        "read": {"except": [r"C:\demo\secret.txt"]},
    }});
    let answer = admin
        .post(&format!("groups/{}/fences", lab.group), fence)
        .await;
    let fence = answer["id"].as_str().unwrap();
    lab.settled("blocking").await;
    pictures.scene(
        "09-fence",
        &[
            r"approved.exe read C:\demo\secret.txt",
            r"word.exe read C:\demo\secret.txt",
            "word.exe start cmd.exe",
        ],
        &["the secret plan", DENIED, DENIED],
    );
    tokio::time::sleep(Duration::from_secs(8)).await;
    browser.does(&format!("open|{page}/{fence}"));
    browser.does("shot|10-fence-page");
    browser.does(&format!("open|{page}"));
    browser.does("whole|11-group-page");
    browser.does("open|computers");
    browser.does("shot|12-computers-page");
    browser.does("open|audit");
    browser.does("shot|13-audit-page");

    println!("The way out: a recovery code");
    let shown = agent.ok(&["challenge"]).await;
    let challenge = shown.trim().rsplit(' ').next().unwrap();
    let code = admin.code(&agent.id(), "recovery", challenge).await;
    pictures.scene("14-before-the-code", &["game.exe"], &[DENIED]);
    println!("{}", agent.ok(&["recover", &code]).await);
    tokio::time::sleep(Duration::from_secs(5)).await;
    pictures.scene("15-after-the-code", &["game.exe"], &["I am running"]);
    println!("last error: {}", lab.computer().await["last_error"]);
    browser.child.kill().unwrap();
    drop(running);
}
