//! The kernel driver, the agent and the server together on a real Windows.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
#![cfg(windows)]

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};

use e2e::{Admin, Agent, Server};
use serde_json::{Value, json};

const RAN: Option<i32> = Some(7);
const WORKED: Option<i32> = Some(0);
const REFUSED: Option<i32> = Some(5);

/// The exit code, or `None` when Windows refused to start the program.
fn start(program: &Path, arguments: &[&str]) -> Option<i32> {
    match Command::new(program).args(arguments).output() {
        Ok(output) => output.status.code(),
        Err(error) if error.raw_os_error() == Some(5) => None,
        Err(error) => panic!("{}: {error}", program.display()),
    }
}

/// A copy with a few bytes added, which makes it a different, unsigned file.
fn variant(source: &Path, folder: &Path, name: &str) -> PathBuf {
    let path = folder.join(name);
    fs::copy(source, &path).unwrap();
    append(&path, name);
    path
}

fn append(path: &Path, text: &str) {
    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let started = Instant::now();
    while !done().await {
        assert!(
            started.elapsed() < Duration::from_secs(40),
            "gave up waiting: {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("  {what}: {:.1} s", started.elapsed().as_secs_f32());
}

struct Lab<'a> {
    admin: &'a Admin<'a>,
    group: String,
}

impl Lab<'_> {
    async fn settled(&self, driver: &str) {
        until(
            &format!("the driver is {driver} with the latest policy"),
            async || {
                let computer = &self.admin.get("devices").await[0];
                computer["driver"] == driver
                    && computer["applied_version"] == computer["current_version"]
            },
        )
        .await;
        // The driver is told within a fraction of a second of the check-in.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    async fn unapproved(&self) -> Vec<Value> {
        let path = format!("groups/{}/unapproved", self.group);
        self.admin.get(&path).await.as_array().unwrap().clone()
    }

    async fn sees(&self, name: &str) {
        until(&format!("{name} is reported"), async || {
            let seen = self.unapproved().await;
            seen.iter()
                .any(|file| file["path"].as_str().unwrap().ends_with(name))
        })
        .await;
    }

    async fn add(&self, rules: Vec<Value>) {
        for rules in rules.chunks(1000) {
            let path = format!("groups/{}/rules", self.group);
            self.admin.post(&path, json!({ "rules": rules })).await;
        }
    }
}

fn spawn_agent(agent: &Agent) -> Child {
    let mut command = Command::new(e2e::agent_program());
    command.arg("--dir").arg(agent.folder.path()).arg("run");
    command.spawn().unwrap()
}

fn time_starts(what: &str, program: &Path) {
    let started = Instant::now();
    for _ in 0..50 {
        assert_eq!(start(program, &[]), RAN);
    }
    println!(
        "  {what}: {:.1} ms a start",
        started.elapsed().as_secs_f32() * 20.0
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn the_driver_learns_blocks_and_lets_go() {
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
    };
    let folder = tempfile::tempdir().unwrap();
    let sample = Path::new(env!("CARGO_BIN_EXE_sample"));
    let approved = variant(sample, folder.path(), "approved.exe");
    let game = variant(sample, folder.path(), "game.exe");
    let version = Path::new(r"C:\Windows\System32\version.dll");
    let library = variant(version, folder.path(), "library.dll");
    let good_library = variant(version, folder.path(), "good-library.dll");
    time_starts("without the agent", &approved);

    println!("Learning");
    let mut running = spawn_agent(&agent);
    lab.settled("watching").await;
    time_starts("watched", &approved);
    assert_eq!(
        start(&approved, &["load", good_library.to_str().unwrap()]),
        WORKED
    );
    for program in [
        "cmd.exe /c ver",
        "powershell.exe -NoProfile -Command 1",
        "fltmc.exe filters",
        "taskkill.exe /?",
    ] {
        let (name, arguments) = program.split_once(' ').unwrap();
        Command::new(name)
            .args(arguments.split(' '))
            .output()
            .unwrap();
    }
    lab.sees("approved.exe").await;
    lab.sees("good-library.dll").await;

    println!("Baseline");
    let mut rules: Vec<Value> = vec![];
    for file in lab.unapproved().await {
        let rule = match file["signers"].get(0) {
            Some(signer) => json!({"action": "allow", "kind": "publisher", "signer": signer}),
            None => {
                json!({"action": "allow", "kind": "hash", "sha256": file["sha256"], "note": file["path"]})
            }
        };
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    let publishers = rules.iter().filter(|rule| rule["kind"] == "publisher");
    println!("  {} rules, of which publishers:", rules.len());
    publishers.for_each(|rule| println!("    {}", rule["signer"]["publisher"]));
    assert!(
        rules
            .iter()
            .any(|rule| rule["signer"]["publisher"] == "Microsoft Windows"),
        "Windows' own files must be recognized by publisher"
    );
    lab.add(rules).await;

    println!("Audit");
    admin.mode(&lab.group, "audit").await;
    lab.settled("watching").await;
    assert_eq!(start(&game, &[]), RAN, "audit blocks nothing");
    lab.sees("game.exe").await;

    println!("Enforce");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    assert_eq!(start(&approved, &[]), RAN);
    assert_eq!(
        start(&game, &[]),
        None,
        "an unapproved program must not start"
    );
    assert_eq!(start(Path::new("cmd.exe"), &["/c", "exit 3"]), Some(3));
    let try_library = |how: &str, path: &Path| start(&approved, &[how, path.to_str().unwrap()]);
    // The last one is harmless, but Windows does not let the driver see that.
    for how in [
        "load",
        "map-image",
        "map-execute",
        "map-writecopy",
        "map-image-no-execute",
    ] {
        // The approved library shows that the attempt itself is sound.
        assert_eq!(try_library(how, &good_library), WORKED, "{how}");
        assert_eq!(
            try_library(how, &library),
            REFUSED,
            "{how} got unapproved code in"
        );
    }
    assert_eq!(
        try_library("map-data", &library),
        WORKED,
        "reading a library as data runs nothing"
    );
    time_starts("blocking", &approved);

    println!("A changed file");
    let changing = variant(sample, folder.path(), "approved.exe.copy");
    fs::copy(&approved, &changing).unwrap();
    assert_eq!(
        start(&changing, &[]),
        RAN,
        "the same contents under another name"
    );
    append(&changing, "x");
    assert_eq!(
        start(&changing, &[]),
        None,
        "a changed file must be checked again"
    );
    fs::copy(&approved, &changing).unwrap();
    assert_eq!(start(&changing, &[]), RAN);

    println!("Denied while running");
    let mut waiting = Command::new(&approved).arg("wait").spawn().unwrap();
    let hash = sha256(&agent, &approved).await;
    lab.add(vec![
        json!({"action": "deny", "kind": "hash", "sha256": hash}),
    ])
    .await;
    lab.settled("blocking").await;
    assert_eq!(
        start(&approved, &[]),
        None,
        "a second copy must be checked again"
    );
    assert_eq!(
        waiting.try_wait().unwrap(),
        None,
        "a running program is left alone"
    );
    waiting.kill().unwrap();
    waiting.wait().unwrap();

    println!("Recovery");
    let shown = agent.ok(&["challenge"]).await;
    let challenge = shown.rsplit(' ').next().unwrap().trim();
    let path = format!("devices/{}/recovery", agent.id());
    let answer = admin.post(&path, json!({ "challenge": challenge })).await;
    agent
        .ok(&["recover", answer["code"].as_str().unwrap()])
        .await;
    until("blocking stops", async || start(&game, &[]) == RAN).await;

    println!("The next policy blocks again");
    lab.add(vec![
        json!({"action": "deny", "kind": "hash", "sha256": "0".repeat(64)}),
    ])
    .await;
    lab.settled("blocking").await;
    assert_eq!(start(&game, &[]), None);

    println!("The agent is killed");
    running.kill().unwrap();
    running.wait().unwrap();
    until("blocking stops", async || start(&game, &[]) == RAN).await;

    println!("The agent comes back");
    let mut running = spawn_agent(&agent);
    until("blocking starts", async || start(&game, &[]).is_none()).await;

    println!("The driver is unloaded under load");
    let unload = Command::new("fltmc.exe")
        .args(["unload", "allowlist"])
        .output()
        .unwrap();
    assert!(
        unload.status.success(),
        "{}",
        String::from_utf8_lossy(&unload.stdout)
    );
    assert_eq!(start(&game, &[]), RAN);
    running.kill().unwrap();
    running.wait().unwrap();

    let problems = &admin.get("devices").await[0]["last_error"];
    println!("Last problem reported: {problems}");
}

async fn sha256(agent: &Agent, path: &Path) -> String {
    let shown = agent.ok(&["check", path.to_str().unwrap()]).await;
    shown
        .lines()
        .next()
        .unwrap()
        .rsplit(' ')
        .next()
        .unwrap()
        .into()
}
