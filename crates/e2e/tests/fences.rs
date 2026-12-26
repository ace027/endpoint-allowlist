//! Fences around approved programs, and ways out of them, on a real Windows.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
#![cfg(windows)]

use std::{
    fs,
    io::Write,
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::Mutex,
    time::{Duration, Instant},
};

use e2e::{Lab, Server};
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const WORKED: Option<i32> = Some(0);
const REFUSED: Option<i32> = Some(5);

/// A copy with a few bytes added, which makes it a different program.
fn variant(folder: &Path, name: &str) -> PathBuf {
    let path = folder.join(name);
    fs::copy(env!("CARGO_BIN_EXE_fenced"), &path).unwrap();
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(name.as_bytes()).unwrap();
    path
}

fn spawn(program: &Path, arguments: &[&str]) -> Child {
    Command::new(program).args(arguments).spawn().unwrap()
}

/// What went wrong so far. The test goes on, because one run tells more that way.
static FAULTS: Mutex<Vec<String>> = Mutex::new(vec![]);

fn check(found: Option<i32>, expected: Option<i32>, what: &str) {
    if found == expected {
        println!("  as expected: {what}");
    } else {
        fault(format!("{what}: {found:?} instead of {expected:?}"));
    }
}

fn fault(what: String) {
    println!("  WRONG: {what}");
    FAULTS.lock().unwrap().push(what);
}

/// One program inside the fences and one outside.
struct Pair {
    inside: PathBuf,
    outside: PathBuf,
}

/// Returns nothing if the program does not end in time.
fn run(program: &Path, arguments: &[&str]) -> Option<i32> {
    let mut child = spawn(program, arguments);
    let started = Instant::now();
    while started.elapsed() < PATIENCE {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    None
}

impl Pair {
    fn may(&self, arguments: &[&str]) {
        let what = format!("allowed {arguments:?}");
        check(run(&self.inside, arguments), WORKED, &what);
    }

    /// Refused for the one inside. The other one can do it, so it is the fence
    /// that refuses.
    fn may_not(&self, arguments: &[&str]) {
        let what = format!("refused {arguments:?}");
        check(run(&self.inside, arguments), REFUSED, &what);
        let what = format!("allowed outside {arguments:?}");
        check(run(&self.outside, arguments), WORKED, &what);
    }
}

async fn save(lab: &Lab<'_>, fence: &Value, replaces: Option<&str>) -> String {
    let path = format!("groups/{}/fences", lab.group);
    let body = json!({"fence": fence, "replaces": replaces});
    let answer = lab.admin.post(&path, body).await;
    answer["id"].as_str().unwrap().into()
}

async fn events(lab: &Lab<'_>, fence: &str) -> Vec<Value> {
    // The agent reports within a few seconds.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let events = lab.admin.get(&format!("fences/{fence}/events")).await;
    events.as_array().unwrap().clone()
}

fn has(events: &[Value], deed: &str, target: &str, blocked: bool) {
    let found = events.iter().any(|event| {
        let text = event["target"].as_str().unwrap().to_lowercase();
        event["deed"] == deed
            && text.ends_with(&target.to_lowercase())
            && event["blocked"] == blocked
    });
    if !found {
        fault(format!("no {deed} of {target} in {events:#?}"));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn a_fence_holds_a_program_and_what_it_starts() {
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
    let temporary = tempfile::tempdir().unwrap();
    let folder = fs::canonicalize(temporary.path()).unwrap();
    let folder = PathBuf::from(folder.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
    let path = |name: &str| folder.join(name).to_str().unwrap().to_owned();
    let pair = Pair {
        inside: variant(&folder, "inside.exe"),
        outside: variant(&folder, "outside.exe"),
    };
    let child = variant(&folder, "child.exe");
    let child = child.to_str().unwrap();
    for name in ["secret", "work"] {
        fs::create_dir(folder.join(name)).unwrap();
    }
    let secret = path(r"secret\plan.txt");
    fs::write(&secret, "secret").unwrap();
    fs::write(path(r"work\notes.txt"), "notes").unwrap();
    let junction = Command::new("cmd.exe")
        .args(["/c", "mklink", "/j", &path(r"work\door"), &path("secret")])
        .status();
    assert!(junction.unwrap().success());
    let shell = r"C:\Windows\System32\cmd.exe";
    let copy = path("notes.exe");
    fs::copy(shell, &copy).unwrap();

    let open_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = open_listener.local_addr().unwrap().to_string();
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_address = closed.local_addr().unwrap().to_string();
    let closed_long = TcpListener::bind("[::1]:0").unwrap();
    let closed_long_address = closed_long.local_addr().unwrap().to_string();
    let datagrams = UdpSocket::bind("127.0.0.1:0").unwrap();
    let datagrams_address = datagrams.local_addr().unwrap().to_string();

    // These run before the agent does.
    let early = spawn(&pair.inside, &["when", &path("go"), "read", &secret]);
    let mut bystander = spawn(&pair.outside, &["when", &path("never"), "read", &secret]);
    let bystander_id = bystander.id().to_string();

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    run(&pair.inside, &["start", child, "read", &secret]);
    run(&pair.outside, &["start", &copy, "/c", "exit"]);
    run(&pair.outside, &["start", shell, "/c", "exit"]);
    lab.learn_postgres().await;
    for name in ["inside.exe", "outside.exe", "child.exe"] {
        lab.sees(name).await;
    }
    let seen = lab.unapproved().await;
    let inside = seen
        .iter()
        .find(|file| file["path"].as_str().unwrap().ends_with("inside.exe"))
        .unwrap();
    let programs = json!([{"sha256": inside["sha256"]}]);
    let mut files = json!({
        "name": "Files",
        "programs": programs,
        "start": {"except": [{"name": "cmd.exe"}]},
        "read": {"except": [path("secret")]},
        "write": {"only": [path("work")]},
        "registry": {"except": ["HKCU\\Software\\FenceTest\\Closed"]},
    });
    let network = json!({
        "name": "Network",
        "programs": programs,
        "network": {"only": [open]},
    });
    lab.approve_all().await;
    let files_id = save(&lab, &files, None).await;
    let network_id = save(&lab, &network, None).await;
    lab.settled("watching").await;
    for arguments in [
        &["read", &secret][..],
        &["write", &path("other.txt")],
        &["key", r"Software\FenceTest\Closed\a"],
        &["connect", &closed_address],
        &["start", shell, "/c", "exit"],
        &["start", child, "read", &secret],
    ] {
        pair.may(arguments);
    }
    let seen = events(&lab, &files_id).await;
    has(&seen, "read", r"secret\plan.txt", false);
    has(&seen, "write", "other.txt", false);
    has(&seen, "registry", r"FenceTest\Closed\a", false);
    has(&seen, "start", "cmd.exe", false);
    let seen = events(&lab, &network_id).await;
    has(&seen, "network", &closed_address, false);

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    pair.may(&["read", &path(r"work\notes.txt")]);
    pair.may(&["write", &path(r"work\new.txt")]);
    pair.may(&["key", r"Software\FenceTest\Open"]);
    pair.may_not(&["read", &secret]);
    pair.may_not(&["read-by-number", &secret]);
    pair.may_not(&["read", &path(r"work\door\plan.txt")]);
    pair.may_not(&["read", &secret.replace("C:", r"\\?\GLOBALROOT\GLOBAL??\C:")]);
    pair.may_not(&["write", &path("other.txt")]);
    pair.may_not(&["write", &path(r"work\door\new.txt")]);
    pair.may_not(&["delete", &path("other.txt")]);
    fs::write(path(r"work\a.txt"), "a").unwrap();
    pair.may_not(&["move", &path(r"work\a.txt"), &path("a.txt")]);
    fs::write(path(r"work\a.txt"), "a").unwrap();
    pair.may_not(&["move", &path(r"work\a.txt"), &path(r"work\door\a.txt")]);
    fs::write(path(r"work\a.txt"), "a").unwrap();
    pair.may(&["move", &path(r"work\a.txt"), &path(r"work\b.txt")]);
    pair.may_not(&["link", &secret, &path(r"work\link.txt")]);
    pair.may_not(&["key", r"Software\FenceTest\Closed"]);
    pair.may_not(&["key", r"Software\FenceTest\Closed\a"]);

    println!("Starting programs");
    pair.may_not(&["start", shell, "/c", "exit"]);
    pair.may_not(&["start", &copy, "/c", "exit"]);
    pair.may_not(&["start", child, "read", &secret]);
    pair.may_not(&["start", child, "start", child, "read", &secret]);
    pair.may_not(&[
        "start-under",
        &bystander_id,
        &format!("\"{child}\" read \"{secret}\""),
    ]);
    let alone = run(Path::new(child), &["read", &secret]);
    check(alone, WORKED, "allowed when started by somebody else");

    println!("The network");
    pair.may(&["connect", &open]);
    pair.may_not(&["connect", &closed_address]);
    pair.may_not(&["connect", &closed_long_address]);
    // Windows drops a refused datagram without telling the sender.
    let wait = Some(Duration::from_secs(1));
    datagrams.set_read_timeout(wait).unwrap();
    for (program, arrives) in [(&pair.inside, false), (&pair.outside, true)] {
        run(program, &["send", &datagrams_address]);
        if datagrams.recv(&mut [0; 16]).is_ok() != arrives {
            fault(format!("a datagram should arrive: {arrives}"));
        }
    }
    pair.may_not(&["read", r"\\127.0.0.1\C$\Windows\win.ini"]);
    pair.may_not(&["start", child, "connect", &closed_address]);
    for (program, expected) in [(&pair.inside, REFUSED), (&pair.outside, WORKED)] {
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let address: SocketAddr = free.local_addr().unwrap();
        drop(free);
        let mut listener = spawn(program, &["listen", &address.to_string()]);
        std::thread::sleep(Duration::from_secs(1));
        // Goes wrong when the other side is inside the fence.
        drop(TcpStream::connect_timeout(&address, Duration::from_secs(3)));
        check(listener.wait().unwrap().code(), expected, "listening");
    }

    println!("What was running before");
    fs::write(path("go"), "").unwrap();
    let mut early = early;
    check(early.wait().unwrap().code(), REFUSED, "refused later");
    let victim = |program: &Path| {
        let mut victim = spawn(&pair.outside, &["when", &path("never"), "read", &secret]);
        std::thread::sleep(Duration::from_millis(500));
        let code = run(program, &["stop", &victim.id().to_string()]);
        victim.kill().ok();
        victim.wait().unwrap();
        code
    };
    check(victim(&pair.inside), REFUSED, "refused to stop a program");
    check(victim(&pair.outside), WORKED, "allowed to stop a program");

    println!("The reports");
    let seen = events(&lab, &files_id).await;
    for (deed, target) in [
        ("read", r"secret\plan.txt"),
        ("write", "other.txt"),
        ("write", r"secret\new.txt"),
        ("registry", r"FenceTest\Closed"),
        ("start", "notes.exe"),
        ("control", "outside.exe"),
    ] {
        has(&seen, deed, target, true);
    }
    let seen = events(&lab, &network_id).await;
    has(&seen, "network", &closed_address, true);
    has(&seen, "network", "127.0.0.1:445", true);

    println!("A changed fence");
    let time = |program: &Path| {
        let notes = path(r"work\notes.txt");
        let output = Command::new(program).args(["time", &notes]).output();
        String::from_utf8(output.unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned()
    };
    println!(
        "  1000 reads: {} ms outside, {} ms inside",
        time(&pair.outside),
        time(&pair.inside)
    );
    files["children"] = json!(false);
    files["read"] = json!({"only": ["C:\\Windows", "*.txt", child]});
    let files_id = save(&lab, &files, Some(&files_id)).await;
    lab.settled("blocking").await;
    fs::write(path("notes.pdf"), "").unwrap();
    pair.may(&["read", &secret]);
    pair.may_not(&["read", &path("notes.pdf")]);
    pair.may(&["start", child, "read", &path("notes.pdf")]);

    println!("A fence that only watches");
    files["read"] = json!({"except": [path("secret")]});
    files["watch"] = json!(true);
    let files_id = save(&lab, &files, Some(&files_id)).await;
    lab.settled("blocking").await;
    pair.may(&["read", &secret]);
    pair.may(&["start", child, "read", &secret]);

    println!("No fence");
    for id in [files_id, network_id] {
        admin.post(&format!("fences/{id}/revoke"), json!({})).await;
    }
    lab.settled("blocking").await;
    pair.may(&["write", &path("other.txt")]);
    pair.may(&["connect", &closed_address]);
    pair.may(&["start", shell, "/c", "exit"]);

    drop(running);
    bystander.kill().unwrap();
    bystander.wait().unwrap();
    let faults = FAULTS.lock().unwrap();
    assert!(faults.is_empty(), "{faults:#?}");
}
