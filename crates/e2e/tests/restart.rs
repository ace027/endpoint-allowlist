//! Restarts a real Windows with the driver and the agent installed, plugs USB
//! drives into it, and limits its network.
//!
//! Windows runs in a throwaway virtual machine that `scripts/vm/make.sh` made in
//! the folder that `ALLOWLIST_VM` names. `ALLOWLIST_WINDOWS_FILES` names a folder
//! with the Windows agent, the signed driver and the sample program.
#![cfg(target_os = "linux")]

use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    net::{TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

use e2e::{Lab, Server, until};
use serde_json::{Value, json};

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
        self.tell_machine("system_reset");
    }

    /// Gives a command to the virtual machine itself.
    fn tell_machine(&self, command: &str) -> String {
        let mut monitor = UnixStream::connect(self.folder.join("monitor")).unwrap();
        monitor
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        monitor
            .write_all(format!("{command}\n").as_bytes())
            .unwrap();
        // The monitor drops commands from a client that leaves too early.
        let mut answer = vec![];
        drop(monitor.read_to_end(&mut answer));
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// Plugs in a USB drive and returns the letter that Windows gives it.
    async fn plug_in(&self, stick: &Stick) -> char {
        let Stick { name, image, .. } = stick;
        let image = image.to_str().unwrap();
        let removable = if stick.removable { "on" } else { "off" };
        println!(
            "  {}{}",
            self.tell_machine(&format!(
                "drive_add 0 if=none,id={name},format=raw,file={image}"
            )),
            self.tell_machine(&format!(
                "device_add usb-storage,id=usb-{name},drive={name},serial={name},removable={removable}"
            ))
        );
        let mut letter = None;
        let mut tries = 0;
        until(&format!("{name} has a letter"), BOOT, async || {
            // Not PowerShell: the agent refuses commands that nobody approved.
            let shown = text(&self.run("for %l in (D E F G H I J) do @vol %l:"));
            letter = shown.lines().find_map(|line| {
                let (letter, label) = line
                    .trim()
                    .strip_prefix("Volume in drive ")?
                    .split_once(" is ")?;
                (label == *name).then(|| letter.chars().next())?
            });
            tries += 1;
            if tries == 30 {
                let list = r"(echo list disk& echo list volume)> C:\lab\list.txt& diskpart.exe /s C:\lab\list.txt";
                println!("{}", text(&self.run(list)));
            }
            letter.is_some()
        })
        .await;
        letter.unwrap()
    }

    async fn pull_out(&self, stick: &Stick, letter: char) {
        self.tell_machine(&format!("device_del usb-{}", stick.name));
        until(&format!("{} is gone", stick.name), BOOT, async || {
            !self.run(&format!("dir {letter}:\\")).status.success()
        })
        .await;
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

/// A USB drive that the virtual machine can have. Its name is also its serial
/// number and its label.
struct Stick {
    name: &'static str,
    image: PathBuf,
    /// Sticks call themselves removable, and USB hard disks do not.
    removable: bool,
}

impl Stick {
    fn make(folder: &Path, name: &'static str, removable: bool) -> Self {
        let image = folder.join(format!("{name}.img"));
        // Sticks often come without a partition table. Windows expects one on a
        // hard disk.
        let start = 2048 * 512;
        let file = std::fs::File::create(&image).unwrap();
        file.set_len(100 << 20).unwrap();
        let mut format = Command::new(if removable { "mkfs.vfat" } else { "mkfs.ntfs" });
        if removable {
            format.args(["-n", name]).arg(&image);
            made(&mut format);
        } else {
            let volume = folder.join(format!("{name}.volume"));
            let file = std::fs::File::create(&volume).unwrap();
            file.set_len((100 << 20) - start).unwrap();
            format.args([
                "-Q", "-F", "-p", "2048", "-H", "255", "-S", "63", "-L", name,
            ]);
            made(format.arg(&volume));
            let list = folder.join(format!("{name}.table"));
            std::fs::write(&list, "label: dos\nstart=2048, type=7\n").unwrap();
            made(
                Command::new("sfdisk")
                    .arg(&image)
                    .stdin(std::fs::File::open(&list).unwrap()),
            );
            let mut disk = std::fs::OpenOptions::new()
                .write(true)
                .open(&image)
                .unwrap();
            disk.seek(SeekFrom::Start(start)).unwrap();
            std::io::copy(&mut std::fs::File::open(&volume).unwrap(), &mut disk).unwrap();
        }
        Self {
            name,
            image,
            removable,
        }
    }
}

fn made(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", text(&output));
}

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
