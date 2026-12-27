//! Installs the agent the way a person would, and then tries, as an
//! administrator, to switch it off.
//!
//! It runs only on a throwaway computer: it needs
//! `ALLOWLIST_THROWAWAY_COMPUTER=yes`, and `ALLOWLIST_SIGNED_DRIVER` to name the
//! signed driver file.
#![cfg(windows)]

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    ptr::null,
    time::Duration,
};

use e2e::{Admin, Server, agent_program, until};
use serde_json::{Value, json};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType, GetFileInformationByHandle, OpenFileById,
    },
};

/// Nobody has this name, so only the agent can make it lead somewhere.
const NAME: &str = "files.corp.example";
const DENIED: Option<i32> = Some(5);
const EVERYONE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

fn run(line: &str) -> Output {
    let mut words = line.split(' ');
    Command::new(words.next().unwrap())
        .args(words)
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[track_caller]
fn works(line: &str) -> String {
    let output = run(line);
    assert!(output.status.success(), "{line}: {}", text(&output));
    text(&output)
}

#[track_caller]
fn fails(line: &str) {
    let output = run(line);
    let answer = text(&output);
    println!("  {line}: {}", answer.trim().lines().last().unwrap_or(""));
    assert!(!output.status.success(), "{line} worked: {answer}");
}

fn agent(arguments: &[&str]) -> Output {
    Command::new(agent_program())
        .args(arguments)
        .output()
        .unwrap()
}

#[track_caller]
fn agent_works(arguments: &[&str]) -> String {
    let output = agent(arguments);
    assert!(
        output.status.success(),
        "{}: {}",
        arguments[0],
        text(&output)
    );
    text(&output)
}

fn agent_process() -> Option<u32> {
    let shown = works("sc.exe queryex allowlist-agent");
    let line = shown.lines().find(|line| line.contains("PID"))?;
    let process = line.rsplit(' ').find(|word| !word.is_empty())?;
    process.trim().parse().ok().filter(|process| *process != 0)
}

const PATIENCE: Duration = Duration::from_secs(40);

async fn shows(admin: &Admin<'_>, group: &str, protection: &str) {
    let devices = format!("devices?group={group}");
    until(
        &format!("tamper protection shows {protection}"),
        PATIENCE,
        async || admin.get(&devices).await[0]["protection"] == protection,
    )
    .await;
}

fn open_to_write(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .share_mode(EVERYONE)
        .open(path)
}

/// Opens a file by its number, which leaves its name out of the request.
fn open_by_number(path: &Path) -> io::Result<OwnedHandle> {
    let file = File::open(path)?;
    // SAFETY: live handles and locals; the new handle is owned from here on.
    unsafe {
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        assert_ne!(
            GetFileInformationByHandle(file.as_raw_handle(), &mut information),
            0
        );
        let number =
            i64::from(information.nFileIndexHigh) << 32 | i64::from(information.nFileIndexLow);
        let wanted = FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: number },
        };
        let handle = OpenFileById(
            file.as_raw_handle(),
            &wanted,
            GENERIC_READ | GENERIC_WRITE,
            EVERYONE,
            null(),
            0,
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

#[track_caller]
fn denied<T>(what: &str, result: io::Result<T>) {
    let error = result.err().map(|error| error.raw_os_error());
    assert_eq!(error, Some(DENIED), "{what}");
}

/// Every way this test knows to change the agent's files.
fn attack_files(folder: &Path, driver: &Path, scratch: &Path) {
    let policy = folder.join(r"data\policy.json");
    let mine = scratch.join("mine.txt");
    fs::write(&mine, "mine").unwrap();
    denied("write to the policy", open_to_write(&policy));
    denied("write to it by number", open_by_number(&policy));
    let stream = PathBuf::from(format!("{}:extra", policy.display()));
    denied("add a stream to it", fs::write(stream, "x"));
    denied("delete it", fs::remove_file(&policy));
    denied("rename it", fs::rename(&policy, scratch.join("policy")));
    denied("replace it", fs::rename(&mine, &policy));
    denied(
        "give it another name",
        fs::hard_link(&policy, scratch.join("policy")),
    );
    denied("add a file", fs::write(folder.join("new.dll"), "x"));
    denied(
        "link a file in",
        fs::hard_link(&mine, folder.join("new.dll")),
    );
    denied(
        "move the data",
        fs::rename(folder.join("data"), scratch.join("data")),
    );
    denied("write to the driver", open_to_write(driver));
    denied("delete the driver", fs::remove_file(driver));
    let short = folder.join(r"data\POLICY~1.JSO");
    if short.exists() {
        denied("write under a short name", open_to_write(&short));
    }
    fs::read(&policy).expect("reading is still allowed");
}

fn attack_services(folder: &Path) {
    let process = agent_process().unwrap();
    fails(&format!("taskkill.exe /F /PID {process}"));
    fails("sc.exe stop allowlist-agent");
    fails("sc.exe stop allowlist");
    fails("fltmc.exe unload allowlist");
    fails("fltmc.exe detach allowlist C:");
    for service in ["allowlist", "allowlist-agent"] {
        let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{service}");
        fails(&format!("reg.exe add {key} /v Start /t REG_DWORD /d 4 /f"));
        fails(&format!("reg.exe delete {key} /v ImagePath /f"));
        fails(&format!("reg.exe delete {key} /f"));
        fails(&format!("sc.exe config {service} start= disabled"));
    }
    let output = Command::new(folder.join("allowlist-agent.exe"))
        .arg("uninstall")
        .output()
        .unwrap();
    assert!(text(&output).contains("tamper protection is on"));
    assert_eq!(agent_process(), Some(process), "the agent kept running");
    let start =
        works(r"reg.exe query HKLM\SYSTEM\CurrentControlSet\Services\allowlist-agent /v Start");
    assert!(start.contains("0x2"), "{start}");
}

fn challenge() -> (String, String) {
    let shown = agent_works(&["challenge"]);
    let mut values = shown
        .lines()
        .map(|line| line.split_once(':').unwrap().1.trim().to_owned());
    (values.next().unwrap(), values.next().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "installs a kernel driver; see the top of this file"]
async fn an_administrator_cannot_switch_it_off_without_a_code() {
    let throwaway = std::env::var("ALLOWLIST_THROWAWAY_COMPUTER");
    assert_eq!(
        throwaway.as_deref(),
        Ok("yes"),
        "only for a throwaway computer"
    );
    let signed = std::env::var("ALLOWLIST_SIGNED_DRIVER").expect("set ALLOWLIST_SIGNED_DRIVER");
    let folder = Path::new(&std::env::var("ProgramFiles").unwrap()).join("EndpointAllowlist");
    let driver = Path::new(r"C:\Windows\System32\drivers\allowlist.sys");
    let scratch = tempfile::tempdir_in(r"C:\").unwrap();

    let server = Server::start().await;
    let admin: Admin<'_> = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let devices = format!("devices?group={group}");
    let token = admin.token(&group, 2).await;
    let ca = server.folder.path().join("ca.pem");

    println!("A failed installation leaves nothing behind");
    let mut arguments = vec![
        "install",
        "--server",
        &server.url,
        "--ca",
        ca.to_str().unwrap(),
        "--driver",
        &signed,
        "--token",
        "wrong",
    ];
    assert!(
        text(&agent(&arguments)).contains("throwaway"),
        "needs --lab"
    );
    arguments.push("--lab");
    assert!(!agent(&arguments).status.success());
    assert!(!folder.exists() && !driver.exists());

    let office =
        |version: &str| format!(r"HKLM\SOFTWARE\Policies\Microsoft\Office\{version}\Common");
    let value = |version: &str| {
        let shown = run(&format!("reg.exe query {} /v VBAOff", office(version)));
        let shown = text(&shown);
        shown
            .split_whitespace()
            .find_map(|word| word.strip_prefix("0x")?.parse::<u32>().ok())
    };
    // Not a number, so nothing that this agent could have set.
    let odd = || {
        works(&format!(
            "reg.exe add {} /v VBAOff /t REG_SZ /d odd /f",
            office("16.0")
        ))
    };
    let problem = async || admin.get(&devices).await[0]["last_error"].to_string();
    odd();

    println!("Install");
    arguments[8] = &token;
    println!("  {}", agent_works(&arguments).trim());
    until("the driver is watching", PATIENCE, async || {
        admin.get(&devices).await[0]["driver"] == "watching"
    })
    .await;
    shows(&admin, &group, "off").await;
    assert!(!agent(&arguments).status.success(), "installs only once");

    println!("The agent is started again after a crash");
    let first = agent_process().unwrap();
    works(&format!("taskkill.exe /F /PID {first}"));
    until("it runs again", PATIENCE, async || {
        agent_process().is_some_and(|process| process != first)
    })
    .await;

    // The same attempts work without protection, so they are fair ones.
    let control = folder.join(r"data\control.txt");
    fs::write(&control, "x").unwrap();
    open_by_number(&control).unwrap();
    fs::hard_link(&control, scratch.path().join("control")).unwrap();
    fs::remove_file(&control).unwrap();

    println!("Names that lead to this computer");
    let hosts = Path::new(r"C:\Windows\System32\drivers\etc\hosts");
    let before = [
        &fs::read(hosts).unwrap()[..],
        b"\r\n192.0.2.7 own.example\r\n",
    ]
    .concat();
    fs::write(hosts, &before).unwrap();
    let inside = admin.group("Servers", true).await;
    let gateway = server
        .raw_computer(&admin.token(&inside, 1).await, true)
        .await;
    let rule = json!({"name": "Files", "host": NAME, "ports": [40443], "gateway": gateway.id});
    let path = format!("groups/{group}/remote");
    admin.post(&path, json!({"rule": rule})).await;
    let leads = async || {
        let found = tokio::net::lookup_host((NAME, 40443)).await;
        found
            .is_ok_and(|mut all| all.any(|address| address.ip().to_string().starts_with("127.80.")))
    };
    until("the name leads there", PATIENCE, leads).await;
    let text = fs::read(hosts).unwrap();
    assert!(text.starts_with(&before) && text.len() > before.len());
    let process = agent_process().unwrap();
    works(&format!("taskkill.exe /F /PID {process}"));
    // As it starts again, it takes the line away until it listens there.
    until("the name does not lead there", PATIENCE, async || {
        fs::read(hosts).is_ok_and(|text| text == before)
    })
    .await;
    until("it does again", PATIENCE, leads).await;

    println!("Macros in Office");
    let shown = problem().await;
    assert!(!shown.contains("macros"), "not asked to: {shown}");
    works(&format!("reg.exe delete {} /v VBAOff /f", office("16.0")));
    // One version is set already, by somebody else, and to the opposite.
    works(&format!(
        "reg.exe add {} /v VBAOff /t REG_DWORD /d 0",
        office("15.0")
    ));
    assert_eq!([value("15.0"), value("16.0")], [Some(0), None]);
    admin.macros(&group, true).await;
    let off = async || [value("15.0"), value("16.0")] == [Some(1), Some(1)];
    until("macros are off", PATIENCE, off).await;
    works(&format!("reg.exe delete {} /v VBAOff /f", office("16.0")));
    until("macros are off again", PATIENCE, off).await;
    admin.macros(&group, false).await;
    until("macros are as before", PATIENCE, async || {
        [value("15.0"), value("16.0")] == [Some(0), None]
    })
    .await;
    admin.macros(&group, true).await;
    until("macros are off", PATIENCE, off).await;

    println!("Protected");
    admin.protect(&group, true).await;
    shows(&admin, &group, "on").await;
    attack_files(&folder, driver, scratch.path());
    attack_services(&folder);

    println!("Codes");
    let (computer, shown) = challenge();
    let wrong = admin.code(&computer, "recovery", &shown).await;
    assert!(!agent(&["unlock", &wrong]).status.success());
    let right = admin.code(&computer, "unlock", &shown).await;
    println!("  {}", agent_works(&["unlock", &right]).trim());
    shows(&admin, &group, "unlocked").await;
    assert!(!agent(&["unlock", &right]).status.success(), "works once");
    fs::write(&control, "x").unwrap();

    println!("A restart ends the unlock");
    works("sc.exe stop allowlist-agent");
    until("it stopped", PATIENCE, async || agent_process().is_none()).await;
    assert_eq!(fs::read(hosts).unwrap(), before);
    works("sc.exe start allowlist-agent");
    shows(&admin, &group, "on").await;
    until("the name leads there", PATIENCE, leads).await;
    denied("write after the restart", open_to_write(&control));
    // Windows does some of this work in other processes, which the agent must
    // still be able to use when it was protected from its first moment.
    let signed = agent_works(&["check", r"C:\Windows\System32\notepad.exe"]);
    assert!(signed.contains("signed by: "), "{signed}");

    println!("Macros that cannot be turned off are reported");
    odd();
    until("the problem is reported", PATIENCE, async || {
        problem()
            .await
            .contains("macros in Office were not changed")
    })
    .await;

    // The odd value stays, and does not stop the removal.
    println!("Uninstall");
    let (_, shown) = challenge();
    let code = admin.code(&computer, "unlock", &shown).await;
    println!("  {}", agent_works(&["uninstall", "--code", &code]).trim());
    assert!(!folder.exists() && !driver.exists());
    for service in ["allowlist", "allowlist-agent"] {
        fails(&format!("sc.exe query {service}"));
    }
    assert_eq!([value("15.0"), value("16.0")], [Some(0), None]);
    assert_eq!(fs::read(hosts).unwrap(), before);
    fails(r"reg.exe query HKLM\SOFTWARE\EndpointAllowlist\MacrosBefore");
    let devices: Value = admin.get(&devices).await;
    println!("Last problem reported: {}", devices[0]["last_error"]);
}
