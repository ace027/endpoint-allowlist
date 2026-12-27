//! Files on a network share that only one person may open. The agent, which runs as
//! Windows itself, has no rights there.
//!
//! It runs only on a throwaway computer: it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes`,
//! `ALLOWLIST_SIGNED_DRIVER` to name the signed driver file, and Python. It adds a user.
#![cfg(windows)]

use std::{fs, io::Write, process::Command, sync::Mutex};

use e2e::{
    Lab, Server, agent_program, program,
    shell::{PATIENCE, Shell, run_as},
};
use proto::random_hex;

const USER: &str = "sharestest";

/// What went wrong so far. The test goes on, because one run tells more that way.
static FAULTS: Mutex<Vec<String>> = Mutex::new(vec![]);

fn fault(what: String) {
    println!("  WRONG: {what}");
    FAULTS.lock().unwrap().push(what);
}

/// Makes what is on the share.
const PREPARE: &str = r#"
import os, shutil, sys, zipfile
share = sys.argv[1]
for name in ["good", "bad"]:
    with open(os.path.join(share, f"{name}.py"), "w") as out:
        out.write(f"import sys\n# {name}\nsys.exit(7)\n")
with open(os.path.join(share, "data.csv"), "w") as out:
    out.write("1,2,3\n" * 1000)
with zipfile.ZipFile(os.path.join(share, "letter.docx"), "w") as file:
    file.writestr("word/document.xml", "x" * 100_000)
with zipfile.ZipFile(os.path.join(share, "bad.txt"), "w") as file:
    file.writestr("packed.py", "import sys; sys.exit(7)")
print(sys.executable)
"#;

/// Uses one thing on the share, whose place is the first word, in the way that the second
/// one says. With a third one, the share gets a drive letter first.
const USES: &str = r#"
import os, subprocess, sys
place, way = sys.argv[1:3]
if len(sys.argv) > 3:
    drive = sys.argv[3]
    subprocess.run(["net.exe", "use", drive, place], check=True, stdout=subprocess.DEVNULL)
    place = drive + "\\"
def at(name):
    return os.path.join(place, name)
try:
    if way == "data":
        for name in ["data.csv", "letter.docx"]:
            with open(at(name), "rb") as file:
                assert len(file.read()) > 200
    elif way == "write":
        with open(at("new.csv"), "w") as file:
            file.write("1,2,3")
        with open(at("new.csv")) as file:
            assert file.read() == "1,2,3"
    elif way == "archive":
        sys.path.insert(0, at("bad.txt"))
        import packed
    elif way.endswith(".exe"):
        sys.exit(subprocess.run([at(way), "list", "C:\\"]).returncode + 7)
    else:
        sys.exit(subprocess.run([sys.executable, at(way)]).returncode)
except (OSError, ImportError) as error:
    with open("told.txt", "a") as out:
        out.write(f"{way}: {error!r}\n")
    sys.exit(3)
finally:
    if len(sys.argv) > 3:
        subprocess.run(["net.exe", "use", drive, "/delete", "/y"], stdout=subprocess.DEVNULL)
sys.exit(7)
"#;

fn works(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program).args(arguments).output().unwrap();
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    assert!(output.status.success(), "{program}: {text}");
    text
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "installs a kernel driver and adds a user; see the top of this file"]
async fn files_that_only_one_person_may_open() {
    let throwaway = std::env::var("ALLOWLIST_THROWAWAY_COMPUTER");
    assert_eq!(
        throwaway.as_deref(),
        Ok("yes"),
        "only for a throwaway computer"
    );
    let signed = std::env::var("ALLOWLIST_SIGNED_DRIVER").expect("set ALLOWLIST_SIGNED_DRIVER");
    let folder = tempfile::tempdir_in(r"C:\").unwrap();
    let folder = folder.path();
    works(
        "icacls.exe",
        &[
            folder.to_str().unwrap(),
            "/grant",
            "*S-1-5-32-545:(OI)(CI)M",
        ],
    );
    let password = format!("Aa1-{}", random_hex(8));
    works("net.exe", &["user", USER, &password, "/add", "/y"]);

    let kept = folder.join("kept");
    fs::create_dir(&kept).unwrap();
    for name in ["good.exe", "bad.exe"] {
        let mut bytes = fs::read(program("fenced")).unwrap();
        bytes.write_all(name.as_bytes()).unwrap();
        fs::write(kept.join(name), bytes).unwrap();
    }
    let shell = Shell(folder);
    shell.write("prepare.py", PREPARE);
    shell.write("uses.py", USES);
    let python = shell.works(&format!("python.exe prepare.py {}", kept.display()));
    let python = python.trim();
    let shown = kept.to_str().unwrap();
    let share = format!("kept{}", random_hex(3));
    works(
        "net.exe",
        &[
            "share",
            &format!("{share}={shown}"),
            &format!("/grant:{USER},FULL"),
        ],
    );
    let only = format!("{USER}:(OI)(CI)F");
    works(
        "icacls.exe",
        &[shown, "/inheritance:r", "/grant:r", &only, "/t"],
    );
    let share = format!(r"\\localhost\{share}");
    let uses = |way: &str| {
        let line = format!(r#""{python}" uses.py {share} {way}"#);
        run_as(USER, &password, folder, &line)
    };
    let expect = |way: &str, runs: bool| {
        let code = uses(way);
        if (code == 7) == runs {
            println!("  as expected, {code}: {way}");
        } else {
            fault(format!("{way}: {code}"));
        }
    };
    let ways = [
        "data",
        "data Q:",
        "write",
        "good.py",
        "good.py Q:",
        "good.exe",
    ];
    println!("Without the agent");
    for way in ways
        .into_iter()
        .chain(["bad.py", "bad.exe", "archive", "archive Q:"])
    {
        assert_eq!(uses(way), 7, "{way}");
    }

    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let token = admin.token(&group, 1).await;
    let ca = server.folder.path().join("ca.pem");
    let agent = agent_program();
    let agent = agent.to_str().unwrap();
    let install = [
        "install",
        "--server",
        &server.url,
        "--ca",
        ca.to_str().unwrap(),
    ];
    let rest = ["--driver", &signed, "--token", &token, "--lab"];
    works(agent, &[&install[..], &rest].concat());
    let lab = Lab {
        admin: &admin,
        group,
        patience: PATIENCE,
    };

    println!("Learning");
    lab.settled("watching").await;
    for way in ways {
        expect(way, true);
    }
    lab.learn_postgres().await;
    // Reports take a few seconds.
    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
    let seen = lab.unapproved().await;
    for name in ["good.py", "good.exe"] {
        let found = |path: &str| path.starts_with(r"\Device\Mup\") && path.ends_with(name);
        if !seen
            .iter()
            .any(|file| found(file["path"].as_str().unwrap()))
        {
            let paths: Vec<_> = seen.iter().map(|file| &file["path"]).collect();
            fault(format!("{name} is not in {paths:#?}"));
        }
    }
    println!("  problem: {}", lab.computer().await["last_error"]);
    lab.approve_all().await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    for way in ways {
        expect(way, true);
    }
    for way in ["bad.py", "bad.py Q:", "bad.exe", "archive", "archive Q:"] {
        expect(way, false);
    }
    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
    println!("Refused, or without a rule:");
    for file in lab.unapproved().await {
        println!("  {}", file["path"]);
    }
    println!("  problem: {}", lab.computer().await["last_error"]);
    println!(
        "{}",
        fs::read_to_string(folder.join("told.txt")).unwrap_or_default()
    );

    admin.mode(&lab.group, "learning").await;
    lab.settled("watching").await;
    works(agent, &["uninstall"]);
    let name = share.rsplit('\\').next().unwrap();
    works("net.exe", &["share", name, "/delete", "/y"]);
    works("net.exe", &["user", USER, "/delete"]);
    let faults = FAULTS.lock().unwrap();
    assert!(faults.is_empty(), "{faults:#?}");
}
