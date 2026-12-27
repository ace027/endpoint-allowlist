//! The versions and kinds of Python, Node and Java that a GitHub machine has, and the
//! programs that come with them, on a real Windows. The tests `python` and `node_java` have
//! the ways of slipping code past; this one shows that what they rely on holds elsewhere.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer: it needs
//! `ALLOWLIST_THROWAWAY_COMPUTER=yes`, the driver already loaded, and GitHub's tools.
#![cfg(windows)]

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use e2e::{
    Lab, Server,
    shell::{PATIENCE, RAN, Shell},
    until,
};

const TOOLS: &str = r"C:\hostedtoolcache\windows";
const PROCESSOR: &str = "import java.util.*; import javax.annotation.processing.*;
@SupportedAnnotationTypes(\"*\")
public class Early extends AbstractProcessor {
    public synchronized void init(ProcessingEnvironment all) { /* TEXT */ System.exit(7); }
    public boolean process(Set<? extends javax.lang.model.element.TypeElement> a, RoundEnvironment b) { return false; }
}";

/// Two command lines that do the same with different files, of which only the first ones
/// get approval.
struct Pair {
    good: String,
    bad: String,
}

/// Every copy of a program that GitHub keeps, such as `Python\3.13.1\x86\python.exe`.
fn kept(tool: &str, program: &str) -> Vec<PathBuf> {
    let below = |folder: &Path| -> Vec<PathBuf> {
        fs::read_dir(folder)
            .map(|all| all.map(|entry| entry.unwrap().path()).collect())
            .unwrap_or_default()
    };
    let mut found: Vec<_> = below(&Path::new(TOOLS).join(tool))
        .iter()
        .flat_map(|version| below(version))
        .map(|kind| kind.join(program))
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found
}

fn python(shell: &Shell, pairs: &mut Vec<Pair>) {
    for name in ["good", "bad"] {
        shell.write(
            &format!("{name}.py"),
            &format!("import json, sys\n# {name}\nsys.exit(7)\n"),
        );
        shell.write(
            &format!("pack_{name}.py"),
            &format!(
                "import zipfile\nwith zipfile.ZipFile('{name}.pyz', 'w') as file:\n    file.writestr('__main__.py', 'import sys; sys.exit(7) # {name}')\n"
            ),
        );
        shell.works(&format!("python.exe pack_{name}.py"));
    }
    let mut add = |program: &str| {
        for (good, bad) in [("good.py", "bad.py"), ("good.pyz", "bad.pyz")] {
            pairs.push(Pair {
                good: format!("{program} {good}"),
                bad: format!("{program} {bad}"),
            });
        }
        // Code without a file. The two differ, so the second has no approval.
        pairs.push(Pair {
            good: format!("{program} -c \"import sys; sys.exit(7)\""),
            bad: format!("{program} -c \"import sys;  sys.exit(7)\""),
        });
    };
    for program in kept("Python", "python.exe") {
        add(program.to_str().unwrap());
    }
    if let Ok(narrow) = std::env::var("PYTHON_32") {
        let width = "import struct; print(struct.calcsize('P'))";
        let width = shell.works(&format!("{narrow} -c \"{width}\""));
        assert_eq!(width.trim(), "4", "this one has 32 bits");
        add(&narrow);
    }
    shell.works("python.exe -m venv own");
    add(r"own\Scripts\python.exe");
}

fn node(shell: &Shell, pairs: &mut Vec<Pair>) {
    for name in ["good", "bad"] {
        shell.write(
            &format!("{name}.js"),
            &format!("// {name}\nprocess.exit(7)"),
        );
        shell.write(
            &format!("{name}.ts"),
            &format!("// {name}\nconst x: number = 7; process.exit(x)"),
        );
        fs::create_dir(shell.0.join(name)).unwrap();
        shell.write(
            &format!(r"{name}\inner.js"),
            &format!("// {name} inner\nprocess.exit(7)"),
        );
        let package = r#"{"name": "NAME", "version": "1.0.0", "scripts": {"go": "node inner.js"}}"#;
        shell.write(
            &format!(r"{name}\package.json"),
            &package.replace("NAME", name),
        );
    }
    for program in kept("node", "node.exe") {
        let program = program.display();
        pairs.push(Pair {
            good: format!("{program} good.js"),
            bad: format!("{program} bad.js"),
        });
    }
    pairs.push(Pair {
        good: "node.exe --experimental-strip-types good.ts".into(),
        bad: "node.exe --experimental-strip-types bad.ts".into(),
    });
    pairs.push(Pair {
        good: "cmd.exe /c npm.cmd --prefix good run go".into(),
        bad: "cmd.exe /c npm.cmd --prefix bad run go".into(),
    });
}

/// Returns command lines that nobody should ever get to run without approval.
fn java(shell: &Shell, pairs: &mut Vec<Pair>) -> Vec<String> {
    let homes: Vec<_> = [8, 11, 17, 21, 25]
        .iter()
        .filter_map(|version| std::env::var(format!("JAVA_HOME_{version}_X64")).ok())
        .collect();
    let newest = homes.last().expect("GitHub has several");
    for name in ["good", "bad"] {
        let out = format!("classes_{name}");
        let main =
            "class Main { public static void main(String[] all) { /* TEXT */ System.exit(7); } }";
        // Comments are not in a class, but a text is.
        let kept = format!("String x = \"{name}\"; if (x.isEmpty()) return;");
        shell.write("Main.java", &main.replace("/* TEXT */", &kept));
        shell.write("Early.java", &PROCESSOR.replace("/* TEXT */", &kept));
        shell.works(&format!(
            r"{newest}\bin\javac.exe -proc:none --release 8 -d {out} Main.java Early.java"
        ));
        shell.works(&format!(
            r"{newest}\bin\jar.exe --create --file {name}.dat -C {out} ."
        ));
    }
    shell.write("Plain.java", "class Plain {}");
    let mut never = vec![];
    for home in homes {
        println!("  Java at {home}");
        for line in [
            r"java.exe -cp NAME.dat Main",
            r"javac.exe -processorpath NAME.dat -processor Early Plain.java",
        ] {
            let line = |name| format!(r"{home}\bin\{}", line.replace("NAME", name));
            pairs.push(Pair {
                good: line("good"),
                bad: line("bad"),
            });
        }
        if Path::new(&home).join(r"bin\jrunscript.exe").is_file() {
            never.push(format!(r"{home}\bin\jrunscript.exe -e exit(7)"));
        }
    }
    never
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn other_versions_and_kinds_need_approval_too() {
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
    let folder = tempfile::tempdir().unwrap();
    let shell = Shell(folder.path());
    let mut pairs = vec![];
    python(&shell, &mut pairs);
    node(&shell, &mut pairs);
    let never = java(&shell, &mut pairs);

    println!("Without the agent");
    pairs.retain(|pair| {
        let works = shell.run(&pair.good) == RAN && shell.run(&pair.bad) == RAN;
        println!(
            "  {}: {}",
            if works { "works" } else { "SKIPPED" },
            pair.good
        );
        works
    });
    for line in &never {
        println!("  {:?}: {line}", shell.run(line));
    }

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    for pair in &pairs {
        shell.must_run(&pair.good);
    }
    lab.learn_postgres().await;
    // The list has at most 1,000 files, so it can take several rounds.
    loop {
        let (mut seen, mut since) = (0, Instant::now());
        until("no new files are reported", PATIENCE * 5, async || {
            let count = lab.unapproved().await.len();
            if count != seen {
                (seen, since) = (count, Instant::now());
            }
            since.elapsed() > Duration::from_secs(12)
        })
        .await;
        println!("  {seen} files reported");
        if seen == 0 {
            break;
        }
        lab.approve_all().await;
    }

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    let mut wrong = vec![];
    for (line, may_run) in pairs
        .iter()
        .flat_map(|pair| [(&pair.good, true), (&pair.bad, false)])
        .chain(never.iter().map(|line| (line, false)))
    {
        let code = shell.run(line);
        let right = (code == RAN) == may_run;
        println!(
            "  {} {code:?}: {line}",
            if right { "right" } else { "WRONG" }
        );
        if !right {
            wrong.push(line);
        }
    }
    println!("Refused, or without a rule:");
    for file in lab.unapproved().await {
        println!("  {}", file["path"]);
    }
    drop(running);
    assert!(wrong.is_empty(), "{wrong:#?}");
}
