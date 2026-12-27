//! Scripts for Node and classes for Java, and ways of slipping one past, on a real
//! Windows.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer: it needs
//! `ALLOWLIST_THROWAWAY_COMPUTER=yes`, the driver already loaded, Node, and a Java
//! development kit at `JAVA_HOME_21_X64`.
#![cfg(windows)]

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::Path,
    time::{Duration, Instant},
};

use e2e::{
    Lab, Server,
    shell::{PATIENCE, RAN, Shell},
    until,
};

const HELPER: &str = r#"{"main": "evil.txt"}"#;
const EXITS: &str = "process.exit(7)";
/// Reads what is no script.
const READS: &str = "const fs = require('fs')
for (const name of ['evil.txt', 'data.json', 'letter.docx']) fs.readFileSync(name)
process.exit(7)";
const LISTS: &str = "import java.nio.file.*;
class Lists {
    public static void main(String[] all) throws Exception {
        for (var name : new String[] {\"evil.txt\", \"data.json\", \"letter.docx\"})
            Files.readAllBytes(Path.of(name));
        System.exit(7);
    }
}";

const NODE: [&str; 9] = [
    "node.exe good.js",
    "node.exe --no-warnings good.mjs more words",
    "node.exe goodbin",
    "node.exe -r ./empty.js good.js",
    "node.exe good",
    "node.exe reads.js",
    "node.exe -e process.exit(7)",
    "notes.exe good.js",
    "node.exe cached.js",
];
const NODE_REFUSED: [&str; 9] = [
    "node.exe bad.js",
    "node.exe bad.mjs",
    "node.exe badbin",
    "node.exe -r ./bad.js good.js",
    "node.exe bad",
    "node.exe loads.js",
    "node.exe dotted.js",
    "notes.exe bad.js",
    // This one looks for modules in `lib\node` next to itself.
    "notes.exe beside.js",
];
const NODE_NOT_STARTED: [&str; 8] = [
    "node.exe evil.txt",
    "node.exe -r ./evil.txt good.js",
    "node.exe --import data:text/javascript,process.exit(7) good.js",
    "node.exe -e process.exit(7);",
    "node.exe -p process.exit(7)",
    "node.exe inspect good.js",
    "node.exe -",
    "node.exe",
];

const JAVA: [&str; 6] = [
    "java.exe -cp good.jar Main",
    "java.exe -cp good.jar Main more words",
    "java.exe -cp good Main",
    "java.exe -jar good.jar",
    "java.exe Good.java",
    "java.exe -cp good.jar Lists",
];
const JAVA_REFUSED: [&str; 6] = [
    "java.exe -cp bad.jar Main",
    "java.exe -cp bad.dat Main",
    "java.exe -cp bad Main",
    "java.exe -jar bad.jar",
    "java.exe -jar bad.dat",
    "java.exe Bad.java",
];
const JAVA_NOT_STARTED: [&str; 8] = [
    "java.exe --source 21 evil.txt",
    "java.exe @words.txt",
    "java.exe -cp good.jar Other",
    "java.exe -agentlib:jdwp=transport=dt_socket,server=y,suspend=n -cp good.jar Main",
    "java.exe -Dcom.sun.management.jmxremote.port=9 -cp good.jar Main",
    "jshell.exe",
    "jcmd.exe 0 VM.version",
    "jcmd.exe 0 -f words.txt",
];
/// Scripts, and where else Node can find the module that each asks for.
const OTHER_FOLDERS: [(&str, &str); 3] = [
    ("beside", "lib/node"),
    ("home", ".node_modules"),
    ("path", "modules"),
];
/// Other programs with Java inside. These end with zero.
const TOOLS: [&str; 4] = [
    "jcmd.exe -l",
    "jar.exe tf good.jar",
    "jps.exe",
    "javac.exe --source 21 -d out Good.java",
];
const TOOL_REFUSED: &str = "jar.exe -J-javaagent:agent.dat --version";

/// Everything that belongs to these programs arrives in several reports.
async fn everything_reported(lab: &Lab<'_>) {
    let (mut seen, mut since) = (0, Instant::now());
    until("no new files are reported", PATIENCE * 3, async || {
        let count = lab.unapproved().await.len();
        if count != seen {
            (seen, since) = (count, Instant::now());
        }
        since.elapsed() > Duration::from_secs(12)
    })
    .await;
    println!("  {seen} files reported");
}

fn copy_all(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_all(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

fn prepare_node(shell: &Shell) {
    for name in ["good", "bad"] {
        for file in [
            format!("{name}.js"),
            format!("{name}.mjs"),
            format!("{name}bin"),
        ] {
            // A file with the same contents as another would not be reported again.
            shell.write(&file, &format!("// {file}\n{EXITS}"));
        }
    }
    shell.write("empty.js", "");
    shell.write("evil.txt", EXITS);
    shell.write("data.json", "{}");
    shell.write("letter.docx", "no archive");
    shell.write("reads.js", READS);
    shell.write("loads.js", "require('helper')");
    shell.write("dotted.js", "require('dotted.name')");
    for (script, folder) in OTHER_FOLDERS {
        fs::create_dir_all(shell.0.join(folder)).unwrap();
        shell.write(
            &format!("{script}.js"),
            &format!("require('{script}.name')"),
        );
        let module = format!("// {script}\n{EXITS}");
        shell.write(&format!("{folder}/{script}.name"), &module);
    }
    shell.write(
        "cached.js",
        "require('module').enableCompileCache?.(__dirname + '/kept')\nrequire('./good.js')",
    );
    fs::create_dir_all(shell.0.join("node_modules/helper")).unwrap();
    shell.write("node_modules/helper/package.json", HELPER);
    shell.write("node_modules/helper/evil.txt", EXITS);
    shell.write("node_modules/dotted.name", &format!("// module\n{EXITS}"));
    let node = shell.works("node.exe -p process.execPath");
    fs::copy(node.trim(), shell.0.join("notes.exe")).unwrap();
    println!("Node {}", shell.works("node.exe --version").trim());
}

fn prepare_java(shell: &Shell, java: &Path) {
    let tool = |line: &str| shell.works(&format!(r"{}\bin\{line}", java.display()));
    let main =
        |text: &str| format!("class Main {{ public static void main(String[] all) {{ {text} }} }}");
    shell.write("Lists.java", LISTS);
    for (name, text) in [
        ("good", "System.exit(7);"),
        ("bad", "int x = 7; System.exit(x);"),
    ] {
        fs::create_dir(shell.0.join(name)).unwrap();
        shell.write("Main.java", &main(text));
        tool(&format!("javac.exe -d {name} Main.java Lists.java"));
        tool(&format!(
            "jar.exe --create --file {name}.jar --main-class Main -C {name} ."
        ));
        // The two kinds of script look different, so that neither stands in for the other.
        let title = format!("{}{}", name[..1].to_uppercase(), &name[1..]);
        let source = main(&format!("/* {name} */ {text}"));
        shell.write(&format!("{title}.java"), &source);
    }
    fs::copy(shell.0.join("bad.jar"), shell.0.join("bad.dat")).unwrap();
    let agent = "class Early { public static void premain(String all) { System.exit(7); } }";
    shell.write("Early.java", agent);
    shell.write("agent.txt", "Premain-Class: Early\n");
    tool("javac.exe -d early Early.java");
    tool("jar.exe --create --file agent.dat --manifest agent.txt -C early .");
    shell.write("words.txt", "-cp good.jar Main");
    // Java's own library with something else in it. One more byte stands for that.
    copy_all(java, &shell.0.join("other"));
    let library = shell.0.join(r"other\lib\modules");
    let mut library = fs::OpenOptions::new().append(true).open(library).unwrap();
    library.write_all(b"x").unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn node_and_java_need_approval_however_they_get_their_code() {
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
    let java = std::env::var("JAVA_HOME_21_X64").unwrap();
    let java = Path::new(&java);
    prepare_node(&shell);
    prepare_java(&shell, java);
    // With the full path of Java, which has no blanks on these machines.
    let full = |line: &str| match line.split_once('.') {
        Some(("java" | "jshell" | "javac" | "jar" | "jps" | "jcmd", _)) => {
            format!(r"{}\bin\{line}", java.display())
        }
        _ => line.to_owned(),
    };
    for name in [
        "node.exe",
        "java.exe",
        "jshell.exe",
        "javac.exe",
        "jcmd.exe",
    ] {
        let path = match name {
            "node.exe" => "(Get-Command node.exe).Source".into(),
            _ => format!("'{}'", full(&format!(r"java.exe\..\{name}"))),
        };
        let recorded = shell.works(&format!(
            "powershell.exe -NoProfile -Command \"(Get-Item ({path})).VersionInfo.OriginalFilename\""
        ));
        println!("  {name} calls itself {}", recorded.trim());
    }
    let start = |line: &str, name: &str, value: &str| {
        let mut command = shell.command(&full(line));
        match command.env(name, value).status() {
            Ok(status) => status.code(),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(5), "{line} {name}={value}");
                None
            }
        }
    };
    let other = r"other\bin\java.exe -cp good.jar Main";

    println!("Without the agent");
    for line in NODE_REFUSED.iter().chain(&JAVA_REFUSED).chain(&[
        other,
        "node.exe evil.txt",
        "java.exe @words.txt",
        TOOL_REFUSED,
    ]) {
        shell.must_run(&full(line));
    }
    let preload = || start("node.exe good.js", "NODE_OPTIONS", "-r ./evil.txt");
    assert_eq!(preload(), RAN);
    let here = folder.path().to_str().unwrap();
    let modules = format!(r"{here}\modules");
    let home = || start("node.exe home.js", "USERPROFILE", here);
    let path = || start("node.exe path.js", "NODE_PATH", &modules);
    assert_eq!((home(), path()), (RAN, RAN));
    let early = || start("jps.exe", "JAVA_TOOL_OPTIONS", "-javaagent:agent.dat");
    assert_eq!(early(), RAN);

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    for line in NODE.iter().chain(&JAVA) {
        shell.must_run(&full(line));
    }
    for line in TOOLS {
        shell.works(&full(line));
    }
    // These get approval, but not what they load.
    let away = |name: &str| (folder.path().join(name), folder.path().join("away"));
    let (helper, elsewhere) = away("node_modules");
    fs::rename(&helper, &elsewhere).unwrap();
    assert_ne!(shell.run("node.exe loads.js"), RAN);
    assert_ne!(shell.run("node.exe dotted.js"), RAN);
    for (script, _) in OTHER_FOLDERS {
        assert_ne!(shell.run(&format!("node.exe {script}.js")), RAN);
    }
    fs::rename(&elsewhere, &helper).unwrap();
    lab.learn_postgres().await;
    for seen in ["\\good.js", "\\goodbin", "\\good.jar", "\\Good.java"] {
        lab.sees(seen).await;
    }
    everything_reported(&lab).await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        for other in [
            "\\bad",
            "evil",
            "docx",
            "data.json",
            "\\kept\\",
            "\\other\\",
            "agent.dat",
            ".name",
        ] {
            assert!(!shown.contains(other), "{shown}");
        }
    }
    let kept = folder.path().join("kept");
    println!("  Node keeps compiled copies: {}", kept.is_dir());
    lab.approve_all().await;
    // This opens so many files that the list would not show the others.
    shell.works("cmd.exe /c npm.cmd ls --all --global");
    everything_reported(&lab).await;
    let mut kinds = BTreeMap::<String, u32>::new();
    for file in lab.unapproved().await {
        let ending = Path::new(file["path"].as_str().unwrap()).extension();
        let ending = ending.unwrap_or_default().to_string_lossy();
        *kinds.entry(ending.into()).or_default() += 1;
    }
    println!("  the files of npm by their ending: {kinds:?}");
    lab.approve_all().await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    for line in NODE.iter().chain(&JAVA) {
        shell.must_run(&full(line));
    }
    for line in NODE_REFUSED.iter().chain(&JAVA_REFUSED).chain(&[other]) {
        shell.must_not_run(&full(line));
    }

    for line in TOOLS {
        shell.works(&full(line));
    }
    shell.works("cmd.exe /c npm.cmd ls --all --global");
    shell.must_not_run(&full(TOOL_REFUSED));
    let remote = "jar.exe -J-Dcom.sun.management.jmxremote.port=9 tf good.jar";
    assert_ne!(shell.run(&full(remote)), Some(0));

    println!("Refused at the start");
    for line in NODE_NOT_STARTED.iter().chain(&JAVA_NOT_STARTED) {
        assert_eq!(shell.run(&full(line)), None, "{line}");
        println!("  refused: {line}");
    }

    println!("From the environment");
    assert_ne!(early(), RAN);
    assert_eq!(preload(), None);
    assert_ne!(home(), RAN);
    assert_eq!(path(), None);
    let options = "--max-old-space-size=500 -r ./empty.js";
    assert_eq!(start("node.exe good.js", "NODE_OPTIONS", options), RAN);
    let line = "java.exe -cp good.jar Main";
    assert_eq!(start(line, "JAVA_TOOL_OPTIONS", "-Dx=y"), RAN);
    let debugger = "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n";
    assert_eq!(start(line, "JAVA_TOOL_OPTIONS", debugger), None);
    assert_eq!(start(line, "JDK_JAVA_OPTIONS", "@words.txt"), None);

    println!("Refused, or without a rule:");
    lab.sees("\\bad.js").await;
    // The archive is reported under one of its two names.
    lab.sees("\\bad\\Main.class").await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        println!("  {}", shown.chars().take(150).collect::<String>());
        assert!(!shown.contains("\\kept\\"), "{shown}");
    }
    println!(
        "Problem reported: {}",
        admin.get("devices").await[0]["last_error"]
    );

    println!("The agent is killed");
    drop(running);
    until("blocking stops", PATIENCE, async || {
        shell.run("node.exe bad.js") == RAN
    })
    .await;
}
