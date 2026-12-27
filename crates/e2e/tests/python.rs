//! Python scripts, and the usual ways of slipping one past, on a real Windows.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes`, the driver already loaded, and Python.
#![cfg(windows)]

use std::{
    fs,
    process::Stdio,
    time::{Duration, Instant},
};

use e2e::{
    Lab, Server,
    shell::{PATIENCE, Shell},
    until,
};

/// Makes what the test needs before anything is watched.
const PREPARE: &str = r##"
import os, py_compile, shutil, sys, zipfile
from pip._vendor.distlib.scripts import ScriptMaker

def archive(name, text):
    with zipfile.ZipFile(name, "a") as file:
        file.writestr("__main__.py", text)
        file.writestr("packed.py", text)

for name in ["good", "bad"]:
    text = f"#!python\nimport sys\n# {name}\nsys.exit(7)\n"
    for file in [f"{name}.py", f"{name}.pyw", f"{name}_tool.py"]:
        with open(file, "w") as out:
            # A file with the same contents as another could be reported under either name.
            out.write(f"{text}# {file}\n")
    archive(f"{name}.pyz", text)
    py_compile.compile(f"{name}.py", cfile=f"{name}.pyc")
    maker = ScriptMaker(".", ".")
    # The original is in the same folder, which would count as made already.
    maker.force = True
    maker.make(f"{name}_tool.py")

# Python finds its way into this one from below as well, as if it was a folder.
with zipfile.ZipFile("bad.txt", "w") as file:
    for name in ["__main__", "packed", "inside.py/__main__", "inside.zip/packed"]:
        file.writestr(f"{name}.py", "import sys; sys.exit(7)")
# Many documents are archives as well.
with zipfile.ZipFile("letter.docx", "w") as file:
    file.writestr("word/document.xml", "x" * 100_000)
os.symlink("letter.docx", "link.docx")
# Two names for one file, and one that looks like a script only when it is short.
for name in ["evil.txt", "long name.pywx"]:
    with open(name, "w") as out:
        out.write("import sys; sys.exit(7)")
os.link("evil.txt", "evil.py")
os.mkdir("many")
for number in range(500):
    with open(f"many/{number}.dat", "w") as out:
        out.write("x" * 5000)
# A compiled copy without an original.
os.mkdir("lone")
os.mkdir("lone/__pycache__")
py_compile.compile("bad.py", cfile="lone/__pycache__/lone.pyc", dfile="lone.py")
# A signed program with an archive behind it.
shutil.copy(sys.executable, "signed.exe")
archive("signed.exe", "import sys; sys.exit(7)")
os.mkdir("folder")
shutil.copy("bad.py", "folder/__main__.py")
# The interpreter under another name. It needs the libraries beside it.
shutil.copy(sys.executable, os.path.join(os.path.dirname(sys.executable), "notes.exe"))
# A compiled copy that differs from its original, and that Python does not doubt.
with open("cached.py", "w") as out:
    out.write("CODE = 1\n")
py_compile.compile("cached.py", invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
with open("cached.py", "w") as out:
    out.write("CODE = 7\n")
print(sys.version)
print(sys.executable)
"##;

const SEVERAL: &str = "import multiprocessing, sys
def work(number):
    return number + 1
if __name__ == '__main__':
    with multiprocessing.Pool(2) as pool:
        sys.exit(pool.map(work, [6])[0])
";

/// Reads what is not Python, and tells how long many first looks take.
const READS: &str = "import sys, time
for name in ['letter.docx', 'link.docx', 'evil.txt']:
    open(name, 'rb').read()
started = time.perf_counter()
for number in range(500):
    open(f'many/{number}.dat', 'rb').read()
print(f'  500 other files read in {(time.perf_counter() - started) * 1000:.0f} ms', flush=True)
sys.exit(7)
";

const LEARNED: [&str; 10] = [
    "python.exe good.py",
    "python.exe -I -u good.py more words",
    "pythonw.exe good.pyw",
    "python.exe good.pyz",
    "python.exe good.pyc",
    "python.exe good_tool.exe",
    "good_tool.exe",
    "python.exe -m good",
    "python.exe several.py",
    "python.exe reads.py",
];

/// Starts of Python differ in many small files, which arrive in several reports.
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn python_needs_approval_however_it_gets_its_code() {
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
    shell.write("prepare.py", PREPARE);
    let told = shell.works("python.exe prepare.py");
    print!("{told}");
    let python = told.lines().last().unwrap();
    let notes = std::path::Path::new(python).with_file_name("notes.exe");
    for name in ["python.exe", "pythonw.exe"] {
        let recorded = shell.works(&format!(
            "powershell.exe -NoProfile -Command \"(Get-Command {name}).FileVersionInfo.OriginalFilename\""
        ));
        println!("  {name} calls itself {}", recorded.trim());
    }
    shell.write("several.py", SEVERAL);
    shell.write(
        "uses_cache.py",
        "import cached, sys\nsys.exit(cached.CODE)\n",
    );
    shell.write("imports.py", "import bad\n");
    shell.write("reads_path.py", "import packed\n");
    shell.write("ends.py", "");
    shell.write("reads.py", READS);
    let code = "python.exe -c \"import sys; sys.exit(7)\"";

    let start = |line: &str, name: &str, value: &str| {
        let mut command = shell.command(line);
        command.env(name, value).stdin(Stdio::null());
        match command.status() {
            Ok(status) => status.code(),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(5), "{name}={value}");
                None
            }
        }
    };
    // An archive with a name that says nothing, and the ways into it. The last one is a
    // place that everybody may write to.
    let version = told.split(' ').next().unwrap();
    let version = version.rsplitn(2, '.').last().unwrap();
    let key = format!(r"HKCU\Software\Python\PythonCore\{version}\PythonPath\Test");
    let archive = folder.path().join("bad.txt");
    let ways_in = || {
        let below = format!(r"{}\inside.zip", archive.display());
        let archive = archive.to_str().unwrap();
        let mut codes = vec![
            start(r"python.exe bad.txt\inside.py", "OTHER", ""),
            start("python.exe reads_path.py", "PYTHONPATH", archive),
            start("python.exe reads_path.py", "PYTHONPATH", &below),
        ];
        shell.works(&format!("reg.exe add {key} /ve /d {archive} /f"));
        codes.push(start("python.exe reads_path.py", "OTHER", ""));
        shell.works(&format!("reg.exe delete {key} /f"));
        codes
    };
    assert_eq!(ways_in(), [Some(7); 4], "all of them work");
    // This one shows what it prints.
    let reads = || assert_eq!(start("python.exe reads.py", "OTHER", ""), Some(7));
    reads();

    println!("Learning");
    let time_starts = |what: &str| {
        let started = Instant::now();
        for _ in 0..20 {
            shell.run("python.exe good.py");
        }
        println!(
            "  {what}: {:.0} ms a start",
            started.elapsed().as_secs_f32() * 50.0
        );
    };
    time_starts("without the agent");
    let running = agent.start();
    lab.settled("watching").await;
    time_starts("watched");
    reads();
    for line in LEARNED {
        shell.must_run(line);
    }
    shell.must_run(code);
    let notes_line = |script: &str| {
        let mut command = std::process::Command::new(&notes);
        command.arg(script).current_dir(folder.path());
        command.status().ok().and_then(|status| status.code())
    };
    assert_eq!(notes_line("good.py"), Some(7));
    assert_eq!(
        shell.run("python.exe uses_cache.py"),
        Some(1),
        "Python believes its cache"
    );
    // The scripts get approval, but not what they load.
    let away = ["py", "pyw", "pyc"].map(|end| (format!("bad.{end}"), format!("away.{end}_")));
    let path = |name: &str| folder.path().join(name);
    for (name, other) in &away {
        fs::rename(path(name), path(other)).unwrap();
    }
    shell.run("python.exe imports.py");
    shell.run("python.exe reads_path.py");
    shell.run("python.exe ends.py");
    for (name, other) in &away {
        fs::rename(path(other), path(name)).unwrap();
    }
    shell.must_run(r"python.exe lone\__pycache__\lone.pyc");
    lab.learn_postgres().await;
    // A file with the same contents as another is not reported again.
    for seen in [
        "\\good.py",
        "good.pyz",
        "good.pyc",
        "\\cached.py",
        "lone.pyc",
    ] {
        lab.sees(seen).await;
    }
    everything_reported(&lab).await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        assert!(
            !shown.contains("__pycache__") || shown.contains("lone"),
            "{shown}"
        );
        for other in ["\\bad", "docx", "evil", ".dat"] {
            assert!(!shown.contains(other), "{shown}");
        }
    }
    lab.approve_all().await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    time_starts("blocking");
    reads();
    for line in LEARNED {
        shell.must_run(line);
    }
    shell.must_run(code);
    shell.must_run("python.exe -m good --other words");
    for line in [
        "python.exe bad.py",
        "python.exe -I bad.py",
        "pythonw.exe bad.pyw",
        "python.exe bad.pyz",
        "python.exe bad.pyc",
        "python.exe bad_tool.exe",
        "bad_tool.exe",
        "python.exe signed.exe",
        "python.exe -m bad",
        "python.exe -m folder",
        "python.exe imports.py",
        "python.exe evil.py",
        r"python.exe lone\__pycache__\lone.pyc",
    ] {
        shell.must_not_run(line);
    }
    assert_eq!(notes_line("good.py"), Some(7));
    assert_ne!(notes_line("bad.py"), Some(7));

    let listed = shell.works("cmd.exe /c dir /x");
    let mut words = listed.split_whitespace();
    let short = words.find(|word| word.starts_with("LONGNA~")).unwrap();
    assert!(short.ends_with(".PYW"), "{short}");
    shell.must_not_run(&format!("python.exe {short}"));

    println!("The cache does not count");
    shell.must_run("python.exe uses_cache.py");

    println!("Refused at the start");
    for line in [
        "python.exe bad.txt",
        "python.exe folder",
        "python.exe -c \"import sys; sys.exit(7) \"",
        "python.exe -i good.py",
        "python.exe -",
        "python.exe",
        "python.exe -c \"from multiprocessing.spawn import spawn_main; spawn_main(parent_pid=1, pipe_handle=2)\" --multiprocessing-fork",
    ] {
        assert_eq!(shell.run(line), None, "{line}");
        println!("  refused: {line}");
    }

    println!("From the environment");
    let here = folder.path().to_str().unwrap();
    assert_eq!(start("python.exe good.py", "PYTHONPATH", here), Some(7));
    assert_eq!(start("python.exe ends.py", "PYTHONINSPECT", "1"), None);
    let code = start("python.exe reads_path.py", "PYTHONPATH", "bad.pyz");
    assert_ne!(code, Some(7));
    println!("An archive with another name");
    let codes = ways_in();
    println!("  refused with {codes:?}");
    assert!(!codes.contains(&Some(7)));

    println!("Refused, or without a rule:");
    lab.sees("\\bad.py").await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        println!("  {}", shown.chars().take(150).collect::<String>());
        assert!(
            !shown.contains("__pycache__") || shown.contains("lone"),
            "{shown}"
        );
    }
    println!(
        "Problem reported: {}",
        admin.get("devices").await[0]["last_error"]
    );

    println!("The agent is killed");
    drop(running);
    until("blocking stops", PATIENCE, async || {
        shell.run("python.exe bad.py") == Some(7)
    })
    .await;
    fs::remove_file(notes).unwrap();
}
