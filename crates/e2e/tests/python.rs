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
            out.write(text)
    archive(f"{name}.pyz", text)
    py_compile.compile(f"{name}.py", cfile=f"{name}.pyc")
    maker = ScriptMaker(".", ".")
    # The original is in the same folder, which would count as made already.
    maker.force = True
    maker.make(f"{name}_tool.py")

archive("bad.txt", "import sys; sys.exit(7)")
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

const LEARNED: [&str; 9] = [
    "python.exe good.py",
    "python.exe -I -u good.py more words",
    "pythonw.exe good.pyw",
    "python.exe good.pyz",
    "python.exe good.pyc",
    "python.exe good_tool.exe",
    "good_tool.exe",
    "python.exe -m good",
    "python.exe several.py",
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
    let code = "python.exe -c \"import sys; sys.exit(7)\"";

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
    lab.learn_postgres().await;
    // A file with the same contents as another is not reported again.
    for seen in ["\\good.py", "good.pyz", "good.pyc", "\\cached.py"] {
        lab.sees(seen).await;
    }
    everything_reported(&lab).await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        assert!(!shown.contains("__pycache__"), "{shown}");
        assert!(!shown.contains("\\bad"), "{shown}");
    }
    lab.approve_all().await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    time_starts("blocking");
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
    ] {
        shell.must_not_run(line);
    }
    assert_eq!(notes_line("good.py"), Some(7));
    assert_ne!(notes_line("bad.py"), Some(7));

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
    let here = folder.path().to_str().unwrap();
    assert_eq!(start("python.exe good.py", "PYTHONPATH", here), Some(7));
    for (name, value) in [("PYTHONPATH", "bad.txt"), ("PYTHONINSPECT", "1")] {
        assert_eq!(start("python.exe ends.py", name, value), None, "{name}");
        println!("  refused: {name}={value}");
    }
    // An archive with a usual name is checked when Python opens it.
    let code = start("python.exe reads_path.py", "PYTHONPATH", "bad.pyz");
    println!("  refused with {code:?}: PYTHONPATH=bad.pyz");
    assert_ne!(code, Some(7));

    println!("Refused, or without a rule:");
    lab.sees("\\bad.py").await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        println!("  {}", shown.chars().take(150).collect::<String>());
        assert!(!shown.contains("__pycache__"), "{shown}");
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
