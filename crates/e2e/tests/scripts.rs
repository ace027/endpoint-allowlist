//! Scripts, and the usual ways of slipping one past, on a real Windows.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer:
//! it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already loaded.
#![cfg(windows)]

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use e2e::{Lab, Server, until};

const PATIENCE: Duration = Duration::from_secs(60);
const POWERSHELLS: [&str; 2] = ["powershell.exe", "pwsh.exe"];
const PLAIN: &str = "-NoProfile -ExecutionPolicy Bypass";
/// What every script here exits with when it runs.
const RAN: Option<i32> = Some(7);

/// Works inside one folder, so that scripts can be named without a path.
struct Shell<'a>(&'a Path);

impl Shell<'_> {
    fn command(&self, line: &str) -> Command {
        use std::os::windows::process::CommandExt;
        let (program, arguments) = line.split_once(' ').unwrap_or((line, ""));
        let local = self.0.join(program);
        let program = if local.is_file() {
            local
        } else {
            program.into()
        };
        let mut command = Command::new(program);
        command.raw_arg(arguments).current_dir(self.0);
        // Set by PowerShell 7 for itself, and wrong for the older one.
        command.env_remove("PSModulePath").stdin(Stdio::null());
        command
    }

    /// The exit code, or `None` when Windows refused to start the program.
    fn run(&self, line: &str) -> Option<i32> {
        let started = self.command(line).stdout(Stdio::null()).spawn();
        let mut child = match started {
            Ok(child) => child,
            Err(error) if error.raw_os_error() == Some(5) => return None,
            Err(error) => panic!("{line}: {error}"),
        };
        wait(&mut child, line)
    }

    fn must_run(&self, line: &str) {
        assert_eq!(self.run(line), RAN, "{line}");
        println!("  ran: {}", &line[..line.len().min(100)]);
    }

    fn must_not_run(&self, line: &str) {
        let code = self.run(line);
        assert_ne!(code, RAN, "{line}");
        println!("  refused with {code:?}: {}", &line[..line.len().min(100)]);
    }

    fn write(&self, name: &str, contents: &str) {
        fs::write(self.0.join(name), contents).unwrap();
    }

    fn works(&self, line: &str) -> String {
        let output = self.command(line).output().unwrap();
        let shown = String::from_utf8_lossy(&output.stdout).into_owned();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{line}: {shown}{errors}");
        shown
    }
}

/// A program that shows a window instead of ending is stopped after a while.
fn wait(child: &mut Child, line: &str) -> Option<i32> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        if started.elapsed() > PATIENCE {
            child.kill().unwrap();
            child.wait().unwrap();
            println!("  still open after a minute: {line}");
            return Some(-1);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// An HTA cannot set an exit code, so it leaves a file behind.
fn hta(name: &str) -> String {
    format!(
        r#"<script language="VBScript">
CreateObject("Scripting.FileSystemObject").CreateTextFile("{name}.ran").Close
window.close
</script>"#
    )
}

/// Every kind of script. `note` makes the contents, and so the hash, unique.
fn write_scripts(shell: &Shell, name: &str, note: &str) {
    shell.write(&format!("{name}.ps1"), &format!("# {note}\r\nexit 7\r\n"));
    shell.write(
        &format!("{name}.psm1"),
        &format!("# {note}\r\n[Environment]::Exit(7)\r\n"),
    );
    for ending in ["bat", "cmd"] {
        let text = format!("@rem {note} {ending}\r\n@exit 7\r\n");
        shell.write(&format!("{name}.{ending}"), &text);
    }
    shell.write(
        &format!("{name}.vbs"),
        &format!("' {note}\r\nWScript.Quit 7\r\n"),
    );
    shell.write(
        &format!("{name}.js"),
        &format!("// {note}\r\nWScript.Quit(7);\r\n"),
    );
    shell.write(&format!("{name}.hta"), &hta(name));
}

/// The command lines that run the scripts called `name`.
fn ways(name: &str) -> Vec<String> {
    let mut ways = vec![
        format!("cmd.exe /c {name}.bat"),
        format!("cmd.exe /c {name}.cmd"),
        format!("cscript.exe //nologo {name}.vbs"),
        format!("cscript.exe //nologo {name}.js"),
        format!("wscript.exe //b {name}.vbs"),
    ];
    for shell in POWERSHELLS {
        ways.push(format!("{shell} {PLAIN} -File {name}.ps1"));
    }
    ways
}

fn runs_hta(shell: &Shell, name: &str) -> bool {
    let page = shell.0.join(format!("{name}.hta"));
    shell.run(&format!("mshta.exe \"{}\"", page.display()));
    shell.0.join(format!("{name}.ran")).exists()
}

fn long_command() -> String {
    format!(
        "powershell.exe {PLAIN} -Command \"exit 7 #{}\"",
        "x".repeat(30_000)
    )
}

/// Adds a code signing certificate that this computer trusts, and signs.
fn sign(shell: &Shell, names: &[&str]) {
    let files = names.join(",");
    shell.write(
        "sign.ps1",
        &format!(
            "$ErrorActionPreference = 'Stop'
$made = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Script Test' -CertStoreLocation Cert:\\LocalMachine\\My
Export-Certificate -Cert $made -FilePath test.cer | Out-Null
Import-Certificate test.cer -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null
foreach ($file in '{}') {{
    $signed = Set-AuthenticodeSignature $file $made
    if ($signed.Status -ne 'Valid') {{ throw $signed.StatusMessage }}
}}",
            files.replace(',', "','")
        ),
    );
    shell.works(&format!("powershell.exe {PLAIN} -File sign.ps1"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn scripts_need_approval_however_they_are_started() {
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
    write_scripts(&shell, "good", "approved");
    let source = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    fs::copy(source, folder.path().join("notes.exe")).unwrap();
    for name in ["signed.ps1", "signed-later.ps1", "signed-changed.ps1"] {
        shell.write(name, &format!("# {name}\r\nexit 7\r\n"));
    }
    sign(
        &shell,
        &["signed.ps1", "signed-later.ps1", "signed-changed.ps1"],
    );
    // A shell that is already open when the agent starts.
    let mut early = shell
        .command(&format!(
            "powershell.exe {PLAIN} -Command \"while (-not (Test-Path go)) {{ Start-Sleep -Milliseconds 200 }}; & .\\early.ps1\""
        ))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));

    println!("Learning");
    let time_starts = |what: &str| {
        let started = Instant::now();
        for _ in 0..50 {
            shell.run("cmd.exe /c exit");
        }
        println!(
            "  {what}: {:.1} ms a start",
            started.elapsed().as_secs_f32() * 20.0
        );
    };
    time_starts("without the agent");
    let mut running = Command::new(e2e::agent_program())
        .arg("--dir")
        .arg(agent.folder.path())
        .arg("run")
        .spawn()
        .unwrap();
    lab.settled("watching").await;
    time_starts("watched");
    let learned = ways("good");
    for line in &learned {
        shell.must_run(line);
    }
    assert!(runs_hta(&shell, "good"));
    shell.must_run(&format!("powershell.exe {PLAIN} -Command \"exit 7\""));
    shell.must_run(&long_command());
    shell.must_run(&format!("notes.exe {PLAIN} -File good.ps1"));
    shell.must_run(&format!("powershell.exe {PLAIN} -File signed.ps1"));
    shell.write("calls.ps1", ". .\\bad.ps1\r\nexit 1\r\n");
    shell.write("imports.ps1", "Import-Module .\\bad.psm1\r\nexit 1\r\n");
    shell.run(&format!("powershell.exe {PLAIN} -File calls.ps1"));
    shell.run(&format!("powershell.exe {PLAIN} -File imports.ps1"));
    server.connect_again().await;
    for seen in [
        "good.ps1",
        "good.bat",
        "good.vbs",
        "good.js",
        "good.hta",
        "imports.ps1",
    ] {
        lab.sees(seen).await;
    }
    lab.sees("-Command \"exit 7\"").await;
    lab.approve_all().await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    time_starts("blocking");
    // Written now, so nothing about them was learned.
    write_scripts(&shell, "bad", "not approved");
    shell.write(
        "bad.hta",
        &hta("bad").replace("window.close", "window.close ' bad"),
    );
    for line in &learned {
        shell.must_run(line);
    }
    for line in ways("bad") {
        shell.must_not_run(&line);
    }
    fs::remove_file(folder.path().join("good.ran")).unwrap();
    assert!(runs_hta(&shell, "good"));
    assert!(!runs_hta(&shell, "bad"));
    let text = fs::read_to_string(folder.path().join("bad.ps1")).unwrap();
    assert!(text.contains("not approved"), "other programs may read it");

    println!("Under another name");
    fs::copy(
        folder.path().join("good.ps1"),
        folder.path().join("moved.ps1"),
    )
    .unwrap();
    shell.must_run(&format!("powershell.exe {PLAIN} -File moved.ps1"));
    shell.must_run(&format!("notes.exe {PLAIN} -File good.ps1"));
    shell.must_not_run(&format!("notes.exe {PLAIN} -File bad.ps1"));
    shell.write("evil.txt", "exit 7\r\n");
    shell.write("evil.txt:s.ps1", "exit 7\r\n");
    shell.write("evil.txt:s.vbs", "WScript.Quit 7\r\n");
    shell.write("evil.txt:s.bat", "@exit 7\r\n");
    shell.write("long name.batch", "@exit 7\r\n");
    shell.write("long name.vbsx", "WScript.Quit 7\r\n");
    shell.write("long name.ps1x", "exit 7\r\n");
    for link in [
        "mklink link.ps1 evil.txt",
        "mklink link.cmd evil.txt",
        "mklink /h hard.ps1 evil.txt",
        "mklink /j folder .",
    ] {
        shell.works(&format!("cmd.exe /c {link}"));
    }
    for name in [
        "link.ps1",
        "hard.ps1",
        "evil.txt:s.ps1",
        "folder\\bad.ps1",
        "BAD.PS1",
    ] {
        for host in POWERSHELLS {
            shell.must_not_run(&format!("{host} {PLAIN} -File {name}"));
        }
    }
    shell.must_run(&format!("powershell.exe {PLAIN} -File folder\\good.ps1"));
    for name in ["link.cmd", "evil.txt:s.bat", "folder\\bad.bat", "bad"] {
        shell.must_not_run(&format!("cmd.exe /c {name}"));
    }
    shell.must_not_run("cscript.exe //nologo evil.txt:s.vbs");
    let short = shell.works("cmd.exe /c dir /x");
    let short: Vec<&str> = short
        .split_whitespace()
        .filter(|name| name.starts_with("LONGNA~"))
        .collect();
    println!("  short names: {short:?}");
    assert_eq!(short.len(), 3, "the disk keeps short names");
    for name in short {
        shell.must_not_run(&match name.rsplit('.').next().unwrap() {
            "BAT" => format!("cmd.exe /c {name}"),
            "VBS" => format!("cscript.exe //nologo {name}"),
            _ => format!("powershell.exe {PLAIN} -File {name}"),
        });
    }

    println!("Without a script file");
    shell.must_run(&format!("powershell.exe {PLAIN} -Command \"exit 7\""));
    shell.must_run(&long_command());
    for line in [
        format!("powershell.exe {PLAIN} -Command \"exit 7 \""),
        format!("powershell.exe {PLAIN} -Command exit 7"),
        // "exit 7"
        format!("powershell.exe {PLAIN} -EncodedCommand ZQB4AGkAdAAgADcA"),
        format!("powershell.exe {PLAIN} -Command \"iex (gc evil.txt)\""),
        format!("pwsh.exe {PLAIN} -Command \"exit 7\"").replace("Bypass", "bypass"),
        format!("notes.exe {PLAIN} -c \"exit 7\""),
        "cscript.exe //nologo //e:vbscript evil.txt".into(),
        "mshta.exe vbscript:Execute(\"window.close\")".into(),
    ] {
        assert_eq!(shell.run(&line), None, "{line}");
        println!("  refused: {line}");
    }
    let piped = shell
        .command("powershell.exe -NoProfile -")
        .stdin(Stdio::piped())
        .spawn();
    assert_eq!(piped.unwrap_err().raw_os_error(), Some(5));

    println!("From inside an approved script");
    shell.must_not_run(&format!("powershell.exe {PLAIN} -File calls.ps1"));
    shell.must_not_run(&format!("powershell.exe {PLAIN} -File imports.ps1"));

    println!("Signed scripts");
    shell.must_run(&format!("powershell.exe {PLAIN} -File signed-later.ps1"));
    let changed = folder.path().join("signed-changed.ps1");
    let text = fs::read(&changed).unwrap();
    fs::write(&changed, [b"# more\r\n", &text[..]].concat()).unwrap();
    shell.must_not_run(&format!("powershell.exe {PLAIN} -File signed-changed.ps1"));

    println!("A changed script");
    let good = folder.path().join("good.bat");
    let text = fs::read(&good).unwrap();
    let mut file = fs::OpenOptions::new().append(true).open(&good).unwrap();
    file.write_all(b"@rem more\r\n").unwrap();
    drop(file);
    shell.must_not_run("cmd.exe /c good.bat");
    fs::write(&good, text).unwrap();
    shell.must_run("cmd.exe /c good.bat");

    println!("A shell that was open before the agent");
    shell.write("early.ps1", "# early\r\n[Environment]::Exit(7)\r\n");
    shell.write("go", "");
    assert_ne!(wait(&mut early, "early"), RAN);

    println!("Refused, or without a rule:");
    lab.sees("early.ps1").await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        println!("  {}", shown.chars().take(150).collect::<String>());
    }
    println!(
        "Problem reported: {}",
        admin.get("devices").await[0]["last_error"]
    );

    println!("The agent is killed");
    running.kill().unwrap();
    running.wait().unwrap();
    until("blocking stops", PATIENCE, async || {
        shell.run("cmd.exe /c bad.bat") == RAN
    })
    .await;
}
