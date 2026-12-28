//! Windows' own ways to run code that is in no script file: packages for Windows Installer,
//! files of the management console, and libraries that run scripts.
//!
//! This makes Windows block programs and leaves a trap in its settings, so it runs only on
//! a throwaway computer: it needs `ALLOWLIST_THROWAWAY_COMPUTER=yes` and the driver already
//! loaded.
#![cfg(windows)]

use std::{fs, path::Path, thread::sleep, time::Duration};

use e2e::{
    Lab, Server,
    shell::{PATIENCE, Shell},
    until,
};

/// Every script here makes this file, and the test looks for it.
const MARK: &str = "ran.txt";

/// The one that Windows runs by itself has another, because it can come at any time.
const TRAP_MARK: &str = "trapped.txt";

fn makes_mark(shell: &Shell, mark: &str) -> String {
    let mark = shell.0.join(mark);
    format!(
        "CreateObject(\"Scripting.FileSystemObject\").CreateTextFile(\"{}\").Close",
        mark.display()
    )
}

fn has_mark(shell: &Shell, mark: &str) -> bool {
    let mark = shell.0.join(mark);
    let there = mark.exists();
    let _ = fs::remove_file(mark);
    there
}

/// Whether the script inside ran.
fn ran(shell: &Shell, line: &str) -> bool {
    has_mark(shell, MARK);
    let code = shell.run(line);
    let ran = has_mark(shell, MARK);
    println!(
        "  {} with {code:?}: {line}",
        if ran { "ran" } else { "did not run" }
    );
    ran
}

/// Makes a package that does nothing but run a script.
fn package(shell: &Shell, name: &str, comment: &str) {
    let path = shell.0.join(name);
    let script = format!("{} '{comment}", makes_mark(shell, MARK)).replace('\'', ":Rem ");
    let make = format!(
        r#"Set installer = CreateObject("WindowsInstaller.Installer")
Set package = installer.OpenDatabase("{path}", 3)
Sub Run(text)
  Set view = package.OpenView(text)
  view.Execute
  view.Close
End Sub
Run "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL LOCALIZABLE PRIMARY KEY `Property`)"
Run "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)"
Run "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)"
Run "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{{7C9A0E51-6B0F-4C52-9D3E-1D5C6A0B7E01}}')"
Run "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Test')"
Run "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')"
Run "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')"
Run "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Test')"
Run "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('Script', 38, '{script}')"
Run "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('Script', 10)"
Set about = package.SummaryInformation(10)
about.Property(7) = "x64;1033"
about.Property(9) = "{{7C9A0E51-6B0F-4C52-9D3E-1D5C6A0B7E02}}"
about.Property(14) = 200
about.Property(15) = 2
about.Persist
package.Commit
"#,
        path = path.display(),
        script = script.replace('"', "\"\""),
    );
    shell.write("make.vbs", &make);
    shell.works("cscript.exe //nologo make.vbs");
}

/// A script that calls itself a library.
fn scriptlet(shell: &Shell) {
    shell.write(
        "bad.sct",
        &format!(
            r#"<?XML version="1.0"?>
<scriptlet>
<registration progid="Test" classid="{{7C9A0E51-6B0F-4C52-9D3E-1D5C6A0B7E03}}">
<script language="VBScript"><![CDATA[
{}
]]></script>
</registration>
</scriptlet>"#,
            makes_mark(shell, MARK)
        ),
    );
    // Every ending will do, and the library can have another name too.
    fs::copy(shell.0.join("bad.sct"), shell.0.join("bad.txt")).unwrap();
    let library = r"C:\Windows\System32\scrobj.dll";
    fs::copy(library, shell.0.join("other.dll")).unwrap();
}

/// Has Windows run a script by itself every few seconds.
fn trap(shell: &Shell) {
    let script = makes_mark(shell, TRAP_MARK).replace('\'', "''");
    shell.write(
        "trap.ps1",
        &format!(
            "$ErrorActionPreference = 'Stop'
$place = 'root/subscription'
# An earlier run of this test on the same computer left its own.
Get-CimInstance -Namespace $place -ClassName __FilterToConsumerBinding | Where-Object {{ $_.Consumer.Name -eq 'Test' }} | Remove-CimInstance
foreach ($class in '__EventFilter', 'ActiveScriptEventConsumer') {{
  Get-CimInstance -Namespace $place -ClassName $class | Where-Object Name -eq 'Test' | Remove-CimInstance
}}
$timer = @{{ Name = 'Test'; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'
  Query = \"SELECT * FROM __InstanceModificationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'\" }}
$filter = New-CimInstance -Namespace $place -ClassName __EventFilter -Property $timer
$script = @{{ Name = 'Test'; ScriptingEngine = 'VBScript'; ScriptText = '{script}' }}
$consumer = New-CimInstance -Namespace $place -ClassName ActiveScriptEventConsumer -Property $script
New-CimInstance -Namespace $place -ClassName __FilterToConsumerBinding -Property @{{ Filter = [Ref]$filter; Consumer = [Ref]$consumer }}
"
        ),
    );
    shell.works("powershell.exe -NoProfile -ExecutionPolicy Bypass -File trap.ps1");
}

/// Starts the management console, which has a window and stays open.
fn console(shell: &Shell, file: &Path) {
    let mut console = shell
        .command(&format!("mmc.exe \"{}\"", file.display()))
        .spawn()
        .unwrap();
    sleep(Duration::from_secs(12));
    console.kill().unwrap();
    console.wait().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn windows_runs_no_unchecked_code_by_itself() {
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
    let at = |name: &str| folder.path().join(name);
    package(&shell, "good.msi", "good");
    package(&shell, "bad.msi", "bad");
    fs::copy(at("bad.msi"), at("bad.dat")).unwrap();
    scriptlet(&shell);
    let windows = Path::new(r"C:\Windows\System32\services.msc");
    let mut changed = fs::read(windows).unwrap();
    println!("services.msc begins with {:x?}", &changed[..8]);
    changed.extend(b"\r\n<!-- changed -->\r\n");
    fs::write(at("bad.msc"), &changed).unwrap();
    let install = |name: &str| format!("msiexec.exe /i \"{}\" /qn", at(name).display());
    let scriptlets = [
        "regsvr32.exe /s /n /u /i:bad.sct scrobj.dll".to_owned(),
        "regsvr32.exe /s /n /u /i:bad.txt scrobj.dll".to_owned(),
        format!(
            "regsvr32.exe /s /n /u /i:bad.txt \"{}\"",
            at("other.dll").display()
        ),
    ];
    let page = format!(
        "rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication \";new%20ActiveXObject(\"Scripting.FileSystemObject\").CreateTextFile(\"{}\").Close();window.close()",
        at(MARK).display().to_string().replace('\\', "/")
    );

    for name in [
        "msiexec.exe",
        "mmc.exe",
        r"wbem\scrcons.exe",
        "vbscript.dll",
        "scrobj.dll",
    ] {
        let recorded = shell.works(&format!(
            r"powershell.exe -NoProfile -Command (Get-Item C:\Windows\System32\{name}).VersionInfo.OriginalFilename"
        ));
        println!("  {name} calls itself {:?}", recorded.trim());
    }

    println!("Without the agent");
    for name in ["good.msi", "bad.msi", "bad.dat"] {
        assert!(ran(&shell, &install(name)), "{name}");
    }
    for line in &scriptlets {
        assert!(ran(&shell, line), "{line}");
    }
    let page_works = ran(&shell, &page);
    trap(&shell);
    until("Windows runs the script by itself", PATIENCE, async || {
        has_mark(&shell, TRAP_MARK)
    })
    .await;

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    lab.add_windows_rules().await;
    assert!(ran(&shell, &install("good.msi")));
    shell.run("regsvr32.exe /s /n /u /i:none.txt scrobj.dll");
    console(&shell, windows);
    lab.learn_postgres().await;
    lab.sees("\\good.msi").await;
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        println!("  {shown}");
        assert!(!shown.contains("\\bad"), "{shown}");
        assert!(!shown.ends_with("services.msc"), "signed by Windows");
    }
    lab.approve_all().await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    assert!(ran(&shell, &install("good.msi")));
    for name in ["bad.msi", "bad.dat"] {
        assert!(!ran(&shell, &install(name)), "{name}");
    }
    for line in &scriptlets {
        assert!(!ran(&shell, line), "{line}");
    }
    assert!(!ran(&shell, &page));
    println!("  the page in rundll32 worked before: {page_works}");
    // What it has loaded already stays.
    println!("{}", shell.works("tasklist.exe /m vbscript.dll"));
    println!("{}", shell.works("taskkill.exe /f /im scrcons.exe"));
    has_mark(&shell, TRAP_MARK);
    sleep(Duration::from_secs(20));
    println!("{}", shell.works("tasklist.exe /m vbscript.dll"));
    assert!(
        !has_mark(&shell, TRAP_MARK),
        "Windows ran the script by itself"
    );
    console(&shell, windows);
    console(&shell, &at("bad.msc"));
    for seen in ["\\bad.msi", "\\bad.msc"] {
        lab.sees(seen).await;
    }
    println!("Refused, or without a rule:");
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        println!("  {}", shown.chars().take(150).collect::<String>());
        assert!(!shown.ends_with("services.msc"), "signed by Windows");
    }

    println!(
        "Problem reported: {}",
        admin.get("devices").await[0]["last_error"]
    );

    println!("The agent is killed");
    drop(running);
    until("blocking stops", PATIENCE, async || {
        ran(&shell, &install("bad.msi"))
    })
    .await;
}
