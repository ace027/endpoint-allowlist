//! Real packages for Windows Installer, with files in them, while programs are blocked.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer: it needs
//! `ALLOWLIST_THROWAWAY_COMPUTER=yes`, the driver already loaded, and WiX 3 to make packages.
#![cfg(windows)]

use std::{fs, path::Path};

use e2e::{
    Lab, Server,
    shell::{PATIENCE, Shell},
};

const FAMILY: &str = "7C9A0E51-6B0F-4C52-9D3E-1D5C6A0B7E10";
const FOLDER: &str = r"C:\Program Files\Allowlist test";
const FILES: [&str; 4] = ["read.txt", "data.zip", "library.jar", "hello.exe"];

/// Makes a package with some files, two of which are archives with code in them. It fails on
/// the way when it is told to, so that Windows has to undo everything.
fn package(shell: &Shell, name: &str, version: &str) {
    let made = format!("made{version}");
    fs::create_dir_all(shell.0.join(&made)).unwrap();
    shell.write(&format!("{made}/read.txt"), &format!("{name} {version}"));
    shell.write(&format!("{made}/inside.py"), "print(1)");
    shell.write(&format!("{made}/Inside.class"), "not really");
    shell.write(
        "archives.ps1",
        &format!(
            "Compress-Archive {made}/inside.py {made}/data.zip -Force
Compress-Archive {made}/Inside.class {made}/library.zip -Force
Move-Item {made}/library.zip {made}/library.jar -Force"
        ),
    );
    shell.works("powershell.exe -NoProfile -ExecutionPolicy Bypass -File archives.ps1");
    // Any program will do.
    let program = Path::new(env!("CARGO_BIN_EXE_sample"));
    fs::copy(program, shell.0.join(&made).join("hello.exe")).unwrap();
    let files = FILES.map(|file| {
        format!(
            r#"<Component Guid="*"><File Id="{file}" Source="{made}\{file}" KeyPath="yes"/></Component>"#
        )
    });
    let text = format!(
        r#"<?xml version="1.0"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
<Product Id="*" Name="Allowlist test" Language="1033" Version="{version}" Manufacturer="{name}" UpgradeCode="{FAMILY}">
<Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" Platform="x64"/>
<MajorUpgrade Schedule="afterInstallInitialize" DowngradeErrorMessage="There is a newer one"/>
<MediaTemplate EmbedCab="yes"/>
<Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFiles64Folder">
<Directory Id="Folder" Name="Allowlist test"/></Directory></Directory>
<ComponentGroup Id="All" Directory="Folder">{}</ComponentGroup>
<Feature Id="All"><ComponentGroupRef Id="All"/></Feature>
<CustomActionRef Id="WixFailWhenDeferred"/>
</Product></Wix>"#,
        files.concat()
    );
    shell.write(&format!("{name}.wxs"), &text);
    let wix = std::env::var("WIX").expect("WiX 3");
    for line in [
        format!(r#""{wix}bin\candle.exe" -nologo -arch x64 {name}.wxs"#),
        format!(
            r#""{wix}bin\light.exe" -nologo -sval -ext WixUtilExtension {name}.wixobj -out {name}.msi"#
        ),
    ] {
        shell.works(&format!("cmd.exe /c \"{line}\""));
    }
}

/// Runs Windows Installer and shows what went wrong, if it did.
fn msiexec(shell: &Shell, words: &str) -> i32 {
    let log = shell.0.join("installer.log");
    let _ = fs::remove_file(&log);
    let line = format!(
        "msiexec.exe {words} /qn /norestart /l*v \"{}\"",
        log.display()
    );
    let code = shell.run(&line).expect("msiexec starts");
    println!("  {code}: msiexec {words}");
    let log = fs::read(&log).unwrap_or_default();
    let log: Vec<u8> = log.into_iter().filter(|byte| *byte != 0).collect();
    let log = String::from_utf8_lossy(&log);
    let odd = |line: &&str| {
        // Notes are about messages that the package does not bring.
        let line = line.to_ascii_lowercase();
        ["error", "return value 3", "denied", "failed"]
            .iter()
            .any(|word| line.contains(word))
            && !["property(", "note: 1:", "counter to disable"]
                .iter()
                .any(|word| line.contains(word))
    };
    for line in log.lines().filter(odd).take(12) {
        println!("      {}", line.chars().take(200).collect::<String>());
    }
    code
}

fn there() -> usize {
    let is_there = |file: &&&str| Path::new(FOLDER).join(file).exists();
    FILES.iter().filter(is_there).count()
}

/// Everything that people do with a package. Returns what did not work.
fn whole_life(shell: &Shell) -> Vec<&'static str> {
    let mut wrong = vec![];
    let mut expect = |what: &'static str, works: bool| {
        if !works {
            println!("  WRONG: {what}, {} files there", there());
            wrong.push(what);
        }
    };
    let works = msiexec(shell, "/i first.msi WIXFAILWHENDEFERRED=1") == 1603;
    expect("undo a failed installation", works && there() == 0);
    let works = msiexec(shell, "/i first.msi") == 0;
    expect("install", works && there() == FILES.len());
    let works = msiexec(shell, "/fa first.msi") == 0;
    expect("write everything again", works && there() == FILES.len());
    for file in FILES {
        let _ = fs::remove_file(Path::new(FOLDER).join(file));
    }
    let works = msiexec(shell, "/fomus first.msi") == 0;
    expect("repair", works && there() == FILES.len());
    let works = msiexec(shell, "/i second.msi WIXFAILWHENDEFERRED=1") == 1603;
    expect("undo a failed upgrade", works && there() == FILES.len());
    let works = msiexec(shell, "/i second.msi") == 0;
    expect("upgrade", works && there() == FILES.len());
    let text = fs::read_to_string(Path::new(FOLDER).join("read.txt"));
    expect(
        "newer files",
        text.is_ok_and(|text| text.starts_with("second")),
    );
    let works = msiexec(shell, "/x second.msi") == 0;
    expect("remove", works && there() == 0);
    wrong
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn approved_packages_install_while_blocking() {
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
    package(&shell, "first", "1.0.0");
    package(&shell, "second", "2.0.0");
    package(&shell, "bad", "3.0.0");

    println!("Without the agent");
    assert_eq!(whole_life(&shell), [""; 0]);

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    lab.add_windows_rules().await;
    assert_eq!(whole_life(&shell), [""; 0]);
    lab.learn_postgres().await;
    lab.sees("\\second.msi").await;
    for file in lab.unapproved().await {
        println!("  {} {}", file["path"], file["signers"]);
    }
    // What another computer that never saw these packages would not have.
    let own = |path: &str| {
        ![
            "\\data.zip",
            "\\library.jar",
            "\\SourceHash",
            ".ipi",
            ".rbs",
            ".rbf",
        ]
        .iter()
        .any(|part| path.contains(part))
    };
    lab.approve(own).await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    let wrong = whole_life(&shell);
    let refused = msiexec(&shell, "/i bad.msi") != 0 && there() == 0;
    println!("Refused, or without a rule:");
    for file in lab.unapproved().await {
        println!("  {} {}", file["path"], file["signers"]);
    }
    println!(
        "Problem reported: {}",
        admin.get("devices").await[0]["last_error"]
    );
    drop(running);
    assert_eq!(wrong, [""; 0]);
    assert!(refused, "an unapproved package was installed");
}
