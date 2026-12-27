//! A real Windows in a throwaway virtual machine, which `scripts/vm/make.sh` made.

use std::{
    io::{Read, Seek, SeekFrom, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

use crate::{Lab, until};

pub const BOOT: Duration = Duration::from_secs(400);
pub const AGENT: &str = r"C:\lab\allowlist-agent.exe";
/// `sample.exe` exits with this when it is allowed to run.
pub const RAN: &str = "7";

pub struct Windows {
    pub folder: PathBuf,
}

impl Windows {
    /// The machine in the folder that `ALLOWLIST_VM` names.
    pub fn from_environment() -> Self {
        let folder = std::env::var_os("ALLOWLIST_VM").expect("set ALLOWLIST_VM");
        Self {
            folder: folder.into(),
        }
    }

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

    pub fn run(&self, line: &str) -> Output {
        self.ssh("ssh", "-p")
            .args(["Administrator@127.0.0.1", line])
            .output()
            .unwrap()
    }

    #[track_caller]
    pub fn works(&self, line: &str) -> String {
        let output = self.run(line);
        assert!(output.status.success(), "{line}: {}", text(&output));
        text(&output)
    }

    #[track_caller]
    pub fn fails(&self, line: &str) {
        let output = self.run(line);
        // 255 is SSH itself failing, which would prove nothing.
        assert!(
            !matches!(output.status.code(), Some(0 | 124 | 255) | None),
            "{line}: {:?} {}",
            output.status,
            text(&output)
        );
    }

    pub fn copy(&self, from: &[PathBuf]) {
        let output = self
            .ssh("scp", "-P")
            .args(from)
            .arg("Administrator@127.0.0.1:C:/lab/")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output));
    }

    /// What `cmd.exe` makes of starting a program: its exit code, or why not.
    pub fn start(&self, program: &str) -> String {
        let shown = text(&self.run(&format!(
            r"cmd.exe /v:on /c {program} ^& echo code !errorlevel!"
        )));
        match shown.trim().rsplit_once("code ") {
            Some((_, code)) if !shown.contains("Access is denied") => code.trim().into(),
            _ => shown.trim().into(),
        }
    }

    /// When Windows last started. `None` while it cannot be reached.
    pub fn started(&self) -> Option<String> {
        let output = self.run(
            "powershell.exe -NoProfile -Command \"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')\"",
        );
        if !output.status.success() {
            println!("  no answer, {}: {}", output.status, text(&output).trim());
        }
        output.status.success().then(|| text(&output).trim().into())
    }

    /// Restarts Windows with `how` and waits until it can be reached again.
    pub async fn restart(&self, how: impl FnOnce()) {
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

    pub async fn restart_politely(&self) {
        self.restart(|| {
            self.works("shutdown.exe /r /t 0 /f");
        })
        .await;
    }

    /// Like pressing the reset button.
    pub fn reset(&self) {
        self.tell_machine("system_reset");
    }

    /// Gives a command to the virtual machine itself.
    pub fn tell_machine(&self, command: &str) -> String {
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
    pub async fn plug_in(&self, stick: &Stick) -> char {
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

    pub async fn pull_out(&self, stick: &Stick, letter: char) {
        self.tell_machine(&format!("device_del usb-{}", stick.name));
        until(&format!("{} is gone", stick.name), BOOT, async || {
            !self.run(&format!("dir {letter}:\\")).status.success()
        })
        .await;
    }

    pub fn agent_log(&self) -> String {
        text(&self.run(r#"type "C:\Program Files\EndpointAllowlist\data\agent.log""#))
    }

    pub fn state(&self, service: &str) -> String {
        let shown = text(&self.run(&format!("sc.exe query {service}")));
        let line = shown.lines().find(|line| line.contains("STATE"));
        let state = line.and_then(|line| line.split_whitespace().last());
        state.unwrap_or(shown.trim()).into()
    }
}

/// A USB drive that the virtual machine can have. Its name is also its serial
/// number and its label.
pub struct Stick {
    pub name: &'static str,
    pub image: PathBuf,
    /// Sticks call themselves removable, and USB hard disks do not.
    pub removable: bool,
}

impl Stick {
    pub fn make(folder: &Path, name: &'static str, removable: bool) -> Self {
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

pub fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Waits for a check-in that was made after the computer's last restart.
pub async fn heard_from(lab: &Lab<'_>, driver: &str) {
    let before = lab.computer().await["last_seen"].clone();
    until("the agent checks in", BOOT, async || {
        lab.computer().await["last_seen"] != before
    })
    .await;
    lab.settled(driver).await;
}
