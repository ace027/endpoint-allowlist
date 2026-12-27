//! Runs command lines on a Windows that may refuse them.

use std::{
    fs,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub const PATIENCE: Duration = Duration::from_secs(60);
/// What every script in these tests exits with when it runs.
pub const RAN: Option<i32> = Some(7);

/// Works inside one folder, so that scripts can be named without a path.
pub struct Shell<'a>(pub &'a Path);

impl Shell<'_> {
    pub fn command(&self, line: &str) -> Command {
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
    pub fn run(&self, line: &str) -> Option<i32> {
        let started = self.command(line).stdout(Stdio::null()).spawn();
        let mut child = match started {
            Ok(child) => child,
            Err(error) if error.raw_os_error() == Some(5) => return None,
            Err(error) => panic!("{line}: {error}"),
        };
        wait(&mut child, line)
    }

    pub fn must_run(&self, line: &str) {
        assert_eq!(self.run(line), RAN, "{line}");
        println!("  ran: {}", &line[..line.len().min(100)]);
    }

    pub fn must_not_run(&self, line: &str) {
        let code = self.run(line);
        assert_ne!(code, RAN, "{line}");
        println!("  refused with {code:?}: {}", &line[..line.len().min(100)]);
    }

    pub fn write(&self, name: &str, contents: &str) {
        fs::write(self.0.join(name), contents).unwrap();
    }

    pub fn works(&self, line: &str) -> String {
        let output = self.command(line).output().unwrap();
        let shown = String::from_utf8_lossy(&output.stdout).into_owned();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{line}: {shown}{errors}");
        shown
    }
}

/// A program that shows a window instead of ending is stopped after a while.
pub fn wait(child: &mut Child, line: &str) -> Option<i32> {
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
