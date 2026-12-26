//! Answers the driver's questions.

use std::{
    io::{Read, Seek},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::Result;
use driver_abi::{ASK_HOST, ASK_SCRIPT, ASK_START, hosts_of};
use proto::policy::{File, Mode};

use super::{
    driver::{Driver, Question},
    known::belongs_to_windows,
};
use crate::{
    commands::{self, Command},
    judge::Judge,
    os,
    run::{Driver as Told, Shared, lock, log},
};

/// Checking one file can start others, for example when the certificate service
/// loads a library, so there must always be a spare thread.
const THREADS: usize = 16;

fn wants_blocking(judge: &Judge) -> bool {
    judge.mode == Mode::Enforce
}

pub fn keep_connected(shared: &Arc<Shared>) {
    // Without it, files whose permissions leave this process out could not be
    // checked, and so could not run.
    if let Err(error) = os::enable_privilege("SeBackupPrivilege") {
        log(format!("some protected files cannot be checked: {error:#}"));
    }
    let checking = shared.clone();
    thread::spawn(move || {
        loop {
            check_again(&checking, &checking.known.look_for_catalogs());
            thread::sleep(Duration::from_millis(500));
        }
    });
    let mut told = false;
    loop {
        match Driver::connect() {
            Ok(driver) => {
                told = false;
                log("connected to the driver");
                serve(shared, driver);
                shared.set_driver(Told::default());
                log("the driver went away");
            }
            Err(error) if !told => {
                told = true;
                log(format!("no driver: {error:#}"));
            }
            Err(_) => {}
        }
        thread::sleep(Duration::from_secs(2));
    }
}

fn serve(shared: &Arc<Shared>, driver: Driver) {
    let driver = Arc::new(driver);
    shared.set_driver(Told {
        connected: true,
        ..Told::default()
    });
    let open = Arc::new(AtomicBool::new(true));
    let workers: Vec<_> = (0..THREADS)
        .map(|_| {
            let (shared, driver, open) = (shared.clone(), driver.clone(), open.clone());
            thread::spawn(move || {
                while open.load(Ordering::SeqCst) {
                    match driver.next() {
                        Ok(question) => answer(&shared, &driver, &question),
                        // The first thread to fail speaks for all of them.
                        Err(error) => {
                            if open.swap(false, Ordering::SeqCst) {
                                log(format!("the connection to the driver ended: {error:#}"));
                            }
                        }
                    }
                }
            })
        })
        .collect();

    // Keeps the driver's mode in step with the policy. Setting it again after
    // every policy change also voids the answers the driver remembers.
    let mut current = None;
    while open.load(Ordering::SeqCst) {
        let judge = shared.judge();
        let version = judge.policy.as_ref().map_or(0, |policy| policy.version);
        let wanted = Told {
            connected: true,
            blocking: wants_blocking(&judge),
            protecting: shared.wants_protection(&judge),
        };
        if current != Some((version, wanted)) {
            match driver.set_mode(wanted.blocking, wanted.protecting) {
                Ok(()) => {
                    shared.set_driver(wanted);
                    log(format!(
                        "the driver is {}, tamper protection is {}",
                        if wanted.blocking {
                            "blocking"
                        } else {
                            "watching"
                        },
                        if wanted.protecting { "on" } else { "off" }
                    ));
                }
                Err(error) => {
                    // The driver keeps doing what it was told before.
                    log(format!("the driver refused the mode: {error:#}"));
                }
            }
            current = Some((version, wanted));
        }
        thread::sleep(Duration::from_millis(200));
    }
    for worker in workers {
        // Repeated, because a thread may start waiting just after a cancel.
        while !worker.is_finished() {
            driver.stop_waiting();
            thread::sleep(Duration::from_millis(20));
        }
        drop(worker.join());
    }
}

fn answer(shared: &Shared, driver: &Driver, question: &Question) {
    match question.request.ask {
        ASK_HOST => {
            // It started before this agent was there to stop it.
            let host = question.path().map_or(0, |path| host(&path));
            driver.answer(question, true, host);
        }
        ASK_START => answer_start(shared, driver, question),
        _ => answer_file(shared, driver, question),
    }
}

fn host(program: &Path) -> u32 {
    os::original_name(&global(program)).map_or(0, |name| commands::host(&name))
}

/// The program itself is checked when Windows maps it. This is about code in the
/// command line of a script host.
fn answer_start(shared: &Shared, driver: &Driver, question: &Question) {
    let judge = shared.judge();
    let found = question
        .path()
        .ok_or_else(|| anyhow::anyhow!("no usable path"))
        .and_then(|path| {
            question.open(&path)?;
            let host = host(&path);
            // Nobody swapped the file while its name was being read.
            question.open(&path)?;
            Ok((host, path))
        });
    let (host, path) = match found {
        Ok(found) => found,
        Err(error) => {
            driver.answer(question, !wants_blocking(&judge), 0);
            let shown = question.path().unwrap_or_default();
            shared.cannot_check(format!("the start of {} ({error:#})", shown.display()));
            return;
        }
    };
    let read = match &question.command {
        Some(line) => commands::read(host, line),
        None if host == 0 => Command::ScriptsOnly,
        None => Command::Unknown("no command line"),
    };
    match read {
        Command::ScriptsOnly => driver.answer(question, true, host),
        Command::Code(file, shown) => {
            let (run, outcome) = judge.outcome(&judge.decide(&file));
            driver.answer(question, run, host);
            if !run {
                log(format!("blocked {shown}"));
            }
            if let Some(outcome) = outcome {
                lock(&shared.events).see(file, shown, outcome);
            }
        }
        Command::Unknown(why) => {
            driver.answer(question, !wants_blocking(&judge), host);
            let line = question.command.as_deref().unwrap_or_default();
            let line = String::from_utf16_lossy(&line[..line.len().min(500)]);
            shared.cannot_check(format!("{}: {why}: {line}", path.display()));
        }
    }
}

fn answer_file(shared: &Shared, driver: &Driver, question: &Question) {
    let judge = shared.judge();
    let path = question.path();
    let checked = path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("no usable path"))
        .and_then(|path| {
            let script = question.request.ask == ASK_SCRIPT;
            check(shared, question.open(path)?, path, script)
        });
    let shown = path.as_deref().map_or_else(
        || "a file without a path".into(),
        |path| path.to_string_lossy(),
    );
    match checked {
        Ok(Checked {
            file,
            complete,
            of_windows,
            harmless,
        }) => {
            if harmless {
                return driver.answer(question, true, 0);
            }
            let decision = judge.decide(&file);
            let (mut run, mut outcome) = judge.outcome(&decision);
            if !complete && !decision.allowed && decision.rule_id.is_none() {
                // Reporting it now would call a signed file unsigned.
                outcome = None;
                if let Some(path) = &path {
                    shared.known.check_later(path);
                }
                if !run && of_windows {
                    run = true;
                    log(format!("allowed {shown}, a part of Windows, unchecked"));
                }
            }
            driver.answer(question, run, 0);
            if !run && question.request.ask == ASK_SCRIPT {
                log(format!("blocked {shown}, opened as a script"));
            } else if !run {
                log(format!(
                    "blocked {shown} (section {:#x})",
                    question.request.section
                ));
            }
            if let Some(outcome) = outcome {
                lock(&shared.events).see(file, shown.into_owned(), outcome);
            }
        }
        Err(error) => {
            // What cannot be checked cannot be allowed.
            driver.answer(question, !wants_blocking(&judge), 0);
            shared.cannot_check(format!("{shown} ({error:#})"));
        }
    }
}

struct Checked {
    file: File,
    /// False when the signature cannot be looked up yet, because Windows is
    /// still starting.
    complete: bool,
    /// Whether an incomplete answer is about a part of Windows itself.
    of_windows: bool,
    /// The test script that PowerShell writes for itself.
    harmless: bool,
}

fn check(shared: &Shared, mut file: std::fs::File, path: &Path, script: bool) -> Result<Checked> {
    const PROBE: u64 = 200;
    let sha256 = os::hash(&mut file)?;
    let (mut signers, complete) = shared.known.signers(&sha256, &mut file, &global(path));
    let mut harmless = false;
    if script {
        let mut start = vec![];
        file.rewind()?;
        (&file).take(PROBE + 1).read_to_end(&mut start)?;
        if !commands::looks_like_text(&start) {
            signers.clear();
        }
        harmless = start.len() as u64 <= PROBE && commands::is_powershell_probe(&start);
    }
    Ok(Checked {
        of_windows: !complete && belongs_to_windows(&file),
        file: File { sha256, signers },
        complete,
        harmless,
    })
}

/// Reports, and remembers for the next start, what could not be checked while
/// Windows was starting.
fn check_again(shared: &Shared, paths: &[PathBuf]) {
    if paths.is_empty() {
        return;
    }
    for path in paths {
        let checked = std::fs::File::open(global(path))
            .map_err(Into::into)
            .and_then(|file| {
                let name: Vec<u16> = path.as_os_str().encode_wide().collect();
                check(shared, file, path, hosts_of(&name) != 0)
            });
        // A file that is gone by now has nothing left to report.
        let Ok(checked) = checked else { continue };
        let judge = shared.judge();
        let (_, outcome) = judge.outcome(&judge.decide(&checked.file));
        if let Some(outcome) = outcome {
            let shown = path.to_string_lossy().into_owned();
            lock(&shared.events).see(checked.file, shown, outcome);
        }
    }
    log(format!(
        "{} files from the start of Windows were checked again",
        paths.len()
    ));
}

/// The form of a kernel path that ordinary Windows functions accept.
fn global(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(r"\\?\GLOBALROOT");
    name.push(path);
    name.into()
}
