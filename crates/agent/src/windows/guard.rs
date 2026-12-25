//! Answers the driver's questions.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::Result;
use proto::policy::{File, Mode};

use super::{
    driver::{Driver, Question},
    known::belongs_to_windows,
};
use crate::{
    judge::Judge,
    os,
    run::{Driver as Told, Shared, lock, log},
};

/// Checking one file can start others, for example when the certificate service
/// loads a library, so there must always be a spare thread.
const THREADS: usize = 16;
const MAX_UNREADABLE: usize = 1000;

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
    let judge = shared.judge();
    let path = question.path();
    let checked = path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("no usable path"))
        .and_then(|path| check(shared, question.open(path)?, path));
    let shown = path.as_deref().map_or_else(
        || "a file without a path".into(),
        |path| path.to_string_lossy(),
    );
    match checked {
        Ok(Checked {
            file,
            complete,
            of_windows,
        }) => {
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
            driver.answer(question, run);
            if !run {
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
            driver.answer(question, !wants_blocking(&judge));
            let mut unreadable = lock(&shared.unreadable);
            if unreadable.len() < MAX_UNREADABLE {
                unreadable.push(format!("{shown} ({error:#})"));
            }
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
}

fn check(shared: &Shared, mut file: std::fs::File, path: &Path) -> Result<Checked> {
    let sha256 = os::hash(&mut file)?;
    let (signers, complete) = shared.known.signers(&sha256, &mut file, &global(path));
    Ok(Checked {
        of_windows: !complete && belongs_to_windows(&file),
        file: File { sha256, signers },
        complete,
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
            .and_then(|file| check(shared, file, path));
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
