//! Answers the driver's questions.

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use proto::policy::Mode;

use super::driver::{Driver, Question};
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
        .and_then(|path| {
            let mut file = question.open(path)?;
            os::inspect_open(&mut file, &global(path))
        });
    let shown = path.as_deref().map_or_else(
        || "a file without a path".into(),
        |path| path.to_string_lossy(),
    );
    match checked {
        Ok(file) => {
            let (run, outcome) = judge.outcome(&judge.decide(&file));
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

/// The form of a kernel path that ordinary Windows functions accept.
fn global(path: &Path) -> std::path::PathBuf {
    let mut name = std::ffi::OsString::from(r"\\?\GLOBALROOT");
    name.push(path);
    name.into()
}
