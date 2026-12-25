//! The long-running agent: checks in, watches for policy changes, and answers
//! the driver where there is one.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use anyhow::Result;
use chrono::Utc;
use rand::Rng;

use crate::{
    events::{Pending, spool},
    judge::Judge,
    sync::{Report, check_in},
};

pub struct Shared {
    pub dir: PathBuf,
    judge: RwLock<Arc<Judge>>,
    pub events: Mutex<Pending>,
    /// Files the driver asked about that could not be read.
    pub unreadable: Mutex<Vec<String>>,
    driver: AtomicU8,
}

const DRIVER_STATES: [&str; 3] = ["off", "watching", "blocking"];

pub fn log(text: impl std::fmt::Display) {
    eprintln!("{} {text}", Utc::now().format("%Y-%m-%dT%H:%M:%SZ"));
}

impl Shared {
    #[cfg(windows)]
    pub fn judge(&self) -> Arc<Judge> {
        self.judge
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(windows)]
    pub fn set_driver(&self, state: u8) {
        self.driver.store(state, Ordering::SeqCst);
    }

    fn report(&self) -> Report {
        let mut unreadable = self
            .unreadable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let error = match unreadable.first() {
            Some(first) => format!(
                "{} files could not be checked, such as {first}",
                unreadable.len()
            ),
            None => String::new(),
        };
        unreadable.clear();
        Report {
            driver: if cfg!(windows) {
                DRIVER_STATES[usize::from(self.driver.load(Ordering::SeqCst))].into()
            } else {
                String::new()
            },
            error,
        }
    }

    fn spool(&self) {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = spool(&self.dir, &mut events) {
            log(format!("events were not saved: {error:#}"));
        }
        if events.dropped > 0 {
            log(format!("{} events were dropped", events.dropped));
            events.dropped = 0;
        }
    }
}

/// When either file last changed.
fn stamp(dir: &Path) -> [Option<SystemTime>; 2] {
    ["state.json", "policy.json"].map(|name| {
        std::fs::metadata(dir.join(name))
            .and_then(|metadata| metadata.modified())
            .ok()
    })
}

/// Reloads the policy when a check-in or a recovery code changes it.
fn watch_policy(shared: &Shared) {
    let mut seen = stamp(&shared.dir);
    let mut spooled = Instant::now();
    loop {
        thread::sleep(Duration::from_millis(500));
        let now = stamp(&shared.dir);
        if now != seen {
            match Judge::load(&shared.dir) {
                Ok(judge) => {
                    seen = now;
                    *shared.judge.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(judge);
                }
                Err(error) => log(format!("the policy was not reloaded: {error:#}")),
            }
        }
        if spooled.elapsed() > Duration::from_secs(5) {
            shared.spool();
            spooled = Instant::now();
        }
    }
}

pub fn run(dir: &Path) -> Result<()> {
    let judge = Judge::load(dir)?;
    if let Some(problem) = &judge.problem {
        log(format!("no policy in use: {problem}"));
    }
    let shared = Arc::new(Shared {
        dir: dir.into(),
        judge: RwLock::new(Arc::new(judge)),
        events: Mutex::default(),
        unreadable: Mutex::default(),
        driver: AtomicU8::new(0),
    });
    let watcher = shared.clone();
    thread::spawn(move || watch_policy(&watcher));
    #[cfg(windows)]
    {
        let guard = shared.clone();
        thread::spawn(move || crate::guard::keep_connected(&guard));
    }

    // Waits are spread out at random, so that many computers starting together
    // do not all call at the same moment.
    let mut random = rand::thread_rng();
    let mut failures = 0u32;
    loop {
        shared.spool();
        let next = match check_in(dir, &shared.report()) {
            Ok(wait) => {
                failures = 0;
                wait
            }
            Err(error) => {
                failures += 1;
                log(format!("check-in failed: {error:#}"));
                Duration::from_secs((5 << failures.min(8)).min(900))
            }
        };
        thread::sleep(next.mul_f64(random.gen_range(0.8..1.2)));
    }
}
