//! The long-running agent: checks in, watches for policy changes, and answers
//! the driver where there is one.

use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock},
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
    /// Whether this is the installed service. Nothing else may ask the driver
    /// for tamper protection, because only the installed one can be removed.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub installed: bool,
    judge: RwLock<Arc<Judge>>,
    pub events: Mutex<Pending>,
    /// Files the driver asked about that could not be read.
    unreadable: Mutex<Vec<String>>,
    driver: Mutex<Driver>,
    #[cfg(windows)]
    pub known: crate::windows::known::Known,
    #[cfg(windows)]
    pub fences: crate::windows::fences::Table,
    #[cfg(windows)]
    pub storage: crate::windows::storage::Storage,
    #[cfg(windows)]
    pub network: crate::windows::network::Network,
    #[cfg(windows)]
    pub rights: crate::windows::rights::Rights,
    #[cfg(windows)]
    pub web: crate::windows::web::Web,
    /// Those that remote access rules name.
    #[cfg(windows)]
    pub remote_people: crate::windows::people::Accounts,
    /// Why Office does not follow the policy on macros.
    #[cfg(windows)]
    macros_problem: Mutex<Option<String>>,
    /// When an unlock code runs out. Kept in memory only, so a restart always
    /// ends it.
    unlocked: Mutex<Option<Instant>>,
}

/// What the driver was last told to do.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Driver {
    pub connected: bool,
    pub blocking: bool,
    pub protecting: bool,
    /// Of the policy that it has.
    pub version: i64,
}

#[cfg(windows)]
const UNLOCKED_FOR: Duration = Duration::from_secs(3600);
const MAX_LOG: u64 = 5 << 20;

/// Where the service writes its log, as it has no screen.
static LOG: OnceLock<PathBuf> = OnceLock::new();
static LOG_TURN: Mutex<()> = Mutex::new(());

#[cfg(windows)]
pub fn log_to(path: PathBuf) {
    drop(LOG.set(path));
}

pub fn log(text: impl std::fmt::Display) {
    let line = format!("{} {text}\n", Utc::now().format("%Y-%m-%dT%H:%M:%SZ"));
    let Some(path) = LOG.get() else {
        eprint!("{line}");
        return;
    };
    let _turn = lock(&LOG_TURN);
    if std::fs::metadata(path).is_ok_and(|file| file.len() > MAX_LOG) {
        drop(std::fs::rename(path, path.with_extension("old.log")));
    }
    // There is nowhere left to report a failure to write the log.
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        drop(file.write_all(line.as_bytes()));
    }
}

/// A thread that panicked leaves its data usable here.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    pub fn judge(&self) -> Arc<Judge> {
        self.judge
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(windows)]
    pub fn set_driver(&self, state: Driver) {
        *lock(&self.driver) = state;
    }

    #[cfg(windows)]
    pub fn driver(&self) -> Driver {
        *lock(&self.driver)
    }

    #[cfg(windows)]
    pub fn unlock(&self) {
        *lock(&self.unlocked) = Some(Instant::now() + UNLOCKED_FOR);
    }

    fn is_unlocked(&self) -> bool {
        lock(&self.unlocked).is_some_and(|until| Instant::now() < until)
    }

    #[cfg(windows)]
    pub fn wants_protection(&self, judge: &Judge) -> bool {
        self.installed && judge.protect && !self.is_unlocked()
    }

    #[cfg(windows)]
    pub fn cannot_check(&self, what: String) {
        const MAX: usize = 1000;
        let mut unreadable = lock(&self.unreadable);
        // Some programs try again every second.
        if unreadable.len() < MAX && !unreadable.contains(&what) {
            log(format!("cannot check {what}"));
            unreadable.push(what);
        }
    }

    pub fn report(&self) -> Report {
        let unreadable = lock(&self.unreadable);
        let error = match unreadable.first() {
            Some(first) => format!(
                "{} files or commands could not be checked, such as {first}",
                unreadable.len()
            ),
            None => String::new(),
        };
        #[cfg(windows)]
        let error = if self.network.trial().failed {
            format!("network and web rules only watch, because they cut this computer off. {error}")
        } else {
            error
        };
        #[cfg(windows)]
        let error = match &*lock(&self.macros_problem) {
            Some(problem) => format!("macros in Office were not changed: {problem}. {error}"),
            None => error,
        };
        let driver = *lock(&self.driver);
        let (state, protection) = if cfg!(windows) {
            (
                match driver {
                    Driver {
                        connected: false, ..
                    } => "off",
                    Driver { blocking: true, .. } => "blocking",
                    _ => "watching",
                },
                match driver.protecting {
                    true => "on",
                    false if self.is_unlocked() => "unlocked",
                    false => "off",
                },
            )
        } else {
            ("", "")
        };
        // It can take a while until the driver knows every program that runs.
        let policy = self
            .judge()
            .policy
            .as_ref()
            .map_or(0, |policy| policy.version);
        let changing = driver.connected && driver.version != policy;
        Report {
            driver: format!("{state}{}", if changing { ", changing" } else { "" }),
            protection: protection.into(),
            error,
            #[cfg(windows)]
            network: self.network.trial().in_force().to_owned(),
            #[cfg(not(windows))]
            network: String::new(),
        }
    }

    fn spool(&self) {
        let mut events = lock(&self.events);
        if let Err(error) = spool(&self.dir, &mut events) {
            log(format!("events were not saved: {error:#}"));
        }
        if events.dropped > 0 {
            log(format!("{} events were dropped", events.dropped));
            events.dropped = 0;
        }
        drop(events);
        #[cfg(windows)]
        if let Err(error) = self.known.save() {
            log(format!("signature checks were not saved: {error:#}"));
        }
    }
}

/// When either file of the policy last changed.
fn stamp(dir: &Path) -> [Option<SystemTime>; 2] {
    ["state.json", "policy.json"].map(|name| changed_at(&dir.join(name)))
}

fn changed_at(path: &Path) -> Option<SystemTime> {
    let metadata = std::fs::metadata(path);
    metadata.and_then(|metadata| metadata.modified()).ok()
}

/// Reloads the policy when a check-in or a recovery code changes it.
fn watch_policy(shared: &Shared) {
    let mut seen = stamp(&shared.dir);
    let mut spooled = Instant::now();
    #[cfg(windows)]
    let (mut sites, mut dangers) = (None, None);
    // The installed agent undoes this when it is removed. Another cannot promise that.
    #[cfg(windows)]
    let keep_macros = || {
        if let (true, Some(off)) = (shared.installed, shared.judge().macros_off) {
            let result = crate::windows::macros::turn(off);
            let problem = result.err().map(|error| format!("{error:#}"));
            let mut last = lock(&shared.macros_problem);
            if let (Some(problem), true) = (&problem, *last != problem) {
                log(format!("macros in Office were not changed: {problem}"));
            }
            *last = problem;
        }
    };
    #[cfg(windows)]
    keep_macros();
    loop {
        thread::sleep(Duration::from_millis(500));
        #[cfg(windows)]
        {
            let now = changed_at(&shared.dir.join(crate::web::FILE));
            if now != sites {
                match crate::web::Sites::load(&shared.dir) {
                    Ok(known) => shared.web.learn(known),
                    Err(error) => log(format!("the sorted sites were not read: {error:#}")),
                }
                sites = now;
            }
            let now = changed_at(&shared.dir.join(crate::dangers::FILE));
            if now != dangers {
                match crate::dangers::Dangers::load(&shared.dir) {
                    Ok(known) => shared.web.learn_dangers(known),
                    Err(error) => log(format!("the dangerous sites were not read: {error:#}")),
                }
                dangers = now;
            }
        }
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
            #[cfg(windows)]
            keep_macros();
            shared.spool();
            spooled = Instant::now();
        }
    }
}

/// Loads the policy and starts the background work.
pub fn start(dir: &Path, installed: bool) -> Result<Arc<Shared>> {
    let judge = Judge::load(dir)?;
    if let Some(problem) = &judge.problem {
        log(format!("no policy in use: {problem}"));
    }
    let shared = Arc::new(Shared {
        dir: dir.into(),
        installed,
        judge: RwLock::new(Arc::new(judge)),
        events: Mutex::default(),
        unreadable: Mutex::default(),
        driver: Mutex::default(),
        #[cfg(windows)]
        known: crate::windows::known::Known::load(dir),
        #[cfg(windows)]
        fences: Default::default(),
        #[cfg(windows)]
        storage: Default::default(),
        #[cfg(windows)]
        network: Default::default(),
        #[cfg(windows)]
        rights: Default::default(),
        #[cfg(windows)]
        web: Default::default(),
        #[cfg(windows)]
        remote_people: Default::default(),
        #[cfg(windows)]
        macros_problem: Mutex::default(),
        unlocked: Mutex::default(),
    });
    let watcher = shared.clone();
    thread::spawn(move || watch_policy(&watcher));
    let leading = shared.clone();
    thread::spawn(move || crate::remote::run(&leading));
    #[cfg(windows)]
    {
        let guard = shared.clone();
        thread::spawn(move || crate::windows::guard::keep_connected(&guard));
    }
    Ok(shared)
}

pub fn run(dir: &Path) -> Result<()> {
    keep_checking_in(&*start(dir, false)?)
}

/// Ends early if new network rules still have to show that they leave a way to the
/// server, which has to happen before they stop refusing.
#[cfg_attr(not(windows), expect(unused_variables))]
fn wait(shared: &Shared, how_long: Duration) {
    const STEP: Duration = Duration::from_secs(5);
    #[cfg(windows)]
    const SOON: Duration = Duration::from_secs(30);
    let started = Instant::now();
    while let Some(left) = how_long.checked_sub(started.elapsed()) {
        thread::sleep(left.min(STEP));
        #[cfg(windows)]
        if started.elapsed() > SOON && shared.network.trial().needs_proof() {
            return;
        }
    }
}

pub fn keep_checking_in(shared: &Shared) -> ! {
    // Waits are spread out at random, so that many computers starting together
    // do not all call at the same moment.
    let mut random = rand::thread_rng();
    let mut failures = 0u32;
    loop {
        shared.spool();
        let report = shared.report();
        let next = match check_in(&shared.dir, &report) {
            Ok(wait) => {
                failures = 0;
                lock(&shared.unreadable).clear();
                #[cfg(windows)]
                shared.network.trial().reached(&report.network);
                wait
            }
            Err(error) => {
                failures += 1;
                log(format!("check-in failed: {error:#}"));
                Duration::from_secs((5 << failures.min(8)).min(900))
            }
        };
        wait(shared, next.mul_f64(random.gen_range(0.8..1.2)));
    }
}
