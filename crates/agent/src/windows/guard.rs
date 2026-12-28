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
use driver_abi::{
    ASK_AGAIN, ASK_CODE, ASK_DRIVE, ASK_KEY, ASK_OPEN, ASK_PROCESS, ASK_SCRIPT, ASK_START,
    ASK_VISIT, FLAG_ANY_NAME, HOST_INSTALLER, HOST_JAVA, HOST_JAVA_CONSOLE, HOST_JAVA_TOOL,
    HOST_MANAGEMENT, HOST_NODE, HOST_OTHER_LANGUAGE, HOST_PYTHON, HOSTS_ANY_NAME, REPORT_CONNECT,
    REPORT_CONTROL, REPORT_RULE, hosts_of,
};
use proto::{
    policy::{File, Mode},
    wire::Outcome,
};

use super::{
    driver::{About, Driver, Question, global, open_for},
    engines, environment, fences,
    known::belongs_to_windows,
    macros,
};
use crate::{
    commands::{self, Command},
    contents, java,
    judge::Judge,
    node, os, other, python,
    run::{Driver as Told, Shared, lock, log},
    version,
};

/// Checking one file can start others, for example when the certificate service
/// loads a library, so there must always be a spare thread.
const THREADS: usize = 16;

fn wants_blocking(judge: &Judge) -> bool {
    judge.mode == Mode::Enforce
}

/// Finds out who the people are that remote access rules name.
fn look_up_remote(shared: &Shared, judge: &Judge) {
    let rules = judge.policy.iter().flat_map(|policy| &policy.remote);
    let names = rules.flat_map(|rule| &rule.people);
    shared.remote_people.look_up(shared, names);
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

    shared.fences.find_running();
    shared.network.forget();
    // Keeps the driver in step with the policy. Setting its mode again after
    // every policy change also voids the answers it remembers.
    let mut current = None;
    let mut network_done = true;
    let (mut rules_done, mut ruled) = (true, None);
    let mut told = false;
    let mut round = 0u32;
    while open.load(Ordering::SeqCst) {
        let judge = shared.judge();
        let version = judge.policy.as_ref().map_or(0, |policy| policy.version);
        let wanted = Told {
            connected: true,
            blocking: wants_blocking(&judge),
            protecting: shared.wants_protection(&judge),
            version,
        };
        // Signers can decide who a fence is for, and are not known at first.
        let state = Some((version, wanted, shared.known.can_search()));
        let settings = fences::settings(&judge, wanted.protecting);
        let changed = current != state;
        let refusing = shared.network.may_refuse(&judge);
        if ruled != Some(refusing) {
            rules_done = false;
        }
        let accepted = changed && {
            (network_done, told) = (false, false);
            // Before the rules count, because their exceptions depend on it.
            shared.storage.look_up_people(shared, &judge);
            shared.web.look_up_people(shared, &judge);
            look_up_remote(shared, &judge);
            driver
                .set(settings)
                // The driver keeps doing what it was told before.
                .inspect_err(|error| log(format!("the driver refused the mode: {error:#}")))
                .is_ok()
        };
        if !network_done && (changed || round.is_multiple_of(5)) {
            match driver.limit_network(settings, &fences::ranges(&judge)) {
                Ok(()) => network_done = true,
                Err(error) if !told => {
                    told = true;
                    log(format!("the network cannot be limited yet: {error:#}"));
                }
                Err(_) => {}
            }
        }
        if changed {
            // Comes last, because it can mean reading every program that runs.
            if let Err(error) = shared.fences.tell(shared, &judge, &driver) {
                shared.cannot_check(format!("which programs belong in a fence: {error:#}"));
            }
            current = state;
            rules_done = false;
        }
        // After the programs, because the exceptions depend on them.
        if !rules_done && (changed || ruled != Some(refusing) || round.is_multiple_of(5)) {
            ruled = Some(refusing);
            match shared.network.tell(&judge, &driver, refusing) {
                Ok(()) => rules_done = true,
                Err(error) if !told => {
                    told = true;
                    log(format!(
                        "the network and web rules do not work yet: {error:#}"
                    ));
                }
                Err(_) => {}
            }
        }
        if accepted {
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
        round = round.wrapping_add(1);
        if round.is_multiple_of(300) {
            shared.fences.clean_up();
            shared.storage.look_up_people(shared, &judge);
            shared.web.look_up_people(shared, &judge);
            look_up_remote(shared, &judge);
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
    let fences = &shared.fences;
    match question.request.ask {
        ASK_PROCESS => {
            // It started before this agent was there to stop it.
            let judge = shared.judge();
            let process = fences.add(shared, &judge, question);
            driver.answer(question, true, process.about(&judge));
        }
        ASK_START => answer_start(shared, driver, question),
        ASK_OPEN | ASK_KEY => {
            let judge = shared.judge();
            // Both have their say, so that both get to report.
            let allowed = [
                fences.may_do(shared, &judge, question),
                question.request.ask != ASK_OPEN
                    || shared.storage.may_use(shared, &judge, question),
            ];
            let allowed = allowed == [true, true];
            driver.answer(question, allowed, About::default());
        }
        ASK_DRIVE => {
            let kind = shared.storage.drive_kind(shared, question);
            let about = About {
                host: kind,
                ..About::default()
            };
            driver.answer(question, true, about);
        }
        ASK_VISIT => shared.web.visit(shared, driver, question),
        // The driver waits for no answer to these.
        REPORT_CONNECT => fences.connected(shared, &shared.judge(), question),
        REPORT_RULE => shared.network.connected(shared, &shared.judge(), question),
        REPORT_CONTROL => fences.reached_out(shared, &shared.judge(), question),
        _ => answer_file(shared, driver, question),
    }
}

/// The program itself is checked when Windows maps it. This is about the fences
/// around whoever starts it, and code in the command line of a script host.
fn answer_start(shared: &Shared, driver: &Driver, question: &Question) {
    let judge = shared.judge();
    let checked = question
        .path()
        .ok_or_else(|| anyhow::anyhow!("no usable path"))
        .and_then(|path| question.open(&path).map(|_| path));
    let process = shared.fences.add(shared, &judge, question);
    let about = process.about(&judge);
    // Nobody swapped the file while its name was being read.
    let checked = checked.and_then(|path| question.open(&path).map(|_| path));
    let path = match checked {
        Ok(path) => path,
        Err(error) => {
            driver.answer(question, !wants_blocking(&judge), about);
            let shown = question.path().unwrap_or_default();
            shared.cannot_check(format!("the start of {} ({error:#})", shown.display()));
            return;
        }
    };
    if !shared.fences.may_start(shared, &judge, question, &process) {
        return driver.answer(question, false, about);
    }
    let read = match &question.command {
        Some(line) => {
            let by_same = shared.fences.host(question.request.other) == Some(about.host);
            commands::read(about.host, line, by_same)
        }
        None if about.host == 0 => Command::ScriptsOnly,
        None => Command::Unknown("no command line"),
    };
    let read = match environment_refuses(about.host, question.request.process_id, process.name()) {
        Some(why) => Command::Unknown(why),
        None => read,
    };
    match read {
        Command::ScriptsOnly => driver.answer(question, true, about),
        Command::Code(file, shown) => {
            let (run, outcome) = judge.outcome(&judge.decide(&file));
            driver.answer(question, run, about);
            if !run {
                log(format!("blocked {shown}"));
            }
            if let Some(outcome) = outcome {
                lock(&shared.events).see(file, shown, outcome);
            }
        }
        Command::Unknown(why) => {
            driver.answer(question, !wants_blocking(&judge), about);
            let line = question.command.as_deref().unwrap_or_default();
            let line = String::from_utf16_lossy(&line[..line.len().min(500)]);
            shared.cannot_check(format!("{}: {why}: {line}", path.display()));
        }
    }
}

/// A program loads the library of a language, and is a host for its scripts or classes from
/// here on. Returns whether it may go on, going by its command line and its environment.
fn answer_language(
    shared: &Shared,
    judge: &Judge,
    question: &Question,
    kind: u32,
) -> (bool, About) {
    let process = question.request.process_id;
    let (host, command) = shared.fences.loads(process, kind);
    let about = About {
        host,
        ..About::default()
    };
    // Without one it was judged before, or the program is older than this agent.
    let Some((name, line)) = command else {
        return (true, about);
    };
    let read = match environment_refuses(kind, process, &name) {
        Some(why) => Command::Unknown(why),
        // The programs of a language that get here have no name. Any other program only has
        // the language inside, and its command line is about something else.
        None if kind == HOST_OTHER_LANGUAGE && !name.is_empty() => Command::ScriptsOnly,
        None => commands::read(kind, &line, false),
    };
    let run = match read {
        Command::ScriptsOnly => true,
        Command::Code(file, shown) => {
            let (run, outcome) = judge.outcome(&judge.decide(&file));
            if !run {
                log(format!("blocked {shown}"));
            }
            if let Some(outcome) = outcome {
                lock(&shared.events).see(file, shown, outcome);
            }
            run
        }
        Command::Unknown(why) => {
            let line = String::from_utf16_lossy(&line[..line.len().min(500)]);
            shared.cannot_check(format!("{why}: {line}"));
            !wants_blocking(judge)
        }
    };
    (run, about)
}

/// Whether this is where Windows Installer keeps its own files. Only administrators can write
/// there.
fn is_in_installers_folder(shared: &Shared, path: &Path) -> bool {
    let (Some(path), Ok(windows)) = (path.to_str(), std::env::var("SystemRoot")) else {
        return false;
    };
    let shown = shared.fences.file_name(path);
    let folder = shown.rsplit_once('\\').map(|(folder, _)| folder);
    folder.is_some_and(|folder| folder.eq_ignore_ascii_case(&format!(r"{windows}\Installer")))
}

/// Why nobody can tell what a program would run, if the reason is in its environment.
/// `program` is the name that its maker gave it.
fn environment_refuses(host: u32, process: u64, program: &str) -> Option<&'static str> {
    let refuses = |all: &[(String, String)]| match host {
        HOST_PYTHON => python::refuses(all),
        HOST_NODE => node::refuses(all),
        HOST_OTHER_LANGUAGE => other::refuses(all, program),
        _ => java::refuses(all),
    };
    let known = [
        HOST_PYTHON,
        HOST_NODE,
        HOST_JAVA,
        HOST_JAVA_CONSOLE,
        HOST_JAVA_TOOL,
        HOST_OTHER_LANGUAGE,
    ];
    if !known.contains(&host) {
        return None;
    }
    match environment::read(process) {
        Ok(all) => refuses(&all),
        Err(error) => {
            log(format!(
                "cannot read the environment of {process}: {error:#}"
            ));
            Some("its environment cannot be read")
        }
    }
}

/// Python's own copy of a script, which is different on every computer. While nothing is
/// blocked, the original counts as used, because Python does not open that one then.
fn answer_copy(
    shared: &Shared,
    driver: &Driver,
    question: &Question,
    copy: &Path,
    sources: &[String],
) {
    if wants_blocking(&shared.judge()) {
        return driver.answer(question, false, About::default());
    }
    let open = |path| Some((open_for(question.request.process_id, path).ok()?, path));
    let source = sources
        .iter()
        .find_map(|path| open(Path::new(path)))
        // Without an original there is only this one to tell about.
        .or_else(|| open(copy));
    driver.answer(question, true, About::default());
    let Some((file, path)) = source else { return };
    if shared.known.can_search() {
        see(shared, file, path);
    } else {
        shared.known.check_later(path);
    }
}

fn answer_file(shared: &Shared, driver: &Driver, question: &Question) {
    let path = question.path();
    let any_name = question.request.flags & FLAG_ANY_NAME != 0;
    if question.request.ask == ASK_SCRIPT
        && !any_name
        && let Some(path) = &path
        && let Some(sources) = path.to_str().and_then(python::sources)
    {
        return answer_copy(shared, driver, question, path, &sources);
    }
    if question.request.ask == ASK_SCRIPT
        && !any_name
        && path
            .as_ref()
            .and_then(|path| path.to_str())
            .is_some_and(node::is_cache)
    {
        // Different on every computer, and Node goes on without it.
        let run = !wants_blocking(&shared.judge());
        return driver.answer(question, run, About::default());
    }
    let judge = shared.judge();
    let mut only_here = false;
    let checked = path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("no usable path"))
        .and_then(|path| {
            let script = question.request.ask == ASK_SCRIPT;
            let mut file = question.open(path)?;
            if any_name {
                // Of a process that nobody knows, all of them.
                let host = shared.fences.host(question.request.process_id);
                let host = host.unwrap_or(HOSTS_ANY_NAME);
                let of_windows = host & (HOST_INSTALLER | HOST_MANAGEMENT);
                let of_languages = host & HOSTS_ANY_NAME & !of_windows != 0;
                let holds_code = contents::holds_code(&mut file)?;
                if !holds_code || !of_languages {
                    let for_windows = contents::is_for_windows(&mut file)?;
                    // The driver remembers the answer for all of them.
                    only_here = holds_code || for_windows;
                    let runs = for_windows
                        && of_windows != 0
                        && !(of_windows == HOST_INSTALLER
                            && is_in_installers_folder(shared, path)
                            && contents::is_installers_notes(&mut file)?);
                    if !runs {
                        return Ok(None);
                    }
                    // A signature covers all of the package, but not an archive behind it.
                    only_here = holds_code;
                    return check(shared, file, path, false).map(Some);
                }
            }
            file.rewind()?;
            check(shared, file, path, script).map(Some)
        });
    let shown = path.as_deref().map_or_else(
        || "a file without a path".into(),
        |path| path.to_string_lossy(),
    );
    let recorded = match &checked {
        Ok(Some(checked)) => &checked.file.name,
        _ => "",
    };
    let name = path
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy());
    let name = name.filter(|_| question.request.ask == ASK_CODE);
    let language = name
        .as_ref()
        .map_or(0, |name| fences::language(name, recorded));
    let scripts = name.and_then(|name| engines::Engine::of(&name, recorded));
    only_here |= scripts.is_some();
    let again = About {
        host: if only_here { ASK_AGAIN } else { 0 },
        ..About::default()
    };
    let (may_go_on, about) = if language != 0 {
        answer_language(shared, &judge, question, language)
    } else {
        (true, again)
    };
    if !may_go_on {
        return driver.answer(question, false, about);
    }
    match checked {
        // This one is only read.
        Ok(None) => driver.answer(question, true, about),
        Ok(Some(Checked {
            file,
            complete,
            of_windows,
            harmless,
        })) => {
            if harmless {
                return driver.answer(question, true, About::default());
            }
            // Whatever the rules say, because they are what lets Office itself run.
            let engine = |path| macros::is_engine(path, &file.name);
            if judge.macros_off == Some(true)
                && wants_blocking(&judge)
                && question.request.ask == ASK_CODE
                && path.as_deref().is_some_and(engine)
            {
                driver.answer(question, false, About::default());
                log(format!("blocked {shown}, which runs macros"));
                let shown = shown.into_owned();
                return lock(&shared.events).see(file, shown, Outcome::Blocked);
            }
            // The same goes for these.
            if let Some(scripts) = scripts
                && wants_blocking(&judge)
            {
                let process = question.request.process_id;
                let [program, file] = shared.fences.names(process);
                if !scripts.may_run_in(&program, &file) {
                    driver.answer(question, false, about);
                    let what = "would run a script that nobody checked";
                    return shared.cannot_check(format!("{shown}: {file} {what}"));
                }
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
            driver.answer(question, run, about);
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
            driver.answer(question, !wants_blocking(&judge), about);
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

fn is_program(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ending| ending.eq_ignore_ascii_case("exe"))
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
        let hides_code = if is_program(path) {
            contents::holds_code(&mut file)?
        } else {
            !commands::looks_like_text(&start)
        };
        if hides_code {
            signers.clear();
        }
        harmless = start.len() as u64 <= PROBE && commands::is_powershell_probe(&start);
    }
    Ok(Checked {
        of_windows: !complete && belongs_to_windows(&file),
        file: File {
            sha256,
            name: version::original_name(&mut file).unwrap_or_default(),
            signers,
        },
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
        // One that is gone by now has nothing left to report.
        if let Ok(file) = std::fs::File::open(global(path)) {
            see(shared, file, path);
        }
    }
    log(format!(
        "{} files from the start of Windows were checked again",
        paths.len()
    ));
}

/// Reports a file unless a rule allows it.
fn see(shared: &Shared, file: std::fs::File, path: &Path) {
    let name: Vec<u16> = path.as_os_str().encode_wide().collect();
    let script = path.extension().is_some() && hosts_of(&name) != 0 && !is_program(path);
    let Ok(checked) = check(shared, file, path, script) else {
        return;
    };
    let judge = shared.judge();
    let (_, outcome) = judge.outcome(&judge.decide(&checked.file));
    if let Some(outcome) = outcome {
        let shown = path.to_string_lossy().into_owned();
        lock(&shared.events).see(checked.file, shown, outcome);
    }
}
