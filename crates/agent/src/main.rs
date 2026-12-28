//! Runs on each computer. It keeps a verified copy of the policy, reports files
//! the policy does not allow, carries access requests, and on Windows answers
//! the kernel driver.

#[cfg_attr(not(windows), expect(dead_code))]
mod commands;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod contents;
mod dangers;
mod events;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod first;
mod hosts;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod java;
mod judge;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod names;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod network;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod node;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod notice;
mod os;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod other;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod python;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod quic;
mod remote;
mod run;
mod state;
mod sync;
mod task;
mod version;
mod web;
#[cfg(windows)]
mod windows;

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use clap::{Parser, Subcommand};
use proto::elevation::{Start, Wanted, choose};

use dangers::Dangers;
use events::{Pending, spool};
use judge::Judge;
use state::Agent;
use sync::{Enrollment, Report, enroll};
use task::Task;
use web::{Place, Sites, Visitor};

/// Keeps this computer to its list of approved programs.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// The agent's folder.
    #[arg(long, global = true, env = "ALLOWLIST_DIR", default_value_os_t = default_folder())]
    dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register this computer with the server.
    Enroll {
        #[arg(long)]
        server: String,
        /// CA certificates as PEM, if the server uses a private CA.
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long, env = "ALLOWLIST_TOKEN", hide_env_values = true)]
        token: String,
        /// This is a throwaway test computer, where blocking is allowed.
        #[arg(long)]
        lab: bool,
    },
    /// Keep checking in, and answer the driver.
    Run,
    /// Install the driver and the agent on this computer, and enroll it.
    #[cfg(windows)]
    Install(windows::install::Options),
    /// Remove everything that `install` added.
    #[cfg(windows)]
    Uninstall {
        /// An unlock code, needed while tamper protection is on.
        #[arg(long)]
        code: Option<String>,
    },
    /// Started by Windows.
    #[cfg(windows)]
    #[command(hide = true)]
    Service,
    #[command(flatten)]
    Task(Task),
    /// Start a program with administrator rights, or ask for them.
    #[cfg(windows)]
    Admin {
        program: PathBuf,
        /// All of the program's arguments, as one text.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        arguments: String,
        /// Why you need it.
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Lab only: start a program through the policy check, without a driver.
    Exec {
        program: PathBuf,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Lab only: put a website through the web rules, without going there.
    Visit {
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        /// Where the name leads.
        #[arg(long)]
        address: Option<IpAddr>,
    },
    /// Lab only: put a program through the rules for administrator rights, without
    /// starting it.
    Elevate {
        program: PathBuf,
        /// Of whoever would start it.
        #[arg(long)]
        sid: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        arguments: String,
        /// Ask for the rights with this reason if no rule gives them.
        #[arg(long)]
        reason: Option<String>,
    },
}

fn default_folder() -> PathBuf {
    #[cfg(windows)]
    return windows::install::folder().join("data");
    #[cfg(not(windows))]
    "/var/lib/endpoint-allowlist".into()
}

/// The exit code for a program that the policy blocked.
const BLOCKED: u8 = 126;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(&cli.dir, cli.command) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn execute(dir: &Path, command: Command) -> Result<ExitCode> {
    match command {
        Command::Enroll {
            server,
            ca,
            token,
            lab,
        } => {
            enroll(
                dir,
                Enrollment {
                    server,
                    ca_file: ca,
                    token,
                    lab,
                },
            )?;
            println!("enrolled");
        }
        Command::Run => run::run(dir)?,
        #[cfg(windows)]
        Command::Install(options) => windows::install::install(&options)?,
        #[cfg(windows)]
        Command::Uninstall { code } => windows::install::uninstall(code)?,
        #[cfg(windows)]
        Command::Service => windows::service::run()?,
        Command::Task(task) => print!("{}", perform(dir, task.absolute()?)?),
        #[cfg(windows)]
        Command::Admin {
            program,
            arguments,
            reason,
        } => {
            let question = windows::rights::Question {
                program: std::path::absolute(program)?,
                arguments,
                reason,
            };
            print!("{}", windows::rights::ask(&question)?);
        }
        Command::Exec { program, arguments } => return lab_exec(dir, &program, &arguments),
        Command::Visit {
            host,
            port,
            address,
        } => return lab_visit(dir, &host, port, address),
        Command::Elevate {
            program,
            sid,
            arguments,
            reason,
        } => return lab_elevate(dir, &program, Wanted { arguments, sid }, reason),
    }
    Ok(ExitCode::SUCCESS)
}

/// Hands the task to the service where there is one.
fn perform(dir: &Path, task: Task) -> Result<String> {
    #[cfg(windows)]
    if dir == default_folder()
        && let Some(answer) = windows::pipe::ask(&task)?
    {
        return Ok(answer);
    }
    task.perform(dir, &Report::default())
}

/// Shows the whole flow with real programs on any system. It only covers
/// programs started through it, so it is a test tool and not protection.
fn lab_exec(dir: &Path, program: &Path, arguments: &[String]) -> Result<ExitCode> {
    ensure!(
        Agent::load(dir)?.state.lab,
        "exec only works on lab computers"
    );
    let program = std::path::absolute(program)?;
    let judge = Judge::load(dir)?;
    let file = os::inspect(&program)?;
    let (run, outcome) = judge.outcome(&judge.decide(&file));
    if let Some(outcome) = outcome {
        let mut pending = Pending::default();
        pending.see(file, program.to_string_lossy().into_owned(), outcome);
        spool(dir, &mut pending)?;
    }
    if !run {
        eprintln!(
            "blocked by policy: {} is not approved. To ask for it: allowlist-agent request \"{0}\" --reason \"...\"",
            program.display()
        );
        return Ok(ExitCode::from(BLOCKED));
    }
    let status = std::process::Command::new(&program)
        .args(arguments)
        .status()?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

/// The same for websites. It knows no users, so a rule for some people counts as if
/// it could not tell who asks.
fn lab_visit(dir: &Path, host: &str, port: u16, address: Option<IpAddr>) -> Result<ExitCode> {
    ensure!(
        Agent::load(dir)?.state.lab,
        "visit only works on lab computers"
    );
    let host = proto::web::host(host).context("that is not the name of a website")?;
    let place = Place {
        host,
        port,
        address,
    };
    let judge = Judge::load(dir)?;
    let Some(outcome) = judge.visit(
        &Sites::load(dir)?,
        &Dangers::load(dir)?,
        &place,
        true,
        |_| None,
    ) else {
        println!("no web rule is about this");
        return Ok(ExitCode::SUCCESS);
    };
    let open = outcome.open;
    let program = std::env::current_exe()?.to_string_lossy().into_owned();
    if let Some(notice) = &outcome.notice {
        println!("{}\n\n{}\n", notice.title(), notice.text(&program));
    }
    let (visits, event) = outcome.by(|| Visitor {
        program,
        person: String::new(),
        sid: String::new(),
    });
    let mut pending = Pending::default();
    pending.see_visit(visits, event);
    spool(dir, &mut pending)?;
    if !open {
        eprintln!("blocked by policy: {}", place.host);
        return Ok(ExitCode::from(BLOCKED));
    }
    println!("open");
    Ok(ExitCode::SUCCESS)
}

/// The same for administrator rights. It takes the SID on trust, which the service for
/// Windows must never do.
fn lab_elevate(
    dir: &Path,
    program: &Path,
    wanted: Wanted,
    reason: Option<String>,
) -> Result<ExitCode> {
    let agent = Agent::load(dir)?;
    ensure!(agent.state.lab, "elevate only works on lab computers");
    let program = std::path::absolute(program)?;
    let judge = Judge::load(dir)?;
    let start = Start {
        file: &os::inspect(&program)?,
        arguments: &wanted.arguments,
        computer: &agent.state.device_id,
        now: Utc::now(),
    };
    let rules = judge
        .policy
        .as_ref()
        .map_or(&[][..], |policy| &policy.elevation);
    if let Some(rule) = choose(rules, &start, |who| Some(who == wanted.sid)) {
        println!("allowed by {}", rule.name);
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(reason) = reason {
        let user = os::user_name();
        let id = sync::request_access(dir, &program, &reason, &user, Some(wanted))?;
        println!("request {id} will be sent at the next check-in");
    }
    eprintln!("no rule gives this program administrator rights");
    Ok(ExitCode::from(BLOCKED))
}
