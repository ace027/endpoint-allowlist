//! Runs on each computer. It keeps a verified copy of the policy, reports files
//! the policy does not allow, carries access requests, and on Windows answers
//! the kernel driver.

#[cfg_attr(not(windows), expect(dead_code))]
mod commands;
mod events;
mod judge;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod names;
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
mod network;
mod os;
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
use clap::{Parser, Subcommand};

use events::{Pending, spool};
use judge::Judge;
use state::Agent;
use sync::{Enrollment, Report, enroll};
use task::Task;
use web::{Sites, Visitor};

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
    /// Lab only: start a program through the policy check, without a driver.
    Exec {
        program: PathBuf,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    /// Lab only: put a website through the web rules, without going there.
    Visit {
        host: String,
        /// Where the name leads.
        #[arg(long)]
        address: Option<IpAddr>,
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
        Command::Exec { program, arguments } => return lab_exec(dir, &program, &arguments),
        Command::Visit { host, address } => return lab_visit(dir, &host, address),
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
fn lab_visit(dir: &Path, host: &str, address: Option<IpAddr>) -> Result<ExitCode> {
    ensure!(
        Agent::load(dir)?.state.lab,
        "visit only works on lab computers"
    );
    let host = proto::web::host(host).context("that is not the name of a website")?;
    let visitor = Visitor {
        program: std::env::current_exe()?.to_string_lossy().into_owned(),
        person: String::new(),
        sid: String::new(),
    };
    let judge = Judge::load(dir)?;
    let Some(outcome) = judge.visit(&Sites::load(dir)?, &host, address, visitor, |_| None) else {
        println!("there are no web rules");
        return Ok(ExitCode::SUCCESS);
    };
    let mut pending = Pending::default();
    pending.see_visit(outcome.visits, outcome.event);
    spool(dir, &mut pending)?;
    if !outcome.open {
        eprintln!("blocked by policy: {host}");
        return Ok(ExitCode::from(BLOCKED));
    }
    println!("open");
    Ok(ExitCode::SUCCESS)
}
