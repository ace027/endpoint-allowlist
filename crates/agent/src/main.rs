//! Runs on each computer. It keeps a verified copy of the policy, reports files
//! the policy does not allow, carries access requests, and on Windows answers
//! the kernel driver.

#[cfg(windows)]
mod driver;
mod events;
#[cfg(windows)]
mod guard;
mod judge;
mod os;
mod run;
mod state;
mod sync;

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use proto::policy::Mode;

use events::{Pending, spool};
use judge::Judge;
use state::Agent;
use sync::{Enrollment, Report, check_in, enroll, request_access};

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
    /// Check in once.
    Sync,
    /// Show the policy in use.
    Status,
    /// Show how the policy judges one file.
    Check { path: PathBuf },
    /// Ask for a program to be approved.
    Request {
        path: PathBuf,
        /// Why you need it.
        #[arg(long)]
        reason: String,
    },
    /// Start an offline recovery.
    Challenge,
    /// Finish an offline recovery with a code from an admin.
    Recover { code: String },
    /// Lab only: start a program through the policy check, without a driver.
    Exec {
        program: PathBuf,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
}

fn default_folder() -> PathBuf {
    match std::env::var_os("ProgramData") {
        Some(folder) if cfg!(windows) => Path::new(&folder).join("EndpointAllowlist"),
        _ => "/var/lib/endpoint-allowlist".into(),
    }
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
        Command::Sync => drop(check_in(dir, &Report::default())?),
        Command::Status => status(dir)?,
        Command::Check { path } => {
            let judge = Judge::load(dir)?;
            let file = os::inspect(&path)?;
            let decision = judge.decide(&file);
            println!("sha256:    {}", file.sha256);
            for signer in &file.signers {
                println!("signed by: {}", signer.publisher);
                println!("issuer:    {}", signer.issuer_tbs);
            }
            println!(
                "decision:  {} ({})",
                if decision.allowed { "allow" } else { "deny" },
                decision.rule_id.as_deref().unwrap_or("no rule")
            );
        }
        Command::Request { path, reason } => {
            let id = request_access(dir, &path, &reason)?;
            println!("request {id} will be sent at the next check-in");
        }
        Command::Challenge => {
            let (device, challenge) = Agent::challenge(dir)?;
            println!("computer:  {device}\nchallenge: {challenge}");
        }
        Command::Recover { code } => {
            Agent::recover(dir, &code)?;
            println!("blocking is off until the next policy arrives");
        }
        Command::Exec { program, arguments } => return lab_exec(dir, &program, &arguments),
    }
    Ok(ExitCode::SUCCESS)
}

fn status(dir: &Path) -> Result<()> {
    let agent = Agent::load(dir)?;
    let policy = agent.policy();
    println!("computer: {}", agent.state.device_id);
    match &policy {
        Ok(policy) => println!(
            "policy:   version {}, {} rules, {}",
            policy.version,
            policy.rules.len(),
            policy.mode.as_str()
        ),
        Err(error) => println!("policy:   none in use: {error:#}"),
    }
    let mode = agent.mode(policy.as_ref().ok());
    println!("mode:     {}", mode.as_str());
    if mode != Mode::Enforce {
        println!("          nothing is being blocked");
    }
    for (id, status) in &agent.state.requests {
        println!("request:  {id} {status}");
    }
    Ok(())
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
