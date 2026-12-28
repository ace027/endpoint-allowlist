//! What people ask of the agent from the command line. On a computer with the
//! service installed, the service does the work, because tamper protection lets
//! nothing else change the agent's files.

use std::{fmt::Write, path::Path};

use anyhow::{Result, bail};
use clap::Subcommand;
use proto::{policy::Mode, sign::Purpose};
use serde::{Deserialize, Serialize};

use crate::{
    judge::Judge,
    os,
    remote::ways,
    state::Agent,
    sync::{Report, check_in, request_access},
};

#[derive(Debug, Subcommand, Serialize, Deserialize)]
pub enum Task {
    /// Check in once.
    Sync,
    /// Show the policy in use.
    Status,
    /// Show how the policy judges one file.
    Check { path: std::path::PathBuf },
    /// Ask for a program to be approved.
    Request {
        path: std::path::PathBuf,
        /// Why you need it.
        #[arg(long)]
        reason: String,
        #[arg(skip = os::user_name())]
        user: String,
    },
    /// Show a challenge, which an admin turns into a recovery or unlock code.
    Challenge,
    /// Stop blocking until the next policy, with a recovery code.
    Recover { code: String },
    /// Switch off tamper protection for an hour, with an unlock code.
    Unlock { code: String },
}

impl Task {
    /// Makes paths mean the same thing in another process.
    pub fn absolute(mut self) -> Result<Self> {
        if let Self::Check { path } | Self::Request { path, .. } = &mut self {
            *path = std::path::absolute(&*path)?;
        }
        Ok(self)
    }

    /// Does the task and returns what to show. `report` is what the running
    /// agent adds to a check-in.
    pub fn perform(&self, dir: &Path, report: &Report) -> Result<String> {
        Ok(match self {
            Self::Sync => {
                check_in(dir, report)?;
                String::new()
            }
            Self::Status => status(dir, report)?,
            Self::Check { path } => check(dir, path)?,
            Self::Request { path, reason, user } => {
                let id = request_access(dir, path, reason, user, None)?;
                format!("request {id} will be sent at the next check-in\n")
            }
            Self::Challenge => {
                let (device, challenge) = Agent::challenge(dir)?;
                format!("computer:  {device}\nchallenge: {challenge}\n")
            }
            Self::Recover { code } => {
                Agent::use_code(dir, Purpose::Recovery, code)?;
                "blocking is off until the next policy arrives\n".into()
            }
            Self::Unlock { .. } => bail!("the agent's service is not running here"),
        })
    }
}

fn check(dir: &Path, path: &Path) -> Result<String> {
    let judge = Judge::load(dir)?;
    let file = os::inspect(path)?;
    let decision = judge.decide(&file);
    let mut text = format!("sha256:    {}\n", file.sha256);
    for signer in &file.signers {
        writeln!(text, "signed by: {}", signer.publisher)?;
        writeln!(text, "issuer:    {}", signer.issuer_tbs)?;
    }
    writeln!(
        text,
        "decision:  {} ({})",
        if decision.allowed { "allow" } else { "deny" },
        decision.rule_id.as_deref().unwrap_or("no rule")
    )?;
    Ok(text)
}

fn status(dir: &Path, report: &Report) -> Result<String> {
    let agent = Agent::load(dir)?;
    let policy = agent.policy();
    let mut text = format!("computer: {}\n", agent.state.device_id);
    match &policy {
        Ok(policy) => writeln!(
            text,
            "policy:   version {}, {} rules, {}",
            policy.version,
            policy.rules.len(),
            policy.mode.as_str()
        )?,
        Err(error) => writeln!(text, "policy:   none in use: {error:#}")?,
    }
    let mode = agent.mode(policy.as_ref().ok());
    writeln!(text, "mode:     {}", mode.as_str())?;
    if mode != Mode::Enforce {
        writeln!(text, "          nothing is being blocked")?;
    }
    if let Ok(policy) = &policy {
        for way in ways(&agent, &agent.state.relays, policy) {
            writeln!(
                text,
                "reaches:  {}:{} at {}",
                way.host, way.port, way.address
            )?;
        }
    }
    if !report.driver.is_empty() {
        writeln!(text, "driver:   {}", report.driver)?;
        writeln!(text, "tamper protection: {}", report.protection)?;
    }
    for (id, status) in &agent.state.requests {
        writeln!(text, "request:  {id} {status}")?;
    }
    Ok(text)
}
