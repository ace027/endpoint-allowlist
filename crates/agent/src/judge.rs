//! Decides what happens to one file. The driver and the lab gate both use this.

use std::path::Path;

use anyhow::Result;
use proto::{
    policy::{Bundle, Decision, File, Mode},
    wire::Outcome,
};

use crate::{first, network::mark, os, state::Agent};

/// The policy and mode in use at one moment.
pub struct Judge {
    pub mode: Mode,
    /// Whether to stop administrators from switching the agent off.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub protect: bool,
    /// Whether this is a gateway for access without a VPN.
    pub gateway: bool,
    /// The relays for that, as `host:port`.
    pub relays: Vec<String>,
    /// Whether to turn macros off in Office. Nothing while there is no policy.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub macros_off: Option<bool>,
    pub policy: Option<Bundle>,
    /// The host and port of the server that the policy comes from.
    pub server: Option<(String, u16)>,
    /// The network and web rules under which this computer last reached the server.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub proven_network: String,
    /// The present ones, as `network::mark` names them.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub network_mark: String,
    /// Why there is no usable policy.
    pub problem: Option<String>,
    /// This program. It must always run, or a recovery code could not be typed
    /// in on a computer that is blocking.
    own_hash: String,
}

impl Judge {
    pub fn load(dir: &Path) -> Result<Self> {
        let agent = Agent::load(dir)?;
        let (policy, problem) = match agent.policy() {
            Ok(policy) => (Some(policy), None),
            Err(error) => (None, Some(format!("{error:#}"))),
        };
        let own = std::env::current_exe()?;
        Ok(Self {
            mode: agent.mode(policy.as_ref()),
            protect: agent.state.lab && policy.as_ref().is_some_and(|policy| policy.protect),
            gateway: agent.state.lab && agent.state.gateway,
            relays: agent.state.relays.clone(),
            macros_off: policy
                .as_ref()
                .map(|policy| agent.state.lab && policy.macros_off),
            network_mark: policy
                .as_ref()
                .map(|policy| mark(&policy.network, &policy.web))
                .unwrap_or_default(),
            server: first::place(&agent.state.server)
                .and_then(|(host, port)| Some((proto::web::host(host)?, port))),
            policy,
            problem,
            proven_network: agent.state.proven_network.clone(),
            own_hash: os::hash(&mut std::fs::File::open(own)?)?,
        })
    }

    pub fn decide(&self, file: &File) -> Decision {
        if file.sha256 == self.own_hash {
            return Decision {
                allowed: true,
                rule_id: Some("built-in: this agent".into()),
            };
        }
        match &self.policy {
            Some(policy) => policy.evaluate(file),
            None => Decision {
                allowed: false,
                rule_id: None,
            },
        }
    }

    /// Whether a file with this decision may run, and what to report if no rule
    /// allows it.
    pub fn outcome(&self, decision: &Decision) -> (bool, Option<Outcome>) {
        if decision.allowed {
            return (true, None);
        }
        (self.mode != Mode::Enforce, Some(self.mode.into()))
    }
}
