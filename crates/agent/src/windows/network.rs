//! Keeps the driver's network rules in step with the policy, and reports what they
//! are against. Also tells the driver whether there are web rules, because both kinds
//! can cut a computer off and share the way back from that.

use std::{
    net::IpAddr,
    sync::{Mutex, MutexGuard},
    time::Instant,
};

use anyhow::Result;
use chrono::Utc;
use driver_abi::FLAG_INCOMING;
use proto::{
    fence::Identity,
    network::{Connection, Direction, NetworkRule},
    policy::Mode,
    wire::NetworkEvent,
};

use super::{
    driver::{Driver, Question},
    fences::outcome,
};
pub use crate::network::{exempt, needs_files};
use crate::{
    judge::Judge,
    network::{Trial, refuses_sites, table},
    run::{Shared, lock, log},
};

pub fn rules(judge: &Judge) -> &[NetworkRule] {
    judge.policy.as_ref().map_or(&[], |policy| &policy.network)
}

#[derive(Default)]
pub struct Network(Mutex<Trial>);

impl Network {
    pub fn trial(&self) -> MutexGuard<'_, Trial> {
        lock(&self.0)
    }

    /// For a new connection to the driver, which has no rules yet.
    pub fn forget(&self) {
        *self.trial() = Trial::default();
    }

    /// Whether the rules may refuse connections now.
    pub fn may_refuse(&self, judge: &Judge) -> bool {
        let (mark, proven) = (&judge.network_mark, &judge.proven_network);
        judge.mode == Mode::Enforce && self.trial().may_refuse(mark, proven, Instant::now())
    }

    pub fn tell(&self, judge: &Judge, driver: &Driver, refusing: bool) -> Result<()> {
        let (command, targets) = table(rules(judge), refusing);
        let web = judge.policy.as_ref().map_or(&[][..], |policy| &policy.web);
        // Until the driver has them, no check-in can prove anything about them.
        self.trial().refusing = false;
        driver.set_rules(command, &targets)?;
        let refusing_sites = refusing && refuses_sites(web);
        driver.look_at_visits(!web.is_empty(), refusing_sites)?;
        let failed = judge.mode == Mode::Enforce && !refusing;
        if failed {
            log(
                "the network and web rules only watch, because the server cannot be reached under them",
            );
        }
        let (mark, proven) = (&judge.network_mark, &judge.proven_network);
        self.trial()
            .begin(mark, proven, refusing, failed, Instant::now());
        Ok(())
    }

    /// The driver has already refused this, if it was to be refused.
    pub fn connected(&self, shared: &Shared, judge: &Judge, question: &Question) {
        let request = &question.request;
        let (address, port) = question.address();
        let connection = Connection {
            direction: if request.flags & FLAG_INCOMING != 0 {
                Direction::In
            } else {
                Direction::Out
            },
            address,
            port,
        };
        let rules = rules(judge);
        let (program, identity) =
            shared
                .fences
                .program(shared, request.process_id, needs_files(rules));
        for (number, rule) in rules.iter().enumerate() {
            // The rules can have changed since then.
            if request.other >> number & 1 == 0
                || !rule.refuses(&connection, &identity.name, || identity.file.as_ref())
            {
                continue;
            }
            let held = judge.mode == Mode::Enforce && !rule.watch && self.trial().refusing;
            note(shared, judge, rule, &connection, &program, &identity, held);
        }
    }

    /// Whether the rules let a program connect to there. For what does not pass the
    /// driver, or not under that address. Records what they are against.
    pub fn may_reach(
        &self,
        shared: &Shared,
        judge: &Judge,
        program: &str,
        identity: &Identity,
        address: IpAddr,
        port: u16,
    ) -> bool {
        let connection = Connection {
            direction: Direction::Out,
            address,
            port,
        };
        let refusing = self.may_refuse(judge);
        let mut allowed = true;
        for rule in rules(judge) {
            if rule.refuses(&connection, &identity.name, || identity.file.as_ref()) {
                let held = refusing && !rule.watch;
                note(shared, judge, rule, &connection, program, identity, held);
                allowed &= !held;
            }
        }
        allowed
    }
}

/// Records a connection that a rule is against.
fn note(
    shared: &Shared,
    judge: &Judge,
    rule: &NetworkRule,
    connection: &Connection,
    program: &str,
    identity: &Identity,
    held: bool,
) {
    let Connection {
        direction,
        address,
        port,
    } = *connection;
    if held {
        log(format!(
            "the network rule {} refused {program}: {} {address} port {port}",
            rule.name,
            direction.as_str()
        ));
    }
    let now = Utc::now();
    lock(&shared.events).see_connected(NetworkEvent {
        rule_id: rule.id.clone(),
        direction,
        outcome: outcome(judge, held),
        program: program.into(),
        identity: identity.clone(),
        address,
        port,
        count: 1,
        first_seen: now,
        last_seen: now,
    });
}
