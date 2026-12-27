//! Turns the network rules of a policy into what the driver works with, and looks
//! after the way back from a network or web rule that cuts this computer off.

use std::time::{Duration, Instant};

use driver_abi::{ANY_PROGRAM, Command, Target};
use proto::{
    fence::Program,
    network::{Direction, NetworkRule, target},
    policy::Action,
    web::WebRule,
};
use sha2::{Digest, Sha256};

/// How long new rules may refuse connections before this computer has reached the
/// server under them. After that they only watch until it does.
pub const TRIAL: Duration = Duration::from_secs(600);

/// The exceptions that name a program, in the order of their bits.
fn programs(rules: &[NetworkRule]) -> impl Iterator<Item = &Program> {
    rules
        .iter()
        .flat_map(|rule| &rule.except)
        .filter_map(|exception| exception.program.as_ref())
}

/// Whether any exception goes by more than names, which means reading programs.
#[cfg(windows)]
pub fn needs_files(rules: &[NetworkRule]) -> bool {
    programs(rules).any(|program| program.sha256.is_some() || program.signer.is_some())
}

/// The bits of the exceptions that name a program.
pub fn exempt(rules: &[NetworkRule], matches: impl Fn(&Program) -> bool) -> u64 {
    let numbered = programs(rules).enumerate();
    numbered.fold(0, |bits, (number, program)| {
        bits | u64::from(matches(program)) << number
    })
}

fn is_held(rule: &NetworkRule) -> bool {
    !rule.watch
}

/// Whether any web rule can refuse something.
pub fn refuses_sites(rules: &[WebRule]) -> bool {
    let mut all = rules.iter();
    all.any(|rule| rule.action == Action::Deny && !rule.watch)
}

/// Names the network and web rules that can refuse something, or is empty if there are
/// none. A change elsewhere in the policy leaves it as it is.
pub fn mark(rules: &[NetworkRule], web: &[WebRule]) -> String {
    let held: Vec<_> = rules.iter().filter(|rule| is_held(rule)).collect();
    // Those that allow something count as well, because without them less is allowed.
    let web = if refuses_sites(web) { web } else { &[] };
    if held.is_empty() && web.is_empty() {
        return String::new();
    }
    let held = (held, web);
    // Rules are plain data, which always has a JSON form.
    hex::encode(Sha256::digest(
        serde_json::to_vec(&held).unwrap_or_default(),
    ))
}

/// Follows whether this computer still reaches the server under its rules.
#[derive(Default)]
pub struct Trial {
    /// The rules that the driver has, and since when.
    mark: String,
    since: Option<Instant>,
    /// Whether they do refuse, and not only watch.
    pub refusing: bool,
    /// Whether this computer has reached the server under them.
    proven: bool,
    /// Whether they only watch because it has not.
    pub failed: bool,
}

impl Trial {
    /// Whether these rules may refuse connections now. `proven` names those under
    /// which this computer last reached the server.
    pub fn may_refuse(&self, mark: &str, proven: &str, now: Instant) -> bool {
        let since = self.since.filter(|_| self.mark == mark);
        mark == proven || since.is_none_or(|since| now - since < TRIAL)
    }

    /// The driver has these rules now.
    pub fn begin(&mut self, mark: &str, proven: &str, refusing: bool, failed: bool, now: Instant) {
        let since = self.since.filter(|_| self.mark == mark);
        *self = Self {
            mark: mark.into(),
            since: since.or(Some(now)),
            refusing,
            proven: mark == proven,
            failed,
        };
    }

    /// Names the rules in force. Empty if they refuse nothing at the moment,
    /// because reaching the server then proves nothing about them.
    pub fn in_force(&self) -> &str {
        if self.refusing { &self.mark } else { "" }
    }

    /// Whether the server should be asked soon, to show that there is still a way
    /// to it.
    pub fn needs_proof(&self) -> bool {
        !self.in_force().is_empty() && !self.proven
    }

    /// The server was reached while `mark` was in force.
    pub fn reached(&mut self, mark: &str) {
        if mark.is_empty() {
            // It may have been the server that was away, so the rules get another
            // try.
            self.since = None;
        } else if self.mark == mark {
            self.proven = true;
        }
    }
}

/// What the driver has to know. `refusing` is false when all rules only watch.
pub fn table(rules: &[NetworkRule], refusing: bool) -> (Command, Vec<Target>) {
    let halves = |number: u128| [(number >> 64) as u64, number as u64];
    let mut command = Command::default();
    let mut targets = vec![];
    let mut programs = 0..;
    for (number, rule) in (0u32..).zip(rules) {
        // A policy with more rules than bits is refused before it gets here.
        let bit = 1u64.checked_shl(number).unwrap_or(0);
        command.network |= bit;
        if refusing && is_held(rule) {
            command.held |= bit;
        }
        if rule.direction == Direction::In {
            command.network_except |= bit;
        }
        let mut add = |text: Option<&String>, except, program| {
            // A target that cannot be read never gets past `validate`.
            let range = text.and_then(|text| target(text).ok());
            let port = range.and_then(|range| range.port);
            targets.push(Target {
                first: halves(range.map_or(0, |range| range.first)),
                last: halves(range.map_or(u128::MAX, |range| range.last)),
                rule: number,
                except,
                program,
                first_port: port.unwrap_or(0),
                last_port: port.unwrap_or(u16::MAX),
            });
        };
        if rule.targets.is_empty() {
            add(None, 0, ANY_PROGRAM);
        }
        for text in &rule.targets {
            add(Some(text), 0, ANY_PROGRAM);
        }
        for exception in &rule.except {
            let program = exception.program.as_ref().and_then(|_| programs.next());
            add(exception.target.as_ref(), 1, program.unwrap_or(ANY_PROGRAM));
        }
    }
    (command, targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use proto::network::Connection;
    use serde_json::json;

    fn number(address: IpAddr) -> [u64; 2] {
        let long = match address {
            IpAddr::V4(short) => short.to_ipv6_mapped(),
            IpAddr::V6(long) => long,
        };
        let number = u128::from(long);
        [(number >> 64) as u64, number as u64]
    }

    /// The driver goes by its table and the server by the rules. Both must come to
    /// the same answer.
    #[test]
    fn the_driver_agrees_with_the_rules() {
        let rules: Vec<NetworkRule> = serde_json::from_value(json!([
            {"name": "all out", "direction": "out", "except": [
                {"target": "10.0.0.0/8"},
                {"program": {"name": "a.exe"}},
                {"target": "*:443", "program": {"name": "b.exe"}},
            ]},
            {"name": "all in", "direction": "in", "except": [{"target": "10.1.0.0/16:22"}]},
            {"name": "some", "direction": "out", "watch": true,
             "targets": ["8.8.8.8:443", "2001:db8::/32", "*:25"],
             "except": [{"target": "2001:db8::1", "program": {"name": "a.exe"}}]},
        ]))
        .unwrap();
        let (command, targets) = table(&rules, true);
        assert_eq!(command.network, 0b111);
        assert_eq!(command.network_except, 0b010);
        assert_eq!(command.held, 0b011);
        assert_eq!(table(&rules, false).0.held, 0);
        let mut refused = 0;
        for program in ["a.exe", "b.exe", "c.exe"] {
            let exempt = exempt(&rules, |wanted| wanted.matches(program, || None));
            for address in [
                "10.0.0.1",
                "10.1.2.3",
                "8.8.8.8",
                "127.0.0.1",
                "126.255.255.255",
                "128.0.0.1",
                "::1",
                "2001:db8::1",
                "2001:db9::",
                "ffff::",
            ] {
                for port in [22, 25, 53, 67, 443, 547, 65535] {
                    for direction in [Direction::Out, Direction::In] {
                        let address: IpAddr = address.parse().unwrap();
                        let connection = Connection {
                            direction,
                            address,
                            port,
                        };
                        let mut expected = 0;
                        for (at, rule) in rules.iter().enumerate() {
                            if rule.refuses(&connection, program, || None) {
                                expected |= 1 << at;
                            }
                        }
                        let asked = driver_abi::Connection {
                            incoming: direction == Direction::In,
                            address: number(address),
                            port,
                        };
                        let found =
                            driver_abi::against(&targets, command.network_except, &asked, exempt);
                        assert_eq!(found, expected, "{program} {connection:?}");
                        refused += found.count_ones();
                    }
                }
            }
        }
        assert!(refused > 100, "{refused}");
    }

    #[test]
    fn new_rules_must_prove_themselves() {
        let rule = |name: &str, watch: bool| -> NetworkRule {
            serde_json::from_value(json!({"name": name, "direction": "out", "watch": watch}))
                .unwrap()
        };
        assert_eq!(mark(&[rule("a", true)], &[]), "");
        let old = mark(&[rule("a", false)], &[]);
        assert_eq!(old, mark(&[rule("a", false), rule("b", true)], &[]));
        let new = mark(&[rule("b", false)], &[]);
        assert_ne!(old, new);
        let web = |action: &str, watch: bool| -> WebRule {
            let rule = json!({"name": "w", "action": action, "sites": ["*"], "watch": watch});
            serde_json::from_value(rule).unwrap()
        };
        let harmless = [web("deny", true), web("allow", false)];
        assert_eq!(mark(&[], &harmless), "");
        assert_eq!(mark(&[rule("a", false)], &harmless), old);
        let refusing = mark(&[], &[web("deny", false)]);
        assert!(!refusing.is_empty());
        let both = [web("deny", false), web("allow", false)];
        assert_ne!(mark(&[], &both), refusing);

        let mut trial = Trial::default();
        let start = Instant::now();
        assert!(trial.may_refuse(&new, &old, start));
        trial.begin(&new, &old, true, false, start);
        assert!(trial.needs_proof());
        assert!(trial.may_refuse(&new, &old, start + TRIAL / 2));
        // Sending the same rules again does not make the trial longer.
        trial.begin(&new, &old, true, false, start + TRIAL / 2);
        assert!(!trial.may_refuse(&new, &old, start + TRIAL));
        trial.begin(&new, &old, false, true, start + TRIAL);
        assert!(trial.failed);
        assert_eq!(trial.in_force(), "");
        assert!(!trial.may_refuse(&new, &old, start + TRIAL * 5));
        // The server is back, so they get another try.
        trial.reached("");
        let later = start + TRIAL * 6;
        assert!(trial.may_refuse(&new, &old, later));
        trial.begin(&new, &old, true, false, later);
        assert!(!trial.may_refuse(&new, &old, later + TRIAL));
        let mark = trial.in_force().to_owned();
        trial.reached(&mark);
        assert!(!trial.needs_proof());
        // From then on also without the server, as for a laptop that is away.
        assert!(trial.may_refuse(&new, &new, later + TRIAL * 100));
    }
}
