//! Limits on which other computers a computer may talk to, whatever the program.
//!
//! As with storage rules, every rule stands alone: it refuses something, and
//! names what is left out. A connection is refused as soon as one rule refuses it.
//!
//! Some traffic is never refused, because a computer without it could not be
//! reached to put things right. See [`is_always_allowed`].

use std::net::IpAddr;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    fence::{Program, Range},
    policy::File,
};

/// For one group. The driver keeps one bit for each.
pub const MAX_RULES: usize = 64;
/// For all the rules of one group together, counting the targets and the
/// exceptions, because the driver has a table of this size.
pub const MAX_TARGETS: usize = 1000;
/// Exceptions for programs in one group. The driver keeps one bit for each.
pub const MAX_PROGRAMS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// This computer starts it. The port is the other computer's.
    Out,
    /// Another computer starts it. The port is this computer's.
    In,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Out => "out",
            Self::In => "in",
        }
    }
}

/// Something that the rule leaves alone. All the parts that are given have to
/// match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// Written like the targets of a rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<Program>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub direction: Direction,
    /// Addresses of other computers such as `10.0.0.0/8`, with a port after a
    /// colon if only that one counts, or `*:3389` for a port at any address. All
    /// connections when there are none.
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub except: Vec<Exception>,
    /// Records what it would refuse, and refuses nothing.
    #[serde(default)]
    pub watch: bool,
}

/// One new connection, or the first packet to or from an address.
#[derive(Clone, Copy, Debug)]
pub struct Connection {
    pub direction: Direction,
    /// The other computer's.
    pub address: IpAddr,
    pub port: u16,
}

/// Reads one target. The range covers both IPv4 and IPv6 for a `*`.
pub fn target(text: &str) -> Result<Range> {
    let Some(rest) = text.strip_prefix('*') else {
        return Range::parse(text);
    };
    let port = rest.strip_prefix(':').and_then(|port| port.parse().ok());
    Ok(Range {
        first: 0,
        last: u128::MAX,
        port: Some(port.with_context(|| format!("{text}: write a port such as *:3389"))?),
    })
}

/// What no rule can refuse: connections inside the computer, and what it needs to
/// get an address and to find others by name. The agent's own connections are not
/// refused either, but only the driver can tell which those are.
pub fn is_always_allowed(connection: &Connection) -> bool {
    const DNS: u16 = 53;
    const DHCP: [u16; 4] = [67, 68, 546, 547];
    connection.address.is_loopback()
        || DHCP.contains(&connection.port)
        || connection.direction == Direction::Out && connection.port == DNS
}

impl NetworkRule {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.trim().is_empty() && self.name.len() <= 100,
            "a network rule needs a name of 1 to 100 characters"
        );
        ensure!(
            self.targets.len() + self.except.len() <= MAX_TARGETS,
            "a list is too long"
        );
        for text in &self.targets {
            target(text)?;
        }
        for exception in &self.except {
            ensure!(
                exception.target.is_some() || exception.program.is_some(),
                "an exception names nothing"
            );
            if let Some(text) = &exception.target {
                target(text)?;
            }
            if let Some(program) = &exception.program {
                program.validate()?;
            }
        }
        Ok(())
    }

    /// Whether this rule is against it. The driver decides by the same steps from
    /// a table; this is for showing what a rule still refuses.
    pub fn refuses<'a>(
        &self,
        connection: &Connection,
        program: &str,
        file: impl Fn() -> Option<&'a File>,
    ) -> bool {
        if connection.direction != self.direction || is_always_allowed(connection) {
            return false;
        }
        // A target that cannot be read never gets past `validate`.
        let holds = |text: &String| {
            target(text).is_ok_and(|range| range.holds(connection.address, connection.port))
        };
        (self.targets.is_empty() || self.targets.iter().any(holds))
            && !self.except.iter().any(|exception| {
                exception.target.as_ref().is_none_or(holds)
                    && exception
                        .program
                        .as_ref()
                        .is_none_or(|wanted| wanted.matches(program, &file))
            })
    }
}

/// Whether the rules of one group fit into the driver's tables.
pub fn check_size(rules: &[NetworkRule]) -> Result<()> {
    ensure!(
        rules.len() <= MAX_RULES,
        "a group can have {MAX_RULES} network rules"
    );
    let targets: usize = rules
        .iter()
        .map(|rule| rule.targets.len().max(1) + rule.except.len())
        .sum();
    ensure!(
        targets <= MAX_TARGETS,
        "the network rules of a group can name {MAX_TARGETS} addresses and exceptions together"
    );
    let programs = rules.iter().flat_map(|rule| &rule.except);
    ensure!(
        programs.filter(|e| e.program.is_some()).count() <= MAX_PROGRAMS,
        "the network rules of a group can have {MAX_PROGRAMS} exceptions for programs"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(value: serde_json::Value) -> NetworkRule {
        let mut whole = json!({"name": "r", "direction": "out"});
        let extra = value.as_object().unwrap().clone();
        whole.as_object_mut().unwrap().extend(extra);
        serde_json::from_value(whole).unwrap()
    }

    fn refuses(rule: &NetworkRule, direction: Direction, address: &str, port: u16) -> bool {
        let connection = Connection {
            direction,
            address: address.parse().unwrap(),
            port,
        };
        rule.refuses(&connection, "Teams.exe", || None)
    }

    #[test]
    fn targets_and_exceptions() {
        use Direction::{In, Out};
        let all = rule(json!({"except": [
            {"target": "10.0.0.0/8"},
            {"target": "*:443", "program": {"name": "teams.exe"}},
            {"program": {"name": "other.exe"}},
        ]}));
        assert!(!refuses(&all, Out, "10.1.2.3", 80));
        assert!(!refuses(&all, Out, "8.8.8.8", 443));
        assert!(!refuses(&all, Out, "2001:db8::1", 443));
        assert!(refuses(&all, Out, "8.8.8.8", 80));
        assert!(!refuses(&all, In, "8.8.8.8", 80), "the other direction");

        let desktop = rule(json!({"direction": "in", "targets": ["*:3389", "192.168.0.0/16:445"]}));
        assert!(refuses(&desktop, In, "10.0.0.1", 3389));
        assert!(refuses(&desktop, In, "192.168.1.1", 445));
        assert!(!refuses(&desktop, In, "10.0.0.1", 445));
        assert!(!refuses(&desktop, Out, "10.0.0.1", 3389));
    }

    #[test]
    fn the_way_back_stays_open() {
        use Direction::{In, Out};
        for direction in [In, Out] {
            let all = rule(json!({ "direction": direction }));
            assert!(!refuses(&all, direction, "127.0.0.1", 80));
            assert!(!refuses(&all, direction, "::1", 80));
            assert!(!refuses(&all, direction, "255.255.255.255", 67));
            assert!(!refuses(&all, direction, "ff02::1:2", 547));
            assert_eq!(refuses(&all, direction, "10.0.0.1", 53), direction == In);
        }
    }

    #[test]
    fn bad_rules_are_refused() {
        for bad in [
            json!({"name": " "}),
            json!({"targets": ["*"]}),
            json!({"targets": ["*:x"]}),
            json!({"targets": ["server.example.com"]}),
            json!({"except": [{}]}),
            json!({"except": [{"target": "10.0.0.0/33"}]}),
            json!({"except": [{"program": {}}]}),
        ] {
            assert!(rule(bad.clone()).validate().is_err(), "{bad}");
        }
        let many: Vec<_> = (0..=MAX_RULES).map(|_| rule(json!({}))).collect();
        assert!(check_size(&many).is_err());
        assert!(check_size(&many[1..]).is_ok());
    }
}
