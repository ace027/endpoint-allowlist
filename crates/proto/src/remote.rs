//! Which services inside a client's network its computers may reach from anywhere,
//! without a VPN.
//!
//! A computer that wants to connect (the caller) asks the server for a ticket. Another
//! computer of the same client (the gateway) makes the last step to the service. Both
//! dial out to a relay, which passes on what they send each other without being able to
//! read it. These rules only ever add something, so what cannot be told counts against
//! a rule here.

use std::net::IpAddr;

use anyhow::{Result, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::{sign::Envelope, web};

/// For one group.
pub const MAX_RULES: usize = 200;
const MAX_PORTS: usize = 20;
const MAX_ITEMS: usize = 500;
const MAX_TEXT: usize = 500;

pub const PATH_CONNECT: &str = "/v1/remote/connect";
pub const PATH_GATEWAY: &str = "/v1/remote/gateway";

/// How far the clock of a computer may be off, in seconds.
pub const MAX_SKEW: i64 = 300;
/// How long a ticket can be used, in seconds. It works for one connection.
pub const TICKET_LASTS: i64 = 60;
/// How long a gateway may wait at a relay before it has to show a newer pass.
pub const PASS_LASTS: i64 = 300;
/// How often a gateway tells the server which connections it has.
pub const REPORT_EVERY: u64 = 30;
/// The most connections in one report. Those that do not fit are in the next one.
pub const MAX_REPORTED: usize = 1000;
/// The most connections that one caller may have at once.
pub const MAX_OPEN: i64 = 200;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteRule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// The name that people use for it, such as `files.corp.example`.
    pub host: String,
    /// Where the gateway finds it, if not by that name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// TCP only.
    pub ports: Vec<u16>,
    /// The id of the computer that makes the last step.
    pub gateway: String,
    /// The users and groups it is for. Everyone when there are none.
    #[serde(default)]
    pub people: Vec<String>,
}

/// Whether a gateway may connect there for somebody. What only listens inside the
/// gateway itself trusts whoever is on it, and cloud providers give out secrets at
/// link-local addresses.
pub fn may_lead_to(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            // Everything in 0.0.0.0/8 can mean this computer.
            !(ip.is_loopback()
                || ip.is_link_local()
                || ip.octets()[0] == 0
                || ip.is_multicast()
                || ip.is_broadcast())
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
                || ip.is_multicast())
        }
    }
}

fn check_text(text: &str, what: &str) -> Result<()> {
    ensure!(
        !text.trim().is_empty() && text.len() <= MAX_TEXT && !text.chars().any(char::is_control),
        "{what} is empty or too long"
    );
    Ok(())
}

impl RemoteRule {
    pub fn validate(&self) -> Result<()> {
        check_text(&self.name, "the name")?;
        ensure!(
            self.host.parse::<IpAddr>().is_err()
                && web::host(&self.host).as_ref() == Some(&self.host),
            "the host must be a name in small letters, such as files.corp.example"
        );
        ensure!(
            self.host != "localhost" && !self.host.ends_with(".localhost"),
            "localhost is always the computer itself"
        );
        ensure!(
            self.address.is_none_or(may_lead_to),
            "a gateway does not connect to itself or to link-local addresses"
        );
        ensure!(
            (1..=MAX_PORTS).contains(&self.ports.len()) && !self.ports.contains(&0),
            "name 1 to {MAX_PORTS} ports"
        );
        check_text(&self.gateway, "the gateway")?;
        ensure!(self.people.len() <= MAX_ITEMS, "a list is too long");
        for person in &self.people {
            check_text(person, "a user or group")?;
        }
        Ok(())
    }

    /// Whether this rule lets someone connect there. `is` tells whether they are a
    /// certain person or in a certain group, with `None` for no telling.
    pub fn allows(&self, host: &str, port: u16, is: impl Fn(&str) -> Option<bool>) -> bool {
        self.host == host
            && self.ports.contains(&port)
            && (self.people.is_empty() || self.people.iter().any(|who| is(who) == Some(true)))
    }
}

/// A caller asks to connect.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectRequest {
    /// Made up by the caller for this one connection: 32 hex digits.
    pub id: String,
    pub rule: String,
    pub port: u16,
    /// Who is behind it, as the caller's system says: the user's name and SID.
    pub person: String,
    pub sid: String,
    pub program: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectAnswer {
    /// The host and port of the relay.
    pub relay: String,
    /// For the relay.
    pub pass: Envelope,
    /// For the gateway. The relay must not get to see it.
    pub ticket: Envelope,
    /// Which key the other end has to prove that it has.
    #[serde(with = "crate::base64_bytes")]
    pub gateway_key: Vec<u8>,
}

/// Lets one caller make one connection through one gateway. Signed by the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub id: String,
    pub client: String,
    pub rule: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    pub port: u16,
    pub caller: String,
    #[serde(with = "crate::base64_bytes")]
    pub caller_key: Vec<u8>,
    pub gateway: String,
    pub until: DateTime<Utc>,
}

/// Lets one computer use a relay. Signed by the server. It says no more than the relay
/// has to know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pass {
    pub client: String,
    /// The computer, and the key that it has to prove that it has.
    pub computer: String,
    #[serde(with = "crate::base64_bytes")]
    pub key: Vec<u8>,
    pub purpose: Purpose,
    pub until: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// Wait for callers.
    Wait,
    /// Reach this gateway, once.
    Call { gateway: String, id: String },
}

impl Ticket {
    /// What a gateway checks besides the signature and that it was not used before.
    /// `now` is the server's time.
    pub fn check(&self, gateway: &str, client: &str, key: &[u8], now: DateTime<Utc>) -> Result<()> {
        ensure!(self.gateway == gateway, "the ticket is for another gateway");
        ensure!(self.client == client, "the ticket is for another client");
        ensure!(self.caller_key == key, "the ticket is for another computer");
        check_time(self.until, TICKET_LASTS, now)
    }
}

impl Pass {
    pub fn check(&self, key: &[u8], now: DateTime<Utc>) -> Result<()> {
        ensure!(self.key == key, "the pass is for another computer");
        let lasts = match self.purpose {
            Purpose::Wait => PASS_LASTS,
            Purpose::Call { .. } => TICKET_LASTS,
        };
        check_time(self.until, lasts, now)
    }
}

/// The server and the relay may be a few seconds apart.
const LEEWAY: TimeDelta = TimeDelta::seconds(10);

fn check_time(until: DateTime<Utc>, lasts: i64, now: DateTime<Utc>) -> Result<()> {
    ensure!(now < until + LEEWAY, "it has run out");
    ensure!(
        until <= now + TimeDelta::seconds(lasts) + LEEWAY,
        "it is from the future, so a clock is wrong"
    );
    Ok(())
}

/// How one connection is doing.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// The ticket's.
    pub id: String,
    /// In bytes, from the caller to the service and back.
    pub sent: i64,
    pub received: i64,
    pub ended: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayRequest {
    /// The relays that this gateway waits at.
    pub relays: Vec<String>,
    pub connections: Vec<Report>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayAnswer {
    /// The client that this computer belongs to.
    pub client: String,
    /// All that there are.
    pub relays: Vec<String>,
    /// Not there if no rule makes this computer a gateway any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<Envelope>,
    /// Connections that have to end, because somebody took the access away.
    pub close: Vec<String>,
    /// The server's time.
    pub now: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::sign::{Paper, PrivateKey};

    fn rule(change: serde_json::Value) -> RemoteRule {
        let mut rule = json!({
            "name": "Files", "host": "files.corp.example", "ports": [443], "gateway": "dev_1",
        });
        for (key, value) in change.as_object().unwrap() {
            rule[key] = value.clone();
        }
        serde_json::from_value(rule).unwrap()
    }

    #[test]
    fn bad_rules_are_refused() {
        assert!(rule(json!({})).validate().is_ok());
        assert!(rule(json!({"address": "10.0.0.5"})).validate().is_ok());
        for bad in [
            json!({"name": " "}),
            json!({"host": "10.0.0.5"}),
            json!({"host": "Files.corp.example"}),
            json!({"host": "files.corp.example\n10.0.0.1 other"}),
            json!({"host": "localhost"}),
            json!({"host": "x.localhost"}),
            json!({"address": "127.0.0.1"}),
            json!({"address": "169.254.169.254"}),
            json!({"ports": []}),
            json!({"ports": [0]}),
            json!({"gateway": ""}),
            json!({"people": [""]}),
        ] {
            assert!(rule(bad.clone()).validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_gateway_never_leads_to_itself() {
        for bad in [
            "127.0.0.1",
            "127.9.9.9",
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!may_lead_to(bad.parse().unwrap()), "{bad}");
        }
        for good in ["10.0.0.5", "192.168.1.1", "8.8.8.8", "fd00::1"] {
            assert!(may_lead_to(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn whoever_cannot_be_told_gets_nothing() {
        let open = rule(json!({}));
        let own = rule(json!({"people": ["CORP\\Sue"]}));
        assert!(open.allows("files.corp.example", 443, |_| None));
        assert!(!open.allows("files.corp.example", 444, |_| None));
        assert!(!open.allows("other.corp.example", 443, |_| None));
        assert!(own.allows("files.corp.example", 443, |who| Some(who == "CORP\\Sue")));
        assert!(!own.allows("files.corp.example", 443, |_| Some(false)));
        assert!(!own.allows("files.corp.example", 443, |_| None));
    }

    #[test]
    fn a_ticket_fits_one_gateway_client_key_and_time() {
        let now = Utc::now();
        let ticket = Ticket {
            id: "t".into(),
            client: "c".into(),
            rule: "r".into(),
            host: "files.corp.example".into(),
            address: None,
            port: 443,
            caller: "dev_2".into(),
            caller_key: vec![1],
            gateway: "dev_1".into(),
            until: now + TimeDelta::seconds(TICKET_LASTS),
        };
        assert!(ticket.check("dev_1", "c", &[1], now).is_ok());
        assert!(ticket.check("dev_3", "c", &[1], now).is_err());
        assert!(ticket.check("dev_1", "d", &[1], now).is_err());
        assert!(ticket.check("dev_1", "c", &[2], now).is_err());
        for seconds in [-60, TICKET_LASTS + 60] {
            let then = now + TimeDelta::seconds(seconds);
            assert!(ticket.check("dev_1", "c", &[1], then).is_err(), "{seconds}");
        }
        let pass = Pass {
            client: "c".into(),
            computer: "dev_1".into(),
            key: vec![1],
            purpose: Purpose::Wait,
            until: now + TimeDelta::seconds(PASS_LASTS),
        };
        assert!(pass.check(&[1], now).is_ok());
        assert!(pass.check(&[2], now).is_err());
        let late = now + TimeDelta::seconds(PASS_LASTS + 60);
        assert!(pass.check(&[1], late).is_err());

        // One kind of paper never passes for another.
        let key = PrivateKey::generate();
        let signed = key.sign_paper(&ticket).unwrap();
        assert_eq!(key.public().open_paper::<Ticket>(&signed).unwrap(), ticket);
        assert!(key.public().open_paper::<Pass>(&signed).is_err());
        let other = PrivateKey::generate().public();
        assert!(other.open_paper::<Ticket>(&signed).is_err());
        assert_ne!(Ticket::PREFIX, Pass::PREFIX);
    }
}
