//! The messages the agent and server exchange.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    elevation::Wanted,
    fence::{Deed, Identity},
    network::Direction,
    policy::{File, Mode},
    sign::Envelope,
    storage::Access,
    web::Category,
};

pub const PATH_ENROLL: &str = "/v1/enroll";
pub const PATH_CHECKIN: &str = "/v1/checkin";

pub const HEADER_DEVICE: &str = "x-device-id";
pub const HEADER_SEQUENCE: &str = "x-sequence";
pub const HEADER_SIGNATURE: &str = "x-signature";

pub const MAX_BODY: usize = 1 << 20;
pub const MAX_EVENTS: usize = 500;
pub const MAX_REQUESTS: usize = 20;
pub const MAX_OPEN_REQUESTS: usize = 100;
/// How many sites one check-in may ask about.
pub const MAX_SITES: usize = 500;

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    #[serde(with = "crate::base64_bytes")]
    pub public_key: Vec<u8>,
    pub hostname: String,
    pub platform: String,
    /// A throwaway test computer. Only these may ever block anything.
    pub lab: bool,
    pub agent_version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub device_id: String,
    pub group_id: String,
    #[serde(with = "crate::base64_bytes")]
    pub policy_key: Vec<u8>,
}

/// What happened when a file that no rule allows was about to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Learned,
    WouldBlock,
    Blocked,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Learned => "learned",
            Self::WouldBlock => "would_block",
            Self::Blocked => "blocked",
        }
    }
}

impl From<Mode> for Outcome {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Learning => Self::Learned,
            Mode::Audit => Self::WouldBlock,
            Mode::Enforce => Self::Blocked,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub file: File,
    pub path: String,
    pub outcome: Outcome,
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Something a fence refused, or would have refused.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FenceEvent {
    pub fence_id: String,
    pub deed: Deed,
    pub outcome: Outcome,
    /// The path of the program that did it.
    pub program: String,
    /// The path, registry key or address it was about.
    pub target: String,
    /// What was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<Identity>,
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// A drive that somebody plugged in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drive {
    /// What its maker calls it.
    pub name: String,
    /// Empty if it has none.
    pub serial: String,
}

/// A connection that a network rule refused, or would have refused.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub rule_id: String,
    pub direction: Direction,
    pub outcome: Outcome,
    /// The path of the program that did it, and what rules know it by.
    pub program: String,
    pub identity: Identity,
    /// The other computer.
    pub address: IpAddr,
    /// Of the computer that the connection goes to.
    pub port: u16,
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// A website that a web rule refused, or would have refused.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebEvent {
    pub rule_id: String,
    pub outcome: Outcome,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<Category>,
    /// The path of the program that asked for it.
    pub program: String,
    /// The user's name, or the SID again if there is no name.
    pub person: String,
    pub sid: String,
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// A website that somebody on this computer visited. It does not say who, and
/// computers without web rules report none.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SiteVisits {
    /// As `web::site` gives it. Something inside the network has its whole name.
    pub site: String,
    pub internal: bool,
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SortedSite {
    pub site: String,
    pub category: Category,
}

/// How much of the changes to the list of dangerous sites a computer has. The changes
/// are in order of their generation, and then of the mark.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DangersSeen {
    /// Nothing that changed up to this generation is missing. In the middle of a first
    /// copy, this is the generation at which the copy began.
    pub since: i64,
    /// Where it is in the changes. Zero for none yet.
    pub generation: i64,
    pub mark: i64,
}

/// The next changes to the list of dangerous sites.
#[derive(Debug, Serialize, Deserialize)]
pub struct DangersChange {
    /// What the computer has is of no use, so it starts with an empty list.
    pub restart: bool,
    #[serde(with = "marks")]
    pub added: Vec<i64>,
    #[serde(with = "marks")]
    pub removed: Vec<i64>,
    /// How much the computer has after this.
    pub seen: DangersSeen,
    /// Whether to ask for the rest at once.
    pub more: bool,
}

/// Writes marks in little space.
mod marks {
    use base64::{Engine, prelude::BASE64_STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(marks: &[i64], out: S) -> Result<S::Ok, S::Error> {
        let raw: Vec<u8> = marks.iter().flat_map(|mark| mark.to_le_bytes()).collect();
        out.serialize_str(&BASE64_STANDARD.encode(raw))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<i64>, D::Error> {
        let text = String::deserialize(input)?;
        let raw = BASE64_STANDARD.decode(text).map_err(D::Error::custom)?;
        let (marks, rest) = raw.as_chunks();
        if !rest.is_empty() {
            return Err(D::Error::custom("a mark has 8 bytes"));
        }
        Ok(marks.iter().map(|mark| i64::from_le_bytes(*mark)).collect())
    }
}

/// A program that somebody started with administrator rights. Every start is
/// reported by itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ElevationEvent {
    /// Made up by the computer.
    pub id: String,
    pub rule_id: String,
    /// The program's path, and what rules know it by.
    pub program: String,
    pub identity: Identity,
    pub arguments: String,
    /// The user's name, or the SID again if there is no name.
    pub person: String,
    pub sid: String,
    /// Empty if the rule did not ask for one.
    #[serde(default)]
    pub reason: String,
    pub at: DateTime<Utc>,
}

/// Something a storage rule refused, or would have refused.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageEvent {
    pub rule_id: String,
    pub access: Access,
    pub outcome: Outcome,
    /// The path of the program that did it, and what rules know it by.
    pub program: String,
    pub identity: Identity,
    /// The user's name, or the SID again if there is no name.
    pub person: String,
    pub sid: String,
    /// The file's path.
    pub target: String,
    /// Not there for a file on a share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive: Option<Drive>,
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessRequest {
    pub id: String,
    pub file: File,
    pub path: String,
    pub user: String,
    pub reason: String,
    /// There if it is about administrator rights, and not about running at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevate: Option<Wanted>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct CheckinRequest {
    pub agent_version: String,
    /// Zero when the computer has no usable policy, which gets it a fresh copy.
    pub applied_version: i64,
    #[serde(default)]
    pub applied_mode: Option<Mode>,
    /// `off`, `watching` or `blocking`, or empty where there is no driver.
    #[serde(default)]
    pub driver: String,
    /// `on`, `off` or `unlocked`, or empty where there is no driver.
    #[serde(default)]
    pub protection: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub batch_seq: i64,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub fenced: Vec<FenceEvent>,
    #[serde(default)]
    pub stored: Vec<StorageEvent>,
    #[serde(default)]
    pub connected: Vec<NetworkEvent>,
    #[serde(default)]
    pub elevated: Vec<ElevationEvent>,
    #[serde(default)]
    pub browsed: Vec<WebEvent>,
    #[serde(default)]
    pub visited: Vec<SiteVisits>,
    /// Sites whose category this computer wants to know. Never anything inside the
    /// network.
    #[serde(default)]
    pub sites: Vec<String>,
    /// There if this computer has rules about dangerous sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangers: Option<DangersSeen>,
    #[serde(default)]
    pub requests: Vec<AccessRequest>,
    #[serde(default)]
    pub open_requests: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RequestStatus {
    pub id: String,
    pub status: String,
    #[serde(default)]
    pub note: String,
}

/// So that one new category does not spoil a whole answer, with the policy in it.
fn known_only<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<SortedSite>, D::Error> {
    let all = Vec::<serde_json::Value>::deserialize(input)?.into_iter();
    Ok(all
        .filter_map(|one| serde_json::from_value(one).ok())
        .collect())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CheckinResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Envelope>,
    #[serde(default)]
    pub requests: Vec<RequestStatus>,
    /// Those of the sites it asked about that have a category. One that only a newer
    /// version knows is left out.
    #[serde(default, deserialize_with = "known_only")]
    pub sites: Vec<SortedSite>,
    /// Not there if the computer has everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangers: Option<DangersChange>,
    /// Whether some rule makes this computer a gateway. See `remote`.
    #[serde(default)]
    pub gateway: bool,
    /// The relays for access without a VPN, as `host:port`. No rule may lead their names
    /// somewhere else.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
    pub poll_seconds: u64,
}

/// What a computer signs. It covers everything that gives the request meaning,
/// so no part can be swapped after signing.
pub fn signing_input(
    method: &str,
    path: &str,
    device_id: &str,
    sequence: i64,
    body: &[u8],
) -> Vec<u8> {
    let digest = hex::encode(Sha256::digest(body));
    format!("{method}\n{path}\n{device_id}\n{sequence}\n{digest}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_category_does_not_spoil_the_answer() {
        let answer = serde_json::json!({
            "sites": [
                {"site": "a.com", "category": "quantum"},
                {"site": "b.com", "category": "news"},
            ],
            "requests": [{"id": "r", "status": "approved"}],
            "poll_seconds": 5,
        });
        let answer: CheckinResponse = serde_json::from_value(answer).unwrap();
        assert_eq!(answer.sites.len(), 1);
        assert_eq!(answer.sites[0].site, "b.com");
        assert_eq!(answer.requests.len(), 1);
    }
}
