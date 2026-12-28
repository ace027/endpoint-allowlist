//! What a policy says and how a file is judged against it.

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    elevation::{self, ElevationRule},
    fence::{Fence, MAX_ADDRESSES, MAX_FENCES, plain_name},
    network::{self, NetworkRule},
    remote::{self, RemoteRule},
    storage::{MAX_RULES, StorageRule},
    web::{self, WebRule},
};

/// Ordered from mildest to strictest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Records unknown files so they can be reviewed as a baseline.
    Learning,
    /// Records what would have been blocked, and blocks nothing.
    Audit,
    /// Blocks. Only lab computers accept it in this version.
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Learning => "learning",
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

/// Who signed a file, as verified by the operating system.
///
/// Both halves are needed. A publisher name alone proves nothing, since anyone
/// can put any name on a certificate they issue themselves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    /// Hash of the to-be-signed part of the issuing certificate.
    pub issuer_tbs: String,
    /// The common name on the signing certificate.
    pub publisher: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    pub sha256: String,
    /// The name that its maker recorded in it, or nothing. Anyone can record any
    /// name, but not change it in a signed file without breaking the signature.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<Signer>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Match {
    Hash {
        sha256: String,
    },
    Publisher {
        signer: Signer,
    },
    /// The name recorded in the file. Only for deny rules, because an allow rule
    /// would cover any file that claims the name.
    Name {
        name: String,
    },
    /// A publisher's files with this name recorded in them, for a publisher that
    /// signs too much to allow all of it. The signature covers the name. A `*` at the
    /// end stands for any ending, such as a version.
    Program {
        signer: Signer,
        name: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    pub action: Action,
    #[serde(flatten)]
    pub matches: Match,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

pub const MAX_NAME: usize = 1024;
/// How much of a name a rule has to give, so that it cannot cover everything.
pub const MIN_NAME_START: usize = 3;
pub const SCHEMA: u32 = 1;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bundle {
    pub schema: u32,
    pub group_id: String,
    pub version: i64,
    pub mode: Mode,
    /// Stops administrators of the computer from switching the agent off without
    /// a code. Only lab computers accept it in this version.
    #[serde(default)]
    pub protect: bool,
    /// Turns macros off in Office. Only lab computers accept it in this version.
    #[serde(default)]
    pub macros_off: bool,
    pub issued_at: DateTime<Utc>,
    pub rules: Vec<Rule>,
    /// Limits on what approved programs may do.
    #[serde(default)]
    pub fences: Vec<Fence>,
    /// Limits on drives that people plug in and on network shares.
    #[serde(default)]
    pub storage: Vec<StorageRule>,
    /// Limits on which other computers this one may talk to.
    #[serde(default)]
    pub network: Vec<NetworkRule>,
    /// Programs that people may start with administrator rights.
    #[serde(default)]
    pub elevation: Vec<ElevationRule>,
    /// Which websites people may visit.
    #[serde(default, deserialize_with = "web::from_newer")]
    pub web: Vec<WebRule>,
    /// What this computer may reach without a VPN.
    #[serde(default)]
    pub remote: Vec<RemoteRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    /// The rule that decided, or `None` when no rule matched.
    pub rule_id: Option<String>,
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn check_sha256(text: &str) -> Result<()> {
    ensure!(
        text.len() == 64 && is_lower_hex(text),
        "sha256 must be 64 lowercase hex characters"
    );
    Ok(())
}

impl Signer {
    pub fn validate(&self) -> Result<()> {
        // Certificates may be hashed with SHA-1, SHA-256, SHA-384 or SHA-512.
        ensure!(
            matches!(self.issuer_tbs.len(), 40 | 64 | 96 | 128) && is_lower_hex(&self.issuer_tbs),
            "issuer_tbs must be a lowercase hex certificate hash"
        );
        ensure!(
            !self.publisher.trim().is_empty() && self.publisher.len() <= 256,
            "publisher must be 1 to 256 bytes"
        );
        Ok(())
    }
}

impl File {
    pub fn validate(&self) -> Result<()> {
        check_sha256(&self.sha256)?;
        ensure!(self.name.len() <= MAX_NAME, "the recorded name is too long");
        ensure!(self.signers.len() <= 16, "too many signers");
        self.signers.iter().try_for_each(Signer::validate)
    }
}

impl Rule {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.note.len() <= 2000, "the note is too long");
        match &self.matches {
            Match::Hash { sha256 } => check_sha256(sha256),
            Match::Publisher { signer } => signer.validate(),
            Match::Program { signer, name } => {
                let start = name.strip_suffix('*').unwrap_or(name);
                ensure!(
                    !start.contains(['*', '\\', '/']) && start == start.trim_start(),
                    "a recorded name has no path, and a * only at its end"
                );
                ensure!(
                    start.len() >= MIN_NAME_START && name.len() <= MAX_NAME,
                    "a name must be {MIN_NAME_START} to {MAX_NAME} bytes"
                );
                signer.validate()
            }
            Match::Name { name } => {
                ensure!(
                    self.action == Action::Deny,
                    "a recorded name can only be denied, because any file can claim it"
                );
                ensure!(
                    !name.trim().is_empty() && name.len() <= MAX_NAME,
                    "a name must be 1 to {MAX_NAME} bytes"
                );
                Ok(())
            }
        }
    }

    pub fn covers(&self, file: &File) -> bool {
        match &self.matches {
            Match::Hash { sha256 } => *sha256 == file.sha256,
            Match::Publisher { signer } => file.signers.contains(signer),
            Match::Name { name } => plain_name(&file.name) == plain_name(name),
            Match::Program { signer, name } => {
                let recorded = plain_name(&file.name);
                file.signers.contains(signer)
                    && match name.strip_suffix('*') {
                        Some(start) => recorded.starts_with(&start.to_lowercase()),
                        None => recorded == plain_name(name),
                    }
            }
        }
    }
}

impl Bundle {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let bundle: Self = serde_json::from_slice(raw).context("the policy is not valid")?;
        if bundle.schema != SCHEMA {
            bail!("policy schema {} is not supported", bundle.schema);
        }
        ensure!(
            !bundle.group_id.is_empty() && bundle.version >= 1,
            "the policy is missing its group or version"
        );
        for rule in &bundle.rules {
            rule.validate()
                .with_context(|| format!("rule {}", rule.id))?;
        }
        for fence in &bundle.fences {
            fence
                .validate()
                .with_context(|| format!("fence {}", fence.name))?;
        }
        for rule in &bundle.network {
            rule.validate()
                .with_context(|| format!("network rule {}", rule.name))?;
        }
        network::check_size(&bundle.network)?;
        for rule in &bundle.elevation {
            rule.validate()
                .with_context(|| format!("elevation rule {}", rule.name))?;
        }
        ensure!(
            elevation::most_for_one(&bundle.elevation) <= elevation::MAX_RULES,
            "a computer can have {} elevation rules, together with those of its group",
            elevation::MAX_RULES
        );
        for rule in &bundle.web {
            rule.validate()
                .with_context(|| format!("web rule {}", rule.name))?;
        }
        ensure!(
            bundle.web.len() <= web::MAX_RULES,
            "a group can have {} web rules",
            web::MAX_RULES
        );
        for rule in &bundle.remote {
            rule.validate()
                .with_context(|| format!("remote access rule {}", rule.name))?;
        }
        ensure!(
            bundle.remote.len() <= remote::MAX_RULES,
            "a group can have {} remote access rules",
            remote::MAX_RULES
        );
        for rule in &bundle.storage {
            rule.validate()
                .with_context(|| format!("storage rule {}", rule.name))?;
        }
        ensure!(
            bundle.storage.len() <= MAX_RULES,
            "a group can have {MAX_RULES} storage rules"
        );
        ensure!(
            bundle.fences.len() <= MAX_FENCES,
            "a group can have {MAX_FENCES} fences"
        );
        ensure!(
            bundle.fences.iter().map(Fence::addresses).sum::<usize>() <= MAX_ADDRESSES,
            "the fences of a group can list {MAX_ADDRESSES} addresses in all"
        );
        Ok(bundle)
    }

    /// Default deny. A deny rule beats any allow rule.
    pub fn evaluate(&self, file: &File) -> Decision {
        let mut allowed_by = None;
        for rule in self.rules.iter().filter(|rule| rule.covers(file)) {
            if rule.action == Action::Deny {
                return Decision {
                    allowed: false,
                    rule_id: Some(rule.id.clone()),
                };
            }
            allowed_by.get_or_insert_with(|| rule.id.clone());
        }
        Decision {
            allowed: allowed_by.is_some(),
            rule_id: allowed_by,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(issuer: char, publisher: &str) -> Signer {
        Signer {
            issuer_tbs: issuer.to_string().repeat(64),
            publisher: publisher.into(),
        }
    }

    fn file(hash: char, signers: Vec<Signer>) -> File {
        File {
            sha256: hash.to_string().repeat(64),
            name: String::new(),
            signers,
        }
    }

    fn rule(id: &str, action: Action, matches: Match) -> Rule {
        Rule {
            id: id.into(),
            action,
            matches,
            note: String::new(),
        }
    }

    fn hash(c: char) -> Match {
        Match::Hash {
            sha256: c.to_string().repeat(64),
        }
    }

    fn bundle(rules: Vec<Rule>) -> Bundle {
        Bundle {
            schema: SCHEMA,
            group_id: "g".into(),
            version: 1,
            mode: Mode::Audit,
            protect: false,
            macros_off: false,
            issued_at: Utc::now(),
            rules,
            fences: vec![],
            storage: vec![],
            network: vec![],
            elevation: vec![],
            web: vec![],
            remote: vec![],
        }
    }

    #[test]
    fn unknown_files_are_denied() {
        let decision = bundle(vec![]).evaluate(&file('a', vec![]));
        assert_eq!((decision.allowed, decision.rule_id), (false, None));
    }

    #[test]
    fn deny_beats_allow_in_any_order() {
        let publisher = Match::Publisher {
            signer: signer('1', "Good Software"),
        };
        let target = file('a', vec![signer('1', "Good Software")]);
        let mut rules = vec![
            rule("allow", Action::Allow, publisher),
            rule("deny", Action::Deny, hash('a')),
        ];
        for _ in 0..2 {
            let decision = bundle(rules.clone()).evaluate(&target);
            assert_eq!(decision.rule_id.as_deref(), Some("deny"));
            assert!(!decision.allowed);
            rules.reverse();
        }
        // The publisher's other files still run.
        let other = file('b', vec![signer('1', "Good Software")]);
        assert!(bundle(rules).evaluate(&other).allowed);
    }

    #[test]
    fn a_name_can_only_be_denied() {
        let name = |name: &str| Match::Name { name: name.into() };
        let policy = bundle(vec![
            rule("allow", Action::Allow, hash('a')),
            rule("deny", Action::Deny, name("MSBuild.exe")),
        ]);
        for (recorded, allowed) in [
            ("msbuild.exe", false),
            ("MSBuild.exe.mui", false),
            ("msbuild", true),
            ("", true),
        ] {
            let target = File {
                name: recorded.into(),
                ..file('a', vec![])
            };
            assert_eq!(policy.evaluate(&target).allowed, allowed, "{recorded}");
        }
        assert!(rule("r", Action::Deny, name("a.exe")).validate().is_ok());
        assert!(rule("r", Action::Allow, name("a.exe")).validate().is_err());
        assert!(rule("r", Action::Deny, name(" ")).validate().is_err());
    }

    #[test]
    fn a_publisher_can_be_allowed_for_some_names_only() {
        let program = |name: &str| Match::Program {
            signer: signer('1', "Big Software"),
            name: name.into(),
        };
        let policy = bundle(vec![
            rule("updates", Action::Allow, program("Update_*")),
            rule("stub", Action::Allow, program("Stub.exe")),
        ]);
        for (recorded, issuer, allowed) in [
            ("Update_1.2.exe", '1', true),
            ("update_1.3.exe", '1', true),
            ("stub.exe.mui", '1', true),
            ("Update_1.2.exe", '2', false),
            ("My Update_1.2.exe", '1', false),
            ("stub.exe.exe", '1', false),
            ("compiler.exe", '1', false),
            ("", '1', false),
        ] {
            let target = File {
                name: recorded.into(),
                ..file('a', vec![signer(issuer, "Big Software")])
            };
            assert_eq!(policy.evaluate(&target).allowed, allowed, "{recorded}");
        }
        let unsigned = File {
            name: "stub.exe".into(),
            ..file('a', vec![])
        };
        assert!(!policy.evaluate(&unsigned).allowed);
        for wrong in ["", "*", "ab*", " a*", "a*b.exe", "abc**", r"a\b.exe"] {
            let rule = rule("r", Action::Allow, program(wrong));
            assert!(rule.validate().is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_publisher_needs_both_name_and_issuer() {
        let rules = vec![rule(
            "r",
            Action::Allow,
            Match::Publisher {
                signer: signer('1', "Good Software"),
            },
        )];
        let policy = bundle(rules);
        assert!(
            !policy
                .evaluate(&file('a', vec![signer('2', "Good Software")]))
                .allowed
        );
        assert!(
            !policy
                .evaluate(&file('a', vec![signer('1', "Good software")]))
                .allowed
        );
    }

    #[test]
    fn bad_policies_are_refused() {
        let good = serde_json::to_value(bundle(vec![rule("r", Action::Allow, hash('a'))])).unwrap();
        let parse = |v: &serde_json::Value| Bundle::parse(&serde_json::to_vec(v).unwrap());
        assert!(parse(&good).is_ok());
        for (field, value) in [
            ("schema", serde_json::json!(2)),
            ("version", serde_json::json!(0)),
            ("group_id", serde_json::json!("")),
            ("mode", serde_json::json!("block-everything")),
            (
                "rules",
                serde_json::json!([{"id":"r","action":"allow","kind":"path","path":"C:\\"}]),
            ),
            (
                "rules",
                serde_json::json!([{"id":"r","action":"allow","kind":"hash","sha256":"AA"}]),
            ),
            ("fences", serde_json::json!([{"name":"f","programs":[]}])),
            (
                "network",
                serde_json::json!([{"name":"n","direction":"out","unknown":1}]),
            ),
            (
                "storage",
                serde_json::json!([{"name":"s","on":"drives","refuse":"changes","unknown":1}]),
            ),
            // A limit that this version does not know must not be passed over.
            (
                "fences",
                serde_json::json!([{"name":"f","programs":[{"name":"a.exe"}],
                    "read":{"only":["*.pdf"]},"clipboard":{"only":[]}}]),
            ),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(parse(&bad).is_err(), "accepted a bad {field}");
        }
    }

    #[test]
    fn modes_are_ordered_by_strictness() {
        assert!(Mode::Learning < Mode::Audit && Mode::Audit < Mode::Enforce);
    }
}
