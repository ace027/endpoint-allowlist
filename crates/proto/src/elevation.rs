//! Which programs people may start with administrator rights, without having
//! those rights themselves.
//!
//! These rules only ever add something, unlike the others. So what cannot be
//! told counts against a rule here.

use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{fence::Program, policy::File};

/// For one group.
pub const MAX_RULES: usize = 200;
const MAX_ITEMS: usize = 500;
const MAX_TEXT: usize = 500;
/// In bytes. Windows takes more, but every start has to be on record as a whole,
/// or padding could hide what comes last.
pub const MAX_ARGUMENTS: usize = 2_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevationRule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub program: Program,
    /// The only arguments that the program may get, exactly as written. Any at
    /// all if missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    /// The users and groups it is for. Everyone when there are none.
    #[serde(default)]
    pub people: Vec<String>,
    /// Whether the program may start others, which get its rights too.
    #[serde(default)]
    pub children: bool,
    /// Whether people have to say why they need it.
    #[serde(default)]
    pub ask_reason: bool,
    /// The id of the only computer it counts on. All of the group's if missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer: Option<String>,
    /// When it ends. Never if missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
}

/// What somebody wants to start with administrator rights.
#[derive(Clone, Copy)]
pub struct Start<'a> {
    pub file: &'a File,
    pub arguments: &'a str,
    /// The id of the computer.
    pub computer: &'a str,
    pub now: DateTime<Utc>,
}

/// What a request for administrator rights says besides the program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wanted {
    pub arguments: String,
    /// Of whoever asks.
    pub sid: String,
}

impl Wanted {
    /// An admin says yes to exactly what they see here. So whatever cannot be shown
    /// as it is does not get that far.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.arguments.len() <= MAX_ARGUMENTS,
            "the arguments are too long"
        );
        ensure!(
            !self.arguments.chars().any(hides),
            "the arguments have characters that cannot be shown"
        );
        // Accounts of a computer, a domain or Entra. Others are groups such as
        // Everyone.
        let account = ["S-1-5-21-", "S-1-12-1-"]
            .iter()
            .find_map(|start| self.sid.strip_prefix(start));
        ensure!(
            self.sid.len() <= 200
                && account.is_some_and(|rest| {
                    rest.split('-')
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                }),
            "that is not the SID of a person"
        );
        Ok(())
    }
}

/// Characters that are invisible or change the order in which others are shown.
fn hides(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

fn check_text(text: &str, what: &str) -> Result<()> {
    ensure!(
        !text.trim().is_empty() && text.len() <= MAX_TEXT && !text.chars().any(char::is_control),
        "{what} is empty or too long"
    );
    Ok(())
}

impl ElevationRule {
    pub fn validate(&self) -> Result<()> {
        check_text(&self.name, "the name")?;
        self.program.validate()?;
        // Anyone can give a program any name, and a maker signs many programs.
        ensure!(
            self.program.sha256.is_some()
                || self.program.signer.is_some() && self.program.name.is_some(),
            "a program that gets administrator rights is named by its SHA-256, or by its publisher together with its recorded name"
        );
        ensure!(self.people.len() <= MAX_ITEMS, "a list is too long");
        for person in &self.people {
            check_text(person, "a user or group")?;
        }
        if let Some(computer) = &self.computer {
            check_text(computer, "the computer")?;
        }
        if let Some(arguments) = &self.arguments {
            ensure!(
                arguments.len() <= MAX_ARGUMENTS && !arguments.contains('\0'),
                "the arguments are too long"
            );
        }
        Ok(())
    }

    /// Whether this rule lets someone start it with administrator rights. `is`
    /// tells whether they are a certain person or in a certain group, with `None`
    /// for no telling.
    pub fn allows(&self, start: &Start, is: impl Fn(&str) -> Option<bool>) -> bool {
        start.arguments.len() <= MAX_ARGUMENTS
            && self.program.matches(&start.file.name, || Some(start.file))
            && self
                .arguments
                .as_ref()
                .is_none_or(|wanted| wanted.trim() == start.arguments.trim())
            && self
                .computer
                .as_ref()
                .is_none_or(|computer| computer == start.computer)
            && self.until.is_none_or(|until| start.now < until)
            && (self.people.is_empty() || self.people.iter().any(|who| is(who) == Some(true)))
    }
}

/// The rule to go by. The strictest one comes first, so
/// that a second rule does not widen what the first one gives.
pub fn choose<'a>(
    rules: &'a [ElevationRule],
    start: &Start,
    is: impl Fn(&str) -> Option<bool>,
) -> Option<&'a ElevationRule> {
    rules
        .iter()
        .filter(|rule| rule.allows(start, &is))
        .min_by_key(|rule| (rule.children, !rule.ask_reason))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Signer;
    use serde_json::json;

    fn rule(value: serde_json::Value) -> ElevationRule {
        let mut whole = json!({"name": "r", "program": {"sha256": "a".repeat(64)}});
        whole
            .as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        serde_json::from_value(whole).unwrap()
    }

    fn file(hash: &str, name: &str) -> File {
        File {
            sha256: hash.repeat(64),
            name: name.into(),
            signers: vec![signer()],
        }
    }

    fn signer() -> Signer {
        Signer {
            issuer_tbs: "b".repeat(64),
            publisher: "Maker".into(),
        }
    }

    fn start<'a>(file: &'a File, arguments: &'a str) -> Start<'a> {
        Start {
            file,
            arguments,
            computer: "here",
            now: DateTime::UNIX_EPOCH + chrono::TimeDelta::hours(1),
        }
    }

    #[test]
    fn where_and_until_when() {
        let allows = |value| rule(value).allows(&start(&file("a", ""), ""), |_| None);
        assert!(allows(
            json!({"computer": "here", "until": "1970-01-01T01:00:01Z"})
        ));
        assert!(!allows(json!({"computer": "elsewhere"})));
        assert!(!allows(json!({"until": "1970-01-01T01:00:00Z"})));
    }

    #[test]
    fn a_request_shows_what_it_is() {
        for (arguments, sid, good) in [
            ("/quiet \"C:\\b\u{fc}ro\"", "S-1-5-21-1-2-3-1001", true),
            ("", "S-1-12-1-1-2-3-4", true),
            ("/quiet\n/evil", "S-1-5-21-1", false),
            ("/quiet \u{202e}live/", "S-1-5-21-1", false),
            ("/a\u{200b}", "S-1-5-21-1", false),
            ("", "S-1-1-0", false),
            ("", "S-1-5-32-545", false),
            ("", "S-1-5-21-", false),
            ("", "S-1-5-21-1,Everyone", false),
            ("", "Everyone", false),
        ] {
            let wanted = Wanted {
                arguments: arguments.into(),
                sid: sid.into(),
            };
            assert_eq!(wanted.validate().is_ok(), good, "{wanted:?}");
        }
        let wanted = Wanted {
            arguments: "a".repeat(MAX_ARGUMENTS + 1),
            sid: "S-1-5-21-1".into(),
        };
        assert!(wanted.validate().is_err());
    }

    #[test]
    fn a_program_needs_a_real_identity() {
        assert!(rule(json!({})).validate().is_ok());
        for (program, good) in [
            (json!({}), false),
            (json!({"name": "setup.exe"}), false),
            (json!({"signer": signer()}), false),
            (json!({"signer": signer(), "name": "setup.exe"}), true),
            (json!({"sha256": "A"}), false),
        ] {
            let checked = rule(json!({ "program": program })).validate();
            assert_eq!(checked.is_ok(), good, "{program}");
        }
        assert!(rule(json!({"people": [" "]})).validate().is_err());
        assert!(rule(json!({"arguments": "a\0b"})).validate().is_err());
    }

    #[test]
    fn who_what_and_how() {
        let ann = |who: &str| match who {
            "Ann" => Some(true),
            "Unknown" => None,
            _ => Some(false),
        };
        let allows = |value, hash, arguments| {
            rule(value).allows(&start(&file(hash, "Setup.exe"), arguments), ann)
        };
        assert!(allows(json!({}), "a", "/anything"));
        assert!(!allows(json!({}), "c", ""));
        let signed = json!({"program": {"signer": signer(), "name": "setup.exe"}});
        assert!(allows(signed, "c", ""));
        assert!(allows(json!({"arguments": "/a /b"}), "a", " /a /b "));
        assert!(!allows(json!({"arguments": "/a /b"}), "a", "/a /b /c"));
        assert!(!allows(json!({"arguments": ""}), "a", "/a"));
        let long = " ".repeat(MAX_ARGUMENTS) + "/evil";
        assert!(!allows(json!({}), "a", &long), "not all of it is on record");
        assert!(allows(json!({"people": ["Bob", "Ann"]}), "a", ""));
        assert!(!allows(json!({"people": ["Bob", "Unknown"]}), "a", ""));
    }

    #[test]
    fn the_narrowest_rule_counts() {
        let rules = [
            rule(json!({"id": "wide", "children": true})),
            rule(json!({"id": "plain"})),
            rule(json!({"id": "asks", "ask_reason": true})),
        ];
        let program = file("a", "");
        let chosen =
            |rules| choose(rules, &start(&program, ""), |_| None).map(|rule| rule.id.as_str());
        assert_eq!(chosen(&rules), Some("asks"));
        assert_eq!(chosen(&rules[..2]), Some("plain"));
        assert_eq!(chosen(&[]), None);
    }
}
