//! Limits on what may be done with files on drives that people plug in and on
//! network shares.
//!
//! Every rule stands alone: it refuses something, and names who and what is
//! left out. An act is refused as soon as one rule refuses it, so their order
//! does not matter.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    fence::{Program, covers, file_names},
    policy::File,
};

/// For one group.
pub const MAX_RULES: usize = 200;
const MAX_ITEMS: usize = 500;
const MAX_TEXT: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// USB drives, memory cards, and discs in a real disc drive.
    Drives,
    /// Files on other computers.
    Shares,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refuse {
    /// Creating, changing, renaming and deleting. Reading stays possible.
    Changes,
    Everything,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Read,
    Write,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Something that the rule leaves alone. All the parts that are given have to
/// match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// A drive's serial number, or a share or folder such as `\\server\share`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<String>,
    /// A user or group, by name such as `CORP\Backup` or by its SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<Program>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageRule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub on: Kind,
    pub refuse: Refuse,
    /// The drives or shares it is about, written as in an exception. All of them
    /// when there are none.
    #[serde(default)]
    pub places: Vec<String>,
    /// The users and groups it is about. Everyone when there are none.
    #[serde(default)]
    pub people: Vec<String>,
    #[serde(default)]
    pub except: Vec<Exception>,
    /// Records what it would refuse, and refuses nothing.
    #[serde(default)]
    pub watch: bool,
}

/// One use of a file, as far as rules go by it.
#[derive(Clone, Copy, Debug)]
pub struct Use<'a> {
    pub on: Kind,
    pub access: Access,
    /// The drive's serial number, or the path on a share. `None` if there is no
    /// telling.
    pub place: Option<&'a str>,
}

/// Rules that know a place by its name see through another data stream.
fn is_place(on: Kind, pattern: &str, place: &str) -> bool {
    match on {
        Kind::Drives => pattern.trim().eq_ignore_ascii_case(place.trim()),
        Kind::Shares => covers(pattern.trim_end_matches('\\'), &file_names(place)[0]),
    }
}

fn check_text(text: &str, what: &str) -> Result<()> {
    ensure!(
        !text.trim().is_empty() && text.len() <= MAX_TEXT && !text.chars().any(char::is_control),
        "{what} is empty or too long"
    );
    Ok(())
}

impl StorageRule {
    pub fn validate(&self) -> Result<()> {
        check_text(&self.name, "the name")?;
        for list in [self.places.len(), self.people.len(), self.except.len()] {
            ensure!(list <= MAX_ITEMS, "a list is too long");
        }
        let check_place = |place: &String| {
            check_text(place, "a drive or share")?;
            ensure!(
                self.on == Kind::Drives || place.starts_with(r"\\") && !place.contains('/'),
                "{place}: a share starts with two backslashes"
            );
            Ok(())
        };
        self.places.iter().try_for_each(check_place)?;
        for person in &self.people {
            check_text(person, "a user or group")?;
        }
        for exception in &self.except {
            let Exception {
                place,
                person,
                program,
            } = exception;
            ensure!(
                place.is_some() || person.is_some() || program.is_some(),
                "an exception names nothing"
            );
            place.as_ref().map_or(Ok(()), check_place)?;
            person
                .as_ref()
                .map_or(Ok(()), |person| check_text(person, "a user or group"))?;
            program.as_ref().map_or(Ok(()), Program::validate)?;
        }
        Ok(())
    }

    /// Everyone this rule names.
    pub fn people(&self) -> impl Iterator<Item = &String> {
        let left_out = self.except.iter().filter_map(|e| e.person.as_ref());
        self.people.iter().chain(left_out)
    }

    /// Whether the contents of programs matter, and not only their names.
    pub fn needs_file(&self) -> bool {
        let mut programs = self.except.iter().filter_map(|e| e.program.as_ref());
        programs.any(|program| program.sha256.is_some() || program.signer.is_some())
    }

    /// Whether this rule is against it. `is` tells whether someone is a certain
    /// person or in a certain group, with `None` for no telling. What cannot be
    /// told never helps an act along.
    pub fn refuses<'a>(
        &self,
        act: Use,
        is: impl Fn(&str) -> Option<bool>,
        program: &str,
        file: impl Fn() -> Option<&'a File>,
    ) -> bool {
        if act.on != self.on || act.access == Access::Read && self.refuse == Refuse::Changes {
            return false;
        }
        let is_here = |pattern: &String| act.place.map(|place| is_place(self.on, pattern, place));
        let about = |list: &[String], matches: &dyn Fn(&String) -> Option<bool>| {
            list.is_empty() || list.iter().any(|item| matches(item).unwrap_or(true))
        };
        if !about(&self.places, &is_here) || !about(&self.people, &|person| is(person)) {
            return false;
        }
        !self.except.iter().any(|exception| {
            let place = exception.place.as_ref();
            let person = exception.person.as_ref();
            let wanted = exception.program.as_ref();
            place.is_none_or(|pattern| is_here(pattern) == Some(true))
                && person.is_none_or(|person| is(person) == Some(true))
                && wanted.is_none_or(|wanted| wanted.matches(program, &file))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(value: serde_json::Value) -> StorageRule {
        let mut whole = serde_json::json!({"name": "r", "on": "shares", "refuse": "everything"});
        whole
            .as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        serde_json::from_value(whole).unwrap()
    }

    fn act(on: Kind, access: Access, place: Option<&str>) -> Use<'_> {
        Use { on, access, place }
    }

    fn write(on: Kind, place: &str) -> Use<'_> {
        act(on, Access::Write, Some(place))
    }

    fn refuses(rule: &StorageRule, act: Use) -> bool {
        let is = |name: &str| (name != "lost").then_some(name == "ann");
        rule.refuses(act, is, "robocopy.exe", || None)
    }

    #[test]
    fn reading_can_stay() {
        let share = r"\\s\a\b.txt";
        let reading = act(Kind::Shares, Access::Read, Some(share));
        let changes = rule(serde_json::json!({"refuse": "changes"}));
        assert!(refuses(&changes, write(Kind::Shares, share)));
        assert!(!refuses(&changes, reading));
        assert!(refuses(&rule(serde_json::json!({})), reading));
        assert!(!refuses(&changes, write(Kind::Drives, "123")));
    }

    #[test]
    fn places() {
        let one = rule(serde_json::json!({"places": [r"\\s\a\"]}));
        assert!(refuses(&one, write(Kind::Shares, r"\\S\A\b.txt:stream")));
        assert!(!refuses(&one, write(Kind::Shares, r"\\s\ab\b.txt")));
        // It could be there.
        assert!(refuses(&one, act(Kind::Shares, Access::Write, None)));

        let sticks = rule(serde_json::json!({"on": "drives", "except": [{"place": "4c53 "}]}));
        assert!(!refuses(&sticks, write(Kind::Drives, "4C53")));
        assert!(refuses(&sticks, write(Kind::Drives, "4C533")));
        assert!(refuses(&sticks, act(Kind::Drives, Access::Write, None)));
        assert!(refuses(&sticks, write(Kind::Drives, "")));
    }

    #[test]
    fn people() {
        let act = write(Kind::Shares, r"\\s\a");
        for (people, expected) in [
            (vec!["ann"], true),
            (vec!["bob"], false),
            (vec!["bob", "lost"], true),
        ] {
            let of = rule(serde_json::json!({ "people": people }));
            assert_eq!(refuses(&of, act), expected, "{people:?}");
        }
        for (person, expected) in [("ann", false), ("bob", true), ("lost", true)] {
            let but = rule(serde_json::json!({"except": [{ "person": person }]}));
            assert_eq!(refuses(&but, act), expected, "{person}");
        }
    }

    #[test]
    fn all_parts_of_an_exception_count() {
        let but = rule(serde_json::json!({"except": [
            {"place": r"\\s\backup", "person": "ann", "program": {"name": "Robocopy.exe"}},
            {"place": r"\\s\backup", "program": {"name": "other.exe"}},
        ]}));
        assert!(!refuses(&but, write(Kind::Shares, r"\\s\backup\x")));
        assert!(refuses(&but, write(Kind::Shares, r"\\s\other\x")));
    }

    #[test]
    fn bad_rules_are_refused() {
        for bad in [
            serde_json::json!({"name": " "}),
            serde_json::json!({"places": ["C:\\a"]}),
            serde_json::json!({"places": [""]}),
            serde_json::json!({"except": [{}]}),
            serde_json::json!({"except": [{"program": {}}]}),
            serde_json::json!({"people": [""]}),
        ] {
            assert!(rule(bad.clone()).validate().is_err(), "{bad}");
        }
        let good = serde_json::json!({"on": "drives", "places": ["4C53"], "people": ["ann"]});
        rule(good).validate().unwrap();
    }
}
