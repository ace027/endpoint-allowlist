//! Which programs people may start with administrator rights, without having
//! those rights themselves.
//!
//! These rules only ever add something, unlike the others. So what cannot be
//! told counts against a rule here.

use std::collections::HashMap;

use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    fence::{Program, plain_name},
    policy::File,
};

/// For one computer: those of its group, and those for this computer only.
pub const MAX_RULES: usize = 200;
const MAX_ITEMS: usize = 500;
const MAX_TEXT: usize = 500;
/// In bytes. Windows takes more, but every start has to be on record as a whole,
/// or padding could hide what comes last.
pub const MAX_ARGUMENTS: usize = 2_000;
/// What the server keeps of a path. More would be cut off where the name is.
const MAX_PATH: usize = 1_024;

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

/// How many rules a computer of the group gets at most. Rules for a single computer go to
/// that one only.
pub fn most_for_one(rules: &[ElevationRule]) -> usize {
    let mut own = HashMap::<_, usize>::new();
    for computer in rules.iter().filter_map(|rule| rule.computer.as_deref()) {
        *own.entry(computer).or_default() += 1;
    }
    let all = rules.iter().filter(|rule| rule.computer.is_none()).count();
    all + own.into_values().max().unwrap_or_default()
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
    /// as it is does not get that far, and neither does a program that would run
    /// something they do not see.
    pub fn validate(&self, file: &File, path: &str) -> Result<()> {
        for (text, most, what) in [
            (path, MAX_PATH, "the path"),
            (&self.arguments, MAX_ARGUMENTS, "the arguments"),
        ] {
            ensure!(text.len() <= most, "{what} is too long to show");
            ensure!(
                !text.chars().any(hides),
                "{what} has characters that cannot be shown"
            );
        }
        let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
        ensure!(
            !runs_others(name) && !runs_others(&file.name),
            "this program runs whatever other files tell it to, so nobody can ask for administrator rights for it"
        );
        ensure!(is_account(&self.sid), "that is not the SID of a person");
        Ok(())
    }
}

/// Whether a SID can be one person's: an account of a computer, a domain or Entra.
/// Others are groups such as Everyone. Groups that somebody made themselves look the
/// same as accounts.
pub fn is_account(sid: &str) -> bool {
    let numbers = |rest: &str| -> Option<Vec<u32>> {
        rest.split('-')
            .map(|part| part.parse().ok().filter(|n: &u32| n.to_string() == part))
            .collect()
    };
    if let Some(rest) = sid.strip_prefix("S-1-5-21-") {
        // Below 1000 are Guest, Domain Users, Domain Admins and the like. Only 500,
        // the built-in administrator, is somebody.
        return numbers(rest)
            .is_some_and(|all| all.len() == 4 && (all[3] >= 1000 || all[3] == 500));
    }
    sid.strip_prefix("S-1-12-1-")
        .and_then(numbers)
        .is_some_and(|all| all.len() == 4)
}

/// Programs whose work is to run other files or commands. Saying yes to one of them
/// says yes to files that can change afterwards.
const RUN_OTHERS: &[&str] = &[
    "autohotkey",
    "autoit",
    "bash",
    "bitsadmin",
    "bun",
    "certutil",
    "cmd",
    "control",
    "cscript",
    "csi",
    "dash",
    "deno",
    "dotnet",
    "explorer",
    "forfiles",
    "hh",
    "installutil",
    "java",
    "javaw",
    "jrunscript",
    "jshell",
    "ksh",
    "mmc",
    "msbuild",
    "mshta",
    "msiexec",
    "node",
    "pcalua",
    "perl",
    "php",
    "powershell",
    "powershell_ise",
    "pwsh",
    "py",
    "python",
    "pythonw",
    "pyw",
    "regasm",
    "regedit",
    "regsvcs",
    "regsvr32",
    "ruby",
    "rubyw",
    "rundll32",
    "runonce",
    "schtasks",
    "sh",
    "wmic",
    "wperl",
    "wscript",
    "wsl",
    "wt",
    "zsh",
];

fn runs_others(name: &str) -> bool {
    // Windows leaves out dots and spaces at the end.
    let name = plain_name(name.trim_end_matches(['.', ' ']));
    let bare = [".exe", ".com", ".dll"]
        .iter()
        .find_map(|end| name.strip_suffix(end))
        .unwrap_or(&name);
    // Such as python3.12.
    let unnumbered = bare.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    [bare, unnumbered]
        .iter()
        .any(|one| RUN_OTHERS.contains(one))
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
    fn counts_what_one_computer_gets() {
        let rule = |computer: Option<&str>| -> ElevationRule {
            serde_json::from_value(serde_json::json!({
                "name": "x", "program": {}, "computer": computer,
            }))
            .unwrap()
        };
        let mut rules = vec![rule(None), rule(None)];
        assert_eq!(most_for_one(&rules), 2);
        rules.extend([rule(Some("a")), rule(Some("b")), rule(Some("b"))]);
        assert_eq!(most_for_one(&rules), 4);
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
        const SUE: &str = "S-1-5-21-1-2-3-1001";
        let good = |name: &str, path: &str, arguments: &str, sid: &str| {
            let wanted = Wanted {
                arguments: arguments.into(),
                sid: sid.into(),
            };
            wanted.validate(&file("a", name), path).is_ok()
        };
        let setup = "C:\\Users\\b\u{fc}ro\\setup.exe";
        for arguments in ["", "/quiet \"C:\\b\u{fc}ro\"", "/a  /b"] {
            assert!(good("Setup.exe", setup, arguments, SUE), "{arguments}");
        }
        let long = "a".repeat(MAX_ARGUMENTS + 1);
        for hidden in ["/a\n/b", "/a \u{202e}live/", "/a\u{200b}", &long] {
            assert!(!good("", setup, hidden, SUE), "{hidden:?}");
            assert!(!good("", &format!("C:\\{hidden}.exe"), "", SUE));
        }
        for sid in ["S-1-12-1-1-2-3-4", "S-1-5-21-1-2-3-500"] {
            assert!(good("", setup, "", sid), "{sid}");
        }
        for sid in [
            "S-1-1-0",
            "S-1-5-32-545",
            "S-1-5-21-",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-1001,Everyone",
            "S-1-5-21-1-2-3-498",
            "S-1-5-21-1-2-3-501",
            "S-1-5-21-1-2-3-513",
            "S-1-5-21-1-2-3-0513",
            "S-1-5-21-1-2-3-+1001",
            "S-1-5-21-1-2-3-999",
            "Everyone",
        ] {
            assert!(!good("", setup, "", sid), "{sid}");
        }
    }

    #[test]
    fn no_rights_for_what_runs_other_files() {
        for name in [
            "msiexec.exe",
            "PowerShell.EXE",
            "pwsh.dll",
            "Cmd.Exe",
            "wscript.exe.mui",
            "python3.12",
            "python312.exe",
            "rundll32.exe",
            "REGSVR32.EXE",
            "bash",
            "msiexec.exe. .",
            "RegEdit.exe",
            "wt.exe",
        ] {
            assert!(runs_others(name), "{name}");
        }
        for name in [
            "setup.exe",
            "cmdkey.exe",
            "pythonic.exe",
            "7z.exe",
            "",
            "node setup.exe",
        ] {
            assert!(!runs_others(name), "{name}");
        }
        // Under another name, the one inside the file still counts.
        let wanted = Wanted {
            arguments: String::new(),
            sid: "S-1-5-21-1-2-3-1001".into(),
        };
        let renamed = wanted.validate(&file("a", "msiexec.exe"), r"C:\setup.exe");
        assert!(renamed.is_err());
        assert!(
            wanted
                .validate(&file("a", ""), r"C:\x\msiexec.exe")
                .is_err()
        );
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
