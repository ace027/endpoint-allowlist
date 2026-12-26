//! Ready-made rules, so that nobody has to work them out for each group.

use anyhow::Context;
use proto::policy::Rule;

use crate::error::Result;

pub fn windows() -> Result<Vec<Rule>> {
    let rules =
        serde_json::from_str(include_str!("windows_rules.json")).context("windows_rules.json")?;
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_windows_rules_are_valid_and_differ() {
        let rules = windows().unwrap();
        for (index, rule) in rules.iter().enumerate() {
            rule.validate().unwrap();
            assert!(!rule.note.is_empty(), "{rule:?} needs a reason");
            assert!(
                !rules[..index]
                    .iter()
                    .any(|other| other.matches == rule.matches),
                "{rule:?} is there twice"
            );
        }
    }
}
