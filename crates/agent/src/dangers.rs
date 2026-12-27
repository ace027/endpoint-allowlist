//! The list of dangerous sites, as the server puts it together.

use std::{collections::BTreeSet, fs, io::ErrorKind, path::Path};

use anyhow::{Context, Result, ensure};
use proto::{
    web,
    wire::{DangersChange, DangersSeen},
};

use crate::state::write_file;

pub const FILE: &str = "dangers.bin";

#[derive(Debug, Default)]
pub struct Dangers {
    pub seen: DangersSeen,
    /// See `web::mark`. In order.
    marks: Vec<i64>,
}

impl Dangers {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(FILE);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
        };
        let (numbers, rest) = raw.as_chunks();
        let numbers: Vec<i64> = numbers.iter().map(|raw| i64::from_le_bytes(*raw)).collect();
        let [since, generation, mark, marks @ ..] = &numbers[..] else {
            anyhow::bail!("{} is too short", path.display());
        };
        ensure!(
            rest.is_empty() && marks.is_sorted(),
            "{} is damaged",
            path.display()
        );
        Ok(Self {
            seen: DangersSeen {
                since: *since,
                generation: *generation,
                mark: *mark,
            },
            marks: marks.to_vec(),
        })
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let DangersSeen {
            since,
            generation,
            mark,
        } = self.seen;
        let head = [since, generation, mark];
        let numbers = head.iter().chain(&self.marks);
        let raw: Vec<u8> = numbers.flat_map(|number| number.to_le_bytes()).collect();
        write_file(&dir.join(FILE), &raw)
    }

    /// For when no rule needs the list.
    pub fn forget(dir: &Path) -> Result<()> {
        match fs::remove_file(dir.join(FILE)) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                Err(error).context("remove the list of dangerous sites")
            }
            _ => Ok(()),
        }
    }

    pub fn change(&mut self, change: DangersChange) {
        if change.restart {
            self.marks.clear();
        }
        let removed: BTreeSet<i64> = change.removed.into_iter().collect();
        self.marks.retain(|mark| !removed.contains(mark));
        self.marks.extend(change.added);
        self.marks.sort_unstable();
        self.marks.dedup();
        self.seen = change.seen;
    }

    pub fn has(&self, host: &str) -> bool {
        !self.marks.is_empty()
            && web::covered_by(host).any(|name| self.marks.binary_search(&web::mark(name)).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_changes() {
        let dir = tempfile::tempdir().unwrap();
        let change = |restart, added: &[&str], removed: &[&str], generation| DangersChange {
            restart,
            added: added.iter().map(|name| web::mark(name)).collect(),
            removed: removed.iter().map(|name| web::mark(name)).collect(),
            seen: DangersSeen {
                since: 1,
                generation,
                mark: 5,
            },
            more: false,
        };
        let mut list = Dangers::load(dir.path()).unwrap();
        assert!(!list.has("a.com"));
        list.change(change(false, &["a.com", "x.github.io", "b.com"], &[], 1));
        list.change(change(false, &["c.com", "a.com"], &["b.com"], 2));
        list.save(dir.path()).unwrap();
        let mut list = Dangers::load(dir.path()).unwrap();
        assert_eq!((list.seen.generation, list.marks.len()), (2, 3));
        assert!(list.has("a.com") && list.has("www.a.com") && list.has("x.github.io"));
        assert!(!list.has("b.com") && !list.has("github.io") && !list.has("nota.com"));
        list.change(change(true, &["b.com"], &[], 3));
        assert!(list.has("b.com") && !list.has("a.com"));

        fs::write(dir.path().join(FILE), [0; 29]).unwrap();
        assert!(Dangers::load(dir.path()).is_err());
        Dangers::forget(dir.path()).unwrap();
        Dangers::forget(dir.path()).unwrap();
        assert_eq!(Dangers::load(dir.path()).unwrap().seen.generation, 0);
    }
}
