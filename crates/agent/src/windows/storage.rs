//! Judges what programs do with files on drives that people plug in and on
//! network shares.

use std::{cell::OnceCell, collections::HashMap, sync::Mutex};

use chrono::Utc;
use driver_abi::{
    DRIVE_FIXED, DRIVE_PLUGGED_IN, DRIVE_UNKNOWN, OPEN_DRIVE_READ, OPEN_DRIVE_WRITE,
    OPEN_SHARE_READ, OPEN_SHARE_WRITE, OPEN_STORAGE,
};
use proto::{
    policy::Mode,
    storage::{Access, Kind, Refuse, StorageRule, Use},
    wire::{Drive, StorageEvent},
};

use super::{
    driver::Question,
    drives,
    fences::outcome,
    people::{self, Accounts},
};
use crate::{
    judge::Judge,
    names,
    run::{Shared, lock, log},
};

#[derive(Default)]
pub struct Storage {
    /// By the kernel's names. `None` stands for a drive that is built in.
    drives: Mutex<HashMap<String, Option<Drive>>>,
    accounts: Accounts,
}

fn rules(judge: &Judge) -> &[StorageRule] {
    judge.policy.as_ref().map_or(&[], |policy| &policy.storage)
}

/// What the driver has to ask about, as `OPEN_*` flags.
pub fn limits(judge: &Judge) -> u32 {
    rules(judge).iter().fold(0, |all, rule| {
        let (read, write) = match rule.on {
            Kind::Drives => (OPEN_DRIVE_READ, OPEN_DRIVE_WRITE),
            Kind::Shares => (OPEN_SHARE_READ, OPEN_SHARE_WRITE),
        };
        all | write
            | match rule.refuse {
                Refuse::Changes => 0,
                Refuse::Everything => read,
            }
    })
}

impl Storage {
    /// Finds out who the people are that the rules name.
    pub fn look_up_people(&self, shared: &Shared, judge: &Judge) {
        let names = rules(judge).iter().flat_map(StorageRule::people);
        self.accounts.look_up(shared, names);
    }

    /// Answers with one of the `DRIVE_*` values. The driver asks again for every
    /// drive that is plugged in, so an earlier one's name can be used again.
    pub fn drive_kind(&self, shared: &Shared, question: &Question) -> u32 {
        let name = question.path().unwrap_or_default();
        let name = name.to_string_lossy();
        let found = if shared.fences.is_windows_drive(&name) {
            Ok(None)
        } else {
            drives::look_at(&name)
        };
        match found {
            Ok(drive) => {
                let kind = match &drive {
                    Some(drive) => {
                        log(format!(
                            "{name} is a drive that can be unplugged: {}, serial number {}",
                            drive.name, drive.serial
                        ));
                        DRIVE_PLUGGED_IN
                    }
                    None => DRIVE_FIXED,
                };
                lock(&self.drives).insert(name.to_lowercase(), drive);
                kind
            }
            Err(error) => {
                lock(&self.drives).remove(&name.to_lowercase());
                shared.cannot_check(format!("what drive {name} is: {error:#}"));
                DRIVE_UNKNOWN
            }
        }
    }

    /// Whether the rules allow this use of a file.
    pub fn may_use(&self, shared: &Shared, judge: &Judge, question: &Question) -> bool {
        let request = &question.request;
        let uses = request.section & OPEN_STORAGE;
        if uses == 0 {
            return true;
        }
        let on = if uses & (OPEN_SHARE_READ | OPEN_SHARE_WRITE) != 0 {
            Kind::Shares
        } else {
            Kind::Drives
        };
        // Every rule that is against reading is against changes too.
        let access = if uses & (OPEN_DRIVE_WRITE | OPEN_SHARE_WRITE) != 0 {
            Access::Write
        } else {
            Access::Read
        };
        let path = question.path();
        let path = path.as_deref().map(|path| path.to_string_lossy());
        let target = path.as_deref().map(|path| shared.fences.file_name(path));
        let drive = match on {
            Kind::Shares => {
                if target.as_deref().is_some_and(names::is_pipe) {
                    return true;
                }
                None
            }
            Kind::Drives => {
                let known = path.as_deref().and_then(names::drive).and_then(|name| {
                    let drives = lock(&self.drives);
                    drives.get(&name.to_lowercase()).cloned()
                });
                match known {
                    Some(None) => return true,
                    Some(Some(drive)) => Some(drive),
                    None => Some(Drive::default()),
                }
            }
        };
        let act = Use {
            on,
            access,
            place: match &drive {
                Some(drive) => Some(drive.serial.as_str()),
                None => target.as_deref(),
            },
        };
        let needs_file = rules(judge).iter().any(StorageRule::needs_file);
        let (program, identity) = shared
            .fences
            .program(shared, request.process_id, needs_file);
        let person = OnceCell::new();
        let person = || {
            person
                .get_or_init(|| people::behind(request.process_id, request.other))
                .as_ref()
        };
        let mut allowed = true;
        for rule in rules(judge) {
            let refused = rule.refuses(
                act,
                |name| self.accounts.is(person(), name),
                &identity.name,
                || identity.file.as_ref(),
            );
            if !refused {
                continue;
            }
            let held = judge.mode == Mode::Enforce && !rule.watch;
            allowed &= !held;
            let sid = person().map(|person| person.sid.clone());
            let sid = sid.unwrap_or_default();
            let target = target.clone();
            let target = target.unwrap_or_else(|| "a file without a path".into());
            if held {
                log(format!(
                    "the storage rule {} refused {program}: {} {target}",
                    rule.name,
                    access.as_str()
                ));
            }
            let now = Utc::now();
            let event = StorageEvent {
                rule_id: rule.id.clone(),
                access,
                outcome: outcome(judge, held),
                program: program.clone(),
                identity: identity.clone(),
                person: self.accounts.name(&sid),
                sid,
                target,
                drive: drive.clone(),
                count: 1,
                first_seen: now,
                last_seen: now,
            };
            lock(&shared.events).see_stored(event);
        }
        allowed
    }
}
