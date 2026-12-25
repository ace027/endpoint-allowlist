//! Keeps events until the server confirms them, without counting any twice.

use std::{
    collections::{HashMap, hash_map::Entry},
    fs,
    io::ErrorKind,
    path::Path,
};

use anyhow::{Result, bail};
use chrono::Utc;
use proto::{
    policy::File,
    random_hex,
    wire::{Event, MAX_BODY, MAX_EVENTS, Outcome},
};
use serde::{Deserialize, Serialize};

use crate::state::{Agent, read_json, write_json};

/// Limits memory and disk use if the server is away for a long time.
const MAX_PENDING: usize = 20_000;
const MAX_SPOOL_FILES: usize = 2_000;
const EVENTS_PER_FILE: usize = 100;

/// Events with the same file and outcome become one, with a count.
#[derive(Default)]
pub struct Pending {
    events: HashMap<(String, Outcome), Event>,
    pub dropped: u64,
}

impl Pending {
    pub fn add(&mut self, event: Event) {
        let full = self.events.len() >= MAX_PENDING;
        match self
            .events
            .entry((event.file.sha256.clone(), event.outcome))
        {
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                known.count = (known.count + event.count).min(1_000_000);
                known.first_seen = known.first_seen.min(event.first_seen);
                known.last_seen = known.last_seen.max(event.last_seen);
            }
            Entry::Vacant(_) if full => self.dropped += 1,
            Entry::Vacant(slot) => drop(slot.insert(event)),
        }
    }

    pub fn see(&mut self, file: File, path: String, outcome: Outcome) {
        let now = Utc::now();
        self.add(Event {
            file,
            path,
            outcome,
            count: 1,
            first_seen: now,
            last_seen: now,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    fn drain(&mut self) -> Vec<Event> {
        self.events.drain().map(|(_, event)| event).collect()
    }
}

/// Moves events to disk as new files, so writers never wait for each other or
/// for a check-in.
pub fn spool(dir: &Path, pending: &mut Pending) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let folder = dir.join("spool");
    fs::create_dir_all(&folder)?;
    if fs::read_dir(&folder)?.count() >= MAX_SPOOL_FILES {
        bail!("too many unsent events; waiting for the server");
    }
    for chunk in pending.drain().chunks(EVENTS_PER_FILE) {
        let name = format!(
            "{:020}-{}.json",
            Utc::now().timestamp_micros(),
            random_hex(4)
        );
        write_json(&folder.join(name), &chunk)?;
    }
    Ok(())
}

/// One numbered group of events. It keeps its number until the server confirms
/// it, so sending it twice does not count it twice.
#[derive(Default, Serialize, Deserialize)]
pub struct Batch {
    pub seq: i64,
    pub events: Vec<Event>,
    /// The spool files these events came from.
    sources: Vec<String>,
    /// More events are waiting for the next check-in.
    #[serde(default)]
    pub more: bool,
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

impl Batch {
    /// The unconfirmed batch if there is one, or else a new one.
    pub fn next(agent: &Agent) -> Result<Self> {
        let saved = agent.dir.join("batch.json");
        let folder = agent.dir.join("spool");
        let batch = match read_json::<Self>(&saved)? {
            Some(batch) => batch,
            None => {
                let batch = Self::collect(&folder, agent.state.batch_seq + 1)?;
                if batch.sources.is_empty() {
                    return Ok(Self::default());
                }
                write_json(&saved, &batch)?;
                batch
            }
        };
        // Safe now that the batch file holds their contents.
        for name in &batch.sources {
            remove_if_present(&folder.join(name))?;
        }
        Ok(batch)
    }

    fn collect(folder: &Path, seq: i64) -> Result<Self> {
        let mut names: Vec<String> = match fs::read_dir(folder) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .filter(|name| name.ends_with(".json") && !name.starts_with('.'))
                .collect(),
            Err(error) if error.kind() == ErrorKind::NotFound => vec![],
            Err(error) => return Err(error.into()),
        };
        names.sort(); // oldest first
        let mut batch = Self {
            seq,
            ..Self::default()
        };
        let mut merged = Pending::default();
        let mut size = 0;
        for name in names {
            let path = folder.join(&name);
            size += fs::metadata(&path)?.len() as usize;
            if merged.events.len() + EVENTS_PER_FILE > MAX_EVENTS || size > MAX_BODY / 2 {
                batch.more = true;
                break;
            }
            // A file that cannot be read is dropped with the rest.
            if let Ok(Some(events)) = read_json::<Vec<Event>>(&path) {
                events
                    .into_iter()
                    .filter(|event| event.file.validate().is_ok())
                    .for_each(|event| merged.add(event));
            }
            batch.sources.push(name);
        }
        batch.events = merged.drain();
        Ok(batch)
    }

    pub fn confirm(&self, agent: &mut Agent) -> Result<()> {
        if self.seq == 0 {
            return Ok(());
        }
        // The number is saved before the file goes, so it is never used again.
        agent.state.batch_seq = self.seq;
        agent.save()?;
        remove_if_present(&agent.dir.join("batch.json"))
    }
}
