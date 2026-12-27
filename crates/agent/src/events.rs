//! Keeps events until the server confirms them, without counting any twice.

use std::{
    collections::{HashMap, hash_map::Entry},
    fs,
    io::ErrorKind,
    net::IpAddr,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use chrono::Utc;
use proto::{
    fence::Deed,
    network::Direction,
    policy::File,
    random_hex,
    storage::Access,
    wire::{
        ElevationEvent, Event, FenceEvent, MAX_BODY, MAX_EVENTS, NetworkEvent, Outcome,
        StorageEvent,
    },
};
use serde::{Deserialize, Serialize};

use crate::state::{Agent, read_json, write_json};

/// Limits memory and disk use if the server is away for a long time.
const MAX_PENDING: usize = 20_000;
const MAX_SPOOL_FILES: usize = 2_000;
const EVENTS_PER_FILE: usize = 100;
/// How many events from fences, storage and network rules one computer may save in an
/// hour. A program can touch any number of new files.
const LIMITED_PER_HOUR: usize = 5_000;

/// Events with the same file and outcome become one, with a count.
#[derive(Default)]
pub struct Pending {
    events: HashMap<(String, Outcome), Event>,
    fenced: HashMap<(String, Deed, Outcome, String, String), FenceEvent>,
    stored: HashMap<(String, Access, Outcome, String, String, String), StorageEvent>,
    connected: HashMap<(String, Direction, Outcome, String, IpAddr, u16), NetworkEvent>,
    /// Every one of these counts by itself.
    elevated: Vec<ElevationEvent>,
    /// The start of the current hour and how many events it has had.
    hour: Option<(Instant, usize)>,
    pub dropped: u64,
}

/// What one spool file holds.
#[derive(Default, Serialize, Deserialize)]
struct Spooled {
    events: Vec<Event>,
    fenced: Vec<FenceEvent>,
    #[serde(default)]
    stored: Vec<StorageEvent>,
    #[serde(default)]
    connected: Vec<NetworkEvent>,
    #[serde(default)]
    elevated: Vec<ElevationEvent>,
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

    pub fn add_fenced(&mut self, event: FenceEvent) {
        let key = (
            event.fence_id.clone(),
            event.deed,
            event.outcome,
            event.program.clone(),
            event.target.clone(),
        );
        match self.fenced.entry(key) {
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                known.count = (known.count + event.count).min(1_000_000);
                known.first_seen = known.first_seen.min(event.first_seen);
                known.last_seen = known.last_seen.max(event.last_seen);
            }
            Entry::Vacant(slot) => drop(slot.insert(event)),
        }
    }

    pub fn add_stored(&mut self, event: StorageEvent) {
        let key = (
            event.rule_id.clone(),
            event.access,
            event.outcome,
            event.program.clone(),
            event.sid.clone(),
            event.target.clone(),
        );
        match self.stored.entry(key) {
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                known.count = (known.count + event.count).min(1_000_000);
                known.first_seen = known.first_seen.min(event.first_seen);
                known.last_seen = known.last_seen.max(event.last_seen);
            }
            Entry::Vacant(slot) => drop(slot.insert(event)),
        }
    }

    pub fn add_connected(&mut self, event: NetworkEvent) {
        let key = (
            event.rule_id.clone(),
            event.direction,
            event.outcome,
            event.program.clone(),
            event.address,
            event.port,
        );
        match self.connected.entry(key) {
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                known.count = (known.count + event.count).min(1_000_000);
                known.first_seen = known.first_seen.min(event.first_seen);
                known.last_seen = known.last_seen.max(event.last_seen);
            }
            Entry::Vacant(slot) => drop(slot.insert(event)),
        }
    }

    #[cfg_attr(not(any(windows, test)), expect(dead_code))]
    pub fn see_elevated(&mut self, event: ElevationEvent) {
        self.elevated.push(event);
    }

    /// Adds an event from a fence unless this hour has had too many.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub fn see_fenced(&mut self, event: FenceEvent) {
        self.see_limited(|pending| pending.add_fenced(event));
    }

    #[cfg_attr(not(windows), expect(dead_code))]
    pub fn see_stored(&mut self, event: StorageEvent) {
        self.see_limited(|pending| pending.add_stored(event));
    }

    #[cfg_attr(not(windows), expect(dead_code))]
    pub fn see_connected(&mut self, event: NetworkEvent) {
        self.see_limited(|pending| pending.add_connected(event));
    }

    #[cfg_attr(not(windows), expect(dead_code))]
    fn see_limited(&mut self, add: impl FnOnce(&mut Self)) {
        let hour = self.hour.get_or_insert((Instant::now(), 0));
        if hour.0.elapsed() > Duration::from_secs(3600) {
            *hour = (Instant::now(), 0);
        }
        if hour.1 >= LIMITED_PER_HOUR {
            self.dropped += 1;
            return;
        }
        let count =
            |pending: &Self| pending.fenced.len() + pending.stored.len() + pending.connected.len();
        let before = count(self);
        add(self);
        let new = count(self) - before;
        if let Some(hour) = &mut self.hour {
            hour.1 += new;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
            && self.fenced.is_empty()
            && self.stored.is_empty()
            && self.connected.is_empty()
            && self.elevated.is_empty()
    }

    fn drain(&mut self) -> Spooled {
        Spooled {
            events: self.events.drain().map(|(_, event)| event).collect(),
            fenced: self.fenced.drain().map(|(_, event)| event).collect(),
            stored: self.stored.drain().map(|(_, event)| event).collect(),
            connected: self.connected.drain().map(|(_, event)| event).collect(),
            elevated: std::mem::take(&mut self.elevated),
        }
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
    let drained = pending.drain();
    let events = drained.events.chunks(EVENTS_PER_FILE).map(|chunk| Spooled {
        events: chunk.to_vec(),
        ..Spooled::default()
    });
    let fenced = drained.fenced.chunks(EVENTS_PER_FILE).map(|chunk| Spooled {
        fenced: chunk.to_vec(),
        ..Spooled::default()
    });
    let stored = drained.stored.chunks(EVENTS_PER_FILE).map(|chunk| Spooled {
        stored: chunk.to_vec(),
        ..Spooled::default()
    });
    let connected = drained
        .connected
        .chunks(EVENTS_PER_FILE)
        .map(|chunk| Spooled {
            connected: chunk.to_vec(),
            ..Spooled::default()
        });
    let elevated = drained
        .elevated
        .chunks(EVENTS_PER_FILE)
        .map(|chunk| Spooled {
            elevated: chunk.to_vec(),
            ..Spooled::default()
        });
    for part in events
        .chain(fenced)
        .chain(stored)
        .chain(connected)
        .chain(elevated)
    {
        let name = format!(
            "{:020}-{}.json",
            Utc::now().timestamp_micros(),
            random_hex(4)
        );
        write_json(&folder.join(name), &part)?;
    }
    Ok(())
}

/// One numbered group of events. It keeps its number until the server confirms
/// it, so sending it twice does not count it twice.
#[derive(Default, Serialize, Deserialize)]
pub struct Batch {
    pub seq: i64,
    pub events: Vec<Event>,
    pub fenced: Vec<FenceEvent>,
    #[serde(default)]
    pub stored: Vec<StorageEvent>,
    #[serde(default)]
    pub connected: Vec<NetworkEvent>,
    #[serde(default)]
    pub elevated: Vec<ElevationEvent>,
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
            let most = [
                merged.events.len(),
                merged.fenced.len(),
                merged.stored.len(),
                merged.connected.len(),
                merged.elevated.len(),
            ];
            let most = most.into_iter().max().unwrap_or_default();
            if most + EVENTS_PER_FILE > MAX_EVENTS || size > MAX_BODY / 2 {
                batch.more = true;
                break;
            }
            // A file that cannot be read is dropped with the rest.
            if let Ok(Some(part)) = read_json::<Spooled>(&path) {
                part.events
                    .into_iter()
                    .filter(|event| event.file.validate().is_ok())
                    .for_each(|event| merged.add(event));
                part.fenced
                    .into_iter()
                    .for_each(|event| merged.add_fenced(event));
                part.stored
                    .into_iter()
                    .for_each(|event| merged.add_stored(event));
                part.connected
                    .into_iter()
                    .for_each(|event| merged.add_connected(event));
                merged.elevated.extend(part.elevated);
            }
            batch.sources.push(name);
        }
        let drained = merged.drain();
        batch.events = drained.events;
        batch.fenced = drained.fenced;
        batch.stored = drained.stored;
        batch.connected = drained.connected;
        batch.elevated = drained.elevated;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_start_with_administrator_rights_is_kept() {
        let folder = tempfile::tempdir().unwrap();
        let mut pending = Pending::default();
        for id in 0..250 {
            pending.see_elevated(ElevationEvent {
                id: id.to_string(),
                rule_id: "r".into(),
                program: "setup.exe".into(),
                identity: Default::default(),
                arguments: String::new(),
                person: "sue".into(),
                sid: "S-1-5-21-1".into(),
                reason: String::new(),
                at: Utc::now(),
            });
        }
        spool(folder.path(), &mut pending).unwrap();
        assert!(pending.is_empty());
        let batch = Batch::collect(&folder.path().join("spool"), 1).unwrap();
        assert_eq!(batch.elevated.len(), 250);
        assert_eq!(batch.sources.len(), 3);
    }
}
