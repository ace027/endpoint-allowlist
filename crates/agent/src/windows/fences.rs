//! Which fences are around which process, and what those fences allow.
//!
//! A fence goes by the program, and mostly also holds what the program starts.
//! So for each process this remembers the programs that led to it. That way a
//! changed policy counts at once for everything that is running.

use std::{
    cell::OnceCell,
    collections::{HashMap, HashSet},
    ffi::OsString,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use chrono::Utc;
use driver_abi::{
    ABI_VERSION, ASK_KEY, ASK_PROCESS, Command, FLAG_FILE_INDEX, HOST_JAVA, HOST_JAVA_CONSOLE,
    HOST_JAVA_TOOL, HOST_OTHER_LANGUAGE, MAX_PROCESSES, MODE_ENFORCE, MODE_MONITOR, OPEN_READ,
    OPEN_SHARE, OPEN_WRITE, Process as Entry, Range,
};
use proto::{
    fence::{Deed, Fence, Identity, MAX_FENCES},
    policy::{File, Mode},
    wire::{FenceEvent, Outcome},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, INVALID_HANDLE_VALUE},
    Storage::FileSystem::QueryDosDeviceW,
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
            PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPMODULE,
            TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
        },
        Threading::{
            GetProcessTimes, OpenProcess, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    },
};

use super::{
    driver::{About, Driver, Question, file_index, global, open_for},
    network, storage,
};
use crate::{
    commands,
    judge::Judge,
    names::{self, Drives},
    os, other,
    run::{Shared, lock, log},
    version,
};

/// One program file that a process runs or was started by.
struct Image {
    path: PathBuf,
    /// The process that runs it, whose user can read it.
    process: u64,
    index: Option<u64>,
    /// The name its maker gave it, or nothing.
    name: String,
    /// Its hash and signers, once something needed them, and whether Windows could
    /// look up all signatures by then.
    file: Mutex<Option<(Arc<File>, bool)>>,
}

impl Image {
    fn new(path: PathBuf, process: u64, index: Option<u64>) -> Self {
        Self {
            name: open_for(process, &path)
                .ok()
                .filter(|file| index.is_none() || index == file_index(file))
                .and_then(|mut file| version::original_name(&mut file))
                .unwrap_or_default(),
            path,
            process,
            index,
            file: Mutex::default(),
        }
    }

    /// Reads the file unless that was done before. It must still be the one that
    /// was started.
    fn learn(&self, shared: &Shared) {
        // The kernel's own processes have no file, only a name or not even that.
        if !self.path.has_root() || matches!(*lock(&self.file), Some((_, true))) {
            return;
        }
        let read = || -> Result<(Arc<File>, bool)> {
            let path = global(&self.path);
            let mut file = open_for(self.process, &self.path)?;
            ensure!(
                self.index.is_none() || self.index == file_index(&file),
                "another file has its name now"
            );
            let sha256 = os::hash(&mut file)?;
            let (signers, complete) = shared.known.signers(&sha256, &mut file, &path);
            let file = File {
                sha256,
                name: self.name.clone(),
                signers,
            };
            Ok((Arc::new(file), complete))
        };
        match read() {
            Ok(file) => *lock(&self.file) = Some(file),
            Err(error) => log(format!(
                "fences cannot check {}: {error:#}",
                self.path.display()
            )),
        }
    }

    fn known(&self) -> Option<Arc<File>> {
        lock(&self.file).as_ref().map(|(file, _)| file.clone())
    }
}

pub struct Process {
    /// Its own program, and then the others that led to it, each once.
    images: Vec<Arc<Image>>,
    /// The command line, if it started while this agent was there.
    command: Option<Vec<u16>>,
    /// The kinds of host that it became by loading a library.
    loaded: AtomicU32,
    since: Instant,
}

impl Process {
    fn new(own: Image, others: &[Option<Arc<Process>>]) -> Self {
        let mut images = vec![Arc::new(own)];
        for image in others.iter().flatten().flat_map(|other| &other.images) {
            let known = |known: &Arc<Image>| known.path == image.path && known.index == image.index;
            if !images.iter().any(known) {
                images.push(image.clone());
            }
        }
        Self {
            images,
            command: None,
            loaded: AtomicU32::new(0),
            since: Instant::now(),
        }
    }

    pub fn host(&self) -> u32 {
        const JAVA: u32 = HOST_JAVA | HOST_JAVA_CONSOLE;
        let named = self.named_host();
        let loaded = self.loaded.load(Ordering::SeqCst);
        // These have rules of their own.
        let known = if named & JAVA == 0 { 0 } else { HOST_JAVA_TOOL };
        named | loaded & !known
    }

    /// The name that the maker of the program gave it, or nothing.
    pub fn name(&self) -> &str {
        &self.images[0].name
    }

    /// The same without what it has loaded, which is what its start was judged by.
    fn named_host(&self) -> u32 {
        commands::host(&self.images[0].name)
    }

    /// The fences around this process with their numbers.
    fn fences<'a>(&self, judge: &'a Judge) -> Vec<(usize, &'a Fence)> {
        if fences(judge).is_empty() {
            return vec![];
        }
        let files: Vec<_> = self.images.iter().map(|_| OnceCell::new()).collect();
        let matches = |fence: &Fence, at: usize| {
            fence.programs.iter().any(|program| {
                program.matches(&self.images[at].name, || {
                    files[at].get_or_init(|| self.images[at].known()).as_deref()
                })
            })
        };
        let around = |fence: &Fence| {
            let count = if fence.children { self.images.len() } else { 1 };
            (0..count).any(|at| matches(fence, at))
        };
        let numbered = fences(judge).iter().enumerate();
        numbered.filter(|(_, fence)| around(fence)).collect()
    }

    fn bits(&self, judge: &Judge) -> u64 {
        mask(self.fences(judge).into_iter())
    }

    /// What the driver keeps about it.
    pub fn about(&self, judge: &Judge) -> About {
        let own = OnceCell::new();
        About {
            host: self.host(),
            fences: self.bits(judge),
            exempt: network::exempt(network::rules(judge), |program| {
                program.matches(&self.images[0].name, || {
                    own.get_or_init(|| self.images[0].known()).as_deref()
                })
            }),
        }
    }
}

fn fences(judge: &Judge) -> &[Fence] {
    let fences = judge
        .policy
        .as_ref()
        .map_or(&[][..], |policy| &policy.fences);
    // A policy with more is refused before it gets here.
    &fences[..fences.len().min(MAX_FENCES)]
}

fn mask<'a>(fences: impl Iterator<Item = (usize, &'a Fence)>) -> u64 {
    fences.fold(0, |bits, (number, _)| bits | 1 << number)
}

/// How to report something that is refused, or that `held` says is only watched.
pub fn outcome(judge: &Judge, held: bool) -> Outcome {
    match judge.mode {
        Mode::Learning => Outcome::Learned,
        _ if held => Outcome::Blocked,
        _ => Outcome::WouldBlock,
    }
}

fn is_held(judge: &Judge, fence: &Fence) -> bool {
    judge.mode == Mode::Enforce && !fence.watch
}

/// Whether fences or network rules go by more than names, which means reading each
/// program.
fn needs_files(judge: &Judge) -> bool {
    let fenced = fences(judge)
        .iter()
        .flat_map(|fence| &fence.programs)
        .any(|program| program.sha256.is_some() || program.signer.is_some());
    fenced || network::needs_files(network::rules(judge))
}

/// What the driver has to know about the fences.
pub fn settings(judge: &Judge, protect: bool) -> Command {
    let with = |has: &dyn Fn(&Fence) -> bool| {
        let numbered = fences(judge).iter().enumerate();
        mask(numbered.filter(|(_, fence)| has(fence)))
    };
    Command {
        version: ABI_VERSION,
        mode: if judge.mode == Mode::Enforce {
            MODE_ENFORCE
        } else {
            MODE_MONITOR
        },
        protect: protect.into(),
        held: with(&|fence| is_held(judge, fence)),
        reads: with(&|fence| fence.read.is_some()),
        writes: with(&|fence| fence.write.is_some()),
        registry: with(&|fence| fence.registry.is_some()),
        network: with(&|fence| fence.network.is_some()),
        storage: storage::limits(judge),
        network_except: with(&|fence| fence.network().is_some_and(|(except, _)| except)),
        ..Command::default()
    }
}

pub fn ranges(judge: &Judge) -> Vec<Range> {
    let halves = |number: u128| [(number >> 64) as u64, number as u64];
    let numbered = (0u32..).zip(fences(judge));
    numbered
        .filter_map(|(number, fence)| Some((number, fence.network()?.1)))
        .flat_map(|(number, ranges)| {
            ranges.into_iter().map(move |range| Range {
                first: halves(range.first),
                last: halves(range.last),
                fence: number,
                first_port: range.port.unwrap_or(0),
                last_port: range.port.unwrap_or(u16::MAX),
            })
        })
        .collect()
}

#[derive(Default)]
pub struct Table {
    processes: Mutex<HashMap<u64, Arc<Process>>>,
    drives: Mutex<Option<(Instant, Drives)>>,
    /// The addresses of servers with shares, as looked up lately.
    servers: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
}

impl Table {
    pub fn find(&self, process: u64) -> Option<Arc<Process>> {
        lock(&self.processes).get(&process).cloned()
    }

    pub fn host(&self, process: u64) -> Option<u32> {
        self.find(process).map(|process| process.host())
    }

    /// The names of the program of this process: the one that its maker gave it, and the
    /// one of its file.
    pub fn names(&self, process: u64) -> [String; 2] {
        self.find(process).map_or_else(Default::default, |process| {
            let own = &process.images[0];
            let file = own.path.file_name().unwrap_or_default();
            [own.name.clone(), file.to_string_lossy().into()]
        })
    }

    /// The process loads the library of a language now, so it becomes this kind of host.
    /// Returns what it is altogether, and its name and command line unless those were judged
    /// at its start.
    pub fn loads(&self, process: u64, kind: u32) -> (u32, Option<(String, Vec<u16>)>) {
        // Locked, so that nothing older reaches the driver after the answer.
        let processes = lock(&self.processes);
        processes.get(&process).map_or((kind, None), |process| {
            process.loaded.fetch_or(kind, Ordering::SeqCst);
            let host = process.host();
            // It can try again after a refusal, so what happened before does not count.
            let is_new = host & kind & !process.named_host() != 0;
            let line = process.command.clone().filter(|_| is_new);
            (host, line.map(|line| (process.name().to_owned(), line)))
        })
    }

    /// Looks at everything that runs already. The driver tells about the rest.
    pub fn find_running(&self) {
        lock(&self.processes).clear();
        let mut running: Vec<_> = running()
            .into_iter()
            .filter_map(|(id, parent)| {
                let (path, started) = describe(id)?;
                Some((started, id, parent, path))
            })
            .collect();
        running.sort_by_key(|process| process.0);
        for (_, id, parent, path) in running {
            let index = open_for(id, &path).ok().and_then(|file| file_index(&file));
            // Older ones come first, so a parent that is not there yet is not the
            // real one but has only been given its number.
            let mut process = Process::new(Image::new(path, id, index), &[self.find(parent)]);
            process.loaded = loaded(id).into();
            lock(&self.processes).entry(id).or_insert(Arc::new(process));
        }
    }

    /// Forgets what has ended.
    pub fn clean_up(&self) {
        const NEW: Duration = Duration::from_secs(60);
        let running: HashSet<u64> = running().into_iter().map(|(id, _)| id).collect();
        if !running.is_empty() {
            lock(&self.processes)
                .retain(|id, process| running.contains(id) || process.since.elapsed() < NEW);
        }
    }

    /// Tells the driver about every process again, after the policy changed.
    pub fn tell(&self, shared: &Shared, judge: &Judge, driver: &Driver) -> Result<()> {
        if needs_files(judge) {
            // Reading may need other programs, which may have questions that need
            // this table. So it must not be locked here.
            let processes: Vec<_> = lock(&self.processes).values().cloned().collect();
            for image in processes.iter().flat_map(|process| &process.images) {
                image.learn(shared);
            }
        }
        // Locked, so that nothing older overtakes the answer about a new process.
        let processes = lock(&self.processes);
        let entries: Vec<Entry> = processes
            .iter()
            .map(|(id, process)| {
                let about = process.about(judge);
                Entry {
                    process_id: *id,
                    fences: about.fences,
                    exempt: about.exempt,
                    host: about.host,
                    reserved: 0,
                }
            })
            .collect();
        entries
            .chunks(MAX_PROCESSES)
            .try_for_each(|entries| driver.tell_processes(entries))
    }

    /// Adds a process that the driver asks about.
    pub fn add(&self, shared: &Shared, judge: &Judge, question: &Question) -> Arc<Process> {
        let request = &question.request;
        let index = (request.flags & FLAG_FILE_INDEX != 0).then_some(request.file_index);
        let own = Image::new(
            question.path().unwrap_or_default(),
            request.process_id,
            index,
        );
        if needs_files(judge) {
            own.learn(shared);
        }
        // Whoever starts a program can say that somebody else is its parent.
        let others = [self.find(request.other), self.find(request.parent)];
        let mut process = Process::new(own, &others);
        process.command = question.command.clone();
        if request.ask == ASK_PROCESS {
            let known = self.find(request.process_id);
            let before = known.map_or(0, |known| known.loaded.load(Ordering::SeqCst));
            process.loaded = (before | loaded(request.process_id)).into();
        }
        let process = Arc::new(process);
        lock(&self.processes).insert(request.process_id, process.clone());
        process
    }

    /// Whether the fences around the starter let it start this program.
    pub fn may_start(
        &self,
        shared: &Shared,
        judge: &Judge,
        question: &Question,
        process: &Process,
    ) -> bool {
        let starters = [question.request.other, question.request.parent];
        let starters: Vec<_> = starters.iter().filter_map(|id| self.find(*id)).collect();
        let own = &process.images[0];
        let shown = self.shown(&own.path);
        // Every program with a console has Windows start this one for it.
        let console = std::env::var("SystemRoot").is_ok_and(|windows| {
            shown.eq_ignore_ascii_case(&format!(r"{windows}\System32\conhost.exe"))
        });
        if console {
            return true;
        }
        // One fence can be around both, and speaks once.
        let mut refusals: Vec<(usize, &Fence, &Process)> = vec![];
        for starter in &starters {
            for (number, fence) in starter.fences(judge) {
                if fence.start.is_none() {
                    continue;
                }
                own.learn(shared);
                let file = own.known();
                if !fence.permits_start(&own.name, || file.as_deref())
                    && refusals.iter().all(|(known, ..)| *known != number)
                {
                    refusals.push((number, fence, starter));
                }
            }
        }
        let mut allowed = true;
        for (_, fence, starter) in refusals {
            let started = Identity {
                name: own.name.clone(),
                file: own.known().as_deref().cloned(),
            };
            let deed = Deed::Start;
            allowed &= !self.refuse(shared, judge, fence, starter, deed, &shown, Some(started));
        }
        allowed
    }

    /// Whether the fences around the process allow what it does to a file or key.
    pub fn may_do(&self, shared: &Shared, judge: &Judge, question: &Question) -> bool {
        const FENCED: u32 = OPEN_READ | OPEN_WRITE | OPEN_SHARE;
        let request = &question.request;
        if request.ask != ASK_KEY && request.section & FENCED == 0 {
            return true;
        }
        let Some(process) = self.find(request.process_id) else {
            log(format!(
                "a fence was asked about an unknown process, {}",
                request.process_id
            ));
            return true;
        };
        let path = question.path();
        let path = path.as_deref().map(|path| path.to_string_lossy());
        let mut refusals = vec![];
        if request.ask == ASK_KEY {
            let key = match path.as_deref().map(names::key) {
                Some(Some(key)) => Some(key),
                Some(None) => return true,
                None => None,
            };
            let shown = key.clone().unwrap_or_else(|| "a key without a name".into());
            for (_, fence) in process.fences(judge) {
                if !key
                    .as_deref()
                    .map_or(fence.registry.is_none(), |key| fence.permits_key(key))
                {
                    refusals.push((fence, Deed::Registry, shown.clone()));
                }
            }
        } else {
            let name = path.as_deref().map(|path| self.file_name(path));
            // A disk as a whole holds everything that is on it.
            let name = name.filter(|name| !names::is_whole_disk(name));
            let shown = name
                .clone()
                .or_else(|| path.as_deref().map(Into::into))
                .unwrap_or_else(|| "a file without a path".into());
            for (_, fence) in process.fences(judge) {
                if request.section & OPEN_READ != 0
                    && !name
                        .as_deref()
                        .map_or(fence.read.is_none(), |name| fence.permits_read(name))
                {
                    refusals.push((fence, Deed::Read, shown.clone()));
                }
                if request.section & OPEN_WRITE != 0
                    && !name
                        .as_deref()
                        .map_or(fence.write.is_none(), |name| fence.permits_write(name))
                {
                    refusals.push((fence, Deed::Write, shown.clone()));
                }
                if request.section & OPEN_SHARE != 0
                    && fence.network.is_some()
                    && let Some(target) = self.refused_server(fence, name.as_deref())
                {
                    refusals.push((
                        fence,
                        Deed::Network,
                        target.unwrap_or_else(|| shown.clone()),
                    ));
                }
            }
        }
        let mut allowed = true;
        for (fence, deed, target) in refusals {
            allowed &= !self.refuse(shared, judge, fence, &process, deed, &target, None);
        }
        allowed
    }

    /// The address of a share's server if the fence does not allow it, or an
    /// empty one if there is no telling.
    fn refused_server(&self, fence: &Fence, name: Option<&str>) -> Option<Option<String>> {
        let Some((server, port)) = name.and_then(names::server) else {
            return Some(None);
        };
        let addresses = self.look_up(server);
        if addresses.is_empty() {
            return Some(None);
        }
        addresses
            .into_iter()
            .find(|address| !fence.permits_address(*address, port))
            .map(|address| Some(SocketAddr::new(address, port).to_string()))
    }

    fn look_up(&self, server: &str) -> Vec<IpAddr> {
        const MAX_AGE: Duration = Duration::from_secs(300);
        const MAX_SERVERS: usize = 1000;
        let server = server.to_lowercase();
        if let Some((since, addresses)) = lock(&self.servers).get(&server)
            && since.elapsed() < MAX_AGE
        {
            return addresses.clone();
        }
        // Not under the lock, because this can take a while.
        let addresses: Vec<IpAddr> = (server.as_str(), 445)
            .to_socket_addrs()
            .map(|found| found.map(|address| address.ip()).collect())
            .unwrap_or_default();
        let mut servers = lock(&self.servers);
        if servers.len() >= MAX_SERVERS {
            servers.clear();
        }
        servers.insert(server, (Instant::now(), addresses.clone()));
        addresses
    }

    /// The driver has already refused this, if it was to be refused.
    pub fn connected(&self, shared: &Shared, judge: &Judge, question: &Question) {
        let request = &question.request;
        let (address, port) = question.address();
        let Some(process) = self.find(request.process_id) else {
            return;
        };
        self.may_reach(shared, judge, &process, address, port);
    }

    /// Whether the fences around the process let it connect to there. Records what they
    /// are against.
    pub fn may_reach(
        &self,
        shared: &Shared,
        judge: &Judge,
        process: &Process,
        address: IpAddr,
        port: u16,
    ) -> bool {
        let target = SocketAddr::new(address, port).to_string();
        let mut allowed = true;
        for (_, fence) in process.fences(judge) {
            if !fence.permits_address(address, port) {
                allowed &=
                    !self.refuse(shared, judge, fence, process, Deed::Network, &target, None);
            }
        }
        allowed
    }

    pub fn reached_out(&self, shared: &Shared, judge: &Judge, question: &Question) {
        let request = &question.request;
        let (Some(process), Some(other)) =
            (self.find(request.process_id), self.find(request.other))
        else {
            return;
        };
        let target = self.shown(&other.images[0].path);
        let theirs = other.bits(judge);
        for (number, fence) in process.fences(judge) {
            if theirs & 1 << number == 0 {
                self.refuse(shared, judge, fence, &process, Deed::Control, &target, None);
            }
        }
    }

    /// Records something that a fence does not allow, and returns whether the
    /// fence really refuses.
    #[expect(clippy::too_many_arguments)]
    fn refuse(
        &self,
        shared: &Shared,
        judge: &Judge,
        fence: &Fence,
        process: &Process,
        deed: Deed,
        target: &str,
        started: Option<Identity>,
    ) -> bool {
        let held = is_held(judge, fence);
        let program = self.shown(&process.images[0].path);
        if held {
            log(format!(
                "the fence {} refused {program}: {} {target}",
                fence.name,
                deed.as_str()
            ));
        }
        let now = Utc::now();
        lock(&shared.events).see_fenced(FenceEvent {
            fence_id: fence.id.clone(),
            deed,
            outcome: outcome(judge, held),
            program,
            target: target.into(),
            started,
            count: 1,
            first_seen: now,
            last_seen: now,
        });
        held
    }

    fn shown(&self, path: &Path) -> String {
        self.file_name(&path.to_string_lossy())
    }

    /// The path of the program that a process runs, and what rules know it by.
    pub fn program(&self, shared: &Shared, id: u64, needs_file: bool) -> (String, Identity) {
        match self.find(id) {
            Some(process) => self.identify(shared, &process, needs_file),
            None => (format!("process {id}"), Identity::default()),
        }
    }

    pub fn identify(
        &self,
        shared: &Shared,
        process: &Process,
        needs_file: bool,
    ) -> (String, Identity) {
        let own = &process.images[0];
        if needs_file {
            own.learn(shared);
        }
        let identity = Identity {
            name: own.name.clone(),
            file: own.known().as_deref().cloned(),
        };
        (self.shown(&own.path), identity)
    }

    /// Whether this is the drive that Windows itself runs from. It can be a USB
    /// drive, and Windows would not survive a rule about it.
    pub fn is_windows_drive(&self, name: &str) -> bool {
        let letter = std::env::var("SystemRoot").unwrap_or_default();
        let file = self.file_name(&format!(r"{name}\"));
        !letter.is_empty() && file.chars().next() == letter.chars().next()
    }

    pub fn file_name(&self, path: &str) -> String {
        const MAX_AGE: Duration = Duration::from_secs(5);
        let mut drives = lock(&self.drives);
        if drives
            .as_ref()
            .is_none_or(|(since, _)| since.elapsed() > MAX_AGE)
        {
            *drives = Some((Instant::now(), find_drives()));
        }
        let (_, drives) = drives.as_ref().expect("filled in above");
        names::file(path, drives)
    }
}

fn find_drives() -> Drives {
    ('A'..='Z')
        .filter_map(|letter| {
            let mut found = [0u16; 512];
            let name = os::wide(format!("{letter}:"));
            // SAFETY: the name ends in zero, and the buffer is as long as stated.
            let length =
                unsafe { QueryDosDeviceW(name.as_ptr(), found.as_mut_ptr(), found.len() as u32) };
            let disk = found.split(|unit| *unit == 0).next()?;
            (length != 0).then(|| (letter, String::from_utf16_lossy(disk)))
        })
        .collect()
}

/// The numbers of all processes, each with its parent's.
fn running() -> Vec<(u64, u64)> {
    let mut found = vec![];
    // SAFETY: the snapshot is owned here, and the entry knows its own size.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            log(format!(
                "the running programs cannot be listed: {}",
                std::io::Error::last_os_error()
            ));
            return found;
        }
        let snapshot = OwnedHandle::from_raw_handle(snapshot);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while more != 0 {
            found.push((entry.th32ProcessID.into(), entry.th32ParentProcessID.into()));
            more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
    }
    found
}

/// The kind of host that a program becomes when it loads this library, or zero. `recorded`
/// is the name that its maker gave it.
pub fn language(file: &str, recorded: &str) -> u32 {
    const JAVA: &str = "jvm.dll";
    if file.eq_ignore_ascii_case(JAVA) || recorded.eq_ignore_ascii_case(JAVA) {
        HOST_JAVA_TOOL
    } else if other::is_library(file) {
        HOST_OTHER_LANGUAGE
    } else {
        0
    }
}

/// The kinds of host that the process is because of the libraries it has loaded.
fn loaded(process: u64) -> u32 {
    let mut kinds = 0;
    // SAFETY: the snapshot is owned here, and the entry knows its own size.
    unsafe {
        let which = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32;
        let snapshot = CreateToolhelp32Snapshot(which, process as u32);
        if snapshot == INVALID_HANDLE_VALUE {
            // A process of the kernel, a protected one, or one that is gone.
            return 0;
        }
        let snapshot = OwnedHandle::from_raw_handle(snapshot);
        let mut entry = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Module32FirstW(snapshot.as_raw_handle(), &mut entry);
        while more != 0 {
            let length = entry.szModule.iter().position(|unit| *unit == 0);
            let name = &entry.szModule[..length.unwrap_or(entry.szModule.len())];
            kinds |= language(&String::from_utf16_lossy(name), "");
            more = Module32NextW(snapshot.as_raw_handle(), &mut entry);
        }
    }
    kinds
}

/// The program that a process runs, by the kernel's name, and when it started.
fn describe(process: u64) -> Option<(PathBuf, u64)> {
    let mut name = vec![0u16; 32_768];
    let mut length = name.len() as u32;
    // SAFETY: the handle is owned here, and the buffer is as long as stated.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process as u32);
        if handle.is_null() {
            return None;
        }
        let handle = OwnedHandle::from_raw_handle(handle);
        let [mut started, mut ended, mut kernel, mut user] = [FILETIME::default(); 4];
        let known = QueryFullProcessImageNameW(
            handle.as_raw_handle(),
            PROCESS_NAME_NATIVE,
            name.as_mut_ptr(),
            &mut length,
        ) != 0
            && GetProcessTimes(
                handle.as_raw_handle(),
                &mut started,
                &mut ended,
                &mut kernel,
                &mut user,
            ) != 0;
        let started = u64::from(started.dwHighDateTime) << 32 | u64::from(started.dwLowDateTime);
        known.then(|| {
            (
                OsString::from_wide(&name[..length as usize]).into(),
                started,
            )
        })
    }
}
