//! What is known about each running process: which script host it is, and which
//! fences are around it.
//!
//! The agent works both out when a program starts. It goes by the program's
//! contents, because its file can be copied under any name.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

use driver_abi::{MODE_ENFORCE, MODE_OFF};

use crate::{
    AGENT, EPOCH, MODE,
    ffi::*,
    ports::{self, Answer},
};

#[derive(Clone, Copy, Default)]
pub struct About {
    /// The `HOST_*` value, or zero.
    pub host: u32,
    /// One bit for each fence.
    pub fences: u64,
}

struct Slot {
    /// The process number in the high half and the host in the low one.
    process: AtomicU64,
    fences: AtomicU64,
}

/// Two numbers can share a slot, in which case the older entry goes and is asked
/// for again.
static PROCESSES: [Slot; 32_768] = [const {
    Slot {
        process: AtomicU64::new(0),
        fences: AtomicU64::new(0),
    }
}; 32_768];

fn slot(process: usize) -> &'static Slot {
    // Process numbers are multiples of four.
    &PROCESSES[process / 4 % PROCESSES.len()]
}

pub fn remember(process: usize, about: About) {
    let slot = slot(process);
    // Nobody can see half of the change: the number goes first and comes last.
    slot.process.store(0, SeqCst);
    slot.fences.store(about.fences, SeqCst);
    let entry = (process as u64) << 32 | u64::from(about.host);
    slot.process.store(entry, SeqCst);
}

pub fn forget_all() {
    for slot in &PROCESSES {
        slot.process.store(0, SeqCst);
    }
}

/// Touches only memory that is always present, so it is safe at any level.
pub fn recall(process: usize) -> Option<About> {
    let slot = slot(process);
    let entry = slot.process.load(SeqCst);
    let fences = slot.fences.load(SeqCst);
    let known = entry != 0 && entry >> 32 == process as u64 && slot.process.load(SeqCst) == entry;
    known.then_some(About {
        host: entry as u32,
        fences,
    })
}

/// The same for the process that is running now. If it started while no agent
/// was connected, the agent is asked. `None` means that there was no answer.
pub fn current() -> Option<About> {
    // SAFETY: always safe to call.
    let process = unsafe { PsGetCurrentProcessId() } as usize;
    if process == AGENT.load(SeqCst) {
        return Some(About::default());
    }
    recall(process).or_else(|| {
        // SAFETY: the current process stays while this thread is in it.
        let about = ports::ask_process(unsafe { IoGetCurrentProcess() }, process)?;
        remember(process, about);
        Some(about)
    })
}

/// Starts watching programs start and end.
pub fn start() -> NTSTATUS {
    // SAFETY: the routine has the right form and stays until `stop`.
    unsafe { PsSetCreateProcessNotifyRoutineEx(Some(process_changed), 0) }
}

/// Waits for running callbacks to finish. Safe to call if `start` failed.
pub fn stop() {
    // SAFETY: removing a routine that is not there only returns an error.
    let _ = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(process_changed), 1) };
}

/// Runs in the thread that starts the program, before the program does anything,
/// and again when it has ended.
unsafe extern "C" fn process_changed(
    process: PEPROCESS,
    id: HANDLE,
    information: PPS_CREATE_NOTIFY_INFO,
) {
    let id = id as usize;
    if information.is_null() {
        // The number may be used again.
        if recall(id).is_some() {
            slot(id).process.store(0, SeqCst);
        }
        return;
    }
    // SAFETY: always safe to call.
    let starter = unsafe { PsGetCurrentProcessId() } as usize;
    if MODE.load(SeqCst) == MODE_OFF || starter == AGENT.load(SeqCst) {
        return;
    }
    // SAFETY: Windows passes a valid record, which this callback may change.
    let information = unsafe { &mut *information };
    let answer = loop {
        let epoch = EPOCH.load(SeqCst);
        let (answer, about) = ports::ask_start(process, id, starter, information);
        if let Some(about) = about {
            remember(id, about);
        }
        // If the policy changed on the way, the answer may be from the old one.
        if answer != Answer::Allow || EPOCH.load(SeqCst) == epoch {
            break answer;
        }
    };
    if answer == Answer::Deny && MODE.load(SeqCst) == MODE_ENFORCE {
        information.CreationStatus = STATUS_ACCESS_DENIED;
    }
}
