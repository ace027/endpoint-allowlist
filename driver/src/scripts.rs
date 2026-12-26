//! Finds the scripts among the files that script hosts open.
//!
//! PowerShell, the command prompt and the others are approved programs, and to
//! Windows a script is just a file they read. So the driver keeps track of which
//! processes are script hosts, and has a file checked when a host opens one with
//! a name that it would run.
//!
//! The agent tells the hosts apart when they start. It goes by the program's
//! contents, because its file can be copied under any name.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

use driver_abi::{FLAG_LINK, MODE_ENFORCE, MODE_OFF, hosts_of};

use crate::{
    AGENT, MODE,
    context::Use,
    ffi::*,
    ports::{self, Answer},
    protect::units,
};

/// What is known about each running process, by its number. Two numbers can
/// share a slot, in which case the older entry goes and is asked for again.
static PROCESSES: [AtomicU64; 16_384] = [const { AtomicU64::new(0) }; 16_384];

fn slot(process: usize) -> &'static AtomicU64 {
    // Process numbers are multiples of four.
    &PROCESSES[process / 4 % PROCESSES.len()]
}

fn remember(process: usize, host: u32) {
    slot(process).store((process as u64) << 32 | u64::from(host), SeqCst);
}

fn recall(process: usize) -> Option<u32> {
    let entry = slot(process).load(SeqCst);
    (entry >> 32 == process as u64).then_some(entry as u32)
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
            slot(id).store(0, SeqCst);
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
    let (answer, host) = ports::ask_start(process, id, information);
    if let Some(host) = host {
        remember(id, host);
    }
    if answer == Answer::Deny && MODE.load(SeqCst) == MODE_ENFORCE {
        information.CreationStatus = STATUS_ACCESS_DENIED;
    }
}

/// Whether this process would run a file with this name.
fn runs(name: &[u16]) -> bool {
    let hosts = hosts_of(name);
    if hosts == 0 {
        return false;
    }
    // SAFETY: always safe to call.
    let process = unsafe { PsGetCurrentProcessId() } as usize;
    if process == AGENT.load(SeqCst) {
        return false;
    }
    let host = recall(process).or_else(|| {
        // It started while no agent was connected.
        // SAFETY: the current process stays while this thread is in it.
        let host = ports::ask_host(unsafe { IoGetCurrentProcess() }, process)?;
        remember(process, host);
        Some(host)
    });
    // Without an answer it counts as a host, so that the file gets checked.
    host.is_none_or(|host| hosts & host != 0)
}

/// Whether the file has to be checked once it is open.
///
/// The name is the one the host used, not the file's full name. A file called
/// `a.batch` also has a short name that ends in `.BAT`, and the host goes by
/// what it was given.
///
/// # Safety
/// `data` and `objects` must belong to a create operation before it runs.
pub unsafe fn may_be_script(data: PFLT_CALLBACK_DATA, objects: &FLT_RELATED_OBJECTS) -> bool {
    const READS: u32 = 0x0001 | 0x0200_0000 | 0x9000_0000;
    const WRITES: u32 = 0x0002 | 0x0004 | 0x4000_0000;
    if MODE.load(SeqCst) == MODE_OFF {
        return false;
    }
    // SAFETY: the caller vouches for the operation, and the security context is
    // always present.
    unsafe {
        let create = &(*(*data).Iopb).Parameters.Create;
        let access = (*create.SecurityContext).DesiredAccess;
        // Hosts open the scripts they run for reading only. A host that also
        // wants to write is saving a file.
        (*data).RequestorMode != 0
            && access & READS != 0
            && access & WRITES == 0
            && runs(units(&(*objects.FileObject).FileName))
    }
}

/// Checks the script that was just opened. Returns whether to refuse it.
///
/// # Safety
/// `data` and `objects` must belong to a create operation that has finished.
pub unsafe fn is_refused(data: PFLT_CALLBACK_DATA, objects: &FLT_RELATED_OBJECTS) -> bool {
    const FILE_OPENED: u64 = 1;
    // SAFETY: the caller vouches for the operation.
    let answer = unsafe {
        let status = (*data).IoStatus.__bindgen_anon_1.Status;
        if status == STATUS_REPARSE {
            let link = (*data).TagData;
            if link.is_null() || (*link).UnparsedNameLength != 0 {
                // A folder on the way was a link. The next attempt has the same
                // file name and comes here again.
                return false;
            }
            // The next attempt will have the name of the file behind the link,
            // which may not look like a script. Nothing is open, so there is no
            // full name yet, only the one that was asked for.
            ports::report_script(units(&(*objects.FileObject).FileName), FLAG_LINK)
        } else if status < 0 || (*data).IoStatus.Information != FILE_OPENED {
            // A file that was only just made has nothing to run in it.
            return false;
        } else {
            let mut folder = 0;
            if FltIsDirectory(objects.FileObject, objects.Instance, &mut folder) >= 0 && folder != 0
            {
                return false;
            }
            crate::decide(data, objects, Use::Script)
        }
    };
    answer == Answer::Deny && MODE.load(SeqCst) == MODE_ENFORCE
}
