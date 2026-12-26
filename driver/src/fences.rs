//! Holds programs to the limits that a fence puts around them.
//!
//! Files are also checked against the storage rules here, so that the agent gets
//! one question about each use of a file.
//!
//! The driver knows which fences are around each process and what kind of limits
//! those have. Whether a certain file or key is inside the limits is for the
//! agent to say. A program that is in no fence with such a limit costs nothing
//! but a look at a few numbers.

use core::{
    ptr::{addr_of, null_mut},
    slice,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
};

use driver_abi::{ASK_KEY, Command, MODE_ENFORCE, MODE_OFF, OPEN_READ, OPEN_SHARE, OPEN_WRITE};

use crate::{
    MODE,
    ffi::*,
    ports::{self, Answer},
    processes,
    protect::{CHANGES, FILE_DELETE_ON_CLOSE, FILE_OPEN, FILE_OPEN_BY_FILE_ID, units},
    storage,
};

/// Each has one bit for each fence that has the limit.
static READS: AtomicU64 = AtomicU64::new(0);
static WRITES: AtomicU64 = AtomicU64::new(0);
static REGISTRY: AtomicU64 = AtomicU64::new(0);
static NETWORK: AtomicU64 = AtomicU64::new(0);
/// Fences that refuse. The others only watch.
static HELD: AtomicU64 = AtomicU64::new(0);

pub fn set(command: &Command) {
    READS.store(command.reads, SeqCst);
    WRITES.store(command.writes, SeqCst);
    REGISTRY.store(command.registry, SeqCst);
    NETWORK.store(command.network, SeqCst);
    HELD.store(command.held, SeqCst);
}

/// Whether any of these fences refuses what it does not allow.
pub fn is_held(fences: u64) -> bool {
    fences & HELD.load(SeqCst) != 0 && MODE.load(SeqCst) == MODE_ENFORCE
}

/// The fences around the current process that have one of the limits in `any`.
fn around(any: u64) -> u64 {
    if any == 0 || MODE.load(SeqCst) == MODE_OFF {
        return 0;
    }
    // Without an answer about the process it counts as inside all of them.
    processes::current().map_or(any, |about| about.fences & any)
}

/// Whether to refuse, going by the agent's answer.
fn is_refused(answer: Answer) -> bool {
    answer == Answer::Deny && MODE.load(SeqCst) == MODE_ENFORCE
}

pub enum Open {
    Pass,
    Refuse,
    /// The path is only known once the file is open. Holds what to ask then.
    LookAgain(u32),
}

/// Checks a file before it is opened, created or replaced.
///
/// # Safety
/// `data` and `objects` must belong to a create operation before it runs.
pub unsafe fn check_open(data: PFLT_CALLBACK_DATA, objects: &FLT_RELATED_OBJECTS) -> Open {
    const READS_DATA: u32 = 0x0001 | 0x0020 | 0x0200_0000 | 0xB000_0000;
    const FILE_DIRECTORY_FILE: u32 = 0x0001;
    /// Windows opens the folder that a file is about to be moved to. The move
    /// itself is checked, with the file's whole new name.
    const SL_OPEN_TARGET_DIRECTORY: u8 = 0x04;

    // SAFETY: the caller vouches for the operation, and the security context is
    // always present.
    let (options, access) = unsafe {
        let block = &*(*data).Iopb;
        if (*data).RequestorMode == 0 || block.OperationFlags & SL_OPEN_TARGET_DIRECTORY != 0 {
            return Open::Pass;
        }
        let create = &block.Parameters.Create;
        (create.Options, (*create.SecurityContext).DesiredAccess)
    };
    let (reads, writes) = (READS.load(SeqCst), WRITES.load(SeqCst));
    let network = NETWORK.load(SeqCst);
    let mine = around(reads | writes | network);
    let (options, disposition) = (options & 0x00FF_FFFF, options >> 24);
    let changes_now = disposition != FILE_OPEN || options & FILE_DELETE_ON_CLOSE != 0;
    // Listing what is in a folder is not reading a file.
    let is_read = access & READS_DATA != 0 && options & FILE_DIRECTORY_FILE == 0;
    let is_write = access & CHANGES != 0 || changes_now;
    let mut uses = storage::uses(objects, is_read, is_write);
    if mine & reads != 0 && is_read {
        uses |= OPEN_READ;
    }
    if mine & writes != 0 && is_write {
        uses |= OPEN_WRITE;
    }
    if mine & network != 0 && crate::is_network(objects) {
        // Even asking whether a file exists tells the other computer something.
        uses |= OPEN_SHARE;
    }
    if uses == 0 {
        return Open::Pass;
    }
    let answer = if options & FILE_OPEN_BY_FILE_ID == 0 {
        ports::with_name(data, |name| ports::ask_open(objects, uses, Some(&[name])))
            .unwrap_or_else(|| ports::ask_open(objects, uses, None))
    } else if changes_now {
        // It would be too late once the path is known.
        ports::ask_open(objects, uses, None)
    } else {
        return Open::LookAgain(uses);
    };
    if is_refused(answer) {
        Open::Refuse
    } else {
        Open::Pass
    }
}

/// The second look at a file opened by its number. Returns whether to refuse.
///
/// # Safety
/// `data` and `objects` must belong to a create operation that has finished.
pub unsafe fn is_open_refused(
    data: PFLT_CALLBACK_DATA,
    objects: &FLT_RELATED_OBJECTS,
    uses: u32,
) -> bool {
    // SAFETY: the caller vouches for the operation.
    if unsafe { (*data).IoStatus.__bindgen_anon_1.Status } < 0 {
        return false;
    }
    let answer = ports::with_name(data, |name| ports::ask_open(objects, uses, Some(&[name])))
        .unwrap_or_else(|| ports::ask_open(objects, uses, None));
    is_refused(answer)
}

/// Whether this would give a file a second or a new name that takes it out of
/// the limits, or puts it where the program may not write.
///
/// # Safety
/// `data` and `objects` must belong to a set-information operation.
pub unsafe fn is_move_refused(data: PFLT_CALLBACK_DATA, objects: &FLT_RELATED_OBJECTS) -> bool {
    // SAFETY: the caller vouches for the operation.
    unsafe {
        if (*data).RequestorMode == 0 || !is_move(data) {
            return false;
        }
        let (reads, writes) = (READS.load(SeqCst), WRITES.load(SeqCst));
        let mine = around(reads | writes);
        let stored = storage::uses(objects, false, true);
        if mine == 0 && stored == 0 {
            return false;
        }
        let read = if mine & reads != 0 { OPEN_READ } else { 0 };
        let write = stored | if mine & writes != 0 { OPEN_WRITE } else { 0 };
        // Under its new name the file could be read as well as written.
        let from = ports::with_name(data, |name| {
            ports::ask_open(objects, read | write, Some(&[name]))
        })
        .unwrap_or_else(|| ports::ask_open(objects, read | write, None));
        if is_refused(from) {
            return true;
        }
        if write == 0 {
            return false;
        }
        let to = with_destination(data, objects, |path| {
            ports::ask_open(objects, write, Some(path))
        })
        .unwrap_or_else(|| ports::ask_open(objects, write, None));
        is_refused(to)
    }
}

/// Whether the operation renames or links a file.
///
/// # Safety
/// `data` must be a set-information operation.
pub unsafe fn is_move(data: PFLT_CALLBACK_DATA) -> bool {
    // Rename, link, and the newer form of each.
    const MOVES: [i32; 4] = [10, 11, 65, 72];
    // SAFETY: this union member belongs to this operation.
    unsafe {
        let request = &(*(*data).Iopb).Parameters.SetFileInformation;
        MOVES.contains(&request.FileInformationClass)
    }
}

/// Runs `use_name` with the parts of the new name that a file is about to get.
///
/// # Safety
/// `data` and `objects` must belong to an operation that [`is_move`] accepts.
pub unsafe fn with_destination<T>(
    data: PFLT_CALLBACK_DATA,
    objects: &FLT_RELATED_OBJECTS,
    use_name: impl FnOnce(ports::Path) -> T,
) -> Option<T> {
    const BACKSLASH: u16 = b'\\' as u16;
    const HOW: u32 = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    // SAFETY: the caller vouches for the operation, and the filter manager has
    // copied the request into kernel memory. Names stay valid until released.
    unsafe {
        let request = &(*(*data).Iopb).Parameters.SetFileInformation;
        let target = request.InfoBuffer.cast::<FILE_RENAME_INFORMATION>();
        let mut found = null_mut();
        if !request.ParentOfTarget.is_null() {
            // Windows has opened the new folder, so links on the way to it no
            // longer hide where it is.
            let status = FltGetFileNameInformationUnsafe(
                request.ParentOfTarget,
                objects.Instance,
                HOW,
                &mut found,
            );
            if status < 0 || found.is_null() {
                return None;
            }
            let name = slice::from_raw_parts(
                addr_of!((*target).FileName).cast::<u16>(),
                (*target).FileNameLength as usize / 2,
            );
            let last = name.rsplit(|unit| *unit == BACKSLASH).next();
            let folder = units(&(*found).Name);
            let folder = folder.strip_suffix(&[BACKSLASH]).unwrap_or(folder);
            let result = use_name(&[folder, &[BACKSLASH], last.unwrap_or(name)]);
            FltReleaseFileNameInformation(found);
            return Some(result);
        }
        let status = FltGetDestinationFileNameInformation(
            objects.Instance,
            objects.FileObject,
            (*target).RootDirectory,
            addr_of!((*target).FileName).cast_mut().cast(),
            (*target).FileNameLength,
            HOW,
            &mut found,
        );
        if status < 0 || found.is_null() {
            return None;
        }
        let result = use_name(&[units(&(*found).Name)]);
        FltReleaseFileNameInformation(found);
        Some(result)
    }
}

/// Whether any fence around the current process limits the registry.
pub fn limits_registry() -> bool {
    around(REGISTRY.load(SeqCst)) != 0
}

pub fn is_key_refused(name: &[u16]) -> bool {
    is_refused(ports::ask_deed(ASK_KEY, 0, Some(&[name])))
}

/// Whether the current process may have control over another one. If not, it
/// could have that one do what it may not do itself.
pub fn may_control(other: usize) -> bool {
    if MODE.load(SeqCst) == MODE_OFF {
        return true;
    }
    // SAFETY: always safe to call.
    let process = unsafe { PsGetCurrentProcessId() } as usize;
    let mine = processes::recall(process).map_or(0, |about| about.fences);
    if mine == 0 || process == other {
        return true;
    }
    // One that is not known yet is being started by this very process, which
    // needs control over it to do so.
    let Some(other_is) = processes::recall(other) else {
        return true;
    };
    let missing = mine & !other_is.fences;
    // A fence that does not hold what its programs start leaves them control over
    // that, which they need to start it at all.
    if missing == 0 || processes::is_started_by_me(other) {
        return true;
    }
    ports::report_control(other);
    !is_held(missing)
}
