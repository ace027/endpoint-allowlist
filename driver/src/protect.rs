//! Keeps administrators from switching the protection off without a code.
//!
//! While protection is on, this driver cannot be unloaded, and only the agent
//! may change the agent's folder, the driver's file, or either one's service
//! settings. Other programs cannot stop or alter the agent's process.
//!
//! The way out is always there: an unlock code, or starting Windows in Safe
//! Mode, where this driver does not load.

use core::{
    cell::UnsafeCell,
    mem::zeroed,
    ptr::null_mut,
    slice,
    sync::atomic::{
        AtomicBool, AtomicI64, AtomicPtr, AtomicUsize,
        Ordering::{Acquire, Release, SeqCst},
    },
};

use crate::{AGENT, fences, ffi::*};

/// Whether protection is on. It outlives the agent, so that a crash does not
/// open a gap, and only the agent can clear it.
pub static ON: AtomicBool = AtomicBool::new(false);

/// This driver's own file, wherever Windows is installed.
const DRIVER_FILE: &str = r"\system32\drivers\allowlist.sys";
/// What follows the control set's name in the path of a protected key.
const SERVICE_KEYS: [&str; 2] = [r"\services\allowlist", r"\services\allowlist-agent"];
const SYSTEM_HIVE: &str = r"\registry\machine\system\";

/// Between Microsoft's published ranges, like the filter's own altitude.
const ALTITUDE: &str = "385210.4711";

// What other programs may still do with the agent's process and threads.
const PROCESS_HARMLESS: u32 = 0x0010_0000 | 0x0002_0000 | 0x1000 | 0x0400;
const THREAD_HARMLESS: u32 = 0x0010_0000 | 0x0002_0000 | 0x0800 | 0x0040;

const MAX_IMAGE_UNITS: usize = 1024;

/// The agent's program file, recorded when protection is first switched on.
struct Image(UnsafeCell<[u16; MAX_IMAGE_UNITS]>);
// SAFETY: written once, before `IMAGE_UNITS` makes it visible to readers.
unsafe impl Sync for Image {}
static IMAGE: Image = Image(UnsafeCell::new([0; MAX_IMAGE_UNITS]));
static IMAGE_UNITS: AtomicUsize = AtomicUsize::new(0);

static PROCESS_GUARD: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static REGISTRY_GUARD: AtomicI64 = AtomicI64::new(0);

/// Compares without regard to case for plain letters, which is all that the
/// protected names contain.
fn same(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| lower(*a) == lower(*b))
}

fn lower(unit: u16) -> u16 {
    if (0x41..=0x5a).contains(&unit) {
        unit + 0x20
    } else {
        unit
    }
}

fn same_text(units: &[u16], text: &str) -> bool {
    units.len() == text.len()
        && units
            .iter()
            .zip(text.bytes())
            .all(|(a, b)| lower(*a) == u16::from(b))
}

fn image() -> &'static [u16] {
    let length = IMAGE_UNITS.load(Acquire);
    // SAFETY: the first `length` units were written before the store seen here,
    // and are never written again.
    unsafe { slice::from_raw_parts(IMAGE.0.get().cast::<u16>(), length) }
}

/// # Safety
/// `text` must describe a live buffer that outlives the result.
pub unsafe fn units<'a>(text: &UNICODE_STRING) -> &'a [u16] {
    if text.Buffer.is_null() {
        return &[];
    }
    // SAFETY: the length is in bytes, and the caller vouches for the buffer.
    unsafe { slice::from_raw_parts(text.Buffer, text.Length as usize / 2) }
}

fn with_current_image<T>(use_name: impl FnOnce(&[u16]) -> T) -> Option<T> {
    // SAFETY: the current process stays while this thread is in it.
    with_image(unsafe { IoGetCurrentProcess() }, use_name)
}

/// Runs `use_name` with the process's program file.
pub fn with_image<T>(process: PEPROCESS, use_name: impl FnOnce(&[u16]) -> T) -> Option<T> {
    let mut name: PUNICODE_STRING = null_mut();
    // SAFETY: the name is allocated by the call and freed below.
    unsafe {
        let status = SeLocateProcessImageName(process.cast(), &mut name);
        if status < 0 || name.is_null() {
            return None;
        }
        let result = use_name(units(&*name));
        ExFreePoolWithTag(name.cast(), 0);
        Some(result)
    }
}

/// Whether the calling process may act as the agent. While protection is on,
/// that is only the program that switched it on.
pub fn may_be_agent() -> bool {
    !ON.load(SeqCst) || with_current_image(|name| same(name, image())) == Some(true)
}

/// Switches protection on or off for the calling agent.
pub fn set(on: bool) -> NTSTATUS {
    if on && IMAGE_UNITS.load(Acquire) == 0 {
        let recorded = with_current_image(|name| {
            // The program's whole folder gets protected, so it must be a folder
            // of its own: \Device\Disk\Program Files\Folder\program.exe.
            let depth = name
                .iter()
                .filter(|unit| **unit == u16::from(b'\\'))
                .count();
            if name.len() > MAX_IMAGE_UNITS || depth < 5 {
                return false;
            }
            // SAFETY: only the connected agent gets here, one command at a time
            // as far as the first one goes, and nobody reads before the store.
            unsafe {
                IMAGE
                    .0
                    .get()
                    .cast::<u16>()
                    .copy_from_nonoverlapping(name.as_ptr(), name.len());
            }
            IMAGE_UNITS.store(name.len(), Release);
            true
        });
        if recorded != Some(true) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if on && !may_protect() {
        return STATUS_ACCESS_DENIED;
    }
    ON.store(on, SeqCst);
    STATUS_SUCCESS
}

/// Protection covers the folder of the program recorded first, so another
/// program cannot ask for it.
fn may_protect() -> bool {
    with_current_image(|name| same(name, image())) == Some(true)
}

/// Everything up to, and not including, the last backslash.
fn folder(path: &[u16]) -> &[u16] {
    let end = path.iter().rposition(|unit| *unit == u16::from(b'\\'));
    &path[..end.unwrap_or(0)]
}

fn is_protected_file(name: &[u16]) -> bool {
    let folder = folder(image());
    let inside = !folder.is_empty()
        && name.len() >= folder.len()
        && same(&name[..folder.len()], folder)
        && matches!(name.get(folder.len()), None | Some(0x5c | 0x3a));
    // A colon starts the name of an extra data stream in the same file.
    let main = name
        .split(|unit| *unit == u16::from(b':'))
        .next()
        .unwrap_or(name);
    inside
        || (main.len() >= DRIVER_FILE.len()
            && same_text(&main[main.len() - DRIVER_FILE.len()..], DRIVER_FILE))
}

/// Whether the current request comes from a program other than the agent while
/// protection is on.
fn is_outsider(data: PFLT_CALLBACK_DATA) -> bool {
    // SAFETY: always safe to call, and `data` belongs to the running callback.
    ON.load(SeqCst)
        && unsafe {
            (*data).RequestorMode != 0 && PsGetCurrentProcessId() as usize != AGENT.load(SeqCst)
        }
}

fn names_protected_file(data: PFLT_CALLBACK_DATA) -> bool {
    crate::ports::with_name(data, is_protected_file) == Some(true)
}

pub fn refuse(data: PFLT_CALLBACK_DATA) -> FLT_PREOP_CALLBACK_STATUS {
    // SAFETY: a completed operation reports its result here.
    unsafe {
        (*data).IoStatus.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
        (*data).IoStatus.Information = 0;
    }
    _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_COMPLETE
}

pub enum Open {
    Pass,
    Refuse,
    /// The path is only known once the file is open.
    LookAgain,
}

/// Writing data or attributes, deleting, changing permissions or the owner, and
/// the requests that could stand for any of those.
pub const CHANGES: u32 = 0x0002
    | 0x0004
    | 0x0010
    | 0x0040
    | 0x0100
    | 0x0001_0000
    | 0x000C_0000
    | 0x0200_0000
    | 0x5000_0000;
pub const FILE_OPEN: u32 = 1;
pub const FILE_DELETE_ON_CLOSE: u32 = 0x1000;
pub const FILE_OPEN_BY_FILE_ID: u32 = 0x2000;

/// Refuses to open a protected file for anything but reading.
pub fn check_open(data: PFLT_CALLBACK_DATA) -> Open {
    if !is_outsider(data) {
        return Open::Pass;
    }
    // SAFETY: this union member belongs to this operation, and its security
    // context is always present.
    let (options, access) = unsafe {
        let create = &(*(*data).Iopb).Parameters.Create;
        (create.Options, (*create.SecurityContext).DesiredAccess)
    };
    let (options, disposition) = (options & 0x00FF_FFFF, options >> 24);
    let changes =
        access & CHANGES != 0 || disposition != FILE_OPEN || options & FILE_DELETE_ON_CLOSE != 0;
    if !changes {
        return Open::Pass;
    }
    if options & FILE_OPEN_BY_FILE_ID != 0 {
        // Anything that would already have changed the file by the time its path
        // is known is refused for every file.
        if disposition != FILE_OPEN || options & FILE_DELETE_ON_CLOSE != 0 {
            return Open::Refuse;
        }
        return Open::LookAgain;
    }
    if names_protected_file(data) {
        Open::Refuse
    } else {
        Open::Pass
    }
}

/// The second look at a file opened by its number.
///
/// # Safety
/// `data` must be a create operation that has finished.
pub unsafe fn is_protected(data: PFLT_CALLBACK_DATA) -> bool {
    // SAFETY: the caller vouches for the operation.
    unsafe { (*data).IoStatus.__bindgen_anon_1.Status >= 0 && names_protected_file(data) }
}

/// Whether this would give a protected file another name, or put another file
/// in its place. Neither needs the right to change the protected file itself.
///
/// # Safety
/// `data` must be a set-information operation.
pub unsafe fn moves_protected_file(
    data: PFLT_CALLBACK_DATA,
    objects: &FLT_RELATED_OBJECTS,
) -> bool {
    // SAFETY: the caller vouches for the operation.
    unsafe {
        is_outsider(data)
            && fences::is_move(data)
            && (names_protected_file(data)
                || fences::with_destination(data, objects, |path| {
                    let mut name = [0; MAX_IMAGE_UNITS];
                    let mut length = 0;
                    for unit in path.iter().copied().flatten().take(name.len()) {
                        name[length] = *unit;
                        length += 1;
                    }
                    is_protected_file(&name[..length])
                }) == Some(true))
    }
}

/// Refuses a request to detach the filter from one disk.
pub unsafe extern "C" fn before_detach(
    _objects: PCFLT_RELATED_OBJECTS,
    _flags: FLT_INSTANCE_QUERY_TEARDOWN_FLAGS,
) -> NTSTATUS {
    if ON.load(SeqCst) {
        STATUS_FLT_DO_NOT_DETACH
    } else {
        STATUS_SUCCESS
    }
}

/// Starts watching process handles and the registry.
///
/// # Safety
/// `driver` must be this driver. Call once, from `DriverEntry`.
pub unsafe fn start(driver: PDRIVER_OBJECT) -> NTSTATUS {
    let mut text: [u16; 32] = crate::ports::utf16(ALTITUDE);
    let altitude = UNICODE_STRING {
        Length: (ALTITUDE.len() * 2) as u16,
        MaximumLength: (ALTITUDE.len() * 2) as u16,
        Buffer: text.as_mut_ptr(),
    };
    const CREATE_AND_DUPLICATE: u32 = 1 | 2;
    // SAFETY: Windows copies the registrations, so they may live on the stack,
    // and every field left out accepts zero.
    unsafe {
        let mut operations: [OB_OPERATION_REGISTRATION; 2] = zeroed();
        for (operation, kind) in operations.iter_mut().zip([PsProcessType, PsThreadType]) {
            operation.ObjectType = kind;
            operation.Operations = CREATE_AND_DUPLICATE;
            operation.PreOperation = Some(before_handle);
        }
        let mut registration: OB_CALLBACK_REGISTRATION = zeroed();
        registration.Version = 0x100;
        registration.OperationRegistrationCount = operations.len() as u16;
        registration.Altitude = altitude;
        registration.OperationRegistration = operations.as_mut_ptr();
        let mut handle = null_mut();
        let status = ObRegisterCallbacks(&mut registration, &mut handle);
        if status < 0 {
            return status;
        }
        PROCESS_GUARD.store(handle, SeqCst);

        let mut cookie: LARGE_INTEGER = zeroed();
        let status = CmRegisterCallbackEx(
            Some(before_registry_change),
            &altitude,
            driver.cast(),
            null_mut(),
            &mut cookie,
            null_mut(),
        );
        if status < 0 {
            stop();
            return status;
        }
        REGISTRY_GUARD.store(cookie.QuadPart, SeqCst);
    }
    STATUS_SUCCESS
}

/// Waits for running callbacks to finish. Safe to call when only part of the
/// start succeeded.
///
/// # Safety
/// Call only while loading fails or while unloading.
pub unsafe fn stop() {
    let cookie = REGISTRY_GUARD.swap(0, SeqCst);
    let handle = PROCESS_GUARD.swap(null_mut(), SeqCst);
    // SAFETY: each was returned by its registration and is used once.
    unsafe {
        if cookie != 0 {
            let mut value: LARGE_INTEGER = zeroed();
            value.QuadPart = cookie;
            // It fails only for a value that was never registered.
            let _ = CmUnRegisterCallback(value);
        }
        if !handle.is_null() {
            ObUnRegisterCallbacks(handle);
        }
    }
}

/// Removes dangerous rights from new handles to the agent, and from handles that
/// lead out of a fence.
unsafe extern "C" fn before_handle(
    _context: PVOID,
    information: POB_PRE_OPERATION_INFORMATION,
) -> OB_PREOP_CALLBACK_STATUS {
    const KERNEL_HANDLE: u32 = 1;
    const CREATE: u32 = 1;
    let pass = _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    let agent = AGENT.load(SeqCst);
    if agent == 0 {
        return pass;
    }
    // SAFETY: Windows passes a valid record, the object's type is one of the
    // two registered for, and the parameters match the operation.
    unsafe {
        let information = &mut *information;
        if information.__bindgen_anon_1.Flags & KERNEL_HANDLE != 0
            || PsGetCurrentProcessId() as usize == agent
        {
            return pass;
        }
        let is_process = information.ObjectType == *PsProcessType;
        let (owner, harmless) = if is_process {
            (PsGetProcessId(information.Object.cast()), PROCESS_HARMLESS)
        } else {
            (
                PsGetThreadProcessId(information.Object.cast()),
                THREAD_HARMLESS,
            )
        };
        let parameters = &mut *information.Parameters;
        let wanted = if information.Operation == CREATE {
            parameters.CreateHandleInformation.DesiredAccess
        } else {
            parameters.DuplicateHandleInformation.DesiredAccess
        };
        if wanted & !harmless == 0 {
            return pass;
        }
        let guarded = owner as usize == agent && ON.load(SeqCst);
        if !guarded && fences::may_control(owner as usize) {
            return pass;
        }
        if information.Operation == CREATE {
            parameters.CreateHandleInformation.DesiredAccess &= harmless;
        } else {
            parameters.DuplicateHandleInformation.DesiredAccess &= harmless;
        }
    }
    pass
}

/// Refuses changes to the two services' settings, and those that a fence does not
/// allow.
unsafe extern "C" fn before_registry_change(
    _context: PVOID,
    class: PVOID,
    change: PVOID,
) -> NTSTATUS {
    use _REG_NOTIFY_CLASS as Change;
    let class = class as usize as i32;
    let guarded = [
        Change::RegNtPreDeleteKey,
        Change::RegNtPreSetValueKey,
        Change::RegNtPreDeleteValueKey,
        Change::RegNtPreRenameKey,
        Change::RegNtPreSetKeySecurity,
        Change::RegNtPreRestoreKey,
        Change::RegNtPreReplaceKey,
    ];
    if change.is_null() || !guarded.contains(&class) {
        return STATUS_SUCCESS;
    }
    // SAFETY: each of these records starts with the key being changed, and the
    // name is released after use.
    unsafe {
        if ExGetPreviousMode() == 0 || PsGetCurrentProcessId() as usize == AGENT.load(SeqCst) {
            return STATUS_SUCCESS;
        }
        let (protects, limits) = (ON.load(SeqCst), fences::limits_registry());
        if !protects && !limits {
            return STATUS_SUCCESS;
        }
        let key = *change.cast::<PVOID>();
        let mut cookie: LARGE_INTEGER = zeroed();
        cookie.QuadPart = REGISTRY_GUARD.load(SeqCst);
        let mut name = core::ptr::null();
        if key.is_null()
            || CmCallbackGetKeyObjectIDEx(&mut cookie, key, null_mut(), &mut name, 0) < 0
        {
            return STATUS_SUCCESS;
        }
        let key = units(&*name);
        let refused = protects && is_protected_key(key) || limits && fences::is_key_refused(key);
        CmCallbackReleaseKeyObjectIDEx(name);
        if refused {
            STATUS_ACCESS_DENIED
        } else {
            STATUS_SUCCESS
        }
    }
}

fn is_protected_key(name: &[u16]) -> bool {
    let backslash = u16::from(b'\\');
    if name.len() < SYSTEM_HIVE.len() || !same_text(&name[..SYSTEM_HIVE.len()], SYSTEM_HIVE) {
        return false;
    }
    let rest = &name[SYSTEM_HIVE.len()..];
    let Some(end) = rest.iter().position(|unit| *unit == backslash) else {
        return false;
    };
    let rest = &rest[end..];
    SERVICE_KEYS.iter().any(|key| {
        rest.len() >= key.len()
            && same_text(&rest[..key.len()], key)
            && matches!(rest.get(key.len()), None | Some(0x5c))
    })
}
