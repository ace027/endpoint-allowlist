//! The two connections to the agent: one for verdicts, one for commands.
//!
//! Only SYSTEM and administrators can open either port.

use core::{
    cell::UnsafeCell,
    ffi::c_void,
    mem::{size_of, zeroed},
    ptr::{null_mut, read_unaligned},
    slice,
    sync::atomic::Ordering::SeqCst,
};

use driver_abi::*;

use crate::{AGENT, EPOCH, FILTER, MODE, ffi::*, protect, test_signing_is_on};

const TAG: u32 = u32::from_le_bytes(*b"AlwM");
const COMMAND_CONNECTIONS: i32 = 4;

/// A port handle at a fixed address. The filter manager takes its address, does
/// its own locking, and clears it on close.
struct Port(UnsafeCell<PFLT_PORT>);
// SAFETY: all access after start-up goes through the filter manager.
unsafe impl Sync for Port {}

static VERDICT_SERVER: Port = Port(UnsafeCell::new(null_mut()));
static CONTROL_SERVER: Port = Port(UnsafeCell::new(null_mut()));
/// The connected agent.
static AGENT_PORT: Port = Port(UnsafeCell::new(null_mut()));

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Allow,
    Deny,
    /// No agent is connected, so nothing is blocked.
    NoAgent,
}

pub fn utf16<const N: usize>(text: &str) -> [u16; N] {
    let mut units = [0; N];
    for (unit, byte) in units.iter_mut().zip(text.bytes()) {
        *unit = u16::from(byte);
    }
    units
}

/// # Safety
/// `filter` must be registered. Call once, from `DriverEntry`.
pub unsafe fn open(filter: PFLT_FILTER) -> NTSTATUS {
    let mut descriptor = null_mut();
    // SAFETY: builds a descriptor that admits SYSTEM and administrators.
    let status = unsafe { FltBuildDefaultSecurityDescriptor(&mut descriptor, FLT_PORT_ALL_ACCESS) };
    if status < 0 {
        return status;
    }
    let create = |name: &str, server: &Port, connect, disconnect, connections| {
        let mut units: [u16; 64] = utf16(name);
        let mut object_name = UNICODE_STRING {
            Length: (name.len() * 2) as u16,
            MaximumLength: (name.len() * 2) as u16,
            Buffer: units.as_mut_ptr(),
        };
        // SAFETY: every field of this C struct accepts zero.
        let mut attributes: OBJECT_ATTRIBUTES = unsafe { zeroed() };
        attributes.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
        attributes.ObjectName = &mut object_name;
        attributes.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
        attributes.SecurityDescriptor = descriptor;
        // SAFETY: the name and attributes outlive the call.
        unsafe {
            FltCreateCommunicationPort(
                filter,
                server.0.get(),
                &mut attributes,
                null_mut(),
                Some(connect),
                Some(disconnect),
                None,
                connections,
            )
        }
    };
    type Connect = unsafe extern "C" fn(PFLT_PORT, PVOID, PVOID, ULONG, *mut PVOID) -> NTSTATUS;
    type Disconnect = unsafe extern "C" fn(PVOID);
    let mut status = create(
        VERDICT_PORT,
        &VERDICT_SERVER,
        agent_connected as Connect,
        agent_disconnected as Disconnect,
        1,
    );
    if status >= 0 {
        status = create(
            CONTROL_PORT,
            &CONTROL_SERVER,
            command_connected as Connect,
            command_disconnected as Disconnect,
            COMMAND_CONNECTIONS,
        );
    }
    // SAFETY: allocated above and no longer needed.
    unsafe { FltFreeSecurityDescriptor(descriptor) };
    status
}

/// # Safety
/// Call only while loading fails or while unloading.
pub unsafe fn close() {
    for server in [&CONTROL_SERVER, &VERDICT_SERVER] {
        // SAFETY: nothing else touches the server ports after start-up.
        unsafe {
            let port = server.0.get().replace(null_mut());
            if !port.is_null() {
                FltCloseCommunicationPort(port);
            }
        }
    }
}

/// Reads the connection context, which the filter manager has already copied
/// into kernel memory. The address is checked anyway, since reading a user-mode
/// address here could crash the computer.
fn hello(context: PVOID, size: ULONG) -> Result<Hello, NTSTATUS> {
    const LOWEST_KERNEL_ADDRESS: usize = 0xFFFF_8000_0000_0000;
    if (size as usize) < size_of::<Hello>() || (context as usize) < LOWEST_KERNEL_ADDRESS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: a kernel buffer of at least this size.
    let hello = unsafe { read_unaligned(context.cast::<Hello>()) };
    if hello.version != ABI_VERSION {
        return Err(STATUS_REVISION_MISMATCH);
    }
    Ok(hello)
}

fn current_process() -> usize {
    // SAFETY: always safe to call.
    unsafe { PsGetCurrentProcessId() as usize }
}

unsafe extern "C" fn agent_connected(
    port: PFLT_PORT,
    _server: PVOID,
    context: PVOID,
    size: ULONG,
    _cookie: *mut PVOID,
) -> NTSTATUS {
    if let Err(status) = hello(context, size) {
        return status;
    }
    if !protect::may_be_agent() {
        return STATUS_ACCESS_DENIED;
    }
    // SAFETY: the port allows one connection, so nothing else is using this.
    unsafe { AGENT_PORT.0.get().write(port) };
    AGENT.store(current_process(), SeqCst);
    EPOCH.fetch_add(1, SeqCst);
    MODE.store(MODE_MONITOR, SeqCst);
    STATUS_SUCCESS
}

/// Also runs when the agent crashes or is killed.
unsafe extern "C" fn agent_disconnected(_cookie: PVOID) {
    MODE.store(MODE_OFF, SeqCst);
    AGENT.store(0, SeqCst);
    // SAFETY: waits for senders to leave, then clears the port.
    unsafe { FltCloseClientPort(FILTER.load(SeqCst), AGENT_PORT.0.get()) };
}

/// Every connection is one command: set the mode, and forget cached verdicts.
unsafe extern "C" fn command_connected(
    port: PFLT_PORT,
    _server: PVOID,
    context: PVOID,
    size: ULONG,
    cookie: *mut PVOID,
) -> NTSTATUS {
    let hello = match hello(context, size) {
        Ok(hello) => hello,
        Err(status) => return status,
    };
    let agent = AGENT.load(SeqCst);
    if agent == 0 || agent != current_process() {
        return STATUS_ACCESS_DENIED;
    }
    match hello.mode {
        MODE_MONITOR => {}
        MODE_ENFORCE if test_signing_is_on() => {}
        MODE_ENFORCE => return STATUS_ACCESS_DENIED,
        _ => return STATUS_INVALID_PARAMETER,
    }
    match hello.protect {
        0 => {}
        1 if test_signing_is_on() => {}
        1 => return STATUS_ACCESS_DENIED,
        _ => return STATUS_INVALID_PARAMETER,
    }
    let status = protect::set(hello.protect == 1);
    if status < 0 {
        return status;
    }
    EPOCH.fetch_add(1, SeqCst);
    MODE.store(hello.mode, SeqCst);
    // SAFETY: handed back to `command_disconnected`.
    unsafe { *cookie = port.cast() };
    STATUS_SUCCESS
}

unsafe extern "C" fn command_disconnected(cookie: PVOID) {
    let mut port: PFLT_PORT = cookie.cast();
    // SAFETY: the port stored by `command_connected`.
    unsafe { FltCloseClientPort(FILTER.load(SeqCst), &mut port) };
}

/// A zeroed pool allocation, freed on drop.
struct Pool<T>(*mut T);

impl<T> Pool<T> {
    fn new() -> Option<Self> {
        const POOL_FLAG_NON_PAGED: u64 = 0x40;
        // SAFETY: a plain allocation, which Windows zeroes.
        let block = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, size_of::<T>() as u64, TAG) };
        (!block.is_null()).then_some(Self(block.cast()))
    }
}

impl<T> Drop for Pool<T> {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with the same tag.
        unsafe { ExFreePoolWithTag(self.0.cast(), TAG) };
    }
}

/// Asks the agent whether this file may run. Anything but a clear "allow" from
/// a connected agent is a "deny".
pub fn ask(
    data: PFLT_CALLBACK_DATA,
    objects: &FLT_RELATED_OBJECTS,
    network: bool,
    section: u32,
) -> Answer {
    let Some(request) = Pool::<VerdictRequest>::new() else {
        return Answer::Deny;
    };
    // SAFETY: zeroed, exclusively owned, and all-zero is a valid request.
    let message = unsafe { &mut *request.0 };
    message.version = ABI_VERSION;
    message.section = section;
    message.process_id = current_process() as u64;
    if network {
        message.flags |= FLAG_NETWORK;
    }
    if !objects.Transaction.is_null() {
        message.flags |= FLAG_TRANSACTED;
    }
    add_file_index(objects, message);
    add_path(data, message);

    let mut reply = VerdictReply::default();
    let mut reply_length = size_of::<VerdictReply>() as u32;
    // SAFETY: a union of plain integers; negative means "from now".
    let mut timeout: LARGE_INTEGER = unsafe { zeroed() };
    timeout.QuadPart = -VERDICT_TIMEOUT_SECONDS * 10_000_000;
    // SAFETY: all buffers outlive the call, which waits for the reply. The port
    // may close at any time, which the filter manager handles.
    let status = unsafe {
        FltSendMessage(
            FILTER.load(SeqCst),
            AGENT_PORT.0.get(),
            (message as *mut VerdictRequest).cast::<c_void>(),
            size_of::<VerdictRequest>() as u32,
            (&raw mut reply).cast(),
            &mut reply_length,
            &mut timeout,
        )
    };
    match status {
        STATUS_SUCCESS
            if reply_length as usize == size_of::<VerdictReply>()
                && reply.version == ABI_VERSION
                && reply.verdict == VERDICT_ALLOW =>
        {
            Answer::Allow
        }
        STATUS_PORT_DISCONNECTED => Answer::NoAgent,
        _ if AGENT.load(SeqCst) == 0 => Answer::NoAgent,
        _ => Answer::Deny,
    }
}

fn add_file_index(objects: &FLT_RELATED_OBJECTS, message: &mut VerdictRequest) {
    // SAFETY: a plain integer inside; the length passed is its real length.
    let status = unsafe {
        let mut information: FILE_INTERNAL_INFORMATION = zeroed();
        let status = FltQueryInformationFile(
            objects.Instance,
            objects.FileObject,
            (&raw mut information).cast(),
            size_of::<FILE_INTERNAL_INFORMATION>() as u32,
            _FILE_INFORMATION_CLASS::FileInternalInformation,
            null_mut(),
        );
        message.file_index = information.IndexNumber.QuadPart as u64;
        status
    };
    if status >= 0 {
        message.flags |= FLAG_FILE_INDEX;
    }
}

/// Runs `use_name` with the full name of the file an operation is about.
pub fn with_name<T>(data: PFLT_CALLBACK_DATA, use_name: impl FnOnce(&[u16]) -> T) -> Option<T> {
    for format in [FLT_FILE_NAME_NORMALIZED, FLT_FILE_NAME_OPENED] {
        let mut found = null_mut();
        // SAFETY: `data` belongs to the running callback. The name stays valid
        // until released, and its length is in bytes.
        unsafe {
            let status =
                FltGetFileNameInformation(data, format | FLT_FILE_NAME_QUERY_DEFAULT, &mut found);
            if status >= 0 && !found.is_null() {
                let name = &(*found).Name;
                let units = if name.Buffer.is_null() {
                    &[]
                } else {
                    slice::from_raw_parts(name.Buffer, name.Length as usize / 2)
                };
                let result = use_name(units);
                FltReleaseFileNameInformation(found);
                return Some(result);
            }
        }
    }
    None
}

fn add_path(data: PFLT_CALLBACK_DATA, message: &mut VerdictRequest) {
    let known = with_name(data, |name| {
        let copied = name.len().min(MAX_PATH_UNITS);
        if copied < name.len() {
            message.flags |= FLAG_PATH_TRUNCATED;
        }
        message.path[..copied].copy_from_slice(&name[..copied]);
        message.path_units = copied as u32;
    });
    if known.is_none() {
        message.flags |= FLAG_NO_PATH;
    }
}
