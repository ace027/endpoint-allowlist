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

use crate::{
    AGENT, EPOCH, FILTER, MODE,
    context::Use,
    ffi::*,
    protect::{self, units, with_image},
    test_signing_is_on,
};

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

/// A zeroed question, with room for a command line, freed on drop.
struct Message {
    request: *mut VerdictRequest,
    length: usize,
}

impl Message {
    fn new(ask: u32, process: usize, command: &[u16]) -> Option<Self> {
        const POOL_FLAG_NON_PAGED: u64 = 0x40;
        let length = size_of::<VerdictRequest>() + size_of_val(command);
        // SAFETY: a plain allocation, which Windows zeroes. The command line
        // goes right behind the request, inside the allocation.
        unsafe {
            let block = ExAllocatePool2(POOL_FLAG_NON_PAGED, length as u64, TAG);
            if block.is_null() {
                return None;
            }
            let request = block.cast::<VerdictRequest>();
            (*request).version = ABI_VERSION;
            (*request).ask = ask;
            (*request).process_id = process as u64;
            (*request).command_units = command.len() as u32;
            request
                .add(1)
                .cast::<u16>()
                .copy_from_nonoverlapping(command.as_ptr(), command.len());
            Some(Self { request, length })
        }
    }

    fn request(&mut self) -> &mut VerdictRequest {
        // SAFETY: zeroed or written in `new`, exclusively owned, and every byte
        // pattern is a valid request.
        unsafe { &mut *self.request }
    }

    /// Waits for the agent's reply. Anything but a clear "allow" from a connected
    /// agent is a "deny". The second value is the kind of script host, if the
    /// agent replied at all.
    fn send(self) -> (Answer, Option<u32>) {
        let mut reply = VerdictReply::default();
        let mut reply_length = size_of::<VerdictReply>() as u32;
        // SAFETY: a union of plain integers; negative means "from now".
        let mut timeout: LARGE_INTEGER = unsafe { zeroed() };
        timeout.QuadPart = -VERDICT_TIMEOUT_SECONDS * 10_000_000;
        // SAFETY: all buffers outlive the call, which waits for the reply. The
        // port may close at any time, which the filter manager handles.
        let status = unsafe {
            FltSendMessage(
                FILTER.load(SeqCst),
                AGENT_PORT.0.get(),
                self.request.cast::<c_void>(),
                self.length as u32,
                (&raw mut reply).cast(),
                &mut reply_length,
                &mut timeout,
            )
        };
        match status {
            STATUS_SUCCESS
                if reply_length as usize == size_of::<VerdictReply>()
                    && reply.version == ABI_VERSION =>
            {
                let allowed = reply.verdict == VERDICT_ALLOW;
                let answer = if allowed { Answer::Allow } else { Answer::Deny };
                (answer, Some(reply.host))
            }
            STATUS_PORT_DISCONNECTED => (Answer::NoAgent, None),
            _ if AGENT.load(SeqCst) == 0 => (Answer::NoAgent, None),
            _ => (Answer::Deny, None),
        }
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with the same tag.
        unsafe { ExFreePoolWithTag(self.request.cast(), TAG) };
    }
}

/// Asks the agent whether this file may run.
pub fn ask(
    data: PFLT_CALLBACK_DATA,
    objects: &FLT_RELATED_OBJECTS,
    network: bool,
    using: Use,
) -> Answer {
    let (ask, section) = match using {
        Use::Code(section) => (ASK_CODE, section),
        Use::Script => (ASK_SCRIPT, 0),
    };
    let Some(mut message) = Message::new(ask, current_process(), &[]) else {
        return Answer::Deny;
    };
    let request = message.request();
    request.section = section;
    if network {
        request.flags |= FLAG_NETWORK;
    }
    if !objects.Transaction.is_null() {
        request.flags |= FLAG_TRANSACTED;
    }
    add_file_index(objects.Instance, objects.FileObject, request);
    add_name(data, request);
    message.send().0
}

/// Tells the agent about a script that cannot be checked, so that it is logged.
pub fn report_script(data: PFLT_CALLBACK_DATA, flags: u32) -> Answer {
    let Some(mut message) = Message::new(ASK_SCRIPT, current_process(), &[]) else {
        return Answer::Deny;
    };
    message.request().flags |= flags;
    add_name(data, message.request());
    message.send().0
}

/// Asks whether a program may start with its command line, and whether it is a
/// script host.
pub fn ask_start(
    process: PEPROCESS,
    id: usize,
    information: &PS_CREATE_NOTIFY_INFO,
) -> (Answer, Option<u32>) {
    // SAFETY: both strings live as long as the callback's record.
    let command = unsafe {
        information
            .CommandLine
            .as_ref()
            .map(|text| units(text))
            .filter(|command| command.len() <= MAX_COMMAND_UNITS)
    };
    let Some(mut message) = Message::new(ASK_START, id, command.unwrap_or_default()) else {
        return (Answer::Deny, None);
    };
    let request = message.request();
    if command.is_none() {
        request.flags |= FLAG_NO_COMMAND;
    }
    // Lets the agent notice if another file has taken the program's name.
    with_instance(information.FileObject, |instance| {
        add_file_index(instance, information.FileObject, request);
    });
    add_image(process, request);
    message.send()
}

/// Asks which script host a process is that has been running for a while.
pub fn ask_host(process: PEPROCESS, id: usize) -> Option<u32> {
    let mut message = Message::new(ASK_HOST, id, &[])?;
    add_image(process, message.request());
    message.send().1
}

/// Runs `use_instance` with this filter's place on the disk that holds the file.
fn with_instance(file: PFILE_OBJECT, use_instance: impl FnOnce(PFLT_INSTANCE)) {
    let filter = FILTER.load(SeqCst);
    let (mut volume, mut instance) = (null_mut(), null_mut());
    // SAFETY: the caller's file object is live, and each reference taken here is
    // given back.
    unsafe {
        if file.is_null() || FltGetVolumeFromFileObject(filter, file, &mut volume) < 0 {
            return;
        }
        if FltGetVolumeInstanceFromName(filter, volume, null_mut(), &mut instance) >= 0 {
            use_instance(instance);
            FltObjectDereference(instance.cast());
        }
        FltObjectDereference(volume.cast());
    }
}

fn add_file_index(instance: PFLT_INSTANCE, file: PFILE_OBJECT, message: &mut VerdictRequest) {
    // SAFETY: a plain integer inside; the length passed is its real length.
    let status = unsafe {
        let mut information: FILE_INTERNAL_INFORMATION = zeroed();
        let status = FltQueryInformationFile(
            instance,
            file,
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

fn add_name(data: PFLT_CALLBACK_DATA, message: &mut VerdictRequest) {
    if with_name(data, |name| add_path(name, message)).is_none() {
        message.flags |= FLAG_NO_PATH;
    }
}

fn add_image(process: PEPROCESS, message: &mut VerdictRequest) {
    if with_image(process, |name| add_path(name, message)).is_none() {
        message.flags |= FLAG_NO_PATH;
    }
}

fn add_path(name: &[u16], message: &mut VerdictRequest) {
    let copied = name.len().min(MAX_PATH_UNITS);
    if copied < name.len() {
        message.flags |= FLAG_PATH_TRUNCATED;
    }
    message.path[..copied].copy_from_slice(&name[..copied]);
    message.path_units = copied as u32;
}
