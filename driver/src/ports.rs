//! The two connections to the agent: one for verdicts, one for commands.
//!
//! Only SYSTEM and administrators can open either port.

use core::{
    cell::UnsafeCell,
    ffi::c_void,
    mem::{ManuallyDrop, size_of, zeroed},
    ptr::{null_mut, read_unaligned},
    slice,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

use driver_abi::*;

use crate::{
    AGENT, EPOCH, FILTER, MODE,
    context::Use,
    fences,
    ffi::*,
    network,
    processes::{self, About},
    protect::{self, units, with_image},
    rules, storage, test_signing_is_on, web,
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
///
/// # Safety
/// `context` must be what the filter manager passed for this connection. The
/// second value is only valid during the callback.
unsafe fn read_command<'a>(context: PVOID, size: ULONG) -> Result<(Command, &'a [u8]), NTSTATUS> {
    const LOWEST_KERNEL_ADDRESS: usize = 0xFFFF_8000_0000_0000;
    let size = size as usize;
    if size < size_of::<Command>() || (context as usize) < LOWEST_KERNEL_ADDRESS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: a kernel buffer of this size, which holds any byte pattern.
    let (command, rest) = unsafe {
        (
            read_unaligned(context.cast::<Command>()),
            slice::from_raw_parts(
                context.cast::<u8>().add(size_of::<Command>()),
                size - size_of::<Command>(),
            ),
        )
    };
    if command.version != ABI_VERSION {
        return Err(STATUS_REVISION_MISMATCH);
    }
    Ok((command, rest))
}

/// Reads the entries behind a command, whose type `T` must accept any byte
/// pattern.
unsafe fn entries<T: Copy>(
    command: &Command,
    rest: &[u8],
    most: usize,
) -> Result<impl ExactSizeIterator<Item = T>, NTSTATUS> {
    let count = command.count as usize;
    if count > most || rest.len() != count * size_of::<T>() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: each chunk is as long as the type, and the caller vouches for it.
    Ok(rest
        .chunks_exact(size_of::<T>())
        .map(|bytes| unsafe { read_unaligned(bytes.as_ptr().cast::<T>()) }))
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
    // SAFETY: the filter manager passes the context of this connection.
    if let Err(status) = unsafe { read_command(context, size) } {
        return status;
    }
    if !protect::may_be_agent() {
        return STATUS_ACCESS_DENIED;
    }
    // SAFETY: the port allows one connection, so nothing else is using this.
    unsafe { AGENT_PORT.0.get().write(port) };
    // An earlier agent may have numbered its fences in another way.
    processes::forget_all();
    rules::forget();
    web::forget();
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

/// Every connection is one command.
unsafe extern "C" fn command_connected(
    port: PFLT_PORT,
    _server: PVOID,
    context: PVOID,
    size: ULONG,
    cookie: *mut PVOID,
) -> NTSTATUS {
    // SAFETY: the filter manager passes the context of this connection.
    let (command, rest) = match unsafe { read_command(context, size) } {
        Ok(command) => command,
        Err(status) => return status,
    };
    let agent = AGENT.load(SeqCst);
    if agent == 0 || agent != current_process() {
        return STATUS_ACCESS_DENIED;
    }
    let status = match command.kind {
        COMMAND_SETTINGS => change_settings(&command),
        // SAFETY: all these types are made of plain integers.
        COMMAND_NETWORK => match unsafe { entries::<Range>(&command, rest, MAX_RANGES) } {
            Ok(ranges) => network::limit(&command, ranges),
            Err(status) => status,
        },
        // SAFETY: as above.
        COMMAND_RULES => match unsafe { entries::<Target>(&command, rest, MAX_TARGETS) } {
            Ok(targets) => rules::set(&command, targets),
            Err(status) => status,
        },
        COMMAND_WEB => web::set(&command),
        // SAFETY: as above.
        COMMAND_PROCESSES => match unsafe { entries::<Process>(&command, rest, MAX_PROCESSES) } {
            Ok(entries) => {
                for entry in entries {
                    processes::remember(
                        entry.process_id as usize,
                        About {
                            host: entry.host,
                            fences: entry.fences,
                            exempt: entry.exempt,
                        },
                    );
                }
                STATUS_SUCCESS
            }
            Err(status) => status,
        },
        _ => STATUS_INVALID_PARAMETER,
    };
    if status >= 0 {
        // SAFETY: handed back to `command_disconnected`.
        unsafe { *cookie = port.cast() };
    }
    status
}

fn change_settings(command: &Command) -> NTSTATUS {
    match command.mode {
        MODE_MONITOR => {}
        MODE_ENFORCE if test_signing_is_on() => {}
        MODE_ENFORCE => return STATUS_ACCESS_DENIED,
        _ => return STATUS_INVALID_PARAMETER,
    }
    match command.protect {
        0 => {}
        1 if test_signing_is_on() => {}
        1 => return STATUS_ACCESS_DENIED,
        _ => return STATUS_INVALID_PARAMETER,
    }
    let status = protect::set(command.protect == 1);
    if status < 0 {
        return status;
    }
    fences::set(command);
    storage::set(command);
    EPOCH.fetch_add(1, SeqCst);
    MODE.store(command.mode, SeqCst);
    STATUS_SUCCESS
}

unsafe extern "C" fn command_disconnected(cookie: PVOID) {
    let mut port: PFLT_PORT = cookie.cast();
    // SAFETY: the port stored by `command_connected`.
    unsafe { FltCloseClientPort(FILTER.load(SeqCst), &mut port) };
}

/// A zeroed question, with room for a command line, freed on drop.
pub struct Message {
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
    /// agent is a "deny". The second value describes the process, if the agent
    /// replied at all.
    pub fn send(self) -> (Answer, Option<About>) {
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
                let about = About {
                    host: reply.host,
                    fences: reply.fences,
                    exempt: reply.exempt,
                };
                (answer, Some(about))
            }
            STATUS_PORT_DISCONNECTED => (Answer::NoAgent, None),
            _ if AGENT.load(SeqCst) == 0 => (Answer::NoAgent, None),
            _ => (Answer::Deny, None),
        }
    }

    /// Hands the message to a system thread, which sends it without waiting for
    /// a reply. Safe at the level at which Windows filters the network.
    fn report(self) {
        let message = ManuallyDrop::new(self);
        // Freed by the routine, or here when the routine never runs.
        if !REPORTS.add(send_report, message.request.cast()) {
            drop(ManuallyDrop::into_inner(message));
        }
    }
}

/// Work for Windows' own threads, which may wait where the network filter may not.
pub struct Queue {
    waiting: AtomicU32,
    most: u32,
}

/// More than this many reports at a time are dropped.
static REPORTS: Queue = Queue::new(64);

type Routine = unsafe extern "C" fn(PFLT_GENERIC_WORKITEM, PVOID, PVOID);

impl Queue {
    pub const fn new(most: u32) -> Self {
        Self {
            waiting: AtomicU32::new(0),
            most,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.load(SeqCst) == 0
    }

    /// Has a system thread run the routine, which must call [`Self::done`] at its
    /// end. False if it will not run. Safe at the level at which Windows filters
    /// the network.
    pub fn add(&self, routine: Routine, context: PVOID) -> bool {
        const DELAYED: WORK_QUEUE_TYPE = _WORK_QUEUE_TYPE::DelayedWorkQueue;
        if self.waiting.fetch_add(1, SeqCst) >= self.most {
            self.waiting.fetch_sub(1, SeqCst);
            return false;
        }
        // SAFETY: the item is used once and freed in `done`, or here when the
        // routine never runs.
        let queued = unsafe {
            let item = FltAllocateGenericWorkItem();
            let filter = FILTER.load(SeqCst).cast();
            let queued = !item.is_null()
                && FltQueueGenericWorkItem(item, filter, Some(routine), DELAYED, context) >= 0;
            if !queued && !item.is_null() {
                FltFreeGenericWorkItem(item);
            }
            queued
        };
        if !queued {
            self.waiting.fetch_sub(1, SeqCst);
        }
        queued
    }

    /// # Safety
    /// `item` must be what the routine was called with, and not be used again.
    pub unsafe fn done(&self, item: PFLT_GENERIC_WORKITEM) {
        // SAFETY: allocated in `add`.
        unsafe { FltFreeGenericWorkItem(item) };
        self.waiting.fetch_sub(1, SeqCst);
    }
}

unsafe extern "C" fn send_report(item: PFLT_GENERIC_WORKITEM, _filter: PVOID, request: PVOID) {
    let message = Message {
        request: request.cast(),
        length: size_of::<VerdictRequest>(),
    };
    // SAFETY: as in `Message::send`, and the item came from `Message::report`,
    // which only takes messages without a command line.
    unsafe {
        let mut timeout: LARGE_INTEGER = zeroed();
        timeout.QuadPart = -5 * 10_000_000;
        // A report that nobody takes is lost, and nothing depends on it.
        let _ = FltSendMessage(
            FILTER.load(SeqCst),
            AGENT_PORT.0.get(),
            message.request.cast::<c_void>(),
            message.length as u32,
            null_mut(),
            null_mut(),
            &mut timeout,
        );
        drop(message);
        REPORTS.done(item);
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
) -> (Answer, u32) {
    let (ask, section, flags) = match using {
        Use::Code(section) => (ASK_CODE, section, 0),
        Use::Script => (ASK_SCRIPT, 0, 0),
        Use::AnyName => (ASK_SCRIPT, 0, FLAG_ANY_NAME),
    };
    let Some(mut message) = Message::new(ask, current_process(), &[]) else {
        return (Answer::Deny, 0);
    };
    let request = message.request();
    request.section = section;
    request.flags |= flags;
    if network {
        request.flags |= FLAG_NETWORK;
    }
    if !objects.Transaction.is_null() {
        request.flags |= FLAG_TRANSACTED;
    }
    add_file_index(objects.Instance, objects.FileObject, request);
    add_name(data, request);
    let (answer, about) = message.send();
    (answer, about.map_or(0, |about| about.host))
}

/// Tells the agent about a script that cannot be checked, so that it is logged.
pub fn report_script(name: &[u16], flags: u32) -> Answer {
    let Some(mut message) = Message::new(ASK_SCRIPT, current_process(), &[]) else {
        return Answer::Deny;
    };
    message.request().flags |= flags;
    add_path(name, message.request());
    message.send().0
}

/// Asks whether a program may start with its command line, and what it is.
pub fn ask_start(
    process: PEPROCESS,
    id: usize,
    starter: usize,
    information: &PS_CREATE_NOTIFY_INFO,
) -> (Answer, Option<About>) {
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
    request.other = starter as u64;
    request.parent = information.ParentProcessId as u64;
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

/// Asks what a process is that has been running for a while.
pub fn ask_process(process: PEPROCESS, id: usize) -> Option<About> {
    let mut message = Message::new(ASK_PROCESS, id, &[])?;
    add_image(process, message.request());
    message.send().1
}

/// The parts of a path that a question is about, one after the other.
pub type Path<'a> = &'a [&'a [u16]];

/// Asks what kind of drive this is, and returns one of the `DRIVE_*` values.
pub fn ask_drive(name: &[u16]) -> u32 {
    let Some(mut message) = Message::new(ASK_DRIVE, current_process(), &[]) else {
        return DRIVE_UNKNOWN;
    };
    add_path(name, message.request());
    message.send().1.map_or(DRIVE_UNKNOWN, |about| about.host)
}

/// Asks whether the current process may use a file like this. `uses` holds the
/// `OPEN_*` flags.
pub fn ask_open(objects: &FLT_RELATED_OBJECTS, uses: u32, path: Option<Path>) -> Answer {
    if path.is_none() && uses & (OPEN_DRIVE_READ | OPEN_DRIVE_WRITE) != 0 {
        // Some rules are about whole drives, so this much helps.
        let asked =
            storage::with_drive_name(objects, |drive| ask_deed(ASK_OPEN, uses, Some(&[drive])));
        if let Some(answer) = asked {
            return answer;
        }
    }
    ask_deed(ASK_OPEN, uses, path)
}

/// Asks whether the current process may do this to a file or a key. `ask` is
/// [`ASK_OPEN`] with its flags, or [`ASK_KEY`].
pub fn ask_deed(ask: u32, section: u32, path: Option<Path>) -> Answer {
    let Some(mut message) = Message::new(ask, current_process(), &[]) else {
        return Answer::Deny;
    };
    let request = message.request();
    request.section = section;
    // SAFETY: always safe to call.
    request.other = unsafe { PsGetCurrentThreadId() } as u64;
    match path {
        Some(parts) => parts.iter().for_each(|part| add_path(part, request)),
        None => request.flags |= FLAG_NO_PATH,
    }
    message.send().0
}

fn add_address(address: [u64; 2], port: u16, request: &mut VerdictRequest) {
    request.section = u32::from(port);
    let bytes = (u128::from(address[0]) << 64 | u128::from(address[1])).to_ne_bytes();
    for (unit, pair) in request.path.iter_mut().zip(bytes.as_chunks().0) {
        *unit = u16::from_ne_bytes(*pair);
    }
}

fn report_address(
    ask: u32,
    process: usize,
    address: [u64; 2],
    port: u16,
    add: impl FnOnce(&mut VerdictRequest),
) {
    if let Some(mut message) = Message::new(ask, process, &[]) {
        let request = message.request();
        add_address(address, port, request);
        add(request);
        message.report();
    }
}

/// The question which website a connection is for. `sent` has two bytes in each
/// unit, and `length` tells how many of them count. Safe at any level at which
/// Windows filters the network, but not to send.
pub fn visit(
    process: usize,
    address: [u64; 2],
    port: u16,
    sent: &[u16],
    length: usize,
    flags: u32,
) -> Option<Message> {
    let mut message = Message::new(ASK_VISIT, process, sent)?;
    let request = message.request();
    add_address(address, port, request);
    request.other = length as u64;
    request.flags |= flags;
    Some(message)
}

/// Tells the agent about a connection that a fence does not allow.
pub fn report_connection(process: usize, address: [u64; 2], port: u16) {
    report_address(REPORT_CONNECT, process, address, port, |_| {});
}

/// Tells the agent about a connection that network rules are against.
pub fn report_rules(process: usize, connection: &Connection, against: u64) {
    let Connection {
        incoming,
        address,
        port,
    } = *connection;
    report_address(REPORT_RULE, process, address, port, |request| {
        request.other = against;
        if incoming {
            request.flags |= FLAG_INCOMING;
        }
    });
}

/// Tells the agent that the current process asked for control over another.
pub fn report_control(other: usize) {
    if let Some(mut message) = Message::new(REPORT_CONTROL, current_process(), &[]) {
        message.request().other = other as u64;
        message.report();
    }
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

/// Adds to the end of the path so far.
fn add_path(name: &[u16], message: &mut VerdictRequest) {
    let start = message.path_units as usize;
    let copied = name.len().min(MAX_PATH_UNITS - start);
    if copied < name.len() {
        message.flags |= FLAG_PATH_TRUNCATED;
    }
    message.path[start..start + copied].copy_from_slice(&name[..copied]);
    message.path_units = (start + copied) as u32;
}
