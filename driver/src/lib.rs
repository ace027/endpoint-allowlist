//! Kernel driver that decides whether a file may be mapped as executable code.
//!
//! It is a file system minifilter. Windows maps every program and library
//! through a section object, and tells filters before it creates one. For an
//! executable section the driver asks the agent for a verdict and, in enforce
//! mode only, refuses the mapping when the agent says no. Scripts that a script
//! host opens, and programs that start with a command line, go the same way.
//!
//! A program can also be inside a fence, which limits what it may open, change,
//! start and connect to. See `fences`. Storage rules limit what may be done on
//! USB drives and network shares, whichever program does it. See `storage`.
//!
//! The driver holds no rules and parses no input. It has five jobs: spot what
//! has to be checked, ask, remember an "allow" until the file changes, refuse
//! what is denied, and get out of the way when the agent is gone. The one thing
//! it decides alone is network connections, by comparing numbers.
//!
//! For rules about websites it shows the agent what a program sends first over a new
//! connection, and holds back the answer until the agent has decided. See `web`.
//!
//! Safety limits built in:
//! * It never blocks unless the agent has explicitly switched it to enforce.
//! * It refuses enforce mode unless Windows is in test-signing mode, so this
//!   version cannot block anything on a normally configured computer.
//! * It stops blocking the moment the agent disconnects.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

mod context;
mod fences;
mod ffi;
mod network;
mod ports;
mod processes;
mod protect;
mod rules;
mod scripts;
mod storage;
mod web;

use core::{
    ffi::c_void,
    mem::{size_of, zeroed},
    ptr::{addr_of_mut, null, null_mut},
    sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering::SeqCst},
};

use driver_abi::{ASK_AGAIN, MODE_ENFORCE, MODE_OFF};

use context::{Stream, Use};
use ffi::*;
use ports::Answer;

/// The registered filter.
static FILTER: AtomicPtr<_FLT_FILTER> = AtomicPtr::new(null_mut());
/// One of the `MODE_*` values.
static MODE: AtomicU32 = AtomicU32::new(MODE_OFF);
/// Raised whenever the policy may have changed, which voids cached verdicts.
static EPOCH: AtomicU32 = AtomicU32::new(1);
/// The connected agent's process ID. Its own mappings are not checked, because
/// it could otherwise wait on itself.
static AGENT: AtomicUsize = AtomicUsize::new(0);

const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_ANY: u32 = 0xF0;
const SEC_IMAGE: u32 = 0x0100_0000;

/// How often to ask again when the file is being written during the check.
const MAX_ASKS: u32 = 3;

/// # Safety
/// Called once by Windows when the driver loads.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverEntry(
    driver: PDRIVER_OBJECT,
    _registry_path: *const c_void,
) -> NTSTATUS {
    // Callbacks are copied by the filter manager, so these may live on the stack.
    let operations = [
        operation(MJ_CREATE, before_open, Some(after_open)),
        operation(MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, before_section, None),
        operation(MJ_WRITE, before_change, Some(after_change)),
        operation(MJ_PREPARE_MDL_WRITE, before_change, Some(after_change)),
        operation(MJ_SET_INFORMATION, before_information, Some(after_change)),
        operation(MJ_FILE_SYSTEM_CONTROL, before_change, Some(after_change)),
        FLT_OPERATION_REGISTRATION {
            MajorFunction: MJ_OPERATION_END,
            // SAFETY: all-zero is the documented terminator.
            ..unsafe { zeroed() }
        },
    ];
    let contexts = context::registration();

    // SAFETY: every field of this C struct accepts zero.
    let mut registration: FLT_REGISTRATION = unsafe { zeroed() };
    registration.Size = size_of::<FLT_REGISTRATION>() as u16;
    registration.Version = FLT_REGISTRATION_VERSION as u16;
    registration.ContextRegistration = contexts.as_ptr();
    registration.OperationRegistration = operations.as_ptr();
    registration.FilterUnloadCallback = Some(unload);
    registration.InstanceSetupCallback = Some(attach);
    registration.InstanceQueryTeardownCallback = Some(protect::before_detach);
    // The service manager cannot be refused, so it is not offered a stop. The
    // filter manager asks first.
    const NO_SERVICE_STOP: u32 = 1;
    registration.Flags = NO_SERVICE_STOP;

    let mut filter = null_mut();
    // SAFETY: `registration` and all it points to outlive the call.
    let status = unsafe { FltRegisterFilter(driver, &registration, &mut filter) };
    if status < 0 {
        return status;
    }
    FILTER.store(filter, SeqCst);

    // SAFETY: the filter was just registered.
    let mut status = unsafe { protect::start(driver) };
    if status >= 0 {
        // SAFETY: as above.
        status = unsafe { ports::open(filter) };
    }
    if status >= 0 {
        // SAFETY: as above.
        status = unsafe { network::start(driver) };
    }
    if status >= 0 {
        status = processes::start();
    }
    if status >= 0 {
        // SAFETY: as above.
        status = unsafe { FltStartFiltering(filter) };
    }
    if status < 0 {
        // SAFETY: undoes the registration above; nothing else uses it yet.
        unsafe {
            ports::close();
            processes::stop();
            protect::stop();
            network::stop();
            FltUnregisterFilter(filter);
        }
    }
    status
}

unsafe extern "C" fn unload(flags: FLT_FILTER_UNLOAD_FLAGS) -> NTSTATUS {
    const MANDATORY: u32 = 1;
    if flags & MANDATORY == 0 && protect::ON.load(SeqCst) {
        return STATUS_FLT_DO_NOT_DETACH;
    }
    MODE.store(MODE_OFF, SeqCst);
    // SAFETY: closing the ports first ends any wait for a verdict, and
    // unregistering waits for the callbacks still running.
    unsafe {
        ports::close();
        processes::stop();
        protect::stop();
        web::stop();
        network::stop();
        FltUnregisterFilter(FILTER.load(SeqCst));
    }
    STATUS_SUCCESS
}

/// Attaches to disks, optical discs and network shares, and nothing else.
unsafe extern "C" fn attach(
    _objects: PCFLT_RELATED_OBJECTS,
    _flags: FLT_INSTANCE_SETUP_FLAGS,
    device_type: ULONG,
    _file_system: FLT_FILESYSTEM_TYPE,
) -> NTSTATUS {
    match device_type {
        FILE_DEVICE_DISK_FILE_SYSTEM
        | FILE_DEVICE_CD_ROM_FILE_SYSTEM
        | FILE_DEVICE_NETWORK_FILE_SYSTEM => STATUS_SUCCESS,
        _ => STATUS_FLT_DO_NOT_ATTACH,
    }
}

type Before = unsafe extern "C" fn(
    PFLT_CALLBACK_DATA,
    PCFLT_RELATED_OBJECTS,
    *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS;

fn operation(
    major: u8,
    before: Before,
    after: PFLT_POST_OPERATION_CALLBACK,
) -> FLT_OPERATION_REGISTRATION {
    FLT_OPERATION_REGISTRATION {
        MajorFunction: major,
        Flags: 0,
        PreOperation: Some(before),
        PostOperation: after,
        Reserved1: null_mut(),
    }
}

/// Whether this section would let the file's contents run. An image section can
/// be created read-only and still end up executable, so the image flag counts
/// on its own. That includes the harmless no-execute kind of image section,
/// which Windows reports to filters without anything to tell it apart by.
fn is_executable(protection: u32, attributes: u32) -> bool {
    protection & PAGE_EXECUTE_ANY != 0 || attributes & SEC_IMAGE != 0
}

/// Runs before Windows creates a section backed by a file.
unsafe extern "C" fn before_section(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    _completion: *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS {
    const PASS: FLT_PREOP_CALLBACK_STATUS =
        _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;

    // SAFETY: the filter manager passes valid pointers, and this union member
    // is the one that belongs to this operation.
    let (section, objects) = unsafe {
        (
            (*(*data).Iopb).Parameters.AcquireForSectionSynchronization,
            &*objects,
        )
    };
    if section.SyncType != _FS_FILTER_SECTION_SYNC_TYPE::SyncTypeCreateSection {
        return PASS;
    }

    if section.PageProtection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE) != 0 {
        // From here on the file can change without a write request.
        if let Some(stream) = Stream::get_or_create(objects) {
            stream.never_remember();
        }
    }
    if MODE.load(SeqCst) == MODE_OFF
        || !is_executable(section.PageProtection, section.AllocationAttributes)
    {
        return PASS;
    }
    // SAFETY: always safe to call.
    if unsafe { PsGetCurrentProcessId() } as usize == AGENT.load(SeqCst) {
        return PASS;
    }

    let answer = decide(
        data,
        objects,
        Use::Code(section.PageProtection | section.AllocationAttributes),
    );
    // The mode is read again here, so a switch away from enforce while a
    // program was waiting takes effect at once.
    if answer == Answer::Deny && MODE.load(SeqCst) == MODE_ENFORCE {
        return protect::refuse(data);
    }
    PASS
}

/// Why an opened file gets a second look, passed on in the completion context.
const LOOK_FOR_PROTECTED: usize = 1;
const LOOK_FOR_SCRIPT: usize = 2;
const LOOK_FOR_ANY_NAME: usize = 4;
/// From here on up it holds the uses to ask fences and storage rules about.
const LOOK_FOR_FENCE: u32 = 8;

/// Runs before Windows opens or creates a file.
unsafe extern "C" fn before_open(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS {
    let mut looks = match protect::check_open(data) {
        protect::Open::Refuse => return protect::refuse(data),
        protect::Open::LookAgain => LOOK_FOR_PROTECTED,
        protect::Open::Pass => 0,
    };
    // SAFETY: the filter manager passes valid pointers for this operation.
    unsafe {
        match fences::check_open(data, &*objects) {
            fences::Open::Refuse => return protect::refuse(data),
            fences::Open::LookAgain(uses) => looks |= (uses as usize) << LOOK_FOR_FENCE,
            fences::Open::Pass => {}
        }
        looks |= match scripts::may_be_script(data, &*objects) {
            Some(Use::AnyName) => LOOK_FOR_ANY_NAME,
            Some(_) => LOOK_FOR_SCRIPT,
            None => 0,
        };
        if looks == 0 {
            return _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        *completion = looks as PVOID;
    }
    _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_WITH_CALLBACK
}

/// Opens finish in the thread that asked for them, at a level where waiting is
/// allowed.
unsafe extern "C" fn after_open(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    completion: PVOID,
    flags: FLT_POST_OPERATION_FLAGS,
) -> FLT_POSTOP_CALLBACK_STATUS {
    const DONE: FLT_POSTOP_CALLBACK_STATUS =
        _FLT_POSTOP_CALLBACK_STATUS::FLT_POSTOP_FINISHED_PROCESSING;
    const DRAINING: u32 = 1;
    let looks = completion as usize;
    if flags & DRAINING != 0 {
        return DONE;
    }
    // SAFETY: the filter manager passes valid pointers for this operation, and
    // the file object is the one that was just opened.
    unsafe {
        let refused = looks & LOOK_FOR_PROTECTED != 0 && protect::is_protected(data)
            || looks >> LOOK_FOR_FENCE != 0
                && fences::is_open_refused(data, &*objects, (looks >> LOOK_FOR_FENCE) as u32)
            || looks & LOOK_FOR_SCRIPT != 0 && scripts::is_refused(data, &*objects, Use::Script)
            || looks & LOOK_FOR_ANY_NAME != 0 && scripts::is_refused(data, &*objects, Use::AnyName);
        if !refused {
            return DONE;
        }
        if (*data).IoStatus.__bindgen_anon_1.Status == STATUS_REPARSE {
            // Nothing is open yet. The description of the link belongs to this
            // status and has to go with it.
            ExFreePoolWithTag((*data).TagData.cast(), 0);
            (*data).TagData = null_mut();
        } else {
            FltCancelFileOpen((*objects).Instance, (*objects).FileObject);
        }
    }
    protect::refuse(data);
    DONE
}

/// Uses a remembered "allow" when it still holds, and asks the agent if not.
fn decide(data: PFLT_CALLBACK_DATA, objects: &FLT_RELATED_OBJECTS, using: Use) -> Answer {
    let network = is_network(objects);
    let stream = Stream::get_or_create(objects);
    let mut answer = Answer::Deny;
    for _ in 0..MAX_ASKS {
        let epoch = EPOCH.load(SeqCst);
        let generation = stream.as_ref().map(|s| s.generation());
        if !network && stream.as_ref().is_some_and(|s| s.is_allowed(using, epoch)) {
            return Answer::Allow;
        }
        let becomes;
        (answer, becomes) = ports::ask(data, objects, network, using);
        processes::becomes(becomes & !ASK_AGAIN);
        let Some(stream) = &stream else { break };
        if Some(stream.generation()) != generation {
            // Written while the agent was reading it. A file that never settles
            // is refused.
            if answer == Answer::Allow {
                answer = Answer::Deny;
            }
            continue;
        }
        if answer == Answer::Allow && becomes == 0 && !network && !has_writable_mapping(objects) {
            stream.remember_allowed(using, epoch, generation.unwrap_or_default());
        }
        break;
    }
    answer
}

fn has_writable_mapping(objects: &FLT_RELATED_OBJECTS) -> bool {
    // SAFETY: the file object is valid for the length of the callback.
    unsafe {
        let pointers = (*objects.FileObject).SectionObjectPointer;
        pointers.is_null() || MmDoesFileHaveUserWritableReferences(pointers) != 0
    }
}

/// Changes on a share made by other computers are invisible here, so nothing
/// about a network file is ever remembered.
fn is_network(objects: &FLT_RELATED_OBJECTS) -> bool {
    #[repr(C, align(8))]
    struct Buffer([u8; 512]);
    let mut buffer = Buffer([0; 512]);
    let mut returned = 0;
    // SAFETY: the buffer is aligned, and the length passed is its real length.
    let status = unsafe {
        FltGetVolumeProperties(
            objects.Volume,
            addr_of_mut!(buffer).cast(),
            size_of::<Buffer>() as u32,
            &mut returned,
        )
    };
    // The fixed part is filled in even when the names do not fit.
    if status < 0 && status != STATUS_BUFFER_OVERFLOW {
        return true;
    }
    // SAFETY: the buffer is larger than the fixed part and was zeroed.
    let properties = unsafe { &*addr_of_mut!(buffer).cast::<FLT_VOLUME_PROPERTIES>() };
    properties.DeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM
}

/// Renaming is checked against the protected files, the fences and the storage
/// rules first.
unsafe extern "C" fn before_information(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS {
    // SAFETY: the filter manager passes valid pointers for this operation.
    unsafe {
        if protect::moves_protected_file(data, &*objects)
            || fences::is_move_refused(data, &*objects)
        {
            return protect::refuse(data);
        }
        before_change(data, objects, completion)
    }
}

/// Runs before anything that can change a file's contents.
///
/// The remembered verdict is voided both before and after the change. Voiding it
/// only before would let a check that starts in between remember the old
/// contents.
unsafe extern "C" fn before_change(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS {
    // SAFETY: the filter manager passes valid pointers.
    let (objects, block) = unsafe { (&*objects, &*(*data).Iopb) };
    // A write to a file not yet tracked starts tracking it, so that a check
    // which begins during the write sees the change. Paging writes only flush
    // data that has already been seen, and must not allocate.
    let track = matches!(block.MajorFunction, MJ_WRITE | MJ_PREPARE_MDL_WRITE)
        && block.IrpFlags & IRP_PAGING_IO == 0;
    let stream = if track {
        Stream::get_or_create(objects)
    } else {
        Stream::get(objects)
    };
    match stream {
        Some(stream) => {
            stream.changed();
            // SAFETY: `after_change` always runs and takes the reference back.
            unsafe { *completion = stream.into_raw() };
            _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_WITH_CALLBACK
        }
        None => _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK,
    }
}

/// May run at a raised interrupt level, where touching nonpaged memory and
/// releasing a context are allowed and little else is.
unsafe extern "C" fn after_change(
    _data: PFLT_CALLBACK_DATA,
    _objects: PCFLT_RELATED_OBJECTS,
    completion: PVOID,
    _flags: FLT_POST_OPERATION_FLAGS,
) -> FLT_POSTOP_CALLBACK_STATUS {
    // SAFETY: `before_change` stored a referenced context here.
    let stream = unsafe { Stream::from_raw(completion) };
    stream.changed();
    _FLT_POSTOP_CALLBACK_STATUS::FLT_POSTOP_FINISHED_PROCESSING
}

/// Whether Windows was started with test-signing on. Any doubt counts as no.
fn test_signing_is_on() -> bool {
    const SYSTEM_CODE_INTEGRITY_INFORMATION: u32 = 103;
    const CODEINTEGRITY_OPTION_TESTSIGN: u32 = 0x02;
    let mut information = [size_of::<[u32; 2]>() as u32, 0u32];
    // SAFETY: the structure is two 32-bit values, the first being its size.
    let status = unsafe {
        ZwQuerySystemInformation(
            SYSTEM_CODE_INTEGRITY_INFORMATION,
            information.as_mut_ptr().cast(),
            size_of::<[u32; 2]>() as u32,
            null_mut(),
        )
    };
    status >= 0 && information[1] & CODEINTEGRITY_OPTION_TESTSIGN != 0
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Continuing after a broken assumption in the kernel risks corrupting data.
    let line = info.location().map_or(0, |location| location.line());
    // SAFETY: stops the computer; the code marks a crash started by a driver.
    unsafe { KeBugCheckEx(0xE2, 0x414C_4C57, u64::from(line), 0, 0) };
    #[allow(unreachable_code)]
    loop {
        let _: *const c_void = null();
    }
}
