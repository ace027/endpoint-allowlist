//! Generated bindings, plus the few constants that the headers define with
//! casts that the generator cannot evaluate.
#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code,
    unused_imports,
    unsafe_op_in_unsafe_fn,
    improper_ctypes,
    clippy::all
)]

include!(concat!(env!("OUT_DIR"), "/filter.rs"));

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_REPARSE: NTSTATUS = 0x104;
pub const STATUS_TIMEOUT: NTSTATUS = 0x102;
pub const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005_u32 as i32;
pub const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
pub const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as i32;
pub const STATUS_PORT_DISCONNECTED: NTSTATUS = 0xC000_0037_u32 as i32;
pub const STATUS_DEVICE_BUSY: NTSTATUS = 0x8000_0011_u32 as i32;
pub const STATUS_REVISION_MISMATCH: NTSTATUS = 0xC000_0059_u32 as i32;
pub const STATUS_FLT_DO_NOT_ATTACH: NTSTATUS = 0xC01C_000F_u32 as i32;
pub const STATUS_FLT_DO_NOT_DETACH: NTSTATUS = 0xC01C_0010_u32 as i32;

pub const MJ_CREATE: u8 = 0x00;
pub const MJ_WRITE: u8 = 0x04;
pub const MJ_SET_INFORMATION: u8 = 0x06;
pub const MJ_FILE_SYSTEM_CONTROL: u8 = 0x0d;
pub const MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION: u8 = 0xff;
pub const MJ_PREPARE_MDL_WRITE: u8 = 0xef;
pub const MJ_OPERATION_END: u8 = 0x80;

#[link(name = "ntoskrnl")]
unsafe extern "system" {
    /// Exported by the kernel. Documented for user mode under the name
    /// `NtQuerySystemInformation`.
    pub fn ZwQuerySystemInformation(
        class: u32,
        information: *mut core::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> NTSTATUS;
}

/// The linker expects this symbol in anything that mentions floating point.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// Rust's core library was compiled with unwinding and refers to this. The
/// driver is built to abort on panic, so nothing ever calls it.
#[unsafe(no_mangle)]
pub extern "system" fn __CxxFrameHandler3() -> i32 {
    0
}
