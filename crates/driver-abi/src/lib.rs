//! Messages exchanged between the kernel driver and the agent.
//!
//! Both sides are built from this one file, so the layouts cannot drift apart
//! without a version bump. Every field is a plain integer, so any byte pattern
//! is a valid value and nothing here needs parsing in the kernel.
#![no_std]

/// Raised whenever a layout below changes. The driver refuses an agent that
/// was built for a different version.
pub const ABI_VERSION: u32 = 2;

/// The port on which the driver asks for verdicts.
pub const VERDICT_PORT: &str = "\\EndpointAllowlistVerdict";
/// The port on which the agent changes the driver's mode. A command is carried
/// by the act of connecting, because the filter manager copies the connection
/// context into kernel memory first. The usual message path hands the driver a
/// raw user-mode pointer, which needs structured exception handling to read
/// safely, and Rust has none.
pub const CONTROL_PORT: &str = "\\EndpointAllowlistControl";

/// Longest path sent to the agent, in UTF-16 units. Windows allows 32,767, but
/// longer paths than this are reported as truncated and never allowed.
pub const MAX_PATH_UNITS: usize = 1024;

/// How long the driver waits for a verdict.
pub const VERDICT_TIMEOUT_SECONDS: i64 = 30;

/// The driver asks nothing and blocks nothing.
pub const MODE_OFF: u32 = 0;
/// The driver asks the agent but never blocks, whatever the answer.
pub const MODE_MONITOR: u32 = 1;
/// The driver blocks what the agent denies.
pub const MODE_ENFORCE: u32 = 2;

pub const VERDICT_ALLOW: u32 = 1;
pub const VERDICT_DENY: u32 = 2;

/// The path did not fit in the request.
pub const FLAG_PATH_TRUNCATED: u32 = 1;
/// The file is on a network share, so its verdict is never cached.
pub const FLAG_NETWORK: u32 = 2;
/// The driver could not read the file's name.
pub const FLAG_NO_PATH: u32 = 4;
/// `file_index` holds the file's identity.
pub const FLAG_FILE_INDEX: u32 = 8;
/// The file was opened inside a file system transaction, so other processes,
/// the agent included, may see different contents. Never allowed.
pub const FLAG_TRANSACTED: u32 = 16;

/// Asked before a file is mapped as executable code.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VerdictRequest {
    pub version: u32,
    pub flags: u32,
    pub process_id: u64,
    /// The file's 64-bit index on its volume. The agent opens the file by path
    /// and must confirm it reached the same file.
    pub file_index: u64,
    pub path_units: u32,
    /// The page protection and section flags Windows was asked for, combined.
    /// For the log only.
    pub section: u32,
    pub path: [u16; MAX_PATH_UNITS],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VerdictReply {
    pub version: u32,
    pub verdict: u32,
}

/// Passed as the connection context on both ports. On the verdict port only
/// `version` counts, and the driver starts in [`MODE_MONITOR`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Hello {
    pub version: u32,
    pub mode: u32,
    /// 1 to stop administrators from switching the protection off, or 0.
    pub protect: u32,
}

const _: () = assert!(size_of::<VerdictRequest>() == 32 + MAX_PATH_UNITS * 2);
const _: () = assert!(size_of::<VerdictReply>() == 8);
const _: () = assert!(size_of::<Hello>() == 12);
