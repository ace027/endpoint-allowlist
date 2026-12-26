//! Knows which files storage rules can be about: those on drives that people
//! plug in and those on network shares.
//!
//! What a rule says about a file is for the agent to judge. Without a rule, a
//! file costs nothing here but a look at one number.

use core::{
    ptr::null_mut,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

use driver_abi::*;

use crate::{AGENT, MODE, context::Drive, ffi::*, ports};

/// What there are rules about, as `OPEN_*` flags.
static LIMITS: AtomicU32 = AtomicU32::new(0);

pub fn set(command: &Command) {
    LIMITS.store(command.storage & OPEN_STORAGE, SeqCst);
}

/// What to ask about a file on this disk or share that is used like this.
pub fn uses(objects: &FLT_RELATED_OBJECTS, reads: bool, writes: bool) -> u32 {
    let limits = LIMITS.load(SeqCst);
    let mut wanted = 0;
    if reads {
        wanted |= limits & (OPEN_DRIVE_READ | OPEN_SHARE_READ);
    }
    if writes {
        wanted |= limits & (OPEN_DRIVE_WRITE | OPEN_SHARE_WRITE);
    }
    // SAFETY: always safe to call.
    let process = unsafe { PsGetCurrentProcessId() } as usize;
    // The agent has to look at a drive to tell what it is.
    if wanted == 0 || MODE.load(SeqCst) == MODE_OFF || process == AGENT.load(SeqCst) {
        return 0;
    }
    if crate::is_network(objects) {
        return wanted & (OPEN_SHARE_READ | OPEN_SHARE_WRITE);
    }
    let wanted = wanted & (OPEN_DRIVE_READ | OPEN_DRIVE_WRITE);
    if wanted != 0 && can_be_unplugged(objects) {
        wanted
    } else {
        0
    }
}

/// Asks once for each drive. One that nobody can tell about counts as yes.
fn can_be_unplugged(objects: &FLT_RELATED_OBJECTS) -> bool {
    let drive = Drive::get_or_create(objects.Instance);
    let mut kind = drive.as_ref().map_or(DRIVE_UNKNOWN, Drive::kind);
    if kind == DRIVE_UNKNOWN {
        kind = with_drive_name(objects, ports::ask_drive).unwrap_or(DRIVE_UNKNOWN);
        if let Some(drive) = &drive
            && kind != DRIVE_UNKNOWN
        {
            drive.remember(kind);
        }
    }
    kind != DRIVE_FIXED
}

/// Runs `use_name` with the kernel's name for the drive.
pub fn with_drive_name<T>(
    objects: &FLT_RELATED_OBJECTS,
    use_name: impl FnOnce(&[u16]) -> T,
) -> Option<T> {
    let mut units = [0u16; 128];
    let mut name = UNICODE_STRING {
        Length: 0,
        MaximumLength: size_of_val(&units) as u16,
        Buffer: units.as_mut_ptr(),
    };
    // SAFETY: the volume is live during a callback, and the buffer is as long as
    // stated.
    let status = unsafe { FltGetVolumeName(objects.Volume, &mut name, null_mut()) };
    (status >= 0).then(|| use_name(&units[..name.Length as usize / 2]))
}
