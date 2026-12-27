//! Puts messages on people's screens.

use std::{
    ptr::null_mut,
    sync::{Arc, Mutex},
    thread,
    time::Instant,
};

use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSSendMessageW};

use crate::{
    notice::{Notice, Seen},
    os::wide,
    run::lock,
};

/// How long a message stays if nobody closes it.
const SECONDS: u32 = 30;

/// The screen that a program belongs to, or `None` for the one that Windows' own
/// services have and nobody sees.
pub fn session_of(process: u64) -> Option<u32> {
    let mut session = 0;
    // SAFETY: plain numbers.
    let found = unsafe { ProcessIdToSessionId(process as u32, &mut session) } != 0;
    (found && session != 0).then_some(session)
}

/// Shows it unless there have been too many. Does not wait for anybody to close it.
pub fn show(seen: &Arc<Mutex<Seen>>, session: u32, notice: &Notice, program: &str) {
    if !lock(seen).may_show(session, &notice.host, Instant::now()) {
        return;
    }
    let (title, text) = (wide(notice.title()), wide(notice.text(program)));
    let seen = seen.clone();
    thread::spawn(move || {
        const MB_ICONINFORMATION: u32 = 0x40;
        // In bytes, and without the zero at the end.
        let size = |text: &[u16]| (size_of_val(text) - 2) as u32;
        let mut answer = 0;
        // SAFETY: the texts are as long as stated. The null handle means this computer.
        unsafe {
            WTSSendMessageW(
                null_mut(),
                session,
                title.as_ptr(),
                size(&title),
                text.as_ptr(),
                size(&text),
                MB_ICONINFORMATION,
                SECONDS,
                &mut answer,
                1,
            );
        }
        lock(&seen).closed(session);
    });
}
