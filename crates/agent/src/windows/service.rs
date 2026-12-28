//! Running as a Windows service.

use std::{
    ptr::null,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::{Result, ensure};
use windows_sys::{
    Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
        StartServiceCtrlDispatcherW,
    },
    core::PWSTR,
};

use super::{install, pipe, rights};
use crate::{
    hosts,
    os::wide,
    run::{Shared, keep_checking_in, log, log_to, start},
};

static STOP: AtomicBool = AtomicBool::new(false);
/// The status handle, kept as a number because it is only an identifier.
static STATUS: OnceLock<usize> = OnceLock::new();

const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

/// Hands this thread to the service manager until the service stops.
pub fn run() -> Result<()> {
    let mut name = wide(install::AGENT);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends in an empty entry and outlives the call.
    let ran = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    ensure!(ran != 0, std::io::Error::last_os_error());
    Ok(())
}

unsafe extern "system" fn main(_count: u32, _arguments: *mut PWSTR) {
    let name = wide(install::AGENT);
    // SAFETY: the name ends in zero and the handler lives for good.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let _ = STATUS.set(handle as usize);

    let folder = install::folder().join("data");
    log_to(folder.join("agent.log"));
    let shared = match start(&folder, true) {
        Ok(shared) => shared,
        Err(error) => {
            log(format!("the agent did not start: {error:#}"));
            // Ending without saying "stopped" makes Windows start it again.
            std::process::exit(1);
        }
    };
    log("the service started");
    let checking = shared.clone();
    thread::spawn(move || keep_checking_in(&checking));
    let listening = shared.clone();
    thread::spawn(move || {
        if let Err(error) = pipe::serve(&listening) {
            log(format!("commands are not available: {error:#}"));
        }
    });
    let listening = shared.clone();
    thread::spawn(move || {
        if let Err(error) = rights::serve(&listening) {
            log(format!("nobody can get administrator rights: {error:#}"));
        }
    });
    wait_for_stop(&shared);
    if let Err(error) = hosts::close() {
        log(format!("names still lead to this computer: {error:#}"));
    }
    log("the service stopped");
    report(SERVICE_STOPPED, 0);
    std::process::exit(0);
}

/// Offers to stop only while protection is off, so the service manager itself
/// turns other requests down.
fn wait_for_stop(shared: &Shared) {
    let mut offered = None;
    while !STOP.load(Ordering::SeqCst) {
        let judge = shared.judge();
        let locked = shared.driver().protecting || shared.wants_protection(&judge);
        if offered != Some(!locked) {
            offered = Some(!locked);
            report(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_SHUTDOWN | if locked { 0 } else { SERVICE_ACCEPT_STOP },
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn report(state: u32, accepts: u32) {
    let Some(handle) = STATUS.get() else { return };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepts,
        ..Default::default()
    };
    // SAFETY: the handle came from the service manager and is never closed.
    unsafe { SetServiceStatus(*handle as SERVICE_STATUS_HANDLE, &status) };
}

unsafe extern "system" fn control(
    control: u32,
    _kind: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP.store(true, Ordering::SeqCst);
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}
