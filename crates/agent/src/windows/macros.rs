//! Turns Visual Basic macros off in Office, and back to how they were.
//!
//! This uses Microsoft's own policy, "Disable VBA for Office applications". Office does
//! the refusing, and reads the policy when one of its programs starts. The editions for
//! small companies ignore it, so while programs are blocked, the library that runs the
//! macros is refused as well.

use std::{io, path::Path, ptr::null_mut};

use anyhow::{Context, Result, ensure};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
    System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegDeleteKeyValueW, RegDeleteTreeW, RegGetValueW,
    },
};

use super::install::set_number;
use crate::os::wide;

/// Office 2013, and every Office since 2016.
const VERSIONS: [&str; 2] = ["15.0", "16.0"];
const VALUE: &str = "VBAOff";
const OFF: u32 = 1;
/// Remembers what was there before, for each version that this agent changed.
const BEFORE: &str = r"SOFTWARE\EndpointAllowlist\MacrosBefore";
const NOTHING: u32 = u32::MAX;

/// Whether this library runs Visual Basic macros. `recorded` is the name that its maker
/// gave it, which a copy under another name keeps.
pub fn is_engine(path: &Path, recorded: &str) -> bool {
    const ENGINE: &str = "VBE7.DLL";
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(ENGINE))
        || recorded.eq_ignore_ascii_case(ENGINE)
}

fn policy(version: &str) -> String {
    format!(r"SOFTWARE\Policies\Microsoft\Office\{version}\Common")
}

/// Changes nothing if all is as wanted, so it can be called again and again.
pub fn turn(off: bool) -> Result<()> {
    for version in VERSIONS {
        let key = policy(version);
        if off {
            // If it was off already, somebody else decides about it.
            let now = number(&key, VALUE)?;
            if now != Some(OFF) {
                set_number(BEFORE, version, now.unwrap_or(NOTHING)).context("remember")?;
                set_number(&key, VALUE, OFF).context("turn off")?;
            }
        } else if let Some(before) = number(BEFORE, version)? {
            match before {
                // Somebody changed it since then, even if to something odd.
                _ if !matches!(number(&key, VALUE), Ok(Some(OFF))) => {}
                NOTHING => done(
                    // SAFETY: the names end in zero.
                    unsafe {
                        let (key, value) = (wide(&key), wide(VALUE));
                        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr())
                    },
                )
                .context("put back")?,
                before => set_number(&key, VALUE, before).context("put back")?,
            }
        }
    }
    if !off {
        let key = wide(BEFORE);
        // SAFETY: the name ends in zero.
        done(unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, key.as_ptr()) }).context("forget")?;
    }
    Ok(())
}

fn number(key: &str, name: &str) -> Result<Option<u32>> {
    let (path, value) = (wide(key), wide(name));
    let mut number = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: the names end in zero, and the buffer has the stated size.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut number).cast(),
            &mut size,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    done(status).with_context(|| format!("read {name} in {key}"))?;
    Ok(Some(number))
}

fn done(status: u32) -> Result<()> {
    ensure!(
        [ERROR_SUCCESS, ERROR_FILE_NOT_FOUND].contains(&status),
        io::Error::from_raw_os_error(status as i32)
    );
    Ok(())
}
