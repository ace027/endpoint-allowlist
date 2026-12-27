//! Reads the environment variables of a program that is just starting.

use std::{
    ffi::c_void,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
};

use anyhow::{Result, ensure};
use windows_sys::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation},
    Win32::System::{
        Diagnostics::Debug::ReadProcessMemory,
        Threading::{
            OpenProcess, PROCESS_BASIC_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_VM_READ,
        },
    },
};

/// Where a 64-bit process keeps these. Windows does not document the last two, but
/// debuggers depend on them. A 32-bit program on 64-bit Windows has them as well.
const PARAMETERS_IN_PEB: usize = 0x20;
const ENVIRONMENT_IN_PARAMETERS: usize = 0x80;
const LENGTH_IN_PARAMETERS: usize = 0x3F0;
const MAX_LENGTH: usize = 4 << 20;

pub fn read(process: u64) -> Result<Vec<(String, String)>> {
    let failed = || std::io::Error::last_os_error();
    // SAFETY: the handle is owned from here on, and the record is as long as stated.
    let (process, peb) = unsafe {
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ;
        let handle = OpenProcess(access, 0, u32::try_from(process)?);
        ensure!(!handle.is_null(), "{}", failed());
        let handle = OwnedHandle::from_raw_handle(handle);
        let mut information = PROCESS_BASIC_INFORMATION::default();
        let status = NtQueryInformationProcess(
            handle.as_raw_handle(),
            ProcessBasicInformation,
            (&raw mut information).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            null_mut(),
        );
        ensure!(status >= 0, "status {status:#x}");
        (handle, information.PebBaseAddress as usize)
    };
    let copy = |from: usize, length: usize| -> Result<Vec<u8>> {
        let mut bytes = vec![0; length];
        let mut done = 0;
        // SAFETY: the buffer is as long as stated, and a wrong address in the other
        // process only makes the call fail.
        let read = unsafe {
            ReadProcessMemory(
                process.as_raw_handle(),
                from as *const c_void,
                bytes.as_mut_ptr().cast(),
                length,
                &mut done,
            )
        };
        ensure!(read != 0 && done == length, "{}", failed());
        Ok(bytes)
    };
    let number = |from: usize| -> Result<usize> {
        let bytes = copy(from, size_of::<usize>())?;
        Ok(usize::from_ne_bytes(bytes.as_slice().try_into()?))
    };
    let parameters = number(peb + PARAMETERS_IN_PEB)?;
    let length = number(parameters + LENGTH_IN_PARAMETERS)?;
    ensure!(length <= MAX_LENGTH, "too many environment variables");
    let block = copy(number(parameters + ENVIRONMENT_IN_PARAMETERS)?, length)?;
    let units: Vec<u16> = block
        .as_chunks()
        .0
        .iter()
        .map(|pair| u16::from_ne_bytes(*pair))
        .collect();
    Ok(units
        .split(|unit| *unit == 0)
        .take_while(|variable| !variable.is_empty())
        .filter_map(|variable| {
            let text = String::from_utf16_lossy(variable);
            // Windows keeps some of its own with a name that begins with "=".
            let (name, value) = text.split_once('=')?;
            Some((name.to_owned(), value.to_owned()))
        })
        .collect())
}
