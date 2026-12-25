//! The connection to the kernel driver.

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};

use anyhow::{Result, bail, ensure};
use driver_abi::*;
use windows_sys::Win32::Storage::{
    FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_SEQUENTIAL_SCAN,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    },
    InstallableFileSystems::{
        FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER, FilterConnectCommunicationPort,
        FilterGetMessage, FilterReplyMessage,
    },
};

use crate::os::wide;

#[repr(C)]
struct Incoming {
    header: FILTER_MESSAGE_HEADER,
    request: VerdictRequest,
}

#[repr(C)]
struct Outgoing {
    header: FILTER_REPLY_HEADER,
    reply: VerdictReply,
}

/// While this is open, the driver asks this process about every program and
/// library. When it closes, however that happens, the driver stops.
pub struct Driver(OwnedHandle);

/// One question from the driver.
pub struct Question {
    id: u64,
    pub request: VerdictRequest,
}

fn connect(port: &str, mode: u32) -> Result<OwnedHandle> {
    let port = wide(port);
    let hello = Hello {
        version: ABI_VERSION,
        mode,
    };
    let mut handle = null_mut();
    // SAFETY: the name and context outlive the call, and the handle is owned
    // from here on.
    unsafe {
        let status = FilterConnectCommunicationPort(
            port.as_ptr(),
            0,
            (&raw const hello).cast(),
            size_of::<Hello>() as u16,
            null(),
            &mut handle,
        );
        ensure!(status >= 0, "{}", std::io::Error::from_raw_os_error(status));
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

impl Driver {
    pub fn connect() -> Result<Self> {
        connect(VERDICT_PORT, MODE_MONITOR).map(Self)
    }

    /// Sets whether the driver blocks, and makes it forget earlier answers.
    pub fn set_mode(&self, enforce: bool) -> Result<()> {
        let mode = if enforce { MODE_ENFORCE } else { MODE_MONITOR };
        connect(CONTROL_PORT, mode).map(drop)
    }

    /// Waits for the next question. Several threads may wait at once.
    pub fn next(&self) -> Result<Question> {
        let mut message = Box::<Incoming>::new_uninit();
        // SAFETY: the buffer is as long as stated, and every byte pattern is a
        // valid message once the call has filled it.
        unsafe {
            message.as_mut_ptr().write_bytes(0, 1);
            let status = FilterGetMessage(
                self.0.as_raw_handle(),
                message.as_mut_ptr().cast(),
                size_of::<Incoming>() as u32,
                null_mut(),
            );
            ensure!(status >= 0, "{}", std::io::Error::from_raw_os_error(status));
            let message = message.assume_init();
            Ok(Question {
                id: message.header.MessageId,
                request: message.request,
            })
        }
    }

    /// The driver may have given up waiting, so a failure here is not an error.
    pub fn answer(&self, question: &Question, allow: bool) {
        let message = Outgoing {
            header: FILTER_REPLY_HEADER {
                Status: 0,
                MessageId: question.id,
            },
            reply: VerdictReply {
                version: ABI_VERSION,
                verdict: if allow { VERDICT_ALLOW } else { VERDICT_DENY },
            },
        };
        // SAFETY: the message is as long as stated.
        unsafe {
            FilterReplyMessage(
                self.0.as_raw_handle(),
                (&raw const message).cast(),
                size_of::<Outgoing>() as u32,
            )
        };
    }
}

impl Question {
    /// The file's name as people know it, if the driver could tell.
    pub fn path(&self) -> Option<PathBuf> {
        if self.request.flags & (FLAG_NO_PATH | FLAG_PATH_TRUNCATED) != 0 {
            return None;
        }
        let length = (self.request.path_units as usize).min(MAX_PATH_UNITS);
        Some(OsString::from_wide(&self.request.path[..length]).into())
    }

    /// Opens the file being asked about, and makes sure it is the same one.
    pub fn open(&self, path: &Path) -> Result<File> {
        if self.request.flags & FLAG_TRANSACTED != 0 {
            bail!("opened inside a transaction");
        }
        let mut name = OsString::from(r"\\?\GLOBALROOT");
        name.push(path);
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN)
            .open(name)?;
        if self.request.flags & FLAG_FILE_INDEX != 0 {
            let mut information = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: a live handle and a local.
            let read =
                unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) };
            let index =
                u64::from(information.nFileIndexHigh) << 32 | u64::from(information.nFileIndexLow);
            ensure!(
                read != 0 && index == self.request.file_index,
                "the path now leads to a different file"
            );
        } else {
            bail!("the file has no identity to check");
        }
        Ok(file)
    }
}
