//! The connection to the kernel driver.

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    net::IpAddr,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    slice,
};

use anyhow::{Result, bail, ensure};
use driver_abi::*;
use proto::fence;
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_SEQUENTIAL_ONLY, FILE_SYNCHRONOUS_IO_NONALERT,
        NtCreateFile,
    },
};
use windows_sys::Win32::{
    Foundation::{ERROR_IO_PENDING, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING},
    Storage::{
        FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_SEQUENTIAL_SCAN,
            FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            GetFileInformationByHandle,
        },
        InstallableFileSystems::{
            FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER, FilterConnectCommunicationPort,
            FilterGetMessage, FilterReplyMessage,
        },
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, IO_STATUS_BLOCK, OVERLAPPED},
        Threading::CreateEventW,
    },
};

use super::people;
use crate::{names, os::wide};

/// "The request was accepted and is still waiting", as this library reports it.
const HRESULT_IO_PENDING: i32 = (0x8007_0000 | ERROR_IO_PENDING) as i32;

#[repr(C)]
struct Incoming {
    header: FILTER_MESSAGE_HEADER,
    /// The command line stays empty for most questions.
    start: StartRequest,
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
    /// The command line of a program that is starting, if there is one. For
    /// [`ASK_VISIT`], what [`Self::sent`] reads.
    pub command: Option<Vec<u16>>,
}

/// What an answer tells about the process.
#[derive(Clone, Copy, Default)]
pub struct About {
    /// The kind of script host. For a drive, its kind.
    pub host: u32,
    /// The fences around it.
    pub fences: u64,
    /// The exceptions from network rules that name its program.
    pub exempt: u64,
}

/// Connects with a command, and with the entries `T` that belong to it. Those
/// must be plain integers without gaps.
fn connect<T>(port: &str, command: Command, entries: &[T]) -> Result<OwnedHandle> {
    let port = wide(port);
    let command = Command {
        version: ABI_VERSION,
        count: entries.len() as u32,
        ..command
    };
    // SAFETY: both are plain integers without gaps, read as bytes.
    let context = unsafe {
        let command =
            slice::from_raw_parts((&raw const command).cast::<u8>(), size_of::<Command>());
        let entries = slice::from_raw_parts(entries.as_ptr().cast::<u8>(), size_of_val(entries));
        [command, entries].concat()
    };
    let mut handle = null_mut();
    // SAFETY: the name and context outlive the call, and the handle is owned
    // from here on.
    unsafe {
        let status = FilterConnectCommunicationPort(
            port.as_ptr(),
            0,
            context.as_ptr().cast(),
            u16::try_from(context.len())?,
            null(),
            &mut handle,
        );
        ensure!(status >= 0, "{}", std::io::Error::from_raw_os_error(status));
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

/// The number that a file has on its disk.
pub fn file_index(file: &File) -> Option<u64> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: a live handle and a local.
    let read = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) };
    let index = u64::from(information.nFileIndexHigh) << 32 | u64::from(information.nFileIndexLow);
    (read != 0).then_some(index)
}

/// The form of a kernel path that ordinary Windows functions accept.
pub fn global(path: &Path) -> PathBuf {
    let mut name = OsString::from(r"\\?\GLOBALROOT");
    name.push(path);
    name.into()
}

/// Opens a file by the kernel's name for it, to read what `process` uses.
///
/// Often only that person may open a file on a network share, and not the computer. The
/// share can also have another drive letter, or none, for everybody else.
pub fn open_for(process: u64, path: &Path) -> io::Result<File> {
    if names::is_on_share(&path.to_string_lossy())
        && let Some(Ok(file)) = people::acting_as(process, || open_exactly(path))
    {
        return Ok(file);
    }
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN)
        .open(global(path))
}

/// Opens a file by the kernel's name for it, without the `\\?\GLOBALROOT` that all other
/// ways need. Anybody can give that name another meaning for themselves.
fn open_exactly(path: &Path) -> io::Result<File> {
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    let length = u16::try_from(name.len() * 2).map_err(|_| io::ErrorKind::InvalidFilename)?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let what = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut file = null_mut();
    let mut result = IO_STATUS_BLOCK::default();
    // SAFETY: the name and everything else live until the call returns, and the handle
    // is owned from then on.
    unsafe {
        let status = NtCreateFile(
            &mut file,
            FILE_GENERIC_READ,
            &what,
            &mut result,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_SEQUENTIAL_ONLY | FILE_OPEN_FOR_BACKUP_INTENT,
            null(),
            0,
        );
        if status < 0 {
            return Err(io::Error::from_raw_os_error(
                RtlNtStatusToDosError(status) as i32
            ));
        }
        Ok(File::from_raw_handle(file))
    }
}

impl Driver {
    pub fn connect() -> Result<Self> {
        connect::<u8>(VERDICT_PORT, Command::default(), &[]).map(Self)
    }

    /// Sets whether the driver blocks, whether it guards the agent and what the
    /// fences limit, and makes it forget earlier answers.
    pub fn set(&self, settings: Command) -> Result<()> {
        let settings = Command {
            kind: COMMAND_SETTINGS,
            ..settings
        };
        connect::<u8>(CONTROL_PORT, settings, &[]).map(drop)
    }

    /// Replaces the addresses that the fences allow. This fails while Windows'
    /// network filter is still starting.
    pub fn limit_network(&self, settings: Command, ranges: &[Range]) -> Result<()> {
        let settings = Command {
            kind: COMMAND_NETWORK,
            ..settings
        };
        connect(CONTROL_PORT, settings, ranges).map(drop)
    }

    /// Replaces the network rules. This can fail like [`Self::limit_network`].
    pub fn set_rules(&self, command: Command, targets: &[Target]) -> Result<()> {
        let command = Command {
            kind: COMMAND_RULES,
            ..command
        };
        connect(CONTROL_PORT, command, targets).map(drop)
    }

    /// Says whether there are web rules, and whether any can refuse. This can fail
    /// like [`Self::limit_network`].
    pub fn look_at_visits(&self, look: bool, refusing: bool) -> Result<()> {
        let command = Command {
            kind: COMMAND_WEB,
            network: look.into(),
            held: refusing.into(),
            ..Command::default()
        };
        connect::<u8>(CONTROL_PORT, command, &[]).map(drop)
    }

    pub fn tell_processes(&self, processes: &[Process]) -> Result<()> {
        let command = Command {
            kind: COMMAND_PROCESSES,
            ..Command::default()
        };
        connect(CONTROL_PORT, command, processes).map(drop)
    }

    /// Waits for the next question. Several threads may wait at once.
    pub fn next(&self) -> Result<Question> {
        let mut message = Box::<Incoming>::new_uninit();
        // Each wait has an event of its own. Without one, Windows signals the
        // shared handle, and every waiting thread wakes for any one message.
        // SAFETY: the buffer and the overlapped record stay in place until the
        // request has finished, and every byte pattern is a valid message.
        unsafe {
            message.as_mut_ptr().write_bytes(0, 1);
            let event = CreateEventW(null(), 1, 0, null());
            ensure!(!event.is_null(), "{}", std::io::Error::last_os_error());
            let event = OwnedHandle::from_raw_handle(event);
            let mut waiting = OVERLAPPED {
                hEvent: event.as_raw_handle(),
                ..Default::default()
            };
            let status = FilterGetMessage(
                self.0.as_raw_handle(),
                message.as_mut_ptr().cast(),
                size_of::<Incoming>() as u32,
                &mut waiting,
            );
            if status == HRESULT_IO_PENDING {
                let mut length = 0;
                let done = GetOverlappedResult(self.0.as_raw_handle(), &waiting, &mut length, 1);
                ensure!(done != 0, "{}", std::io::Error::last_os_error());
            } else {
                ensure!(status >= 0, "{}", std::io::Error::from_raw_os_error(status));
            }
            let message = message.assume_init();
            let request = message.start.request;
            let length = (request.command_units as usize).min(MAX_COMMAND_UNITS);
            let known = match request.ask {
                ASK_START => request.flags & FLAG_NO_COMMAND == 0,
                ask => ask == ASK_VISIT,
            };
            Ok(Question {
                id: message.header.MessageId,
                request,
                command: known.then(|| message.start.command[..length].to_vec()),
            })
        }
    }

    /// Makes every thread inside [`Self::next`] return an error.
    pub fn stop_waiting(&self) {
        // SAFETY: a live handle; cancelling when nothing waits does nothing.
        unsafe { CancelIoEx(self.0.as_raw_handle(), null()) };
    }

    /// The driver may have given up waiting, so a failure here is not an error.
    pub fn answer(&self, question: &Question, allow: bool, about: About) {
        let message = Outgoing {
            header: FILTER_REPLY_HEADER {
                Status: 0,
                MessageId: question.id,
            },
            reply: VerdictReply {
                version: ABI_VERSION,
                verdict: if allow { VERDICT_ALLOW } else { VERDICT_DENY },
                host: about.host,
                reserved: 0,
                fences: about.fences,
                exempt: about.exempt,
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
    /// What a program has sent over a connection so far.
    pub fn sent(&self) -> Vec<u8> {
        let units = self.command.iter().flatten();
        let mut sent: Vec<u8> = units.flat_map(|unit| unit.to_ne_bytes()).collect();
        sent.truncate(self.request.other as usize);
        sent
    }

    /// The other computer of a connection, and the port.
    pub fn address(&self) -> (IpAddr, u16) {
        let mut bytes = [0; 16];
        for (pair, unit) in bytes.as_chunks_mut().0.iter_mut().zip(self.request.path) {
            *pair = unit.to_ne_bytes();
        }
        let address = fence::address(u128::from_ne_bytes(bytes));
        (address, self.request.section as u16)
    }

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
        if self.request.flags & FLAG_LINK != 0 {
            bail!("a link with a script's name");
        }
        let file = open_for(self.request.process_id, path)?;
        if self.request.flags & FLAG_FILE_INDEX != 0 {
            ensure!(
                file_index(&file) == Some(self.request.file_index),
                "the path now leads to a different file"
            );
        } else {
            bail!("the file has no identity to check");
        }
        Ok(file)
    }
}
