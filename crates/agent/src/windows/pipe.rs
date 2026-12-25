//! How a command reaches the installed service: one question and one answer
//! over a named pipe that only SYSTEM and administrators can open.

use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr::null_mut,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use proto::sign::Purpose;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE},
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, PIPE_ACCESS_DUPLEX},
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    },
};

use crate::{
    os::{Permissions, wide},
    run::{Shared, log},
    state::Agent,
    task::Task,
};

const NAME: &str = r"\\.\pipe\EndpointAllowlist";
const MAX_QUESTION: u64 = 256 << 10;
const MAX_CONNECTIONS: u32 = 8;

#[derive(Serialize, Deserialize)]
enum Answer {
    Done(String),
    Failed(String),
}

/// Sends a task to the service. `None` means that there is no service.
pub fn ask(task: &Task) -> Result<Option<String>> {
    let started = Instant::now();
    let mut pipe = loop {
        match OpenOptions::new().read(true).write(true).open(NAME) {
            Ok(pipe) => break pipe,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && started.elapsed() < Duration::from_secs(10) =>
            {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error).context("reach the agent's service"),
        }
    };
    let mut question = serde_json::to_vec(task)?;
    question.push(b'\n');
    pipe.write_all(&question)?;
    let mut line = String::new();
    BufReader::new(pipe).read_line(&mut line)?;
    match serde_json::from_str(&line).context("read the service's answer")? {
        Answer::Done(text) => Ok(Some(text)),
        Answer::Failed(reason) => Err(anyhow!(reason)),
    }
}

pub fn serve(shared: &Arc<Shared>) -> Result<()> {
    let permissions = Permissions::administrators_only()?;
    // Fails if another program took the name first.
    let mut first = FILE_FLAG_FIRST_PIPE_INSTANCE;
    loop {
        let pipe = accept(&permissions, first)?;
        first = 0;
        let shared = shared.clone();
        thread::spawn(move || {
            if let Err(error) = converse(&shared, pipe) {
                log(format!("a command was cut off: {error:#}"));
            }
        });
    }
}

fn accept(permissions: &Permissions, first: u32) -> Result<File> {
    let name = wide(NAME);
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: permissions.as_ptr(),
        bInheritHandle: 0,
    };
    loop {
        // SAFETY: the name and permissions outlive the call, and the handle is
        // owned by the file from here on.
        let pipe = unsafe {
            let pipe = CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                MAX_CONNECTIONS,
                4096,
                4096,
                0,
                &security,
            );
            if pipe == INVALID_HANDLE_VALUE {
                let error = std::io::Error::last_os_error();
                // All connections are in use, so wait for one to end.
                if first == 0 && error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
                    thread::sleep(Duration::from_millis(100));
                    continue;
                }
                return Err(error).context("open the command pipe");
            }
            File::from_raw_handle(pipe)
        };
        // SAFETY: a live handle.
        let connected = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } != 0
            || std::io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32);
        ensure!(connected, std::io::Error::last_os_error());
        return Ok(pipe);
    }
}

fn converse(shared: &Shared, mut pipe: File) -> Result<()> {
    let mut line = String::new();
    BufReader::new((&pipe).take(MAX_QUESTION)).read_line(&mut line)?;
    let answer = match serde_json::from_str::<Task>(&line)
        .context("the command is not valid")
        .and_then(|task| perform(shared, &task))
    {
        Ok(text) => Answer::Done(text),
        Err(error) => Answer::Failed(format!("{error:#}")),
    };
    let mut raw = serde_json::to_vec(&answer)?;
    raw.push(b'\n');
    pipe.write_all(&raw)?;
    // Waits until the answer has been read; closing earlier would drop it.
    // SAFETY: a live handle.
    unsafe { FlushFileBuffers(pipe.as_raw_handle()) };
    Ok(())
}

fn perform(shared: &Shared, task: &Task) -> Result<String> {
    let Task::Unlock { code } = task else {
        return task.perform(&shared.dir, &shared.report());
    };
    Agent::use_code(&shared.dir, Purpose::Unlock, code)?;
    shared.unlock();
    log("tamper protection was unlocked with a code");
    let started = Instant::now();
    while shared.driver().protecting {
        if started.elapsed() > Duration::from_secs(10) {
            bail!("the code was right, but the driver did not switch protection off");
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok("tamper protection is off for one hour, or until the agent restarts\n".into())
}
