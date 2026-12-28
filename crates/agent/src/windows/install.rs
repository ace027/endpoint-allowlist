//! Puts the driver and the agent on a computer, and takes them off again.

use std::{
    fs, io,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_SERVICE_CONTROL, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
    },
    Storage::{
        FileSystem::{DELETE, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
        InstallableFileSystems::FilterUnload,
    },
    System::{
        Registry::{HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, RegSetKeyValueW},
        Services::*,
    },
};

use super::{macros, pipe};
use crate::{
    hosts,
    os::{enable_privilege, wide},
    sync::{Enrollment, enroll},
    task::Task,
};

pub const AGENT: &str = "allowlist-agent";
const DRIVER: &str = "allowlist";
const ALTITUDE: &str = "385210.4711";
const WAIT: Duration = Duration::from_secs(30);

#[derive(clap::Args)]
pub struct Options {
    /// The server's address.
    #[arg(long)]
    server: String,
    /// CA certificates as PEM, if the server uses a private CA.
    #[arg(long)]
    ca: Option<PathBuf>,
    #[arg(long, env = "ALLOWLIST_TOKEN", hide_env_values = true)]
    token: String,
    /// This is a throwaway test computer. Required in this version.
    #[arg(long)]
    lab: bool,
    /// The driver, if it is not next to this program.
    #[arg(long)]
    driver: Option<PathBuf>,
}

/// Program and data share one folder of their own, because the driver protects
/// the folder that the agent's program is in.
pub fn folder() -> PathBuf {
    let programs = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    Path::new(&programs).join("EndpointAllowlist")
}

fn driver_file() -> PathBuf {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Path::new(&windows).join(r"System32\drivers\allowlist.sys")
}

pub fn install(options: &Options) -> Result<()> {
    ensure!(
        options.lab,
        "this version installs only on throwaway test computers; add --lab if this is one"
    );
    let manager = Manager::open()?;
    ensure!(
        !folder().exists() && manager.find(AGENT)?.is_none() && manager.find(DRIVER)?.is_none(),
        "it is already installed, or an earlier removal is waiting for a restart"
    );
    add_everything(options, &manager).inspect_err(|_| {
        // The first problem is the one worth showing.
        if let Err(error) = remove_everything(&manager) {
            eprintln!("cleaning up was not complete: {error:#}");
        }
    })?;
    println!("installed and running");
    Ok(())
}

fn add_everything(options: &Options, manager: &Manager) -> Result<()> {
    let own = std::env::current_exe()?;
    let driver = match &options.driver {
        Some(path) => path.clone(),
        None => own.with_file_name("allowlist.sys"),
    };
    let (folder, data) = (folder(), folder().join("data"));
    fs::create_dir(&folder)?;
    let program = folder.join("allowlist-agent.exe");
    fs::copy(&own, &program).context("copy the agent")?;

    let ca_file = options.ca.as_ref().map(|_| data.join("ca.pem"));
    if let (Some(from), Some(to)) = (&options.ca, &ca_file) {
        fs::create_dir(&data)?;
        fs::copy(from, to).context("copy the CA file")?;
    }
    enroll(
        &data,
        Enrollment {
            server: options.server.clone(),
            ca_file,
            token: options.token.clone(),
            lab: options.lab,
        },
    )
    .context("enroll")?;

    fs::copy(&driver, driver_file())
        .with_context(|| format!("copy the driver from {}", driver.display()))?;
    let service = manager.create(&New {
        name: DRIVER,
        shown: "Endpoint allowlist driver",
        kind: SERVICE_FILE_SYSTEM_DRIVER,
        // Loads early with Windows, but not in Safe Mode, which is the way back
        // if the driver ever stops Windows from starting.
        start: SERVICE_SYSTEM_START,
        program: r"system32\drivers\allowlist.sys",
        group: "FSFilter Activity Monitor",
        needs: "FltMgr",
    })?;
    // Windows 11 24H2 and Server 2025 read the second place, older ones the first.
    for place in ["Instances", r"Parameters\Instances"] {
        let place = format!(r"SYSTEM\CurrentControlSet\Services\{DRIVER}\{place}");
        set_text(&place, "DefaultInstance", "Default")?;
        set_text(&format!(r"{place}\Default"), "Altitude", ALTITUDE)?;
        set_number(&format!(r"{place}\Default"), "Flags", 0)?;
    }
    service.start().context("load the driver")?;

    let service = manager.create(&New {
        name: AGENT,
        shown: "Endpoint allowlist agent",
        kind: SERVICE_WIN32_OWN_PROCESS,
        start: SERVICE_AUTO_START,
        program: &format!("\"{}\" service", program.display()),
        group: "",
        needs: DRIVER,
    })?;
    service.restart_after_a_crash()?;
    service.start().context("start the agent")?;
    service.wait_until(SERVICE_RUNNING)
}

pub fn uninstall(code: Option<String>) -> Result<()> {
    if let Some(code) = code {
        ensure!(
            pipe::ask(&Task::Unlock { code })?.is_some(),
            "the agent's service is not running"
        );
    }
    remove_everything(&Manager::open()?)?;
    println!("removed");
    Ok(())
}

fn remove_everything(manager: &Manager) -> Result<()> {
    if let Some(service) = manager.find(AGENT)? {
        service.stop()?;
        service.delete()?;
    }
    // The driver has to go even if this fails.
    let macros = macros::turn(false)
        .context("everything else is removed, but not the setting that turns macros off in Office");
    let hosts = hosts::close()
        .context("everything else is removed, but not the agent's lines in the hosts file");
    let left = macros.and(hosts);
    if let Some(service) = manager.find(DRIVER)? {
        if service.state()? != SERVICE_STOPPED {
            unload_driver()?;
            service.wait_until(SERVICE_STOPPED)?;
        }
        service.delete()?;
    }
    remove(&driver_file(), |path| fs::remove_file(path))?;

    let folder = folder();
    let own = std::env::current_exe()?;
    if !own.starts_with(&folder) {
        remove(&folder, |path| fs::remove_dir_all(path))?;
        return left;
    }
    // A running program cannot delete itself, so Windows does it at the next
    // start. Everything else goes now.
    remove(&folder.join("data"), |path| fs::remove_dir_all(path))?;
    for path in [&own, &folder] {
        let path = wide(path);
        // SAFETY: the path ends in zero; no new name means "delete".
        let queued = unsafe { MoveFileExW(path.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
        ensure!(queued != 0, io::Error::last_os_error());
    }
    println!("the last file goes when the computer restarts");
    left
}

fn remove(path: &Path, delete: impl Fn(&Path) -> io::Result<()>) -> Result<()> {
    match delete(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

fn unload_driver() -> Result<()> {
    enable_privilege("SeLoadDriverPrivilege")?;
    let name = wide(DRIVER);
    // SAFETY: the name ends in zero.
    let status = unsafe { FilterUnload(name.as_ptr()) };
    ensure!(
        status >= 0,
        "unload the driver: {}",
        io::Error::from_raw_os_error(status)
    );
    Ok(())
}

fn set_value(key: &str, name: &str, kind: u32, data: &[u8]) -> Result<()> {
    let (key, name) = (wide(key), wide(name));
    // SAFETY: the names end in zero, and the length is the data's own.
    let status = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            kind,
            data.as_ptr().cast(),
            data.len() as u32,
        )
    };
    ensure!(status == 0, io::Error::from_raw_os_error(status as i32));
    Ok(())
}

fn set_text(key: &str, name: &str, text: &str) -> Result<()> {
    let data: Vec<u8> = wide(text).into_iter().flat_map(u16::to_le_bytes).collect();
    set_value(key, name, REG_SZ, &data)
}

pub fn set_number(key: &str, name: &str, number: u32) -> Result<()> {
    set_value(key, name, REG_DWORD, &number.to_le_bytes())
}

/// A handle to the service manager or to one service.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by this program and closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

struct Manager(Handle);
struct Service(Handle);

struct New<'a> {
    name: &'a str,
    shown: &'a str,
    kind: u32,
    start: u32,
    program: &'a str,
    group: &'a str,
    needs: &'a str,
}

const RIGHTS: u32 =
    SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | DELETE;

impl Manager {
    fn open() -> Result<Self> {
        // SAFETY: null names mean this computer and the usual database.
        let handle = unsafe {
            OpenSCManagerW(
                null(),
                null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error())
                .context("open the service manager; run this as an administrator");
        }
        Ok(Self(Handle(handle)))
    }

    fn find(&self, name: &str) -> Result<Option<Service>> {
        let name = wide(name);
        // SAFETY: a live handle and a name that ends in zero.
        let handle = unsafe { OpenServiceW(self.0.0, name.as_ptr(), RIGHTS) };
        if !handle.is_null() {
            return Ok(Some(Service(Handle(handle))));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(None);
        }
        Err(error).context("open the service")
    }

    fn create(&self, new: &New) -> Result<Service> {
        let [name, shown, program, group] = [new.name, new.shown, new.program, new.group].map(wide);
        // This list ends in an empty entry.
        let mut needs = wide(new.needs);
        needs.push(0);
        // SAFETY: every text ends in zero and outlives the call.
        let handle = unsafe {
            CreateServiceW(
                self.0.0,
                name.as_ptr(),
                shown.as_ptr(),
                RIGHTS,
                new.kind,
                new.start,
                SERVICE_ERROR_NORMAL,
                program.as_ptr(),
                if new.group.is_empty() {
                    null()
                } else {
                    group.as_ptr()
                },
                null_mut(),
                needs.as_ptr(),
                null(),
                null(),
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("create the {} service", new.name));
        }
        Ok(Service(Handle(handle)))
    }
}

impl Service {
    fn start(&self) -> Result<()> {
        // SAFETY: a live handle, and no arguments.
        let started = unsafe { StartServiceW(self.0.0, 0, null()) };
        ensure!(started != 0, io::Error::last_os_error());
        Ok(())
    }

    fn state(&self) -> Result<u32> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: a live handle and a local.
        let read = unsafe { QueryServiceStatus(self.0.0, &mut status) };
        ensure!(read != 0, io::Error::last_os_error());
        Ok(status.dwCurrentState)
    }

    fn wait_until(&self, state: u32) -> Result<()> {
        let started = Instant::now();
        while self.state()? != state {
            ensure!(
                started.elapsed() < WAIT,
                "the service did not change state in time"
            );
            thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        let mut status = SERVICE_STATUS::default();
        let started = Instant::now();
        loop {
            // SAFETY: a live handle and a local.
            if unsafe { ControlService(self.0.0, SERVICE_CONTROL_STOP, &mut status) } != 0 {
                return self.wait_until(SERVICE_STOPPED);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error().unwrap_or_default() as u32 {
                ERROR_SERVICE_NOT_ACTIVE => return Ok(()),
                // Right after an unlock the service needs a moment to offer it.
                ERROR_INVALID_SERVICE_CONTROL if started.elapsed() < Duration::from_secs(2) => {
                    thread::sleep(Duration::from_millis(100));
                }
                ERROR_INVALID_SERVICE_CONTROL => bail!(
                    "tamper protection is on. Run the challenge command, ask an admin for an \
                     unlock code, and add it with --code"
                ),
                _ => return Err(error).context("stop the service"),
            }
        }
    }

    fn delete(&self) -> Result<()> {
        // SAFETY: a live handle.
        let deleted = unsafe { DeleteService(self.0.0) };
        ensure!(deleted != 0, io::Error::last_os_error());
        Ok(())
    }

    fn restart_after_a_crash(&self) -> Result<()> {
        let mut again = SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 1000,
        };
        // The last action repeats for every later crash.
        let actions = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            cActions: 1,
            lpsaActions: &mut again,
            ..Default::default()
        };
        // SAFETY: a live handle, and a record that matches the stated kind.
        let set = unsafe {
            ChangeServiceConfig2W(
                self.0.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                (&raw const actions).cast(),
            )
        };
        ensure!(set != 0, io::Error::last_os_error());
        Ok(())
    }
}
