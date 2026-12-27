//! Starts a program as an administrator who exists only as long as the program runs.
//!
//! The person's own account never gets the rights. Windows makes the temporary one, a
//! virtual account, out of nothing but a name and a SID, and adds the administrators'
//! group while signing it in. OpenSSH for Windows makes its account the same way.

use std::{
    ffi::c_void,
    mem::{size_of, size_of_val},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rand::Rng;
use windows_sys::{
    Win32::{
        Foundation::{HANDLE, LocalFree},
        Security::{
            Authentication::Identity::{LSA_UNICODE_STRING, LsaFreeMemory},
            Authorization::ConvertStringSidToSidW,
            DuplicateTokenEx, GetSidSubAuthority, GetSidSubAuthorityCount,
            LOGON32_LOGON_INTERACTIVE, PSID, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
            SecurityImpersonation, SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_ELEVATION,
            TOKEN_LINKED_TOKEN, TOKEN_MANDATORY_LABEL, TokenElevation, TokenIntegrityLevel,
            TokenLinkedToken, TokenPrimary, TokenSessionId,
        },
        System::{
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            JobObjects::{
                CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_LIMIT_INFORMATION,
                JobObjectBasicAccountingInformation, JobObjectBasicLimitInformation,
                QueryInformationJobObject, SetInformationJobObject,
            },
            LibraryLoader::{GetProcAddress, LoadLibraryW},
            Registry::{
                HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
                RegGetValueW, RegOpenKeyExW,
            },
            SystemServices::{
                SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_GROUP_LOGON_ID,
                SE_GROUP_MANDATORY, SE_GROUP_OWNER, SECURITY_MANDATORY_HIGH_RID,
            },
            Threading::{
                CREATE_NEW_CONSOLE, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
                DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
                INFINITE, InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                PROCESS_INFORMATION, STARTUPINFOEXW, UpdateProcThreadAttribute,
                WaitForSingleObject,
            },
            WindowsProgramming::LOGON32_PROVIDER_VIRTUAL,
        },
        UI::Shell::{DeleteProfileW, LoadUserProfileW, PROFILEINFOW, UnloadUserProfile},
    },
    core::{BOOL, PCWSTR},
};

use super::people::information;
use crate::{
    os::{Permissions, wide},
    run::log,
};

/// Windows keeps S-1-5-80 to S-1-5-111 for accounts of this kind. Nothing known uses
/// 110.
pub const SIDS: &str = "S-1-5-110";
const DOMAIN: &str = "ELEVATED PROGRAMS";
const EVERYONE_THERE: &str = "ALL ELEVATED PROGRAMS";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const LOCAL: &str = "S-1-2-0";

/// What to start, for whom.
pub struct Plan<'a> {
    pub program: &'a Path,
    pub arguments: &'a str,
    /// Where the program shows itself: the person's session, and the SID that opens
    /// the desktop in it.
    pub session: u32,
    pub sign_in: &'a str,
    /// Whether it may start other programs.
    pub children: bool,
}

/// A running program with its account.
pub struct Running {
    pub process: u32,
    handle: OwnedHandle,
    job: OwnedHandle,
    // Dropped in this order.
    _profile: Profile,
    _account: Account,
}

impl Running {
    /// Waits for the program and for everything that it started. Returns the program's
    /// exit code.
    pub fn wait(&self) -> u32 {
        let mut code = 0;
        // SAFETY: live handles, and locals of the stated sizes.
        unsafe {
            WaitForSingleObject(self.handle.as_raw_handle(), INFINITE);
            GetExitCodeProcess(self.handle.as_raw_handle(), &mut code);
            loop {
                let mut now = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                let read = QueryInformationJobObject(
                    self.job.as_raw_handle(),
                    JobObjectBasicAccountingInformation,
                    (&raw mut now).cast(),
                    size_of_val(&now) as u32,
                    null_mut(),
                );
                if read == 0 || now.ActiveProcesses == 0 {
                    return code;
                }
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

pub fn start(plan: &Plan) -> Result<Running> {
    let account = Account::new()?;
    let token = account.sign_in(plan)?;
    let profile = Profile::load(token, &account)?;
    let job = job(plan.children)?;
    let (process, handle) = create(plan, &profile.token, &job)?;
    Ok(Running {
        process,
        handle,
        job,
        _profile: profile,
        _account: account,
    })
}

fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

struct Sid(PSID);

impl Sid {
    fn new(text: &str) -> Result<Self> {
        let (text, mut sid) = (wide(text), null_mut());
        // SAFETY: the text ends in zero, and the result is freed on drop.
        let done = unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) };
        ensure!(done != 0, last_error());
        Ok(Self(sid))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion and freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Finds a function that Windows has but its import libraries leave out.
///
/// # Safety
/// `F` must be the function's type.
unsafe fn function<F: Copy>(name: &std::ffi::CStr) -> Result<F> {
    const { assert!(size_of::<F>() == size_of::<usize>()) };
    let library = wide("advapi32.dll");
    // SAFETY: both names end in zero. This library is always loaded, so no search for
    // it happens. The caller vouches for the type.
    unsafe {
        let found = GetProcAddress(LoadLibraryW(library.as_ptr()), name.as_ptr().cast());
        let found = found.with_context(|| format!("this Windows has no {name:?}"))?;
        Ok(std::mem::transmute_copy(&found))
    }
}

/// From Windows' `lsalookupi.h`. Adding uses all of it, removing only the names.
#[repr(C)]
struct Mapping {
    domain: LSA_UNICODE_STRING,
    account: LSA_UNICODE_STRING,
    sid: PSID,
    flags: u32,
}

type MapName = unsafe extern "system" fn(i32, *const Mapping, *mut *mut i32) -> i32;
type SignIn = unsafe extern "system" fn(
    PCWSTR,
    PCWSTR,
    PCWSTR,
    u32,
    u32,
    *const Groups,
    *mut HANDLE,
    *mut PSID,
    *mut *mut c_void,
    *mut u32,
    *mut c_void,
) -> BOOL;

fn unicode(text: &mut [u16]) -> LSA_UNICODE_STRING {
    let bytes = size_of_val(text) as u16;
    LSA_UNICODE_STRING {
        // Without the zero at the end.
        Length: bytes - 2,
        MaximumLength: bytes,
        Buffer: text.as_mut_ptr(),
    }
}

/// Tells Windows which name goes with a SID, or to forget the name.
fn map(name: Option<&str>, sid: Option<&str>) -> Result<()> {
    const TAKEN: [i32; 2] = [2, 3];
    let mut domain = wide(DOMAIN);
    let mut account = name.map(wide);
    let sid = sid.map(Sid::new).transpose()?;
    let input = Mapping {
        domain: unicode(&mut domain),
        account: account.as_deref_mut().map(unicode).unwrap_or_default(),
        sid: sid.as_ref().map_or(null_mut(), |sid| sid.0),
        flags: 0,
    };
    let mut output = null_mut();
    // SAFETY: the type is the documented one, everything lives through the call, and
    // the output starts with an error number and is freed once.
    let (status, problem) = unsafe {
        let call: MapName = function(c"LsaManageSidNameMapping")?;
        let status = call(i32::from(sid.is_none()), &input, &mut output);
        let problem = output.as_ref().copied().unwrap_or(0);
        LsaFreeMemory(output.cast());
        (status, problem)
    };
    // The shared names stay known until Windows restarts.
    let known = matches!(name, None | Some(EVERYONE_THERE)) && TAKEN.contains(&problem);
    ensure!(
        status == 0 || known,
        "Windows did not take the temporary account's name ({status:#x}, {problem})"
    );
    Ok(())
}

struct Account {
    name: String,
    sid: String,
}

#[repr(C)]
struct Groups {
    count: u32,
    list: [SID_AND_ATTRIBUTES; 3],
}

impl Account {
    fn new() -> Result<Self> {
        let mut random = rand::rngs::OsRng;
        let parts: [u32; 4] = random.r#gen();
        let sid = parts
            .iter()
            .fold(SIDS.to_owned(), |sid, part| format!("{sid}-{part}"));
        let name = format!("run_{:08x}{:08x}", parts[0], parts[1]);
        map(None, Some(SIDS))?;
        map(Some(EVERYONE_THERE), Some(&format!("{SIDS}-0")))?;
        map(Some(&name), Some(&sid))?;
        Ok(Self { name, sid })
    }

    fn sign_in(&self, plan: &Plan) -> Result<OwnedHandle> {
        const ON: i32 = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
        let sids = [ADMINISTRATORS, LOCAL, plan.sign_in]
            .map(Sid::new)
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let group = |at: usize, how: i32| SID_AND_ATTRIBUTES {
            Sid: sids[at].0,
            Attributes: how as u32,
        };
        let groups = Groups {
            count: 3,
            list: [
                group(0, ON | SE_GROUP_OWNER),
                group(1, ON),
                group(2, ON | SE_GROUP_LOGON_ID),
            ],
        };
        let (name, domain, password) = (wide(&self.name), wide(DOMAIN), wide(""));
        let mut token = null_mut();
        // SAFETY: the type is the documented one, the texts end in zero, everything
        // lives through the call, and the token is owned from here on.
        let token = unsafe {
            let call: SignIn = function(c"LogonUserExExW")?;
            let done = call(
                name.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_VIRTUAL,
                &groups,
                &mut token,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if done == 0 {
                return Err(last_error()).context("sign in the temporary account");
            }
            OwnedHandle::from_raw_handle(token)
        };
        let token = if is_administrator(&token) {
            token
        } else {
            other_half(&token)?
        };
        ensure!(
            is_administrator(&token) && is_out_of_reach(&token),
            "Windows gave the temporary account no administrator rights"
        );
        let token = own_copy(&token)?;
        // SAFETY: a live token and a number of the stated size.
        let moved = unsafe {
            SetTokenInformation(
                token.as_raw_handle(),
                TokenSessionId,
                (&raw const plan.session).cast(),
                size_of::<u32>() as u32,
            )
        };
        ensure!(moved != 0, "move it to your desktop: {}", last_error());
        Ok(token)
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        if let Err(error) = map(Some(&self.name), None) {
            log(format!("{} stays known to Windows: {error:#}", self.name));
        }
    }
}

fn is_administrator(token: &OwnedHandle) -> bool {
    information(token.as_raw_handle(), TokenElevation).is_some_and(|raw| {
        // SAFETY: Windows filled it in, and the buffer is large enough and aligned.
        unsafe { (*raw.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated != 0 }
    })
}

/// Whether Windows keeps the person's other programs from driving the program's window.
fn is_out_of_reach(token: &OwnedHandle) -> bool {
    information(token.as_raw_handle(), TokenIntegrityLevel).is_some_and(|raw| {
        // SAFETY: Windows filled it in with a valid SID, whose last part is the level.
        let level = unsafe {
            let sid = (*raw.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            let last = u32::from(*GetSidSubAuthorityCount(sid)) - 1;
            *GetSidSubAuthority(sid, last)
        };
        level >= SECURITY_MANDATORY_HIGH_RID as u32
    })
}

/// Windows signs an administrator in twice, and hands out the half without the rights.
fn other_half(token: &OwnedHandle) -> Result<OwnedHandle> {
    let raw = information(token.as_raw_handle(), TokenLinkedToken)
        .ok_or_else(last_error)
        .context("find the half with the rights")?;
    // SAFETY: Windows filled it in with a handle that is ours from here on.
    unsafe {
        let linked = (*raw.as_ptr().cast::<TOKEN_LINKED_TOKEN>()).LinkedToken;
        Ok(OwnedHandle::from_raw_handle(linked))
    }
}

/// One that can start a program and be moved to another session.
fn own_copy(token: &OwnedHandle) -> Result<OwnedHandle> {
    let mut copy = null_mut();
    // SAFETY: a live token, and the copy is owned from here on.
    unsafe {
        let done = DuplicateTokenEx(
            token.as_raw_handle(),
            TOKEN_ALL_ACCESS,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut copy,
        );
        ensure!(done != 0, last_error());
        Ok(OwnedHandle::from_raw_handle(copy))
    }
}

/// The account's own folder and part of the registry. They keep the program's
/// temporary files where only administrators can change them.
struct Profile {
    token: OwnedHandle,
    hive: HANDLE,
    sid: String,
}

// SAFETY: a registry key can be used and closed from any thread.
unsafe impl Send for Profile {}

impl Profile {
    fn load(token: OwnedHandle, account: &Account) -> Result<Self> {
        const NO_MESSAGES: u32 = 1;
        let mut name = wide(&account.name);
        let mut wanted = PROFILEINFOW {
            dwSize: size_of::<PROFILEINFOW>() as u32,
            dwFlags: NO_MESSAGES,
            lpUserName: name.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: a live token, and the name ends in zero and outlives the call.
        let done = unsafe { LoadUserProfileW(token.as_raw_handle(), &mut wanted) };
        if done == 0 {
            return Err(last_error()).context("make a profile for the temporary account");
        }
        Ok(Self {
            token,
            hive: wanted.hProfile,
            sid: account.sid.clone(),
        })
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        // SAFETY: a live token and the key that came with it, closed once.
        unsafe { UnloadUserProfile(self.token.as_raw_handle(), self.hive) };
        // Something may still look at the files for a moment.
        for _ in 0..20 {
            if delete_profile(&self.sid) {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
        log(format!(
            "the temporary profile of {} is still there: {}",
            self.sid,
            last_error()
        ));
    }
}

/// Also used for what was left behind when the computer went off.
pub fn delete_profile(sid: &str) -> bool {
    let sid = wide(sid);
    // SAFETY: the SID ends in zero; the other two are optional.
    unsafe { DeleteProfileW(sid.as_ptr(), null(), null()) != 0 }
}

/// The SIDs of the temporary accounts that still have a profile, and its folder.
pub fn profiles() -> Result<Vec<(String, PathBuf)>> {
    const LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let mut found = vec![];
    // SAFETY: names end in zero, buffers have the stated sizes, and the key is closed
    // once.
    unsafe {
        let mut list = null_mut();
        let name = wide(LIST);
        let opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, KEY_READ, &mut list);
        ensure!(
            opened == 0,
            std::io::Error::from_raw_os_error(opened as i32)
        );
        for at in 0.. {
            let mut sid = [0u16; 256];
            let mut length = sid.len() as u32;
            let read = RegEnumKeyExW(
                list,
                at,
                sid.as_mut_ptr(),
                &mut length,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if read != 0 {
                break;
            }
            let shown = String::from_utf16_lossy(&sid[..length as usize]);
            if !shown.starts_with(&format!("{SIDS}-")) {
                continue;
            }
            let mut folder = [0u16; 1024];
            let mut size = size_of_val(&folder) as u32;
            let value = wide("ProfileImagePath");
            RegGetValueW(
                list,
                sid.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                folder.as_mut_ptr().cast(),
                &mut size,
            );
            let folder = folder.split(|unit| *unit == 0).next().unwrap_or_default();
            found.push((shown, String::from_utf16_lossy(folder).into()));
        }
        RegCloseKey(list);
    }
    Ok(found)
}

/// Holds the program and what it starts. Nothing can leave it. The window of a console
/// program is a process that Windows starts, outside of this. That is why the limit is
/// here and not in a policy against other processes, which would refuse the window too,
/// and with it every console program.
fn job(children: bool) -> Result<OwnedHandle> {
    // SAFETY: the handle is owned as soon as it is known to be good, and the limits
    // have the stated size.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        ensure!(!job.is_null(), last_error());
        let job = OwnedHandle::from_raw_handle(job);
        if !children {
            let limits = JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                ActiveProcessLimit: 1,
                ..Default::default()
            };
            let set = SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            );
            ensure!(set != 0, "limit the program: {}", last_error());
        }
        Ok(job)
    }
}

/// Variables of the temporary account, with nothing from the person's.
struct Variables(*mut c_void);

impl Drop for Variables {
    fn drop(&mut self) {
        // SAFETY: allocated by Windows and freed once.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

struct Attributes(Vec<u64>);

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: made by the matching call.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

fn create(plan: &Plan, token: &OwnedHandle, job: &OwnedHandle) -> Result<(u32, OwnedHandle)> {
    let folder: PathBuf = plan
        .program
        .parent()
        .ok_or_else(|| anyhow!("the program is in no folder"))?
        .into();
    let shown = plan.program.to_str().context("the path is not text")?;
    let mut line = format!("\"{shown}\"");
    if !plan.arguments.is_empty() {
        line = format!("{line} {}", plan.arguments);
    }
    let (program, folder, mut line) = (wide(plan.program), wide(&folder), wide(line));
    let mut desktop = wide(r"winsta0\default");
    // The person's other programs must not get hold of it.
    let permissions = Permissions::of("D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: permissions.as_ptr(),
        bInheritHandle: 0,
    };
    let jobs = [job.as_raw_handle()];
    // SAFETY: everything that the calls point to outlives them, sizes are as stated,
    // and the new handles are owned from here on.
    unsafe {
        let mut variables = null_mut();
        if CreateEnvironmentBlock(&mut variables, token.as_raw_handle(), 0) == 0 {
            bail!(last_error());
        }
        let variables = Variables(variables);

        let mut size = 0;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        let mut room = vec![0u64; size.div_ceil(8)];
        let made = InitializeProcThreadAttributeList(room.as_mut_ptr().cast(), 1, 0, &mut size);
        ensure!(made != 0, last_error());
        let mut attributes = Attributes(room);
        let list = attributes.0.as_mut_ptr().cast();
        // Inside the job from its first moment on.
        let set = UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            jobs.as_ptr().cast(),
            size_of_val(&jobs),
            null_mut(),
            null(),
        );
        ensure!(set != 0, "limit the program: {}", last_error());

        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        startup.lpAttributeList = list;
        let mut started = PROCESS_INFORMATION::default();
        let done = CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            line.as_mut_ptr(),
            &security,
            &security,
            0,
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_CONSOLE,
            variables.0,
            folder.as_ptr(),
            &startup.StartupInfo,
            &mut started,
        );
        if done == 0 {
            return Err(last_error()).context("start the program");
        }
        drop(OwnedHandle::from_raw_handle(started.hThread));
        Ok((
            started.dwProcessId,
            OwnedHandle::from_raw_handle(started.hProcess),
        ))
    }
}
