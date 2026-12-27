//! Tells who is behind a question from the driver.

use std::{
    collections::HashMap,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    slice,
    sync::Mutex,
};

use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{
        Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
        DuplicateTokenEx, GetTokenInformation, LookupAccountNameW, LookupAccountSidW, PSID,
        SecurityImpersonation, TOKEN_ACCESS_MASK, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_IMPERSONATE,
        TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenImpersonation,
        TokenUser,
    },
    System::SystemServices::SE_GROUP_LOGON_ID,
    System::Threading::{
        OpenProcess, OpenProcessToken, OpenThread, OpenThreadToken,
        PROCESS_QUERY_LIMITED_INFORMATION, SetThreadToken, THREAD_QUERY_LIMITED_INFORMATION,
    },
};

use crate::{
    os::wide,
    run::{Shared, lock},
};

/// A user, with all the groups that the user is in. Whether a program runs with
/// or without administrator rights makes no difference.
pub struct Person {
    pub sid: String,
    /// The SID that stands for this one time that the user signed in. It opens the
    /// user's desktop.
    pub sign_in: Option<String>,
    groups: Vec<String>,
}

const SIGN_IN: u32 = SE_GROUP_LOGON_ID as u32;

fn is_sid(text: &str) -> bool {
    text.get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case("S-1-"))
}

/// What the accounts that rules name are to Windows.
#[derive(Default)]
pub struct Accounts {
    sids: Mutex<HashMap<String, Option<String>>>,
    names: Mutex<HashMap<String, String>>,
}

impl Accounts {
    /// Looks up the names that are new or were not found before. This can mean
    /// asking another computer, so it must not happen while a program waits.
    pub fn look_up<'a>(&self, shared: &Shared, names: impl Iterator<Item = &'a String>) {
        for name in names.filter(|name| !is_sid(name)) {
            let key = name.trim().to_lowercase();
            let known = lock(&self.sids).get(&key).cloned();
            if matches!(known, Some(Some(_))) {
                continue;
            }
            let sid = find_sid(name.trim());
            if sid.is_none() && known.is_none() {
                shared.cannot_check(format!("who {name} is, whom a rule names"));
            }
            lock(&self.sids).insert(key, sid);
        }
    }

    /// Whether the person is, or is in, what a rule names. `None` if there is no
    /// telling.
    pub fn is(&self, person: Option<&Person>, name: &str) -> Option<bool> {
        let person = person?;
        let sid = if is_sid(name.trim()) {
            name.trim().to_uppercase()
        } else {
            lock(&self.sids)
                .get(&name.trim().to_lowercase())
                .cloned()
                .flatten()?
        };
        Some(person.sid == sid || person.groups.contains(&sid))
    }

    /// The name of an account, or its SID again if it has none.
    pub fn name(&self, sid: &str) -> String {
        if let Some(name) = lock(&self.names).get(sid) {
            return name.clone();
        }
        let Some(name) = find_name(sid) else {
            return sid.into();
        };
        lock(&self.names).insert(sid.into(), name.clone());
        name
    }
}

/// Who a thread acts for, which can be somebody else than its process.
pub fn behind(process: u64, thread: u64) -> Option<Person> {
    let mut token = null_mut();
    // SAFETY: every handle is owned as soon as it is known to be good.
    let token = unsafe {
        let opened = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, thread as u32);
        if opened.is_null() {
            return None;
        }
        let opened = OwnedHandle::from_raw_handle(opened);
        if OpenThreadToken(opened.as_raw_handle(), TOKEN_QUERY, 1, &mut token) == 0 {
            const NO_TOKEN: i32 = 1008;
            if std::io::Error::last_os_error().raw_os_error() != Some(NO_TOKEN) {
                return None;
            }
            return of_process(process);
        }
        OwnedHandle::from_raw_handle(token)
    };
    of_token(token.as_raw_handle())
}

/// The user that a process runs as.
pub fn of_process(process: u64) -> Option<Person> {
    let token = token_of(process, TOKEN_QUERY)?;
    of_token(token.as_raw_handle())
}

fn token_of(process: u64, access: TOKEN_ACCESS_MASK) -> Option<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: every handle is owned as soon as it is known to be good.
    unsafe {
        let opened = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process as u32);
        if opened.is_null() {
            return None;
        }
        let opened = OwnedHandle::from_raw_handle(opened);
        if OpenProcessToken(opened.as_raw_handle(), access, &mut token) == 0 {
            return None;
        }
        Some(OwnedHandle::from_raw_handle(token))
    }
}

/// Does something with the rights of the user that a process runs as, or not at all.
///
/// Only for opening files, and only by the kernel's own names. Names that start with
/// `\\?\` or a drive letter can mean something else for that user, who may have made it
/// so. Windows would also take certificates and settings from that user, so nothing can
/// be judged this way.
pub fn acting_as<T>(process: u64, action: impl FnOnce() -> T) -> Option<T> {
    /// Gives the thread its own rights back, also after a panic.
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            // SAFETY: a plain call.
            if unsafe { SetThreadToken(null(), null_mut()) } == 0 {
                // Whatever this thread did next would be done as the wrong user.
                std::process::abort();
            }
        }
    }

    let token = token_of(process, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE)?;
    let mut copy = null_mut();
    // SAFETY: a live token, and the copy is owned from here on.
    let copy = unsafe {
        let done = DuplicateTokenEx(
            token.as_raw_handle(),
            TOKEN_QUERY | TOKEN_IMPERSONATE,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut copy,
        );
        if done == 0 {
            return None;
        }
        OwnedHandle::from_raw_handle(copy)
    };
    // SAFETY: a live token, for the current thread.
    if unsafe { SetThreadToken(null(), copy.as_raw_handle()) } == 0 {
        return None;
    }
    let _back = Back;
    Some(action())
}

pub fn of_token(token: HANDLE) -> Option<Person> {
    let user = information(token, TokenUser)?;
    let groups = information(token, TokenGroups)?;
    // SAFETY: Windows filled in both, and aligned buffers hold them.
    unsafe {
        let user = &*user.as_ptr().cast::<TOKEN_USER>();
        let groups = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
        let count = groups.GroupCount as usize;
        let list = slice::from_raw_parts((&raw const groups.Groups).cast(), count);
        let list: &[windows_sys::Win32::Security::SID_AND_ATTRIBUTES] = list;
        Some(Person {
            sid: text(user.User.Sid)?,
            sign_in: list
                .iter()
                .find(|group| group.Attributes & SIGN_IN == SIGN_IN)
                .and_then(|group| text(group.Sid)),
            groups: list.iter().filter_map(|group| text(group.Sid)).collect(),
        })
    }
}

pub fn information(token: HANDLE, kind: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    let mut length = 0;
    // SAFETY: the first call only asks for the length, and the buffer of the
    // second one is at least that long.
    unsafe {
        GetTokenInformation(token, kind, null_mut(), 0, &mut length);
        let mut buffer = vec![0u64; (length as usize).div_ceil(8).max(8)];
        // Exactly that much, or Windows refuses for some kinds.
        let size = length;
        let read =
            GetTokenInformation(token, kind, buffer.as_mut_ptr().cast(), size, &mut length) != 0;
        read.then_some(buffer)
    }
}

/// # Safety
/// `sid` must point to a valid SID.
pub unsafe fn text(sid: PSID) -> Option<String> {
    let mut found = null_mut();
    // SAFETY: the result ends in zero and is freed once.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut found) == 0 {
            return None;
        }
        let length = (0..).take_while(|at| *found.add(*at) != 0).count();
        let sid = String::from_utf16_lossy(slice::from_raw_parts(found, length));
        LocalFree(found.cast());
        Some(sid)
    }
}

fn find_sid(name: &str) -> Option<String> {
    let name = wide(name);
    let mut sid = [0u64; 16];
    let mut domain = [0u16; 512];
    let (mut sid_size, mut domain_length) = (size_of_val(&sid) as u32, domain.len() as u32);
    let mut kind = 0;
    // SAFETY: the name ends in zero, and the buffers are as long as stated.
    unsafe {
        let found = LookupAccountNameW(
            null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        );
        if found == 0 {
            return None;
        }
        text(sid.as_mut_ptr().cast())
    }
}

fn find_name(sid: &str) -> Option<String> {
    let sid = wide(sid);
    let (mut name, mut domain) = ([0u16; 512], [0u16; 512]);
    let (mut name_length, mut domain_length) = (name.len() as u32, domain.len() as u32);
    let mut kind = 0;
    // SAFETY: the text ends in zero, the buffers are as long as stated, and the
    // converted SID is freed once.
    let found = unsafe {
        let mut converted = null_mut();
        if ConvertStringSidToSidW(sid.as_ptr(), &mut converted) == 0 {
            return None;
        }
        let found = LookupAccountSidW(
            null(),
            converted,
            name.as_mut_ptr(),
            &mut name_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        );
        LocalFree(converted);
        found != 0
    };
    let part = |units: &[u16], length: u32| String::from_utf16_lossy(&units[..length as usize]);
    found.then(|| {
        let name = part(&name, name_length);
        match part(&domain, domain_length) {
            domain if domain.is_empty() => name,
            domain => format!(r"{domain}\{name}"),
        }
    })
}
