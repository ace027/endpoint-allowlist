//! Tells whether a program lies where only administrators and Windows can change it or
//! what it loads. Whoever owns something can change its permissions, so owners count
//! too, and so does everything above it. What cannot be told is a no.

use std::{
    fs::{self, File, OpenOptions},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::Path,
    ptr::null_mut,
};

use anyhow::{Context, Result, bail, ensure};
use windows_sys::Win32::{
    Foundation::{GENERIC_ALL, GENERIC_WRITE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACL,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, GetAce, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION,
    },
    Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, GetFinalPathNameByHandleW, READ_CONTROL, VOLUME_NAME_GUID, WRITE_DAC,
        WRITE_OWNER,
    },
};

use super::{known::TRUSTED_INSTALLER, people};

/// Windows itself, the administrators' group, and what installs Windows' updates.
const TRUSTED: [&str; 3] = ["S-1-5-18", "S-1-5-32-544", TRUSTED_INSTALLER];
/// Stands for the owner, who is one of those.
const OWNER_RIGHTS: &str = "S-1-3-4";
/// A guess. System32 has around 5,000.
const MAX_NEXT_TO_IT: usize = 20_000;

const ANYTHING: u32 = GENERIC_ALL
    | GENERIC_WRITE
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | FILE_WRITE_ATTRIBUTES
    | FILE_WRITE_EA;
const IN_FILE: u32 = ANYTHING | FILE_WRITE_DATA | FILE_APPEND_DATA;
const IN_FOLDER: u32 = ANYTHING | FILE_DELETE_CHILD;
/// A new file next to the program could be a library that it loads.
const IN_OWN_FOLDER: u32 = IN_FOLDER | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;

/// `path` is where `file` is, without links on the way. The error says what is wrong
/// with the place.
pub fn check(file: &File, path: &Path) -> Result<()> {
    let windows = std::env::var_os("SystemRoot").context("Windows has no folder")?;
    let windows = Path::new(&windows);
    // Whoever prepared another drive elsewhere could have written anything into its
    // permissions.
    ensure!(
        volume(file)? == volume(&open(windows)?)?,
        "it is not on Windows' own drive"
    );
    let own = path.parent().context("it is in no folder")?;
    // From the top, because only then does each answer stay true.
    let mut above: Vec<&Path> = own.ancestors().skip(1).collect();
    above.reverse();
    for folder in above {
        only_trusted(folder, IN_FOLDER, false)?;
    }
    only_trusted(own, IN_OWN_FOLDER, false)?;

    let redirection = path.with_added_extension("local");
    let in_windows = own.ancestors().any(|folder| same(folder, windows));
    for (count, entry) in fs::read_dir(own)?.enumerate() {
        ensure!(count < MAX_NEXT_TO_IT, "there is too much next to it");
        let entry = entry?;
        let next = entry.path();
        if entry.metadata()?.file_attributes() & FILE_ATTRIBUTE_DIRECTORY == 0 {
            only_trusted(&next, IN_FILE, in_windows)?;
        } else if !in_windows || same(&next, &redirection) {
            // Windows' own folders have some that everybody may add to.
            only_trusted(&next, IN_OWN_FOLDER, false)?;
        }
    }
    only_trusted(path, IN_FILE, false)
}

fn same(one: &Path, other: &Path) -> bool {
    one.as_os_str().eq_ignore_ascii_case(other.as_os_str())
}

/// The two accounts that Windows' services share, and those that are for one service
/// alone. Nobody signs in with them. Windows gives them a few files in System32, such as
/// `tls_branding_config.xml`, so there they count as Windows.
fn is_service(who: &str) -> bool {
    matches!(who, "S-1-5-19" | "S-1-5-20") || who.starts_with("S-1-5-80-")
}

/// Opens a file or folder itself, not what it may point to.
fn open(path: &Path) -> Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .with_context(|| format!("{} cannot be looked at", path.display()))
}

/// The name that this computer gave to the volume.
fn volume(file: &File) -> Result<Vec<u16>> {
    let mut name = vec![0u16; 32_768];
    // SAFETY: a live handle and a buffer of the stated size.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            name.as_mut_ptr(),
            name.len() as u32,
            VOLUME_NAME_GUID,
        )
    } as usize;
    ensure!(
        length > 0 && length < name.len(),
        "its drive has no name of its own"
    );
    name.truncate(length);
    let end = name.iter().position(|unit| *unit == u16::from(b'}'));
    name.truncate(end.context("its drive has no name of its own")?);
    Ok(name)
}

/// Fails if anybody else owns it or has one of these rights to it.
fn only_trusted(path: &Path, rights: u32, services: bool) -> Result<()> {
    let trusted = |who: &str| TRUSTED.contains(&who) || services && is_service(who);
    let file = open(path)?;
    let shown = path.display();
    ensure!(
        file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "{shown} points somewhere else"
    );
    let (mut owner, mut list, mut descriptor) = (null_mut(), null_mut::<ACL>(), null_mut());
    // SAFETY: a live handle and valid out-pointers. The owner and the list point into
    // the descriptor, which is freed once, after their last use.
    unsafe {
        let status = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut list,
            null_mut(),
            &mut descriptor,
        );
        ensure!(status == 0, "the permissions of {shown} cannot be read");
        let who = if owner.is_null() || list.is_null() {
            Err("everybody".into())
        } else {
            match people::text(owner) {
                Some(owner) if trusted(&owner) => others(list, rights, trusted),
                owner => Err(owner.unwrap_or_default()),
            }
        };
        LocalFree(descriptor);
        if let Err(who) = who {
            bail!("{who} can change {shown}");
        }
    }
    Ok(())
}

/// Fails with the first other account that a list gives one of these rights.
///
/// # Safety
/// `list` must point to a valid list.
unsafe fn others(
    list: *const ACL,
    rights: u32,
    trusted: impl Fn(&str) -> bool,
) -> Result<(), String> {
    const ALLOWED: u8 = 0;
    // Entries that only take rights away, alone or with conditions.
    const DENIED: [u8; 4] = [1, 6, 10, 12];
    // SAFETY: the caller vouches for the list. Windows checks the index, and an entry of
    // this type has a mask and a SID.
    unsafe {
        for at in 0..u32::from((*list).AceCount) {
            let mut entry = null_mut();
            if GetAce(list, at, &mut entry) == 0 {
                return Err("somebody".into());
            }
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            let header = (*entry).Header;
            let below_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
            if below_only || DENIED.contains(&header.AceType) {
                continue;
            }
            if header.AceType != ALLOWED {
                return Err("somebody, under conditions,".into());
            }
            if (*entry).Mask & rights == 0 {
                continue;
            }
            let who = people::text((&raw mut (*entry).SidStart).cast()).unwrap_or_default();
            if who != OWNER_RIGHTS && !trusted(&who) {
                return Err(who);
            }
        }
    }
    Ok(())
}
