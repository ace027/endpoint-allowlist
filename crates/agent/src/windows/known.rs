//! Who signed the files seen before, and what to do while Windows cannot say.
//!
//! Most of Windows is signed through catalogs, which only its certificate
//! service can search. That service starts after the agent, and it loads files
//! that would have to be checked with its help. Two things break the circle: the
//! agent remembers earlier results by the file's hash, and until the first
//! search works, it lets files that belong to Windows itself through.

use std::{
    collections::HashMap,
    fs::File,
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use proto::policy::Signer;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT},
        OWNER_SECURITY_INFORMATION,
    },
};

use crate::{
    os,
    run::{lock, log},
    state::{read_json, write_json},
};

const MAX_FILES: usize = 100_000;
/// How long after the agent's start the exception for Windows' own files lasts
/// if the certificate service never works.
const STARTUP: Duration = Duration::from_secs(600);
/// The account that Windows installs and updates itself with. Not even an
/// administrator's ordinary files belong to it.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

pub struct Known {
    path: PathBuf,
    /// Verified signers, by the SHA-256 hash of the file.
    signers: Mutex<HashMap<String, Vec<Signer>>>,
    unsaved: AtomicBool,
    /// Whether the certificate service has been seen working.
    can_search: AtomicBool,
    started: Instant,
    /// Files that were let through or refused before their signature could be
    /// looked up.
    unchecked: Mutex<Vec<PathBuf>>,
}

impl Known {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join("signers.json");
        let signers = read_json(&path).unwrap_or_else(|error| {
            log(format!("earlier signature checks are lost: {error:#}"));
            None
        });
        Self {
            path,
            signers: Mutex::new(signers.unwrap_or_default()),
            unsaved: AtomicBool::new(false),
            can_search: AtomicBool::new(false),
            started: Instant::now(),
            unchecked: Mutex::default(),
        }
    }

    /// Tries a real search until one works, and then returns the files to look at
    /// again. The service calls itself running before it can search, so only a
    /// search tells. This may take long, so no answer to the driver waits for it.
    pub fn look_for_catalogs(&self) -> Vec<PathBuf> {
        if !self.can_search.load(Ordering::SeqCst) {
            if !os::can_search_catalogs() && self.started.elapsed() < STARTUP {
                return vec![];
            }
            log("Windows can look up its own signatures now");
            self.can_search.store(true, Ordering::SeqCst);
        }
        std::mem::take(&mut *lock(&self.unchecked))
    }

    pub fn can_search(&self) -> bool {
        self.can_search.load(Ordering::SeqCst)
    }

    pub fn check_later(&self, path: &Path) {
        let mut unchecked = lock(&self.unchecked);
        if unchecked.len() < MAX_FILES && !unchecked.iter().any(|known| known == path) {
            unchecked.push(path.into());
        }
    }

    /// The file's signers, and whether that answer is complete.
    pub fn signers(&self, sha256: &str, file: &mut File, path: &Path) -> (Vec<Signer>, bool) {
        if let Some(signers) = lock(&self.signers).get(sha256) {
            return (signers.clone(), true);
        }
        let complete = self.can_search.load(Ordering::SeqCst);
        let signers = os::signers(file, path, complete);
        if !signers.is_empty() {
            let mut known = lock(&self.signers);
            if known.len() < MAX_FILES {
                known.insert(sha256.into(), signers.clone());
                self.unsaved.store(true, Ordering::SeqCst);
            }
        }
        let complete = complete || !signers.is_empty();
        (signers, complete)
    }

    pub fn save(&self) -> Result<()> {
        if !self.unsaved.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        let signers = lock(&self.signers).clone();
        write_json(&self.path, &signers).inspect_err(|_| self.unsaved.store(true, Ordering::SeqCst))
    }
}

pub fn belongs_to_windows(file: &File) -> bool {
    // SAFETY: a live handle and valid out-pointers. The descriptor and the text
    // are allocated by the calls and freed once.
    unsafe {
        let (mut owner, mut descriptor, mut text) = (null_mut(), null_mut(), null_mut());
        let status = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return false;
        }
        let mut same = false;
        if ConvertSidToStringSidW(owner, &mut text) != 0 {
            same = TRUSTED_INSTALLER
                .encode_utf16()
                .chain([0])
                .enumerate()
                .all(|(index, unit)| *text.add(index) == unit);
            LocalFree(text.cast());
        }
        LocalFree(descriptor);
        same
    }
}
