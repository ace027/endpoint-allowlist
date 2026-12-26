use std::{
    fs,
    io::Seek,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
    ptr::{null, null_mut},
};

use anyhow::{Result, ensure};
use proto::policy::Signer;
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LUID, LocalFree},
    Security::{
        AdjustTokenPrivileges,
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        Cryptography::{
            CERT_CONTEXT, CERT_NAME_ATTR_TYPE, CERT_SIGNATURE_HASH_PROP_ID,
            Catalog::{
                CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
                CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
                CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
            },
            CertGetCertificateContextProperty, CertGetNameStringW, szOID_COMMON_NAME,
        },
        DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_PRIVILEGE_ENABLED,
        SetFileSecurityW, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        WinTrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
            WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
            WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
            WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
            WTHelperProvDataFromStateData, WinVerifyTrust,
        },
    },
    Storage::FileSystem::{
        FILE_VER_GET_NEUTRAL, GetFileVersionInfoExW, GetFileVersionInfoSizeExW, VerQueryValueW,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

pub fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// A Windows security descriptor that admits only SYSTEM and administrators.
pub struct Permissions(PSECURITY_DESCRIPTOR);

impl Permissions {
    pub fn administrators_only() -> Result<Self> {
        let rules = wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let mut descriptor = null_mut();
        // SAFETY: the text ends in zero, and the result is freed on drop.
        let done = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rules.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        ensure!(done != 0, std::io::Error::last_os_error());
        Ok(Self(descriptor))
    }

    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for Permissions {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion and freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Leaves only SYSTEM and administrators with access, and stops the folder
/// inheriting anything wider from its parent.
pub fn protect_folder(folder: &Path) -> Result<()> {
    let permissions = Permissions::administrators_only()?;
    let folder = wide(folder);
    // SAFETY: the path ends in zero, and the descriptor is live.
    let done = unsafe {
        SetFileSecurityW(
            folder.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            permissions.as_ptr(),
        )
    };
    ensure!(done != 0, std::io::Error::last_os_error());
    Ok(())
}

/// Switches on a right that this process holds but does not use by default.
pub fn enable_privilege(name: &str) -> Result<()> {
    let name = wide(name);
    // SAFETY: plain calls with valid out-pointers.
    unsafe {
        let mut token = null_mut();
        let mut luid = LUID::default();
        ensure!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) != 0,
            std::io::Error::last_os_error()
        );
        let found = LookupPrivilegeValueW(null(), name.as_ptr(), &mut luid) != 0;
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // This call succeeds even when it grants nothing, and says so only in
        // the last error.
        let adjusted =
            found && AdjustTokenPrivileges(token, 0, &wanted, 0, null_mut(), null_mut()) != 0;
        let error = std::io::Error::last_os_error();
        CloseHandle(token);
        ensure!(adjusted && error.raw_os_error() == Some(0), error);
    }
    Ok(())
}

/// Finds the verified signer of a file: first from a signature inside it, then
/// from the catalogs that cover most of Windows itself. Searching those needs
/// Windows' certificate service.
///
/// Revocation is not checked, because that needs the network and a program is
/// waiting to start.
pub fn signers(file: &mut fs::File, path: &Path, catalogs: bool) -> Vec<Signer> {
    let path = wide(path);
    if file.rewind().is_err() {
        return vec![];
    }
    let handle: HANDLE = file.as_raw_handle();
    embedded_signer(handle, &path)
        .or_else(|| {
            if !catalogs {
                return None;
            }
            file.rewind().ok()?;
            catalog_signer(handle, &path)
        })
        .into_iter()
        .collect()
}

/// The name that a program's maker recorded in it, which stays when the file is
/// renamed.
pub fn original_name(path: &Path) -> Option<String> {
    // Without this Windows may answer from a separate language file, which it
    // finds by the program's current name.
    const NEUTRAL: u32 = FILE_VER_GET_NEUTRAL;
    let path = wide(path);
    // SAFETY: the buffer is as long as stated, and the pointers that come back
    // lead into it.
    unsafe {
        let mut unused = 0;
        let length = GetFileVersionInfoSizeExW(NEUTRAL, path.as_ptr(), &mut unused);
        let mut information = vec![0u8; length as usize];
        if length == 0
            || GetFileVersionInfoExW(
                NEUTRAL,
                path.as_ptr(),
                0,
                length,
                information.as_mut_ptr().cast(),
            ) == 0
        {
            return None;
        }
        let query = |what: &str| {
            let (mut found, mut units) = (null_mut(), 0);
            let done = VerQueryValueW(
                information.as_ptr().cast(),
                wide(what).as_ptr(),
                &mut found,
                &mut units,
            );
            (done != 0 && units > 0).then_some((found, units as usize))
        };
        let (languages, bytes) = query(r"\VarFileInfo\Translation")?;
        let languages = std::slice::from_raw_parts(languages.cast::<[u16; 2]>(), bytes / 4);
        languages.iter().find_map(|[language, page]| {
            let block = format!(r"\StringFileInfo\{language:04x}{page:04x}\OriginalFilename");
            let (text, units) = query(&block)?;
            let text = std::slice::from_raw_parts(text.cast::<u16>(), units);
            let text = String::from_utf16_lossy(text);
            Some(text.trim_end_matches('\0').trim().to_owned())
        })
    }
}

/// Whether a file that every Windows has can be found in the catalogs.
pub fn can_search_catalogs() -> bool {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let path = Path::new(&windows).join(r"System32\esent.dll");
    fs::File::open(&path)
        .is_ok_and(|file| catalog_signer(file.as_raw_handle(), &wide(&path)).is_some())
}

fn embedded_signer(file: HANDLE, path: &[u16]) -> Option<Signer> {
    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file,
        pgKnownSubject: null_mut(),
    };
    verify(
        WTD_CHOICE_FILE,
        WINTRUST_DATA_0 {
            pFile: &mut subject,
        },
    )
}

fn catalog_signer(file: HANDLE, path: &[u16]) -> Option<Signer> {
    let algorithm = wide("SHA256");
    let mut admin = 0;
    // SAFETY: every pointer refers to a live local, and each context is
    // released once.
    unsafe {
        if CryptCATAdminAcquireContext2(&mut admin, null(), algorithm.as_ptr(), null(), 0) == 0 {
            return None;
        }
        let mut hash = [0u8; 64];
        let mut length = hash.len() as u32;
        let mut signer = None;
        if CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut length, hash.as_mut_ptr(), 0) != 0
        {
            let catalog =
                CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), length, 0, null_mut());
            let mut info = CATALOG_INFO {
                cbStruct: size_of::<CATALOG_INFO>() as u32,
                ..Default::default()
            };
            if catalog != 0 && CryptCATCatalogInfoFromContext(catalog, &mut info, 0) != 0 {
                let tag = wide(hex::encode_upper(&hash[..length as usize]));
                let mut subject = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                    pcwszMemberTag: tag.as_ptr(),
                    pcwszMemberFilePath: path.as_ptr(),
                    hMemberFile: file,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: length,
                    hCatAdmin: admin,
                    ..Default::default()
                };
                signer = verify(
                    WTD_CHOICE_CATALOG,
                    WINTRUST_DATA_0 {
                        pCatalog: &mut subject,
                    },
                );
            }
            if catalog != 0 {
                CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        signer
    }
}

fn verify(choice: u32, subject: WINTRUST_DATA_0) -> Option<Signer> {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` and what it points to outlive both calls, and the second
    // call frees the state that the first one made.
    unsafe {
        let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
        let signer = (status == 0)
            .then(|| read_signer(data.hWVTStateData))
            .flatten();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
        signer
    }
}

/// # Safety
/// `state` must come from a verification that has not been closed.
unsafe fn read_signer(state: HANDLE) -> Option<Signer> {
    // SAFETY: the helpers accept null, and the chain is indexed within its
    // reported length.
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0).as_ref()?;
        if signer.csCertChain == 0 {
            return None;
        }
        let certificate = |index: u32| (*signer.pasCertChain.add(index as usize)).pCert;
        // A certificate that nobody else issued counts as its own issuer.
        let issuer = certificate(1.min(signer.csCertChain - 1));
        let signer = Signer {
            issuer_tbs: tbs_hash(issuer)?,
            publisher: common_name(certificate(0)),
        };
        signer.validate().is_ok().then_some(signer)
    }
}

unsafe fn tbs_hash(certificate: *const CERT_CONTEXT) -> Option<String> {
    let mut hash = [0u8; 64];
    let mut length = hash.len() as u32;
    // SAFETY: the buffer is as long as stated.
    let found = unsafe {
        CertGetCertificateContextProperty(
            certificate,
            CERT_SIGNATURE_HASH_PROP_ID,
            hash.as_mut_ptr().cast(),
            &mut length,
        )
    };
    (found != 0).then(|| hex::encode(&hash[..length as usize]))
}

unsafe fn common_name(certificate: *const CERT_CONTEXT) -> String {
    let mut name = [0u16; 256];
    // SAFETY: the buffer is as long as stated. The length returned includes the
    // final zero.
    let length = unsafe {
        CertGetNameStringW(
            certificate,
            CERT_NAME_ATTR_TYPE,
            0,
            szOID_COMMON_NAME.cast(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    } as usize;
    String::from_utf16_lossy(&name[..length.saturating_sub(1)])
}
