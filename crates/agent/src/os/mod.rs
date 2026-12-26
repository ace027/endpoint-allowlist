//! What differs between operating systems.

use std::{
    fs,
    io::{Read, Seek},
    path::Path,
};

use anyhow::{Context, Result};
use proto::policy::File;
use sha2::{Digest, Sha256};

use crate::version;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    Permissions, can_search_catalogs, enable_privilege, protect_folder, signers, wide,
};

#[cfg(not(windows))]
mod other {
    use super::*;
    use proto::policy::Signer;

    /// Publisher checks exist only on Windows so far.
    pub fn signers(_file: &mut fs::File, _path: &Path, _catalogs: bool) -> Vec<Signer> {
        vec![]
    }

    /// Keeps other users out of the agent's folder.
    pub fn protect_folder(folder: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        Ok(fs::set_permissions(
            folder,
            fs::Permissions::from_mode(0o700),
        )?)
    }
}
#[cfg(not(windows))]
pub use other::{protect_folder, signers};

pub fn hash(file: &mut fs::File) -> Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 256 << 10];
    file.rewind()?;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex::encode(digest.finalize()));
        }
        digest.update(&buffer[..read]);
    }
}

/// Hashes a file and finds who signed it, both through the same handle.
pub fn inspect(path: &Path) -> Result<File> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    Ok(File {
        sha256: hash(&mut file)?,
        name: version::original_name(&mut file).unwrap_or_default(),
        signers: signers(&mut file, path, true),
    })
}

pub fn user_name() -> String {
    std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" }).unwrap_or_default()
}
