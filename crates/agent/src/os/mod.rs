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
    Permissions, behind, can_search_catalogs, enable_privilege, protect_folder, signers, wide,
};

#[cfg(not(windows))]
mod other;
#[cfg(not(windows))]
pub use other::{behind, protect_folder, signers};

/// Who made a connection inside this computer, as the system knows it.
pub struct Behind {
    pub name: String,
    pub sid: String,
    pub program: std::path::PathBuf,
}

impl Behind {
    /// Whether they are, or are in, what a rule names. `None` if there is no telling.
    pub fn is(&self, who: &str) -> Option<bool> {
        Some(who == self.name || who == self.sid)
    }
}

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
