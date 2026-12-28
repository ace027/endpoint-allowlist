//! Systems that have no driver yet. This is for tests.

use std::{fs, path::Path};

use anyhow::Result;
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
