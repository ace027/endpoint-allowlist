//! Systems that have no driver yet. This is for tests.

use std::{fs, net::SocketAddrV4, path::Path};

use anyhow::Result;
use proto::policy::Signer;

use super::Behind;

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

/// Finds who made the connection `from` one address `to` another in Linux' lists.
pub fn behind(from: SocketAddrV4, to: SocketAddrV4) -> Option<Behind> {
    let hex = |address: SocketAddrV4| {
        let number = u32::from_ne_bytes(address.ip().octets());
        format!("{number:08X}:{:04X}", address.port())
    };
    let (from, to) = (hex(from), hex(to));
    let list = fs::read_to_string("/proc/net/tcp").ok()?;
    let line: Vec<&str> = list
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|line| line.len() > 9 && line[1] == from && line[2] == to)?;
    let (user, socket) = (line[7], format!("socket:[{}]", line[9]));
    let holds = |process: &fs::DirEntry| {
        let files = fs::read_dir(process.path().join("fd"));
        files.is_ok_and(|files| {
            files
                .flatten()
                .any(|file| fs::read_link(file.path()).is_ok_and(|to| to == Path::new(&socket)))
        })
    };
    let process = fs::read_dir("/proc").ok()?.flatten().find(holds)?;
    let names = fs::read_to_string("/etc/passwd").ok()?;
    let name = names
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|line| line.get(2) == Some(&user))?[0]
        .to_owned();
    Some(Behind {
        name,
        sid: user.into(),
        program: fs::read_link(process.path().join("exe")).ok()?,
    })
}
