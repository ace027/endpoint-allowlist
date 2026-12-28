//! What access without a VPN needs from systems that have no driver yet. This is for
//! tests.

use std::{fs, net::IpAddr, net::SocketAddrV4, path::Path, path::PathBuf};

use super::refused;
use crate::{judge::Judge, os, run::Shared};

/// Who made a connection inside this computer, as the system knows it.
pub struct Who {
    pub name: String,
    pub sid: String,
    pub program: PathBuf,
}

impl Who {
    /// Whether they are, or are in, what a rule names. `None` if there is no telling.
    pub fn is(&self, _shared: &Shared, who: &str) -> Option<bool> {
        Some(who == self.name || who == self.sid)
    }

    /// Whether the rules of this computer let them connect to there themselves.
    pub fn may_reach(&self, _shared: &Shared, judge: &Judge, address: IpAddr, port: u16) -> bool {
        !refused(judge, address, port, || os::inspect(&self.program).ok())
    }
}

/// Finds in Linux' lists who made the connection `from` one address `to` another.
pub fn who(_shared: &Shared, from: SocketAddrV4, to: SocketAddrV4) -> Option<Who> {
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
    Some(Who {
        name,
        sid: user.into(),
        program: fs::read_link(process.path().join("exe")).ok()?,
    })
}
