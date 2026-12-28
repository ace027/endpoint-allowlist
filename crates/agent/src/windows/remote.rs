//! What access without a VPN needs from Windows: who is behind a connection inside this
//! computer, and what the fences and network rules say about where it really goes.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    os::windows::io::AsRawSocket,
    path::PathBuf,
    sync::Arc,
};

use socket2::Socket;
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    },
    Networking::WinSock::{AF_INET, SO_EXCLUSIVEADDRUSE, SOCKET, SOL_SOCKET, setsockopt},
};

use super::{
    fences::Process,
    network,
    people::{self, Person},
};
use crate::{judge::Judge, run::Shared};

/// Who made a connection inside this computer, as Windows knows it.
pub struct Who {
    pub name: String,
    pub sid: String,
    pub program: PathBuf,
    person: Person,
    process: Arc<Process>,
}

impl Who {
    /// Whether they are, or are in, what a rule names. `None` if there is no telling.
    pub fn is(&self, shared: &Shared, who: &str) -> Option<bool> {
        shared.remote_people.is(Some(&self.person), who)
    }

    /// Whether the fences and network rules let this program connect to there itself.
    /// The driver only sees that it connects to the agent, which is always allowed.
    pub fn may_reach(&self, shared: &Shared, judge: &Judge, address: IpAddr, port: u16) -> bool {
        // Both are asked, so that both are reported.
        let fences = shared
            .fences
            .may_reach(shared, judge, &self.process, address, port);
        let needs_file = network::needs_files(network::rules(judge));
        let (program, identity) = shared.fences.identify(shared, &self.process, needs_file);
        let rules = shared
            .network
            .may_reach(shared, judge, &program, &identity, address, port);
        fences && rules
    }
}

/// Finds who made the connection `from` one address `to` another. Nobody, unless the
/// driver has told about the process, because its fences are not known then.
pub fn who(shared: &Shared, from: SocketAddrV4, to: SocketAddrV4) -> Option<Who> {
    let id = owner(from, to)?;
    let person = people::of_process(id)?;
    let process = shared.fences.find(id)?;
    // Windows gives the number of a process that has ended to another one. The connection
    // is gone in that case.
    if owner(from, to) != Some(id) {
        return None;
    }
    let (program, _) = shared.fences.identify(shared, &process, false);
    Some(Who {
        name: shared.remote_people.name(&person.sid),
        sid: person.sid.clone(),
        program: program.into(),
        person,
        process,
    })
}

/// The process that has this end of a connection.
fn owner(from: SocketAddrV4, to: SocketAddrV4) -> Option<u64> {
    const TOO_SMALL: u32 = 122;
    let mut size = 64 << 10;
    // The list can grow between two calls.
    let table = (0..5).find_map(|_| {
        // Longer than asked for, for the same reason.
        let mut table = vec![0u32; (size as usize).div_ceil(4) + 1024];
        size = size_of_val(&table[..]) as u32;
        // SAFETY: the buffer has the stated size and is aligned as the table needs.
        let status = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET.into(),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        match status {
            0 => Some(Some(table)),
            TOO_SMALL => None,
            _ => Some(None),
        }
    })??;
    let count = table[0] as usize;
    let size = size_of::<MIB_TCPROW_OWNER_PID>() / size_of::<u32>();
    let place = |address: u32, port: u32| {
        // Both are in network order, the port in the lower half.
        let port = u16::from_be_bytes([port as u8, (port >> 8) as u8]);
        SocketAddrV4::new(Ipv4Addr::from(address.to_ne_bytes()), port)
    };
    table[1..].chunks_exact(size).take(count).find_map(|row| {
        // State, own address and port, the other address and port, process.
        let &[_, address, port, other, other_port, process] = row else {
            return None;
        };
        // One that has no process any more has the number 0.
        let ours = place(address, port) == from && place(other, other_port) == to;
        (ours && process != 0).then_some(process.into())
    })
}

/// Stops other programs from listening on the same address. Without this, Windows lets
/// one that asks for it take the connections.
pub fn keep_others_off(socket: &Socket) -> io::Result<()> {
    let yes = 1i32;
    // SAFETY: a live socket, and a value of the stated size.
    let done = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const yes).cast(),
            size_of::<i32>() as i32,
        )
    };
    if done != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
