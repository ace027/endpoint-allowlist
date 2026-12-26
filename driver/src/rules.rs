//! The network rules, which are about the whole computer and not about single
//! programs.
//!
//! [`crate::network`] asks for each new connection.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

use driver_abi::{Command, Connection, MAX_TARGETS, MODE_ENFORCE, Target};

use crate::{
    MODE,
    ffi::NTSTATUS,
    network::{self, Table},
};

struct Rules {
    /// Those about incoming connections. The rest are about outgoing ones.
    incoming: u64,
    count: usize,
    targets: [Target; MAX_TARGETS],
}

static TABLE: Table<Rules> = Table::new(Rules {
    incoming: 0,
    count: 0,
    targets: [Target {
        first: [0; 2],
        last: [0; 2],
        rule: 0,
        except: 0,
        program: 0,
        first_port: 0,
        last_port: 0,
    }; MAX_TARGETS],
});
/// One bit for each rule.
static ALL: AtomicU64 = AtomicU64::new(0);
/// Rules that refuse. The others only watch.
static HELD: AtomicU64 = AtomicU64::new(0);

pub fn set(command: &Command, targets: impl ExactSizeIterator<Item = Target>) -> NTSTATUS {
    // No rule refuses while the table changes.
    HELD.store(0, SeqCst);
    let status = network::replace(command.network != 0, || {
        TABLE.change(|table| {
            table.incoming = command.network_except;
            table.count = 0;
            // The caller has limited their number.
            for (place, target) in table.targets.iter_mut().zip(targets) {
                *place = target;
                table.count += 1;
            }
        });
        ALL.store(command.network, SeqCst);
    });
    if status >= 0 {
        HELD.store(command.held & command.network, SeqCst);
    }
    status
}

/// Drops the rules of an earlier agent.
pub fn forget() {
    HELD.store(0, SeqCst);
    ALL.store(0, SeqCst);
}

pub fn any() -> bool {
    ALL.load(SeqCst) != 0
}

/// Whether any of these rules refuses what it is against.
pub fn is_held(rules: u64) -> bool {
    rules & HELD.load(SeqCst) != 0 && MODE.load(SeqCst) == MODE_ENFORCE
}

/// The rules that are against this connection. `exempt` has the bits of the
/// program that makes it.
pub fn against(connection: &Connection, exempt: u64) -> u64 {
    TABLE.read(|table| {
        let targets = &table.targets[..table.count];
        driver_abi::against(targets, table.incoming, connection, exempt)
    }) & ALL.load(SeqCst)
}
