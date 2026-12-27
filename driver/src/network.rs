//! Holds programs to the addresses that their fences allow, and the whole computer
//! to the network rules.
//!
//! Windows' own network filter calls [`check`] once for every new connection and
//! for the first packet to or from each address. That can happen at a level
//! where waiting is forbidden, so here the driver decides by itself, from a table
//! of address ranges, and tells the agent afterwards.

use core::{
    cell::UnsafeCell,
    ffi::c_void,
    mem::zeroed,
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering::SeqCst},
};

use driver_abi::{Command, Connection, MAX_RANGES, MODE_OFF, Range};

use crate::{AGENT, MODE, fences, ffi::*, ports, processes, rules};

struct Limits {
    /// Fences that limit the network.
    limited: u64,
    /// Those of them whose ranges say what is refused.
    except: u64,
    count: usize,
    ranges: [Range; MAX_RANGES],
}

/// Something that connections read at any level and commands replace.
pub struct Table<T> {
    lock: UnsafeCell<i32>,
    value: UnsafeCell<T>,
}
// SAFETY: every access to the value holds the lock, which only Windows' own
// routines touch.
unsafe impl<T: Send> Sync for Table<T> {}

impl<T> Table<T> {
    pub const fn new(value: T) -> Self {
        Self {
            lock: UnsafeCell::new(0),
            value: UnsafeCell::new(value),
        }
    }

    pub fn read<R>(&self, look: impl FnOnce(&T) -> R) -> R {
        // SAFETY: the lock is held for reading around the one use of the value.
        unsafe {
            let level = ExAcquireSpinLockShared(self.lock.get());
            let result = look(&*self.value.get());
            ExReleaseSpinLockShared(self.lock.get(), level);
            result
        }
    }

    pub fn change<R>(&self, change: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: the lock is held for writing around the one use of the value.
        unsafe {
            let level = ExAcquireSpinLockExclusive(self.lock.get());
            let result = change(&mut *self.value.get());
            ExReleaseSpinLockExclusive(self.lock.get(), level);
            result
        }
    }
}

static TABLE: Table<Limits> = Table::new(Limits {
    limited: 0,
    except: 0,
    count: 0,
    ranges: [Range {
        first: [0; 2],
        last: [0; 2],
        fence: 0,
        first_port: 0,
        last_port: 0,
    }; MAX_RANGES],
});

/// Windows wants a device to go with the callouts. Nothing can open it.
static DEVICE: AtomicPtr<_DEVICE_OBJECT> = AtomicPtr::new(null_mut());

pub const fn guid(first: u32, second: u16, third: u16, rest: [u8; 8]) -> GUID {
    GUID {
        Data1: first,
        Data2: second,
        Data3: third,
        Data4: rest,
    }
}

/// This driver's own names, made at random. The last part counts.
const fn callout_name(number: u8) -> GUID {
    let rest = [0x9a, 0x61, 0x27, 0xd4, 0x0f, 0xb8, 0x6c, number];
    guid(0x5d1f8a52, 0x3c0e, 0x4b7e, rest)
}
const fn sublayer_name(number: u8) -> GUID {
    let rest = [0xa8, 0x13, 0x5e, 0x70, 0xc9, 0x1d, 0x44, number];
    guid(0x8b0c6e17, 0x92da, 0x4f35, rest)
}

/// One place in the network filter where Windows calls this driver.
pub struct Place {
    pub layer: GUID,
    pub check: Check,
    /// For a place that is about connections which `FwpsFlowAssociateContext0` was
    /// called for. Runs when such a connection is over.
    pub ended: FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0,
    /// Whether to call it for all other connections as well.
    pub for_all: bool,
    pub action: u32,
    /// Leaves out everything without this value.
    pub only: Option<Only>,
}

pub type Check = unsafe extern "C" fn(
    *const FWPS_INCOMING_VALUES0,
    *const FWPS_INCOMING_METADATA_VALUES0,
    *mut c_void,
    *const c_void,
    *const FWPS_FILTER1,
    u64,
    *mut FWPS_CLASSIFY_OUT0,
);

#[derive(Clone, Copy)]
pub enum Only {
    Protocol(u8),
    /// Of the other computer.
    Port(u16),
}

/// A connection to the network filter, made when it is first needed.
pub struct Hook<const N: usize> {
    /// Keeps the names of several hooks apart.
    first_name: u8,
    places: [Place; N],
    /// Ends what still keeps a callout in use.
    let_go: fn(),
    callouts: [AtomicU32; N],
    engine: AtomicPtr<c_void>,
    /// Set while a command changes the connection.
    busy: AtomicBool,
}

const fn authorized(layer: GUID) -> Place {
    Place {
        layer,
        check,
        ended: None,
        for_all: true,
        // It may allow, block, or leave the decision to others.
        action: FWP_ACTION_CALLOUT_UNKNOWN,
        only: None,
    }
}

/// The places where connections are allowed: outgoing and incoming, each for IPv4
/// and IPv6.
static HOOK: Hook<4> = Hook::new(
    0x00,
    [
        authorized(guid(
            0xc38d57d1,
            0x05a7,
            0x4c33,
            [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
        )),
        authorized(guid(
            0x4a72393b,
            0x319f,
            0x44bc,
            [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
        )),
        authorized(guid(
            0xe1cd9fe7,
            0xf4b5,
            0x4273,
            [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
        )),
        authorized(guid(
            0xa3b42c97,
            0x9f04,
            0x4672,
            [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
        )),
    ],
    || {},
);

/// # Safety
/// `driver` must be this driver. Call once, from `DriverEntry`.
pub unsafe fn start(driver: PDRIVER_OBJECT) -> NTSTATUS {
    const FILE_DEVICE_UNKNOWN: u32 = 0x22;
    const FILE_DEVICE_SECURE_OPEN: u32 = 0x100;
    let mut device = null_mut();
    // SAFETY: a device without a name, deleted in `stop`.
    let status = unsafe {
        IoCreateDevice(
            driver,
            0,
            null_mut(),
            FILE_DEVICE_UNKNOWN,
            FILE_DEVICE_SECURE_OPEN,
            0,
            &mut device,
        )
    };
    if status >= 0 {
        DEVICE.store(device, SeqCst);
    }
    status
}

/// Safe to call when only part of the start succeeded.
///
/// # Safety
/// Call only while loading fails or while unloading.
pub unsafe fn stop() {
    HOOK.disconnect();
    let device = DEVICE.swap(null_mut(), SeqCst);
    if !device.is_null() {
        // SAFETY: created in `start`, and no callout uses it any more.
        unsafe { IoDeleteDevice(device) };
    }
}

/// Replaces all limits of fences.
pub fn limit(command: &Command, ranges: impl ExactSizeIterator<Item = Range>) -> NTSTATUS {
    replace(command.network != 0, || {
        TABLE.change(|table| {
            table.limited = command.network;
            table.except = command.network_except;
            table.count = 0;
            // The caller has limited their number.
            for (place, range) in table.ranges.iter_mut().zip(ranges) {
                *place = range;
                table.count += 1;
            }
        });
    })
}

/// Runs `change`, and connects to the network filter if that is `needed` now.
/// Computers without any limits never get a filter in their network.
pub fn replace(needed: bool, change: impl FnOnce()) -> NTSTATUS {
    HOOK.replace(needed, change)
}

/// Lets the current thread wait. Only at the level where that is allowed.
pub fn pause(milliseconds: i64) {
    // SAFETY: a union of plain integers; negative means "from now".
    unsafe {
        let mut time: LARGE_INTEGER = zeroed();
        time.QuadPart = -milliseconds * 10_000;
        let _ = KeDelayExecutionThread(0, 0, &mut time);
    }
}

impl<const N: usize> Hook<N> {
    pub const fn new(first_name: u8, places: [Place; N], let_go: fn()) -> Self {
        Self {
            first_name,
            places,
            let_go,
            callouts: [const { AtomicU32::new(0) }; N],
            engine: AtomicPtr::new(null_mut()),
            busy: AtomicBool::new(false),
        }
    }

    /// The number that Windows gave to one of the places.
    pub fn callout(&self, place: usize) -> u32 {
        self.callouts[place].load(SeqCst)
    }

    pub fn replace(&self, needed: bool, change: impl FnOnce()) -> NTSTATUS {
        if self.busy.swap(true, SeqCst) {
            return STATUS_DEVICE_BUSY;
        }
        change();
        let mut status = STATUS_SUCCESS;
        if needed && self.engine.load(SeqCst).is_null() {
            status = self.connect();
            if status < 0 {
                self.disconnect();
            }
        }
        self.busy.store(false, SeqCst);
        status
    }

    /// Adds the filters. They belong to a session that ends with this driver, so
    /// nothing of them stays behind.
    fn connect(&self) -> NTSTATUS {
        const RPC_C_AUTHN_WINNT: u32 = 10;

        let mut title: [u16; 32] = ports::utf16("Endpoint allowlist");
        let title = title.as_mut_ptr();
        // SAFETY: all of these C structs accept zero in every field, everything
        // they point to outlives the calls, and Windows copies what it keeps.
        unsafe {
            for ((number, place), id) in (self.first_name..).zip(&self.places).zip(&self.callouts) {
                let mut callout: FWPS_CALLOUT1 = zeroed();
                callout.calloutKey = callout_name(number);
                callout.classifyFn = Some(place.check);
                callout.notifyFn = Some(changed);
                callout.flowDeleteFn = place.ended;
                if !place.for_all {
                    callout.flags = FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW;
                }
                let mut number = 0;
                let device = DEVICE.load(SeqCst);
                let status = FwpsCalloutRegister1(device.cast(), &callout, &mut number);
                if status < 0 {
                    return status;
                }
                id.store(number, SeqCst);
            }

            let mut session: FWPM_SESSION0 = zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.displayData.name = title;
            let mut engine = null_mut();
            let status =
                FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null_mut(), &session, &mut engine);
            if status < 0 {
                return status;
            }
            self.engine.store(engine, SeqCst);

            let mut sublayer: FWPM_SUBLAYER0 = zeroed();
            sublayer.subLayerKey = sublayer_name(self.first_name);
            sublayer.displayData.name = title;
            sublayer.weight = 0x8000;
            let mut status = FwpmSubLayerAdd0(engine, &sublayer, null_mut());
            for (number, place) in (self.first_name..).zip(&self.places) {
                if status < 0 {
                    break;
                }
                let mut callout: FWPM_CALLOUT0 = zeroed();
                callout.calloutKey = callout_name(number);
                callout.displayData.name = title;
                callout.applicableLayer = place.layer;
                status = FwpmCalloutAdd0(engine, &callout, null_mut(), null_mut());
                if status < 0 {
                    break;
                }
                let mut condition = place.only.map(Only::condition);
                let mut filter: FWPM_FILTER0 = zeroed();
                filter.displayData.name = title;
                filter.layerKey = place.layer;
                filter.subLayerKey = sublayer_name(self.first_name);
                filter.action.type_ = place.action;
                filter.action.__bindgen_anon_1.calloutKey = callout_name(number);
                if let Some(condition) = &mut condition {
                    filter.numFilterConditions = 1;
                    filter.filterCondition = condition;
                }
                status = FwpmFilterAdd0(engine, &filter, null_mut(), null_mut());
            }
            status
        }
    }

    /// Removes the filters first, because a filter whose callout is gone blocks
    /// everything.
    pub fn disconnect(&self) {
        let engine = self.engine.swap(null_mut(), SeqCst);
        // SAFETY: both were returned by their registration, and each is used once.
        unsafe {
            if !engine.is_null() {
                let _ = FwpmEngineClose0(engine);
            }
            for id in &self.callouts {
                let id = id.swap(0, SeqCst);
                // The driver must not go away before Windows has let go of it.
                while id != 0 && FwpsCalloutUnregisterById0(id) == STATUS_DEVICE_BUSY {
                    (self.let_go)();
                    pause(10);
                }
            }
        }
    }
}

impl Only {
    fn condition(self) -> FWPM_FILTER_CONDITION0 {
        const PROTOCOL: GUID = guid(
            0x3971ef2b,
            0x623e,
            0x4f9a,
            [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
        );
        const PORT: GUID = guid(
            0xc35a604d,
            0xd22b,
            0x4e1a,
            [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
        );
        // SAFETY: every field of this C struct accepts zero.
        let mut condition: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        condition.matchType = FWP_MATCH_TYPE_::FWP_MATCH_EQUAL;
        let value = &mut condition.conditionValue;
        match self {
            Self::Protocol(protocol) => {
                condition.fieldKey = PROTOCOL;
                value.type_ = FWP_DATA_TYPE_::FWP_UINT8;
                value.__bindgen_anon_1.uint8 = protocol;
            }
            Self::Port(port) => {
                condition.fieldKey = PORT;
                value.type_ = FWP_DATA_TYPE_::FWP_UINT16;
                value.__bindgen_anon_1.uint16 = port;
            }
        }
        condition
    }
}

unsafe extern "C" fn changed(
    _change: FWPS_CALLOUT_NOTIFY_TYPE,
    _name: *const GUID,
    _filter: *mut FWPS_FILTER1,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// The fences in `mine` that do not allow this address.
fn refusing(mine: u64, address: [u64; 2], port: u16) -> u64 {
    TABLE.read(|table| {
        let mut listed = 0;
        for range in &table.ranges[..table.count] {
            if range.first <= address
                && address <= range.last
                && (range.first_port..=range.last_port).contains(&port)
            {
                listed |= 1u64.checked_shl(range.fence).unwrap_or(0);
            }
        }
        mine & table.limited & (listed ^ !table.except)
    })
}

/// Where each kind of connection keeps what this looks at.
struct Fields {
    incoming: bool,
    long: bool,
    protocol: i32,
    address: i32,
    port: i32,
    own_port: i32,
    flags: i32,
}

fn fields(layer: i32) -> Option<Fields> {
    use FWPS_BUILTIN_LAYERS_ as Layer;
    use FWPS_FIELDS_ALE_AUTH_CONNECT_V4_ as Out4;
    use FWPS_FIELDS_ALE_AUTH_CONNECT_V6_ as Out6;
    use FWPS_FIELDS_ALE_AUTH_RECV_ACCEPT_V4_ as In4;
    use FWPS_FIELDS_ALE_AUTH_RECV_ACCEPT_V6_ as In6;
    Some(match layer {
        Layer::FWPS_LAYER_ALE_AUTH_CONNECT_V4 => Fields {
            incoming: false,
            long: false,
            protocol: Out4::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL,
            address: Out4::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS,
            port: Out4::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT,
            own_port: Out4::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT,
            flags: Out4::FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS,
        },
        Layer::FWPS_LAYER_ALE_AUTH_CONNECT_V6 => Fields {
            incoming: false,
            long: true,
            protocol: Out6::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL,
            address: Out6::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS,
            port: Out6::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT,
            own_port: Out6::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT,
            flags: Out6::FWPS_FIELD_ALE_AUTH_CONNECT_V6_FLAGS,
        },
        Layer::FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4 => Fields {
            incoming: true,
            long: false,
            protocol: In4::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL,
            address: In4::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS,
            port: In4::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT,
            own_port: In4::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT,
            flags: In4::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_FLAGS,
        },
        Layer::FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6 => Fields {
            incoming: true,
            long: true,
            protocol: In6::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_PROTOCOL,
            address: In6::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS,
            port: In6::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT,
            own_port: In6::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT,
            flags: In6::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_FLAGS,
        },
        _ => return None,
    })
}

/// An address as the agent writes it, from a value that holds an IPv6 address if it
/// is `long`.
///
/// # Safety
/// The value must be of that type.
pub unsafe fn address(value: &FWP_VALUE0, long: bool) -> Option<[u64; 2]> {
    // SAFETY: the caller vouches for the type.
    unsafe {
        if !long {
            let number = value.__bindgen_anon_1.uint32;
            return Some([0, 0xFFFF_0000_0000 | u64::from(number)]);
        }
        let bytes = value.__bindgen_anon_1.byteArray16.as_ref()?;
        let number = u128::from_be_bytes(bytes.byteArray16);
        Some([(number >> 64) as u64, number as u64])
    }
}

/// Runs for each new connection, at any level up to the one where threads cannot
/// wait.
unsafe extern "C" fn check(
    values: *const FWPS_INCOMING_VALUES0,
    about: *const FWPS_INCOMING_METADATA_VALUES0,
    _packet: *mut c_void,
    _context: *const c_void,
    _filter: *const FWPS_FILTER1,
    _flow: u64,
    out: *mut FWPS_CLASSIFY_OUT0,
) {
    if MODE.load(SeqCst) == MODE_OFF {
        return;
    }
    // SAFETY: Windows passes valid records, whose values have the types that
    // belong to the layer.
    unsafe {
        let is_known = (*about).currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID != 0;
        let process = if is_known {
            (*about).processId as usize
        } else {
            0
        };
        let program = processes::recall(process).unwrap_or_default();
        let has_rules = rules::any() && !(is_known && process == AGENT.load(SeqCst));
        if program.fences == 0 && !has_rules {
            return;
        }
        let Some(fields) = fields(i32::from((*values).layerId)) else {
            return;
        };
        let value = |field: i32| &(*(*values).incomingValue.add(field as usize)).value;
        let port = value(fields.port).__bindgen_anon_1.uint16;
        let Some(address) = address(value(fields.address), fields.long) else {
            return;
        };
        let mut refused = false;
        if program.fences != 0 {
            let refusing = refusing(program.fences, address, port);
            if refusing != 0 {
                ports::report_connection(process, address, port);
                refused |= fences::is_held(refusing);
            }
        }
        // For anything else than TCP and UDP these are not ports.
        let protocol = value(fields.protocol).__bindgen_anon_1.uint8;
        // Also set when a program uses this computer's own outside address.
        let flags = value(fields.flags).__bindgen_anon_1.uint32;
        let is_inside = flags & FWP_CONDITION_FLAG_IS_LOOPBACK != 0;
        if has_rules && !is_inside && matches!(protocol, 6 | 17) {
            let connection = Connection {
                incoming: fields.incoming,
                address,
                port: if fields.incoming {
                    value(fields.own_port).__bindgen_anon_1.uint16
                } else {
                    port
                },
            };
            let against = rules::against(&connection, program.exempt);
            if against != 0 {
                ports::report_rules(process, &connection, against);
                refused |= rules::is_held(against);
            }
        }
        if refused && (*out).rights & FWPS_RIGHT_ACTION_WRITE != 0 {
            (*out).actionType = FWP_ACTION_BLOCK;
            (*out).rights &= !FWPS_RIGHT_ACTION_WRITE;
        }
    }
}
