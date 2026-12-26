//! Holds programs to the addresses that their fences allow.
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

use driver_abi::{Command, MAX_RANGES, MODE_OFF, Range};

use crate::{MODE, fences, ffi::*, ports, processes};

struct Limits {
    /// Fences that limit the network.
    limited: u64,
    /// Those of them whose ranges say what is refused.
    except: u64,
    count: usize,
    ranges: [Range; MAX_RANGES],
}

struct Table(UnsafeCell<Limits>);
// SAFETY: every access holds `LOCK`.
unsafe impl Sync for Table {}
struct Lock(UnsafeCell<EX_SPIN_LOCK>);
// SAFETY: only Windows' own locking routines touch it.
unsafe impl Sync for Lock {}

static TABLE: Table = Table(UnsafeCell::new(Limits {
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
}));
static LOCK: Lock = Lock(UnsafeCell::new(0));

/// Windows wants a device to go with the callouts. Nothing can open it.
static DEVICE: AtomicPtr<_DEVICE_OBJECT> = AtomicPtr::new(null_mut());
static ENGINE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static CALLOUTS: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
/// Set while a command changes the connection to the network filter.
static BUSY: AtomicBool = AtomicBool::new(false);

const fn guid(first: u32, second: u16, third: u16, rest: [u8; 8]) -> GUID {
    GUID {
        Data1: first,
        Data2: second,
        Data3: third,
        Data4: rest,
    }
}

/// The places in the network filter where connections are allowed: outgoing and
/// incoming, each for IPv4 and IPv6.
const LAYERS: [GUID; 4] = [
    guid(
        0xc38d57d1,
        0x05a7,
        0x4c33,
        [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
    ),
    guid(
        0x4a72393b,
        0x319f,
        0x44bc,
        [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
    ),
    guid(
        0xe1cd9fe7,
        0xf4b5,
        0x4273,
        [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
    ),
    guid(
        0xa3b42c97,
        0x9f04,
        0x4672,
        [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
    ),
];

/// This driver's own names, made at random. The last part of the first one counts
/// the layers.
const CALLOUT: GUID = guid(
    0x5d1f8a52,
    0x3c0e,
    0x4b7e,
    [0x9a, 0x61, 0x27, 0xd4, 0x0f, 0xb8, 0x6c, 0],
);
const SUBLAYER: GUID = guid(
    0x8b0c6e17,
    0x92da,
    0x4f35,
    [0xa8, 0x13, 0x5e, 0x70, 0xc9, 0x1d, 0x44, 0x2b],
);

fn callout_name(layer: usize) -> GUID {
    let mut name = CALLOUT;
    name.Data4[7] = layer as u8;
    name
}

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
    disconnect();
    let device = DEVICE.swap(null_mut(), SeqCst);
    if !device.is_null() {
        // SAFETY: created in `start`, and no callout uses it any more.
        unsafe { IoDeleteDevice(device) };
    }
}

/// Replaces all limits.
pub fn limit(command: &Command, ranges: impl ExactSizeIterator<Item = Range>) -> NTSTATUS {
    if BUSY.swap(true, SeqCst) {
        return STATUS_DEVICE_BUSY;
    }
    // SAFETY: the lock is held for writing around the one use of the table, and
    // the caller has limited the number of ranges.
    unsafe {
        let level = ExAcquireSpinLockExclusive(LOCK.0.get());
        let table = &mut *TABLE.0.get();
        table.limited = command.network;
        table.except = command.network_except;
        table.count = 0;
        for (place, range) in table.ranges.iter_mut().zip(ranges) {
            *place = range;
            table.count += 1;
        }
        ExReleaseSpinLockExclusive(LOCK.0.get(), level);
    }
    let mut status = STATUS_SUCCESS;
    // Computers without such limits never get a filter in their network.
    if command.network != 0 && ENGINE.load(SeqCst).is_null() {
        status = connect();
        if status < 0 {
            disconnect();
        }
    }
    BUSY.store(false, SeqCst);
    status
}

/// Adds the filters. They belong to a session that ends with this driver, so
/// nothing of them stays behind.
fn connect() -> NTSTATUS {
    const RPC_C_AUTHN_WINNT: u32 = 10;
    const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;
    /// The callout may allow, block, or leave the decision to others.
    const FWP_ACTION_CALLOUT_UNKNOWN: u32 = 0x4000 | 0x0005;

    let mut title: [u16; 32] = ports::utf16("Endpoint allowlist");
    let title = title.as_mut_ptr();
    // SAFETY: all of these C structs accept zero in every field, everything they
    // point to outlives the calls, and Windows copies what it keeps.
    unsafe {
        for (layer, id) in CALLOUTS.iter().enumerate() {
            let mut callout: FWPS_CALLOUT1 = zeroed();
            callout.calloutKey = callout_name(layer);
            callout.classifyFn = Some(check);
            callout.notifyFn = Some(changed);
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
        let status = FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null_mut(), &session, &mut engine);
        if status < 0 {
            return status;
        }
        ENGINE.store(engine, SeqCst);

        let mut sublayer: FWPM_SUBLAYER0 = zeroed();
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = title;
        sublayer.weight = 0x8000;
        let mut status = FwpmSubLayerAdd0(engine, &sublayer, null_mut());
        for (layer, place) in LAYERS.iter().enumerate() {
            if status < 0 {
                break;
            }
            let mut callout: FWPM_CALLOUT0 = zeroed();
            callout.calloutKey = callout_name(layer);
            callout.displayData.name = title;
            callout.applicableLayer = *place;
            status = FwpmCalloutAdd0(engine, &callout, null_mut(), null_mut());
            if status < 0 {
                break;
            }
            let mut filter: FWPM_FILTER0 = zeroed();
            filter.displayData.name = title;
            filter.layerKey = *place;
            filter.subLayerKey = SUBLAYER;
            filter.action.type_ = FWP_ACTION_CALLOUT_UNKNOWN;
            filter.action.__bindgen_anon_1.calloutKey = callout_name(layer);
            status = FwpmFilterAdd0(engine, &filter, null_mut(), null_mut());
        }
        status
    }
}

/// Removes the filters first, because a filter whose callout is gone blocks
/// everything.
fn disconnect() {
    let engine = ENGINE.swap(null_mut(), SeqCst);
    // SAFETY: both were returned by their registration, and each is used once.
    unsafe {
        if !engine.is_null() {
            FwpmEngineClose0(engine);
        }
        for id in &CALLOUTS {
            let id = id.swap(0, SeqCst);
            if id != 0 {
                FwpsCalloutUnregisterById0(id);
            }
        }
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
    // SAFETY: the lock is held for reading around the one use of the table.
    unsafe {
        let level = ExAcquireSpinLockShared(LOCK.0.get());
        let table = &*TABLE.0.get();
        let mut listed = 0;
        for range in &table.ranges[..table.count] {
            if range.first <= address
                && address <= range.last
                && (range.first_port..=range.last_port).contains(&port)
            {
                listed |= 1u64.checked_shl(range.fence).unwrap_or(0);
            }
        }
        let refusing = mine & table.limited & (listed ^ !table.except);
        ExReleaseSpinLockShared(LOCK.0.get(), level);
        refusing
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
    use _FWPS_BUILTIN_LAYERS as Layer;
    const HAS_PROCESS: u32 = 0x40;
    const RIGHT_TO_DECIDE: u32 = 1;
    const FWP_ACTION_BLOCK: u32 = 0x1000 | 0x0001;

    if MODE.load(SeqCst) == MODE_OFF {
        return;
    }
    // SAFETY: Windows passes valid records, whose values have the types that
    // belong to the layer.
    unsafe {
        if (*about).currentMetadataValues & HAS_PROCESS == 0 {
            return;
        }
        let process = (*about).processId as usize;
        let mine = processes::recall(process).map_or(0, |about| about.fences);
        if mine == 0 {
            return;
        }
        let layer = i32::from((*values).layerId);
        let (address, port, long) = match layer {
            Layer::FWPS_LAYER_ALE_AUTH_CONNECT_V4 => (
                FWPS_FIELDS_ALE_AUTH_CONNECT_V4_::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS,
                FWPS_FIELDS_ALE_AUTH_CONNECT_V4_::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT,
                false,
            ),
            Layer::FWPS_LAYER_ALE_AUTH_CONNECT_V6 => (
                FWPS_FIELDS_ALE_AUTH_CONNECT_V6_::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS,
                FWPS_FIELDS_ALE_AUTH_CONNECT_V6_::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT,
                true,
            ),
            Layer::FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4 => (
                FWPS_FIELDS_ALE_AUTH_RECV_ACCEPT_V4_::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS,
                FWPS_FIELDS_ALE_AUTH_RECV_ACCEPT_V4_::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT,
                false,
            ),
            Layer::FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6 => (
                FWPS_FIELDS_ALE_AUTH_RECV_ACCEPT_V6_::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS,
                FWPS_FIELDS_ALE_AUTH_RECV_ACCEPT_V6_::FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT,
                true,
            ),
            _ => return,
        };
        let value = |field: i32| &(*(*values).incomingValue.add(field as usize)).value;
        let port = value(port).__bindgen_anon_1.uint16;
        let address = if long {
            let bytes = value(address).__bindgen_anon_1.byteArray16;
            if bytes.is_null() {
                return;
            }
            let number = u128::from_be_bytes((*bytes).byteArray16);
            [(number >> 64) as u64, number as u64]
        } else {
            let number = value(address).__bindgen_anon_1.uint32;
            [0, 0xFFFF_0000_0000 | u64::from(number)]
        };
        let refusing = refusing(mine, address, port);
        if refusing == 0 {
            return;
        }
        ports::report_connection(process, address, port);
        if fences::is_held(refusing) && (*out).rights & RIGHT_TO_DECIDE != 0 {
            (*out).actionType = FWP_ACTION_BLOCK;
            (*out).rights &= !RIGHT_TO_DECIDE;
        }
    }
}
