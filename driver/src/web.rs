//! Finds out which website each new connection is for, and ends those that web rules
//! refuse.
//!
//! The first thing that a browser sends names the website, also when the rest is
//! encrypted. Windows shows this driver what goes through each connection, at a level
//! where waiting is forbidden. So the driver lets it go out, has a system thread show
//! it to the agent, and holds back whatever the website answers until the agent has
//! decided. Nothing here reads what was sent, apart from its first byte.
//!
//! HTTP/3 goes over UDP. While rules refuse websites, the driver stops it, and browsers
//! then use an ordinary connection. While rules only watch, the driver shows its first
//! packets to the agent as well and holds nothing back.

use core::{
    ffi::c_void,
    ptr::null_mut,
    slice,
    sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
};

use driver_abi::{
    Command, FLAG_LAST, FLAG_PACKETS, MAX_VISIT_BYTES, MODE_ENFORCE, MODE_OFF, VISIT_MORE,
    VISIT_PACKET_HEADER, may_be_visit, starts_quic,
};

use crate::{
    AGENT, MODE,
    ffi::*,
    network::{Hook, Only, Place, Table, address, guid, pause},
    ports::{self, Answer, Queue},
};

const TAG: u32 = u32::from_le_bytes(*b"AlwW");
const TCP: u8 = 6;
const UDP: u8 = 17;
const HTTPS: u16 = 443;

/// Whether there are web rules.
static LOOK: AtomicBool = AtomicBool::new(false);
/// Whether any of them may refuse something.
static HOLD: AtomicBool = AtomicBool::new(false);
/// A page can open a hundred connections at once.
static QUESTIONS: Queue = Queue::new(1024);

const fn begun(layer: GUID, only: Only) -> Place {
    Place {
        layer,
        check: connected,
        ended: None,
        for_all: true,
        action: FWP_ACTION_CALLOUT_INSPECTION,
        only: Some(only),
    }
}
const fn stream(layer: GUID) -> Place {
    Place {
        layer,
        check: passes,
        ended: Some(ended),
        for_all: false,
        action: FWP_ACTION_CALLOUT_UNKNOWN,
        only: None,
    }
}
const fn packet(layer: GUID) -> Place {
    Place {
        layer,
        check: packet_leaves,
        ended: Some(ended),
        // Blocking is also about those that began before this driver looked.
        for_all: true,
        action: FWP_ACTION_CALLOUT_UNKNOWN,
        only: Some(Only::Port(HTTPS)),
    }
}

const BEGUN_V4: GUID = guid(
    0xaf80470a,
    0x5596,
    0x4c13,
    [0x99, 0x92, 0x53, 0x9e, 0x6f, 0xe5, 0x79, 0x67],
);
const BEGUN_V6: GUID = guid(
    0x7021d2b3,
    0xdfa4,
    0x406e,
    [0xaf, 0xeb, 0x6a, 0xfa, 0xf7, 0xe7, 0x0e, 0xfd],
);

/// Where the places for [`passes`] and [`packet_leaves`] are in this list.
const STREAM_V4: usize = 2;
const STREAM_V6: usize = 3;
const PACKET_V4: usize = 4;
const PACKET_V6: usize = 5;

/// New connections, what goes through them, UDP packets, and the first of those to each
/// address, each for IPv4 and IPv6.
static HOOK: Hook<8> = Hook::new(
    0x10,
    [
        begun(BEGUN_V4, Only::Protocol(TCP)),
        begun(BEGUN_V6, Only::Protocol(TCP)),
        stream(guid(
            0x3b89653c,
            0xc170,
            0x49e4,
            [0xb1, 0xcd, 0xe0, 0xee, 0xee, 0xe1, 0x9a, 0x3e],
        )),
        stream(guid(
            0x47c9137a,
            0x7ec4,
            0x46b3,
            [0xb6, 0xe4, 0x48, 0xe9, 0x26, 0xb1, 0xed, 0xa4],
        )),
        packet(guid(
            0x3d08bf4e,
            0x45f6,
            0x4930,
            [0xa9, 0x22, 0x41, 0x70, 0x98, 0xe2, 0x00, 0x27],
        )),
        packet(guid(
            0xfa45fe2f,
            0x3cba,
            0x4427,
            [0x87, 0xfc, 0x57, 0xb9, 0xa4, 0xb1, 0x0d, 0x00],
        )),
        begun(BEGUN_V4, Only::Protocol(UDP)),
        begun(BEGUN_V6, Only::Protocol(UDP)),
    ],
    let_go,
);

const UNDECIDED: u32 = 0;
const OPEN: u32 = 1;
const REFUSED: u32 = 2;

/// One connection, or the UDP packets between two addresses. Windows keeps its address
/// until the connection ends.
struct Flow {
    is_udp: bool,
    /// One for Windows and one for the thread that asks about it.
    uses: AtomicU32,
    state: AtomicU32,
    /// Whether the other computer's answer came through after the decision.
    resumed: AtomicBool,
    /// What Windows calls the connection.
    id: u64,
    layer: u16,
    callout: u32,
    process: usize,
    address: [u64; 2],
    port: u16,
    sent: Table<Sent>,
    /// Both change only under the lock of [`FLOWS`].
    previous: AtomicFlow,
    next: AtomicFlow,
}

type AtomicFlow = core::sync::atomic::AtomicPtr<Flow>;

/// What the program has sent so far.
struct Sent {
    /// Room for [`MAX_VISIT_BYTES`], or null.
    bytes: *mut u8,
    length: usize,
    /// Whether a thread is asking the agent.
    asking: bool,
    /// Whether the other computer has begun to answer.
    last: bool,
    /// Windows' flags of an answer that is held back. There is one only while a
    /// thread is asking.
    held: Option<u32>,
}
// SAFETY: the bytes belong to this struct alone.
unsafe impl Send for Sent {}

/// All connections that Windows keeps an address for, the newest one first.
static FLOWS: Table<AtomicFlow> = Table::new(AtomicFlow::new(null_mut()));

/// What to do with something that wants to pass.
enum Next {
    Pass,
    /// Only for what the other computer sends.
    HoldBack,
    End,
}

pub fn set(command: &Command) -> NTSTATUS {
    HOLD.store(false, SeqCst);
    let look = command.network != 0;
    let status = HOOK.replace(look, || LOOK.store(look, SeqCst));
    if status >= 0 {
        HOLD.store(look && command.held != 0, SeqCst);
    }
    status
}

/// Drops the rules of an earlier agent.
pub fn forget() {
    HOLD.store(false, SeqCst);
    LOOK.store(false, SeqCst);
}

/// Safe to call when nothing was ever started.
///
/// # Safety
/// Call only while unloading, after the ports are closed. Then every question ends.
pub unsafe fn stop() {
    forget();
    // Windows forbids to take the filter away from a connection that is held back.
    while !QUESTIONS.is_empty() {
        pause(10);
    }
    HOOK.disconnect();
}

/// Makes Windows drop the addresses of all connections.
fn let_go() {
    let mut skipped = 0;
    loop {
        let next = FLOWS.read(|first| {
            let mut flow = first.load(SeqCst);
            // SAFETY: a connection leaves the list before it is freed.
            unsafe {
                for _ in 0..skipped {
                    flow = flow.as_ref()?.next.load(SeqCst);
                }
                let flow = flow.as_ref()?;
                Some((flow.id, flow.layer, flow.callout))
            }
        });
        let Some((id, layer, callout)) = next else {
            return;
        };
        // SAFETY: plain numbers. This calls `ended`, or Windows does so soon if it
        // is just looking at the connection.
        if unsafe { FwpsFlowRemoveContext0(id, layer, callout) } != STATUS_SUCCESS {
            skipped += 1;
        }
    }
}

fn may_refuse() -> bool {
    HOLD.load(SeqCst) && MODE.load(SeqCst) == MODE_ENFORCE
}

/// Runs when a connection has been made, for UDP with the first packet, at any level up
/// to the one where threads cannot wait.
unsafe extern "C" fn connected(
    values: *const FWPS_INCOMING_VALUES0,
    about: *const FWPS_INCOMING_METADATA_VALUES0,
    _packet: *mut c_void,
    _context: *const c_void,
    _filter: *const FWPS_FILTER1,
    _flow: u64,
    _out: *mut FWPS_CLASSIFY_OUT0,
) {
    use FWPS_BUILTIN_LAYERS_ as Layer;
    use FWPS_FIELDS_ALE_FLOW_ESTABLISHED_V4_ as V4;
    use FWPS_FIELDS_ALE_FLOW_ESTABLISHED_V6_ as V6;
    const NEEDED: u32 = FWPS_METADATA_FIELD_FLOW_HANDLE | FWPS_METADATA_FIELD_PROCESS_ID;

    if MODE.load(SeqCst) == MODE_OFF || !LOOK.load(SeqCst) {
        return;
    }
    // SAFETY: Windows passes valid records, whose values have the types that belong
    // to the layer. The new connection is in the list before Windows learns its
    // address, and is not touched here afterwards.
    unsafe {
        if (*about).currentMetadataValues & NEEDED != NEEDED {
            return;
        }
        let process = (*about).processId as usize;
        // No rule may ever come between the agent and its server.
        if process == AGENT.load(SeqCst) {
            return;
        }
        let long = i32::from((*values).layerId) == Layer::FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6;
        let pick = |short: i32, other: i32| {
            let field = if long { other } else { short };
            &(*(*values).incomingValue.add(field as usize)).value
        };
        let direction = pick(
            V4::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION,
            V6::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_DIRECTION,
        );
        let flags = pick(
            V4::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_FLAGS,
            V6::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_FLAGS,
        );
        let protocol = pick(
            V4::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL,
            V6::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_PROTOCOL,
        );
        let is_udp = protocol.__bindgen_anon_1.uint8 == UDP;
        let port = pick(
            V4::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT,
            V6::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT,
        );
        let other = pick(
            V4::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS,
            V6::FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS,
        );
        if direction.__bindgen_anon_1.uint32 != FWP_DIRECTION_::FWP_DIRECTION_OUTBOUND as u32
            || flags.__bindgen_anon_1.uint32 & FWP_CONDITION_FLAG_IS_LOOPBACK != 0
        {
            return;
        }
        let port = port.__bindgen_anon_1.uint16;
        if is_udp && port != HTTPS {
            return;
        }
        let Some(address) = address(other, long) else {
            return;
        };
        let (layer, place) = match (is_udp, long) {
            (false, false) => (Layer::FWPS_LAYER_STREAM_V4, STREAM_V4),
            (false, true) => (Layer::FWPS_LAYER_STREAM_V6, STREAM_V6),
            (true, false) => (Layer::FWPS_LAYER_DATAGRAM_DATA_V4, PACKET_V4),
            (true, true) => (Layer::FWPS_LAYER_DATAGRAM_DATA_V6, PACKET_V6),
        };
        let Some(flow) = allocate::<Flow>(size_of::<Flow>()) else {
            return;
        };
        let (id, layer, callout) = ((*about).flowHandle, layer as u16, HOOK.callout(place));
        flow.write(Flow {
            is_udp,
            uses: AtomicU32::new(1),
            state: AtomicU32::new(UNDECIDED),
            resumed: AtomicBool::new(false),
            id,
            layer,
            callout,
            process,
            address,
            port,
            sent: Table::new(Sent {
                bytes: null_mut(),
                length: 0,
                asking: false,
                last: false,
                held: None,
            }),
            previous: AtomicFlow::new(null_mut()),
            next: AtomicFlow::new(null_mut()),
        });
        add_to_list(flow);
        // If the connection has an address already, that is no error but a notice.
        if FwpsFlowAssociateContext0(id, layer, callout, flow as u64) != STATUS_SUCCESS {
            remove_from_list(flow);
            release(flow);
        }
    }
}

/// Memory that is always present, filled with zeros.
fn allocate<T>(size: usize) -> Option<*mut T> {
    const POOL_FLAG_NON_PAGED: u64 = 0x40;
    // SAFETY: a plain allocation.
    let block = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, size as u64, TAG) };
    (!block.is_null()).then_some(block.cast())
}

/// # Safety
/// `flow` must be valid and in no list yet.
unsafe fn add_to_list(flow: *mut Flow) {
    FLOWS.change(|first| {
        // SAFETY: everything in the list is valid.
        unsafe {
            let next = first.swap(flow, SeqCst);
            (*flow).next.store(next, SeqCst);
            if let Some(next) = next.as_ref() {
                next.previous.store(flow, SeqCst);
            }
        }
    });
}

/// # Safety
/// `flow` must be in the list.
unsafe fn remove_from_list(flow: *mut Flow) {
    FLOWS.change(|first| {
        // SAFETY: everything in the list is valid.
        unsafe {
            let previous = (*flow).previous.load(SeqCst);
            let next = (*flow).next.load(SeqCst);
            match previous.as_ref() {
                Some(previous) => previous.next.store(next, SeqCst),
                None => first.store(next, SeqCst),
            }
            if let Some(next) = next.as_ref() {
                next.previous.store(previous, SeqCst);
            }
        }
    });
}

/// Gives up one use, and frees the memory after the last one.
///
/// # Safety
/// The caller must own that use and not touch `flow` again.
unsafe fn release(flow: *mut Flow) {
    // SAFETY: valid as long as there is a use. After the last one, nobody else
    // knows the address.
    unsafe {
        if (*flow).uses.fetch_sub(1, SeqCst) == 1 {
            (*flow).sent.change(Sent::free);
            ExFreePoolWithTag(flow.cast(), TAG);
        }
    }
}

/// Runs when a connection is over, or when this driver has let go of it.
unsafe extern "C" fn ended(_layer: u16, _callout: u32, flow: u64) {
    let flow = flow as *mut Flow;
    // SAFETY: the address that `connected` gave to Windows, which gives it back once.
    unsafe {
        remove_from_list(flow);
        release(flow);
    }
}

/// Runs for everything that goes through a connection, in either direction and at
/// any level up to the one where threads cannot wait.
unsafe extern "C" fn passes(
    _values: *const FWPS_INCOMING_VALUES0,
    _about: *const FWPS_INCOMING_METADATA_VALUES0,
    packet: *mut c_void,
    _context: *const c_void,
    _filter: *const FWPS_FILTER1,
    flow: u64,
    out: *mut FWPS_CLASSIFY_OUT0,
) {
    use FWPS_STREAM_ACTION_TYPE_ as Action;
    // SAFETY: for this layer Windows passes this record, and the address that
    // `connected` gave it, which stays valid during the call.
    unsafe {
        let Some(packet) = packet.cast::<FWPS_STREAM_CALLOUT_IO_PACKET0>().as_mut() else {
            return;
        };
        packet.streamAction = Action::FWPS_STREAM_ACTION_NONE;
        packet.countBytesRequired = 0;
        packet.countBytesEnforced = 0;
        (*out).actionType = FWP_ACTION_CONTINUE;
        let (Some(flow), Some(data)) = ((flow as *const Flow).as_ref(), packet.streamData.as_ref())
        else {
            return;
        };
        packet.streamAction = match flow.see(data) {
            Next::Pass => return,
            Next::HoldBack => Action::FWPS_STREAM_ACTION_DEFER,
            Next::End => Action::FWPS_STREAM_ACTION_DROP_CONNECTION,
        };
        (*out).actionType = FWP_ACTION_NONE;
    }
}

impl Flow {
    fn see(&self, data: &FWPS_STREAM_DATA0) -> Next {
        let decided = |state| match state {
            OPEN => Some(Next::Pass),
            REFUSED => Some(Next::End),
            _ => None,
        };
        let is_answer = data.flags & FWPS_STREAM_FLAG_RECEIVE != 0;
        let state = self.state.load(SeqCst);
        if is_answer && state != UNDECIDED {
            self.resumed.store(true, SeqCst);
        }
        if let Some(next) = decided(state) {
            return next;
        }
        if data.dataLength == 0 {
            return Next::Pass;
        }
        self.sent.change(|sent| {
            if let Some(next) = decided(self.state.load(SeqCst)) {
                if is_answer {
                    self.resumed.store(true, SeqCst);
                }
                return next;
            }
            if is_answer {
                self.answered(sent, data.flags)
            } else if data.flags & FWPS_STREAM_FLAG_SEND != 0 {
                self.sends(sent, data)
            } else {
                Next::Pass
            }
        })
    }

    /// The program sends something.
    fn sends(&self, sent: &mut Sent, data: &FWPS_STREAM_DATA0) -> Next {
        // SAFETY: the buffers are as long as stated, and the record is the one that
        // Windows passed.
        unsafe {
            if sent.bytes.is_null() {
                let (mut first, mut copied) = (0u8, 0);
                FwpsCopyStreamDataToBuffer0(data, (&raw mut first).cast(), 1, &mut copied);
                if copied == 1 && !may_be_visit(first, self.port) {
                    self.state.store(OPEN, SeqCst);
                    return Next::Pass;
                }
                let Some(bytes) = allocate(MAX_VISIT_BYTES) else {
                    return self.give_up();
                };
                sent.bytes = bytes;
            }
            let room = (MAX_VISIT_BYTES - sent.length) as u64;
            let mut copied = 0;
            FwpsCopyStreamDataToBuffer0(
                data,
                sent.bytes.add(sent.length).cast(),
                room.min(data.dataLength),
                &mut copied,
            );
            sent.length += copied.min(room) as usize;
        }
        self.ask(sent)
    }

    /// The other computer sends something.
    fn answered(&self, sent: &mut Sent, flags: u32) -> Next {
        if sent.length == 0 {
            // It speaks first, which no website does.
            return Next::Pass;
        }
        sent.last = true;
        if let Next::End = self.ask(sent) {
            return Next::End;
        }
        if !may_refuse() || !sent.asking {
            return Next::Pass;
        }
        sent.held = Some(flags);
        Next::HoldBack
    }

    /// The program sends UDP packets. All of them go out.
    ///
    /// # Safety
    /// `packet` must be the first one of a list that Windows passed, or null.
    unsafe fn shows(&self, mut packet: *mut NET_BUFFER) {
        if self.state.load(SeqCst) != UNDECIDED {
            return;
        }
        self.sent.change(|sent| {
            // SAFETY: the caller vouches for the list.
            while let Some(one) = unsafe { packet.as_mut() }
                && self.state.load(SeqCst) == UNDECIDED
            {
                // SAFETY: Windows fills in this side of both unions.
                packet = unsafe { one.__bindgen_anon_1.__bindgen_anon_1.Next };
                self.show(sent, one);
            }
        });
    }

    fn show(&self, sent: &mut Sent, packet: &mut NET_BUFFER) {
        // SAFETY: a packet that Windows passed. The memory has room for
        // `MAX_VISIT_BYTES`, which `room` never goes beyond.
        unsafe {
            // Too short for anything here.
            let Some(first) = first_bytes(packet) else {
                return;
            };
            if sent.length == 0 && !starts_quic(first) {
                self.state.store(OPEN, SeqCst);
                return;
            }
            const LONG_HEADER: u8 = 0x80;
            if first[0] & LONG_HEADER == 0 {
                // Both sides are past the start.
                sent.last = true;
                self.ask(sent);
                return;
            }
            if sent.bytes.is_null() {
                let Some(bytes) = allocate(MAX_VISIT_BYTES) else {
                    self.give_up();
                    return;
                };
                sent.bytes = bytes;
            }
            let length = packet.__bindgen_anon_1.__bindgen_anon_1.__bindgen_anon_1;
            // The header in front of the contents makes room for the length.
            const _: () = assert!(UDP_HEADER == VISIT_PACKET_HEADER);
            let room = MAX_VISIT_BYTES - sent.length;
            let taken = room.min(length.DataLength as usize);
            if taken > UDP_HEADER {
                let place = sent.bytes.add(sent.length);
                let start = NdisGetDataBuffer(packet, taken as u32, place.cast(), 1, 0);
                if start.is_null() {
                    return;
                }
                let start = start.cast::<u8>();
                if start != place {
                    place.copy_from_nonoverlapping(start, taken);
                }
                let contents = (taken - UDP_HEADER) as u64;
                place
                    .cast::<[u8; UDP_HEADER]>()
                    .write(contents.to_le_bytes());
                sent.length += taken;
            }
            sent.last |= taken == room;
        }
        self.ask(sent);
    }

    fn may_refuse(&self) -> bool {
        !self.is_udp && may_refuse()
    }

    /// Has a thread ask the agent, unless one is at it. That one looks for news
    /// before it stops.
    fn ask(&self, sent: &mut Sent) -> Next {
        if sent.asking {
            return Next::Pass;
        }
        self.uses.fetch_add(1, SeqCst);
        if QUESTIONS.add(ask, (&raw const *self).cast_mut().cast()) {
            sent.asking = true;
            return Next::Pass;
        }
        // Not the last use, because Windows is showing this connection.
        self.uses.fetch_sub(1, SeqCst);
        self.give_up()
    }

    /// What cannot be checked cannot be allowed.
    fn give_up(&self) -> Next {
        if self.may_refuse() {
            self.state.store(REFUSED, SeqCst);
            Next::End
        } else {
            self.state.store(OPEN, SeqCst);
            Next::Pass
        }
    }

    /// Asks until there is a decision or nothing new to tell. Returns whether the
    /// connection is refused, and the flags of an answer that was held back.
    fn decide(&self) -> Option<(bool, Option<u32>)> {
        loop {
            let (question, length, last) = self.sent.read(|sent| {
                // SAFETY: the memory is that long, aligned for more than this, and
                // was filled with zeros at first.
                let units = unsafe {
                    slice::from_raw_parts(sent.bytes.cast::<u16>(), sent.length.div_ceil(2))
                };
                let length = sent.length;
                let mut flags = if sent.last { FLAG_LAST } else { 0 };
                if self.is_udp {
                    flags |= FLAG_PACKETS;
                }
                let question =
                    ports::visit(self.process, self.address, self.port, units, length, flags);
                (question, length, sent.last)
            });
            let (answer, about) = question.map_or((Answer::Deny, None), |it| it.send());
            let wants_more = about.is_some_and(|about| about.host == VISIT_MORE) && !last;
            let decision = self.sent.change(|sent| {
                if wants_more {
                    let has_more = sent.length > length || sent.last;
                    sent.asking = has_more;
                    return if has_more { None } else { Some(None) };
                }
                let refused = answer == Answer::Deny && self.may_refuse();
                let state = if refused { REFUSED } else { OPEN };
                self.state.store(state, SeqCst);
                sent.asking = false;
                let held = sent.held.take();
                sent.free();
                Some(Some((refused, held)))
            });
            if let Some(decision) = decision {
                return decision;
            }
        }
    }

    /// Lets an answer through that was held back.
    fn resume(&self, flags: u32) {
        const TRIES: usize = 20;
        for _ in 0..TRIES {
            // It can fail when the thread that holds the answer back is not quite
            // done with that.
            // SAFETY: plain numbers. A connection that is gone is an error.
            let _ = unsafe { FwpsStreamContinue0(self.id, self.callout, self.layer, flags) };
            pause(1);
            if self.resumed.load(SeqCst) {
                return;
            }
        }
    }
}

impl Sent {
    fn free(&mut self) {
        if !self.bytes.is_null() {
            // SAFETY: allocated in `sends` or `show`, and forgotten right after.
            unsafe { ExFreePoolWithTag(self.bytes.cast(), TAG) };
            self.bytes = null_mut();
        }
    }
}

/// Runs in a system thread.
unsafe extern "C" fn ask(item: PFLT_GENERIC_WORKITEM, _filter: PVOID, context: PVOID) {
    let flow = context.cast::<Flow>();
    // SAFETY: `Flow::ask` left a use for this thread.
    unsafe {
        if let Some((refused, held)) = (*flow).decide() {
            let is_over = refused && FwpsFlowAbort0((*flow).id) >= 0;
            if let Some(flags) = held
                && !is_over
            {
                (*flow).resume(flags);
            }
        }
        release(flow);
        QUESTIONS.done(item);
    }
}

/// What is ahead of the contents in a UDP packet that leaves.
const UDP_HEADER: usize = 8;

/// The first of the contents, or `None` if the packet is shorter.
///
/// # Safety
/// Windows must have passed `packet` just now, as one that leaves.
unsafe fn first_bytes(packet: *mut NET_BUFFER) -> Option<[u8; 5]> {
    let mut storage = [0u8; UDP_HEADER + 5];
    let length = storage.len() as u32;
    // SAFETY: the storage is as long as stated. Returns null if the packet is not.
    unsafe {
        let start = NdisGetDataBuffer(packet, length, storage.as_mut_ptr().cast(), 1, 0);
        let start = start.cast::<u8>();
        (!start.is_null()).then(|| start.add(UDP_HEADER).cast::<[u8; 5]>().read())
    }
}

/// Runs for each UDP packet to or from the port for websites.
unsafe extern "C" fn packet_leaves(
    values: *const FWPS_INCOMING_VALUES0,
    _about: *const FWPS_INCOMING_METADATA_VALUES0,
    packet: *mut c_void,
    _context: *const c_void,
    _filter: *const FWPS_FILTER1,
    flow: u64,
    out: *mut FWPS_CLASSIFY_OUT0,
) {
    use FWPS_BUILTIN_LAYERS_ as Layer;
    use FWPS_FIELDS_DATAGRAM_DATA_V4_ as V4;
    use FWPS_FIELDS_DATAGRAM_DATA_V6_ as V6;

    let flow = flow as *const Flow;
    let refuse = may_refuse();
    if !refuse && flow.is_null() {
        return;
    }
    // SAFETY: Windows passes valid records, whose values have the types that belong
    // to the layer, and for this layer a list of packets and the address that
    // `connected` gave it, which stays valid during the call.
    unsafe {
        let long = i32::from((*values).layerId) == Layer::FWPS_LAYER_DATAGRAM_DATA_V6;
        let (direction, flags) = if long {
            (
                V6::FWPS_FIELD_DATAGRAM_DATA_V6_DIRECTION,
                V6::FWPS_FIELD_DATAGRAM_DATA_V6_FLAGS,
            )
        } else {
            (
                V4::FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION,
                V4::FWPS_FIELD_DATAGRAM_DATA_V4_FLAGS,
            )
        };
        let number = |field: i32| {
            let value = &(*(*values).incomingValue.add(field as usize)).value;
            value.__bindgen_anon_1.uint32
        };
        if number(direction) != FWP_DIRECTION_::FWP_DIRECTION_OUTBOUND as u32
            || number(flags) & FWP_CONDITION_FLAG_IS_LOOPBACK != 0
        {
            return;
        }
        let Some(list) = packet.cast::<NET_BUFFER_LIST>().as_ref() else {
            return;
        };
        let first = list.__bindgen_anon_1.__bindgen_anon_1.FirstNetBuffer;
        if first.is_null() {
            return;
        }
        if !refuse {
            if let Some(flow) = flow.as_ref() {
                flow.shows(first);
            }
        } else if (*out).rights & FWPS_RIGHT_ACTION_WRITE != 0
            && first_bytes(first).is_some_and(starts_quic)
        {
            (*out).actionType = FWP_ACTION_BLOCK;
            (*out).rights &= !FWPS_RIGHT_ACTION_WRITE;
        }
    }
}
