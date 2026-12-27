//! What the driver remembers about an open file and about a drive.

use core::{
    mem::{forget, size_of, zeroed},
    ptr::{NonNull, null_mut},
    sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};

use driver_abi::DRIVE_UNKNOWN;

use crate::{FILTER, ffi::*};

const TAG: u32 = u32::from_le_bytes(*b"AlwC");

/// Stored in nonpaged memory by the filter manager and freed with the file.
#[repr(C)]
struct State {
    /// Raised on every change to the file.
    generation: AtomicU32,
    /// Set once the file has been mapped writable.
    never_remember: AtomicU32,
    /// The epoch and generation for which the file was allowed, or zero, for each
    /// [`Use`]. Epochs start at one, so zero never matches.
    allowed: [AtomicU64; 3],
}

fn pack(epoch: u32, generation: u32) -> u64 {
    (u64::from(epoch) << 32) | u64::from(generation)
}

/// What a file is about to be used for. The answers can differ: a signature on a
/// program says nothing about a script hidden in the same file.
#[derive(Clone, Copy)]
pub enum Use {
    /// Holds the protection and flags of the section, for the log only.
    Code(u32),
    Script,
    /// Opened by a host that also runs files whose name does not tell.
    AnyName,
}

impl Use {
    fn index(self) -> usize {
        match self {
            Self::Code(_) => 0,
            Self::Script => 1,
            Self::AnyName => 2,
        }
    }
}

/// A counted reference to a file's state.
pub struct Stream(NonNull<State>);

pub fn registration() -> [FLT_CONTEXT_REGISTRATION; 3] {
    // SAFETY: every field of this C struct accepts zero.
    let mut all: [FLT_CONTEXT_REGISTRATION; 3] = unsafe { zeroed() };
    let kinds = [
        (FLT_STREAM_CONTEXT, size_of::<State>()),
        (FLT_INSTANCE_CONTEXT, size_of::<AtomicU32>()),
        (FLT_CONTEXT_END, 0),
    ];
    for (one, (kind, size)) in all.iter_mut().zip(kinds) {
        one.ContextType = kind as u16;
        one.Size = size as u64;
        one.PoolTag = TAG;
    }
    all
}

impl Stream {
    pub fn get(objects: &FLT_RELATED_OBJECTS) -> Option<Self> {
        let mut context = null_mut();
        // SAFETY: the filter manager supplied both objects.
        let status =
            unsafe { FltGetStreamContext(objects.Instance, objects.FileObject, &mut context) };
        if status < 0 {
            return None;
        }
        NonNull::new(context.cast()).map(Self)
    }

    pub fn get_or_create(objects: &FLT_RELATED_OBJECTS) -> Option<Self> {
        if let Some(found) = Self::get(objects) {
            return Some(found);
        }
        let mut context = null_mut();
        // SAFETY: the type and size match the registration.
        let status = unsafe {
            FltAllocateContext(
                FILTER.load(SeqCst),
                FLT_STREAM_CONTEXT as u16,
                size_of::<State>() as u64,
                _POOL_TYPE::NonPagedPoolNx,
                &mut context,
            )
        };
        if status < 0 {
            return None;
        }
        let state = NonNull::new(context.cast::<State>())?;
        // SAFETY: freshly allocated, large enough, and not yet shared.
        unsafe {
            state.write(State {
                generation: AtomicU32::new(0),
                never_remember: AtomicU32::new(0),
                allowed: [const { AtomicU64::new(0) }; 3],
            });
        }
        let created = Self(state);
        let mut existing = null_mut();
        // SAFETY: `created` holds its own reference throughout.
        let status = unsafe {
            FltSetStreamContext(
                objects.Instance,
                objects.FileObject,
                _FLT_SET_CONTEXT_OPERATION::FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                context,
                &mut existing,
            )
        };
        if status >= 0 {
            return Some(created);
        }
        // Another thread got there first, or the file system has no support.
        // Either way `created` is released on return.
        NonNull::new(existing.cast()).map(Self)
    }

    /// Hands the reference to a completion routine.
    pub fn into_raw(self) -> PVOID {
        let raw = self.0.as_ptr().cast();
        forget(self);
        raw
    }

    /// # Safety
    /// `raw` must come from [`Stream::into_raw`] and be used once.
    pub unsafe fn from_raw(raw: PVOID) -> Self {
        // SAFETY: `into_raw` only returns non-null pointers.
        Self(unsafe { NonNull::new_unchecked(raw.cast()) })
    }

    fn state(&self) -> &State {
        // SAFETY: this reference keeps the state alive.
        unsafe { self.0.as_ref() }
    }

    pub fn generation(&self) -> u32 {
        self.state().generation.load(SeqCst)
    }

    pub fn changed(&self) {
        self.state().generation.fetch_add(1, SeqCst);
    }

    pub fn never_remember(&self) {
        self.state().never_remember.store(1, SeqCst);
        self.changed();
    }

    pub fn is_allowed(&self, using: Use, epoch: u32) -> bool {
        self.state().allowed[using.index()].load(SeqCst) == pack(epoch, self.generation())
    }

    pub fn remember_allowed(&self, using: Use, epoch: u32, generation: u32) {
        if self.state().never_remember.load(SeqCst) == 0 {
            self.state().allowed[using.index()].store(pack(epoch, generation), SeqCst);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: gives up the one reference this value holds.
        unsafe { FltReleaseContext(self.0.as_ptr().cast()) };
    }
}

/// A counted reference to what is known about the drive that this filter is
/// attached to. It goes when the drive is unplugged.
pub struct Drive(NonNull<AtomicU32>);

impl Drive {
    fn get(instance: PFLT_INSTANCE) -> Option<Self> {
        let mut context = null_mut();
        // SAFETY: the filter manager supplied the instance.
        let status = unsafe { FltGetInstanceContext(instance, &mut context) };
        if status < 0 {
            return None;
        }
        NonNull::new(context.cast()).map(Self)
    }

    pub fn get_or_create(instance: PFLT_INSTANCE) -> Option<Self> {
        if let Some(found) = Self::get(instance) {
            return Some(found);
        }
        let mut context = null_mut();
        // SAFETY: the type and size match the registration.
        let status = unsafe {
            FltAllocateContext(
                FILTER.load(SeqCst),
                FLT_INSTANCE_CONTEXT as u16,
                size_of::<AtomicU32>() as u64,
                _POOL_TYPE::NonPagedPoolNx,
                &mut context,
            )
        };
        if status < 0 {
            return None;
        }
        let kind = NonNull::new(context.cast::<AtomicU32>())?;
        // SAFETY: freshly allocated, large enough, and not yet shared.
        unsafe { kind.write(AtomicU32::new(DRIVE_UNKNOWN)) };
        let created = Self(kind);
        let mut existing = null_mut();
        // SAFETY: `created` holds its own reference throughout.
        let status = unsafe {
            FltSetInstanceContext(
                instance,
                _FLT_SET_CONTEXT_OPERATION::FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                context,
                &mut existing,
            )
        };
        if status >= 0 {
            return Some(created);
        }
        NonNull::new(existing.cast()).map(Self)
    }

    /// One of the `DRIVE_*` values.
    pub fn kind(&self) -> u32 {
        // SAFETY: this reference keeps the number alive.
        unsafe { self.0.as_ref() }.load(SeqCst)
    }

    pub fn remember(&self, kind: u32) {
        // SAFETY: as above.
        unsafe { self.0.as_ref() }.store(kind, SeqCst);
    }
}

impl Drop for Drive {
    fn drop(&mut self) {
        // SAFETY: gives up the one reference this value holds.
        unsafe { FltReleaseContext(self.0.as_ptr().cast()) };
    }
}
