//! Finds the scripts among the files that script hosts open.
//!
//! PowerShell, the command prompt and the others are approved programs, and to
//! Windows a script is just a file they read. So the driver keeps track of which
//! processes are script hosts, and has a file checked when a host opens one with
//! a name that it would run. Python and Java run archives with any name, so
//! everything they read gets looked at.

use core::sync::atomic::Ordering::SeqCst;

use driver_abi::{FLAG_LINK, HOST_NODE, HOSTS_ANY_NAME, MODE_ENFORCE, MODE_OFF, hosts_of};

use crate::{
    MODE,
    context::Use,
    ffi::*,
    ports::{self, Answer},
    processes,
    protect::units,
};

/// How this process would run a file with this name, if it would.
fn runs(name: &[u16]) -> Option<Use> {
    let hosts = hosts_of(name);
    let about = processes::current();
    // Without an answer it counts as a host, so that the file gets checked. Names for
    // Node alone do not count then, because so many files have no ending.
    if about.map_or(hosts & !HOST_NODE, |about| hosts & about.host) != 0 {
        return Some(Use::Script);
    }
    // Archives can have any name.
    about
        .is_some_and(|about| about.host & HOSTS_ANY_NAME != 0)
        .then_some(Use::AnyName)
}

/// Whether the file has to be checked once it is open, and for what.
///
/// The name is the one the host used, not the file's full name. A file called
/// `a.batch` also has a short name that ends in `.BAT`, and the host goes by
/// what it was given.
///
/// # Safety
/// `data` and `objects` must belong to a create operation before it runs.
pub unsafe fn may_be_script(
    data: PFLT_CALLBACK_DATA,
    objects: &FLT_RELATED_OBJECTS,
) -> Option<Use> {
    const READS: u32 = 0x0001 | 0x0200_0000 | 0x9000_0000;
    const WRITES: u32 = 0x0002 | 0x0004 | 0x4000_0000;
    if MODE.load(SeqCst) == MODE_OFF {
        return None;
    }
    // SAFETY: the caller vouches for the operation, and the security context is
    // always present.
    unsafe {
        let create = &(*(*data).Iopb).Parameters.Create;
        let access = (*create.SecurityContext).DesiredAccess;
        // Hosts open the scripts they run for reading only. A host that also
        // wants to write is saving a file.
        let only_reads = access & READS != 0 && access & WRITES == 0;
        if (*data).RequestorMode == 0 || !only_reads {
            return None;
        }
        runs(units(&(*objects.FileObject).FileName))
    }
}

/// Checks the script that was just opened. Returns whether to refuse it.
///
/// # Safety
/// `data` and `objects` must belong to a create operation that has finished.
pub unsafe fn is_refused(
    data: PFLT_CALLBACK_DATA,
    objects: &FLT_RELATED_OBJECTS,
    using: Use,
) -> bool {
    const FILE_OPENED: u64 = 1;
    // SAFETY: the caller vouches for the operation.
    let answer = unsafe {
        let status = (*data).IoStatus.__bindgen_anon_1.Status;
        if status == STATUS_REPARSE {
            let link = (*data).TagData;
            if link.is_null() || (*link).UnparsedNameLength != 0 || matches!(using, Use::AnyName) {
                // A folder on the way was a link, and the next attempt has the same
                // file name. Or the name did not matter. It comes here again.
                return false;
            }
            // The next attempt will have the name of the file behind the link,
            // which may not look like a script. Nothing is open, so there is no
            // full name yet, only the one that was asked for.
            ports::report_script(units(&(*objects.FileObject).FileName), FLAG_LINK)
        } else if status < 0 || (*data).IoStatus.Information != FILE_OPENED {
            // A file that was only just made has nothing to run in it.
            return false;
        } else {
            let mut folder = 0;
            if FltIsDirectory(objects.FileObject, objects.Instance, &mut folder) >= 0 && folder != 0
            {
                return false;
            }
            crate::decide(data, objects, using)
        }
    };
    answer == Answer::Deny && MODE.load(SeqCst) == MODE_ENFORCE
}
