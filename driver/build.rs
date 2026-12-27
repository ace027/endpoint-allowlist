//! Generates Rust bindings for the file system filter manager and the network
//! filter.
//!
//! Microsoft's `wdk-sys` crate covers neither, so the bindings
//! are generated here from the headers of the installed Windows Driver Kit.

use std::{env, path::PathBuf};

use wdk_build::{BuilderExt, Config};

const FUNCTIONS: &[&str] = &[
    "CmCallbackGetKeyObjectIDEx",
    "CmCallbackReleaseKeyObjectIDEx",
    "CmRegisterCallbackEx",
    "CmUnRegisterCallback",
    "ExAllocatePool2",
    "ExAcquireSpinLock(Exclusive|Shared)",
    "ExFreePoolWithTag",
    "ExGetPreviousMode",
    "ExReleaseSpinLock(Exclusive|Shared)",
    "FltAllocateContext",
    "FltAllocateGenericWorkItem",
    "FltBuildDefaultSecurityDescriptor",
    "FltCancelFileOpen",
    "FltCloseClientPort",
    "FltCloseCommunicationPort",
    "FltCreateCommunicationPort",
    "FltFreeGenericWorkItem",
    "FltFreeSecurityDescriptor",
    "FltGetDestinationFileNameInformation",
    "FltGetFileNameInformation",
    "FltGetFileNameInformationUnsafe",
    "FltGetInstanceContext",
    "FltGetStreamContext",
    "FltGetVolumeFromFileObject",
    "FltGetVolumeInstanceFromName",
    "FltGetVolumeName",
    "FltGetVolumeProperties",
    "FltIsDirectory",
    "FltObjectDereference",
    "FltQueryInformationFile",
    "FltQueueGenericWorkItem",
    "FltRegisterFilter",
    "FltReleaseContext",
    "FltReleaseFileNameInformation",
    "FltSendMessage",
    "FltSetInstanceContext",
    "FltSetStreamContext",
    "FltStartFiltering",
    "FltUnregisterFilter",
    "FwpmCalloutAdd0",
    "FwpmEngine(Close|Open)0",
    "FwpmFilterAdd0",
    "FwpmSubLayerAdd0",
    "FwpsCalloutRegister1",
    "FwpsCalloutUnregisterById0",
    "FwpsCopyStreamDataToBuffer0",
    "FwpsFlowAbort0",
    "FwpsFlow(Associate|Remove)Context0",
    "FwpsStreamContinue0",
    "IoCreateDevice",
    "IoDeleteDevice",
    "IoGetCurrentProcess",
    "KeBugCheckEx",
    "KeDelayExecutionThread",
    "MmDoesFileHaveUserWritableReferences",
    "NdisGetDataBuffer",
    "ObRegisterCallbacks",
    "ObUnRegisterCallbacks",
    "PsGetCurrentProcessId",
    "PsGetCurrentThreadId",
    "PsGetProcessCreateTimeQuadPart",
    "PsGetProcessId",
    "PsGetThreadProcessId",
    "PsSetCreateProcessNotifyRoutineEx",
    "SeLocateProcessImageName",
];

const CONSTANTS: &[&str] = &[
    "FILE_DEVICE_(CD_ROM|DISK|NETWORK)_FILE_SYSTEM",
    "FLT_CONTEXT_END",
    "FLT_FILE_NAME_(NORMALIZED|OPENED|QUERY_DEFAULT)",
    "FLT_PORT_ALL_ACCESS",
    "FLT_REGISTRATION_VERSION",
    "FLT_(INSTANCE|STREAM)_CONTEXT",
    "FWPM_SESSION_FLAG_DYNAMIC",
    "FWPS_METADATA_FIELD_(FLOW_HANDLE|PROCESS_ID)",
    "FWPS_RIGHT_ACTION_WRITE",
    "FWPS_STREAM_FLAG_(RECEIVE|SEND)",
    "FWP_ACTION_(BLOCK|CALLOUT_INSPECTION|CALLOUT_UNKNOWN|CONTINUE|NONE)",
    "FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW",
    "FWP_CONDITION_FLAG_IS_LOOPBACK",
    "IRP_PAGING_IO",
    "OBJ_(CASE_INSENSITIVE|KERNEL_HANDLE)",
    "PsProcessType",
    "PsThreadType",
];

const TYPES: &[&str] = &[
    "FILE_INTERNAL_INFORMATION",
    "FILE_RENAME_INFORMATION",
    "FLT_CONTEXT_REGISTRATION",
    "FLT_OPERATION_REGISTRATION",
    "FLT_REGISTRATION",
    "FLT_RELATED_OBJECTS",
    "FLT_VOLUME_PROPERTIES",
    "FWPS_BUILTIN_LAYERS",
    "FWPS_FIELDS_ALE_AUTH_(CONNECT|RECV_ACCEPT)_V[46]",
    "FWPS_FIELDS_ALE_FLOW_ESTABLISHED_V[46]",
    "FWPS_FIELDS_DATAGRAM_DATA_V[46]",
    "FWPS_STREAM_CALLOUT_IO_PACKET0",
    "FWP_DIRECTION",
    "OBJECT_ATTRIBUTES",
    "OB_CALLBACK_REGISTRATION",
    "OB_OPERATION_REGISTRATION",
    "OB_PRE_OPERATION_INFORMATION",
    "PDRIVER_OBJECT",
    "PS_CREATE_NOTIFY_INFO",
    "REG_NOTIFY_CLASS",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    let config = Config::from_env_auto()?;
    config.configure_binary_build()?;
    println!("cargo::rustc-link-lib=ntoskrnl");
    println!("cargo::rustc-link-lib=fltMgr");
    println!("cargo::rustc-link-lib=fwpkclnt");
    println!("cargo::rustc-link-lib=ndis");
    // Windows lets only drivers built this way watch process handles.
    println!("cargo::rustc-link-arg=/INTEGRITYCHECK");

    let mut builder = bindgen::Builder::wdk_default(&config)?.header_contents(
        "filter.h",
        "#include <ntifs.h>\n#include <fltKernel.h>\n\
             #define NDIS_SUPPORT_NDIS6 1\n\
             #include <ndis.h>\n#include <fwpsk.h>\n#include <fwpmk.h>\n",
    );
    // Their layout does not come out right, and nothing looks inside.
    builder = builder.opaque_type("_NET_BUFFER(_LIST)?_HEADER");
    for name in FUNCTIONS {
        builder = builder.allowlist_function(name);
    }
    for name in CONSTANTS {
        builder = builder.allowlist_var(name);
    }
    for name in TYPES {
        builder = builder.allowlist_type(name);
    }
    let bindings = PathBuf::from(env::var("OUT_DIR")?).join("filter.rs");
    builder.generate()?.write_to_file(&bindings)?;

    // Lets CI keep a copy, so the driver can be type-checked without the kit.
    if let Some(copy) = env::var_os("ALLOWLIST_KEEP_BINDINGS") {
        std::fs::copy(&bindings, copy)?;
    }
    println!("cargo::rerun-if-env-changed=ALLOWLIST_KEEP_BINDINGS");
    Ok(())
}
