//! Generates Rust bindings for the file system filter manager.
//!
//! Microsoft's `wdk-sys` crate does not cover `fltKernel.h`, so the bindings
//! are generated here from the headers of the installed Windows Driver Kit.

use std::{env, path::PathBuf};

use wdk_build::{BuilderExt, Config};

const FUNCTIONS: &[&str] = &[
    "ExAllocatePool2",
    "ExFreePoolWithTag",
    "FltAllocateContext",
    "FltBuildDefaultSecurityDescriptor",
    "FltCloseClientPort",
    "FltCloseCommunicationPort",
    "FltCreateCommunicationPort",
    "FltFreeSecurityDescriptor",
    "FltGetFileNameInformation",
    "FltGetStreamContext",
    "FltGetVolumeProperties",
    "FltQueryInformationFile",
    "FltRegisterFilter",
    "FltReleaseContext",
    "FltReleaseFileNameInformation",
    "FltSendMessage",
    "FltSetStreamContext",
    "FltStartFiltering",
    "FltUnregisterFilter",
    "KeBugCheckEx",
    "MmDoesFileHaveUserWritableReferences",
    "PsGetCurrentProcessId",
];

const CONSTANTS: &[&str] = &[
    "FILE_DEVICE_(CD_ROM|DISK|NETWORK)_FILE_SYSTEM",
    "FLT_CONTEXT_END",
    "FLT_FILE_NAME_(NORMALIZED|OPENED|QUERY_DEFAULT)",
    "FLT_PORT_ALL_ACCESS",
    "FLT_REGISTRATION_VERSION",
    "FLT_STREAM_CONTEXT",
    "IRP_PAGING_IO",
    "OBJ_(CASE_INSENSITIVE|KERNEL_HANDLE)",
];

const TYPES: &[&str] = &[
    "FILE_INTERNAL_INFORMATION",
    "FLT_CONTEXT_REGISTRATION",
    "FLT_OPERATION_REGISTRATION",
    "FLT_REGISTRATION",
    "FLT_RELATED_OBJECTS",
    "FLT_VOLUME_PROPERTIES",
    "OBJECT_ATTRIBUTES",
    "PDRIVER_OBJECT",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    let config = Config::from_env_auto()?;
    config.configure_binary_build()?;
    println!("cargo::rustc-link-lib=ntoskrnl");
    println!("cargo::rustc-link-lib=fltMgr");

    let mut builder = bindgen::Builder::wdk_default(&config)?
        .header_contents("filter.h", "#include <ntifs.h>\n#include <fltKernel.h>\n");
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
