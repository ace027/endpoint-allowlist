//! A harmless program for the driver test to allow and block.
//!
//! `sample` exits with 7. `sample wait` runs until killed. The rest try to get
//! a library's code into memory, and exit with 0 if that worked or 5 if not.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::{fs::File, os::windows::io::AsRawHandle, process::ExitCode, ptr::null};

    use windows_sys::Win32::System::{
        LibraryLoader::LoadLibraryW,
        Memory::{
            CreateFileMappingW, FILE_MAP_EXECUTE, FILE_MAP_READ, MapViewOfFile, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_WRITECOPY, PAGE_READONLY, SEC_IMAGE, SEC_IMAGE_NO_EXECUTE,
        },
    };

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let map = |path: &str, protection: u32, access: u32| {
        let file = File::open(path).expect("open the library");
        // SAFETY: a live handle, and the view is never read.
        unsafe {
            let section =
                CreateFileMappingW(file.as_raw_handle(), null(), protection, 0, 0, null());
            !section.is_null() && !MapViewOfFile(section, access, 0, 0, 0).Value.is_null()
        }
    };
    let worked = match arguments[..] {
        [] => return ExitCode::from(7),
        ["wait"] => loop {
            std::thread::park();
        },
        ["load", path] => {
            let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
            // SAFETY: the name ends in zero.
            unsafe { !LoadLibraryW(path.as_ptr()).is_null() }
        }
        ["map-image", path] => map(path, PAGE_READONLY | SEC_IMAGE, FILE_MAP_READ),
        ["map-execute", path] => map(path, PAGE_EXECUTE_READ, FILE_MAP_READ | FILE_MAP_EXECUTE),
        ["map-writecopy", path] => map(
            path,
            PAGE_EXECUTE_WRITECOPY,
            FILE_MAP_READ | FILE_MAP_EXECUTE,
        ),
        // These two cannot run code, so they must keep working.
        ["map-data", path] => map(path, PAGE_READONLY, FILE_MAP_READ),
        ["map-image-no-execute", path] => {
            map(path, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, FILE_MAP_READ)
        }
        ["map-then-load", path] => {
            assert!(map(
                path,
                PAGE_READONLY | SEC_IMAGE_NO_EXECUTE,
                FILE_MAP_READ
            ));
            let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
            // SAFETY: the name ends in zero.
            unsafe { !LoadLibraryW(path.as_ptr()).is_null() }
        }
        _ => panic!("unknown arguments"),
    };
    ExitCode::from(if worked { 0 } else { 5 })
}
