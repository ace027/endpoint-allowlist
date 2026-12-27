//! A program for the test of administrator rights. It writes what it can do to a file,
//! and stays until a second file with `.end` after its name appears.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use std::{env, fs, path::Path, process::Command, thread, time::Duration};

    let arguments: Vec<String> = env::args().skip(1).collect();
    let [report, scratch] = &arguments[..] else {
        panic!("name the report and a folder with files to open");
    };
    // Says how far it came, in case it gets stuck.
    let draft = format!("{report}.draft");
    fs::write(&draft, "it runs").unwrap();
    let mark = r"C:\Windows\allowlist-rights-test.txt";
    let administrator = fs::write(mark, "x").is_ok() && fs::remove_file(mark).is_ok();
    let starts = Command::new(r"C:\Windows\System32\whoami.exe")
        .status()
        .is_ok_and(|status| status.success());
    // What a click on a file in an open or save dialog does.
    let mut opened = vec![];
    for name in ["mark.cmd", "note.txt", "mark.msc", "page.html"] {
        for how in ["open", "menu", "runas"] {
            fs::write(&draft, format!("opening {name} {how}")).unwrap();
            let path = Path::new(scratch).join(name);
            opened.push(format!("{name} {how}: {}", windows::open(&path, how)));
        }
    }
    let text = format!(
        "program={}\nadministrator={administrator}\nstarts={starts}\ntemp={}\nopened={}\n",
        env::current_exe().unwrap().display(),
        env::var("TEMP").unwrap_or_default(),
        opened.join(", ")
    );
    // Whole at once, because the test is waiting for it.
    fs::write(&draft, text).unwrap();
    fs::rename(&draft, report).unwrap();
    while !Path::new(&format!("{report}.end")).exists() {
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(windows)]
mod windows {
    use std::{os::windows::ffi::OsStrExt, path::Path};

    use windows_sys::Win32::UI::{
        Shell::{
            SEE_MASK_FLAG_NO_UI, SEE_MASK_INVOKEIDLIST, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        },
        WindowsAndMessaging::SW_SHOWNORMAL,
    };

    /// Opens a file through Windows' shell. `menu` goes by way of its shortcut menu, and
    /// `runas` is that menu's "Run as administrator".
    pub fn open(path: &Path, how: &str) -> bool {
        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut wanted = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_FLAG_NO_UI
                | SEE_MASK_NOASYNC
                | if how == "menu" {
                    SEE_MASK_INVOKEIDLIST
                } else {
                    0
                },
            lpVerb: if how == "runas" {
                verb.as_ptr()
            } else {
                std::ptr::null()
            },
            lpFile: path.as_ptr(),
            nShow: SW_SHOWNORMAL,
            ..Default::default()
        };
        // SAFETY: both texts end in zero and outlive the call.
        unsafe { ShellExecuteExW(&mut wanted) != 0 }
    }
}
