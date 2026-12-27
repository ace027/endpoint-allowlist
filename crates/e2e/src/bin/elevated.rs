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
        "program={}\nadministrator={administrator}\nstarts={starts}\nintegrity={:#x}\ntemp={}\nopened={}\n",
        env::current_exe().unwrap().display(),
        windows::integrity(),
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
    use std::{os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};

    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
        TOKEN_QUERY, TokenIntegrityLevel,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::{
        Shell::{
            SEE_MASK_FLAG_NO_UI, SEE_MASK_INVOKEIDLIST, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        },
        WindowsAndMessaging::SW_SHOWNORMAL,
    };

    /// How far Windows keeps this program from others. 0x3000 is an administrator's.
    pub fn integrity() -> u32 {
        let mut token = null_mut();
        let mut label = [0u64; 16];
        let mut length = 0;
        // SAFETY: the buffer is aligned and has the stated size, and Windows fills it in
        // with a valid SID, whose last part is the level. Ending closes the token.
        unsafe {
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
                0
            );
            let size = size_of_val(&label) as u32;
            let read = GetTokenInformation(
                token,
                TokenIntegrityLevel,
                label.as_mut_ptr().cast(),
                size,
                &mut length,
            );
            assert_ne!(read, 0);
            let sid = (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            *GetSidSubAuthority(sid, u32::from(*GetSidSubAuthorityCount(sid)) - 1)
        }
    }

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
