//! Leads names to the addresses inside this computer, through the hosts file of Windows.
//!
//! Every line that the agent adds has a mark. All others stay as they are, byte for byte.

#[cfg(windows)]
pub use file::{close, set};

const MARK: &str = " # EndpointAllowlist";

/// The file with these lines instead of the ones that were added before.
#[cfg_attr(all(not(windows), not(test)), expect(dead_code))]
fn with(old: &[u8], entries: &[(std::net::Ipv4Addr, String)]) -> Vec<u8> {
    let own = |line: &&[u8]| line.trim_ascii_end().ends_with(MARK.as_bytes());
    let mut new = vec![];
    for line in old.split_inclusive(|byte| *byte == b'\n') {
        if !own(&line) {
            new.extend(line);
        }
    }
    if !entries.is_empty() && !new.is_empty() && !new.ends_with(b"\n") {
        new.extend(b"\r\n");
    }
    for (address, host) in entries {
        new.extend(format!("{address} {host}{MARK}\r\n").into_bytes());
    }
    new
}

#[cfg(windows)]
mod file {
    use std::{
        fs, io,
        net::Ipv4Addr,
        path::{Path, PathBuf},
        ptr::null,
        sync::Mutex,
    };

    use anyhow::{Context, Result, ensure};
    use windows_sys::Win32::Storage::FileSystem::{REPLACEFILE_WRITE_THROUGH, ReplaceFileW};

    use crate::{os::wide, run::lock};

    /// Set once this program ends, so that nothing is added after the last clean-up.
    static CLOSED: Mutex<bool> = Mutex::new(false);

    fn path() -> PathBuf {
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        Path::new(&windows).join(r"System32\drivers\etc\hosts")
    }

    /// Changes nothing if all is as wanted, so it can be called again and again.
    pub fn set(entries: &[(Ipv4Addr, String)]) -> Result<()> {
        let closed = lock(&CLOSED);
        if *closed {
            return Ok(());
        }
        write(entries)
    }

    /// Takes all away again, for good.
    pub fn close() -> Result<()> {
        let mut closed = lock(&CLOSED);
        *closed = true;
        write(&[])
    }

    fn write(entries: &[(Ipv4Addr, String)]) -> Result<()> {
        let path = path();
        let old = match fs::read(&path) {
            Ok(old) => Some(old),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("read the hosts file"),
        };
        let new = super::with(old.as_deref().unwrap_or_default(), entries);
        if new == old.as_deref().unwrap_or_default() {
            return Ok(());
        }
        // In one step, so that a crash never leaves half a file.
        let temporary = path.with_file_name("hosts.allowlist");
        fs::write(&temporary, new).context("write the new hosts file")?;
        let replace = || -> io::Result<()> {
            if old.is_none() {
                return fs::rename(&temporary, &path);
            }
            let (to, from) = (wide(&path), wide(&temporary));
            // SAFETY: the names end in zero. This keeps the old file's permissions.
            let done = unsafe {
                ReplaceFileW(
                    to.as_ptr(),
                    from.as_ptr(),
                    null(),
                    REPLACEFILE_WRITE_THROUGH,
                    null(),
                    null(),
                )
            };
            if done == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        };
        let done = replace();
        if done.is_err() {
            drop(fs::remove_file(&temporary));
        }
        done.context("replace the hosts file")?;
        ensure!(path.is_file(), "the hosts file is gone");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_marked_lines_come_and_go() {
        let entry = |last, host: &str| ([127, 80, 1, last].into(), host.to_owned());
        let old = b"\xef\xbb\xbf# comment\r\n10.0.0.1 a.example\n\r\n# EndpointAllowlist is here";
        let new = with(old, &[entry(2, "b.example"), entry(3, "c.example")]);
        let added = "\r\n127.80.1.2 b.example # EndpointAllowlist\r\n\
            127.80.1.3 c.example # EndpointAllowlist\r\n";
        assert_eq!(new, [&old[..], added.as_bytes()].concat());
        assert_eq!(with(&new, &[entry(2, "b.example")]).len() + 42, new.len());
        // Only an end of line stays.
        assert_eq!(with(&new, &[]), [&old[..], b"\r\n"].concat());
        assert_eq!(with(b"", &[]), b"");
        // Somebody's editor may have changed the ends of lines, or cut the last one off.
        assert_eq!(with(b"x\n127.80.1.2 b # EndpointAllowlist", &[]), b"x\n");
        assert_eq!(with(b"1.2.3.4 b # EndpointAllowlist \n", &[]), b"");
    }
}
