//! Turns the kernel's names for files and registry keys into the ones people
//! use, which are the ones that fences are written in.

/// The letter of each disk with the kernel's name for it, such as
/// `\Device\HarddiskVolume3`.
pub type Drives = Vec<(char, String)>;

const SHARES: &str = r"\Device\Mup";

/// What follows `start` in the path, if that is where the path starts and a
/// part of the path ends there.
fn after<'a>(path: &'a str, start: &str) -> Option<&'a str> {
    let rest = path.get(start.len()..)?;
    (path[..start.len()].eq_ignore_ascii_case(start) && (rest.is_empty() || rest.starts_with('\\')))
        .then_some(rest)
}

/// A file's name with a drive letter, or with two backslashes on a share. A disk
/// without a letter keeps the kernel's name.
pub fn file(path: &str, drives: &Drives) -> String {
    if let Some(rest) = after(path, SHARES) {
        // Some of these names say how the share is reached before the server.
        let parts = rest.split('\\').skip(1);
        let parts: Vec<&str> = parts.skip_while(|part| part.starts_with(';')).collect();
        return format!(r"\\{}", parts.join("\\"));
    }
    drives
        .iter()
        .find_map(|(letter, disk)| {
            let rest = after(path, disk).filter(|rest| !rest.is_empty())?;
            Some(format!("{letter}:{rest}"))
        })
        .unwrap_or_else(|| path.into())
}

/// Whether the kernel's name for a file is about one on a network share.
pub fn is_on_share(path: &str) -> bool {
    after(path, SHARES).is_some()
}

/// Whether this opens a disk itself, around all of its files.
pub fn is_whole_disk(path: &str) -> bool {
    path.strip_prefix(r"\Device\")
        .is_some_and(|rest| !rest.contains('\\') && !rest.eq_ignore_ascii_case("Mup"))
}

/// The drive that a kernel path leads to, which is its first two parts.
pub fn drive(path: &str) -> Option<&str> {
    let rest = path.strip_prefix(r"\Device\")?;
    let end = rest.find('\\').unwrap_or(rest.len());
    Some(&path[..path.len() - rest.len() + end])
}

/// Whether a name that [`file`] has made of a share is not a file at all, but a
/// way for programs to talk to another computer. Windows keeps these names for
/// that use.
pub fn is_pipe(name: &str) -> bool {
    let share = name
        .strip_prefix(r"\\")
        .and_then(|name| name.split('\\').nth(1));
    share.is_none_or(|share| {
        ["", "ipc$", "pipe", "mailslot"]
            .iter()
            .any(|other| share.eq_ignore_ascii_case(other))
    })
}

/// The server and port of a name that [`file`] has made of a share.
pub fn server(name: &str) -> Option<(&str, u16)> {
    let server = name.strip_prefix(r"\\")?.split('\\').next()?;
    let mut parts = server.split('@');
    let server = parts.next().filter(|server| !server.is_empty())?;
    // Shares over the web can look like server@SSL@8443.
    let mut port = 445;
    for part in parts {
        port = match part.parse() {
            Ok(number) => number,
            Err(_) if port == 445 => 443,
            Err(_) => port,
        };
    }
    Some((server, port))
}

/// `None` for a key in a file that a program has loaded for itself, which is not
/// a part of the registry that others see.
pub fn key(path: &str) -> Option<String> {
    if after(path, r"\REGISTRY\A").is_some() {
        return None;
    }
    if let Some(rest) = after(path, r"\REGISTRY\MACHINE") {
        const NUMBERED: &str = r"\SYSTEM\ControlSet";
        if let Some(set) = rest.get(..NUMBERED.len())
            && set.eq_ignore_ascii_case(NUMBERED)
        {
            let below = &rest[NUMBERED.len()..];
            let below = below.trim_start_matches(|c: char| c.is_ascii_digit());
            if below.is_empty() || below.starts_with('\\') {
                return Some(format!(r"HKLM\SYSTEM\CurrentControlSet{below}"));
            }
        }
        return Some(format!("HKLM{rest}"));
    }
    if let Some(rest) = after(path, r"\REGISTRY\USER")
        && let Some(rest) = rest.strip_prefix('\\')
    {
        let (user, below) = rest.split_at(rest.find('\\').unwrap_or(rest.len()));
        let user = user.to_ascii_lowercase();
        let classes = if user.ends_with("_classes") {
            r"\Software\Classes"
        } else {
            ""
        };
        return Some(format!("HKCU{classes}{below}"));
    }
    Some(path.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files() {
        let drives = vec![
            ('C', r"\Device\HarddiskVolume1".to_owned()),
            ('D', r"\Device\HarddiskVolume12".to_owned()),
        ];
        for (path, expected) in [
            (r"\Device\HarddiskVolume1\a\b.txt", r"C:\a\b.txt"),
            (r"\Device\HarddiskVolume1\", r"C:\"),
            (r"\Device\HarddiskVolume12\a", r"D:\a"),
            (r"\Device\HarddiskVolume2\a", r"\Device\HarddiskVolume2\a"),
            (r"\Device\Mup\server\share\a", r"\\server\share\a"),
            (
                r"\Device\Mup\;LanmanRedirector\;Z:00000000000abcde\server\share\a",
                r"\\server\share\a",
            ),
        ] {
            assert_eq!(file(path, &drives), expected);
        }
        assert!(is_whole_disk(&file(r"\Device\HarddiskVolume1", &drives)));
        assert!(!is_whole_disk(&file(r"\Device\HarddiskVolume1\", &drives)));
    }

    #[test]
    fn drives_and_pipes() {
        for (path, expected) in [
            (
                r"\Device\HarddiskVolume7\a\b",
                Some(r"\Device\HarddiskVolume7"),
            ),
            (r"\Device\CdRom0", Some(r"\Device\CdRom0")),
            (r"C:\a", None),
        ] {
            assert_eq!(drive(path), expected, "{path}");
        }
        for (name, expected) in [
            (r"\\server\PIPE\srvsvc", true),
            (r"\\server\IPC$", true),
            (r"\\server", true),
            (r"\\server\pipes\a", false),
            (r"\\server\share\pipe", false),
        ] {
            assert_eq!(is_pipe(name), expected, "{name}");
        }
        assert!(is_on_share(r"\Device\Mup\server\share\a"));
        assert!(is_on_share(
            r"\device\mup\;LanmanRedirector\;Q:1\server\share\a"
        ));
        assert!(!is_on_share(r"\Device\MupA\server\share\a"));
    }

    #[test]
    fn servers() {
        for (name, expected) in [
            (r"\\server\share\a", Some(("server", 445))),
            (r"\\server@SSL\share", Some(("server", 443))),
            (r"\\server@SSL@8443\share", Some(("server", 8443))),
            (r"\\server@8080\share", Some(("server", 8080))),
            (r"\\", None),
            (r"C:\a", None),
        ] {
            assert_eq!(server(name), expected, "{name}");
        }
    }

    #[test]
    fn keys() {
        for (path, expected) in [
            (r"\REGISTRY\MACHINE\SOFTWARE\A", Some(r"HKLM\SOFTWARE\A")),
            (
                r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\a",
                Some(r"HKLM\SYSTEM\CurrentControlSet\Services\a"),
            ),
            (
                r"\REGISTRY\MACHINE\SYSTEM\ControlSetX\a",
                Some(r"HKLM\SYSTEM\ControlSetX\a"),
            ),
            (
                r"\REGISTRY\USER\S-1-5-21-7\Software\A",
                Some(r"HKCU\Software\A"),
            ),
            (
                r"\REGISTRY\USER\S-1-5-21-7_Classes\CLSID",
                Some(r"HKCU\Software\Classes\CLSID"),
            ),
            (r"\REGISTRY\A\{1-2}\Root", None),
        ] {
            assert_eq!(key(path).as_deref(), expected);
        }
    }
}
