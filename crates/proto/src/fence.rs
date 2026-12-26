//! Limits on what an approved program may do.
//!
//! A fence names some programs and says what they may start, read, change and
//! connect to. It says nothing about whether they may run at all.
//!
//! Everything here works on names as people write them, such as `C:\Data` and
//! `HKLM\Software`. The agent turns Windows' internal names into these.

use std::net::{IpAddr, Ipv6Addr};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::policy::{File, Signer, check_sha256};

/// The driver keeps one bit for each.
pub const MAX_FENCES: usize = 64;
/// For all the fences of one group together, because the driver has a table of
/// this size.
pub const MAX_ADDRESSES: usize = 1000;
const MAX_ITEMS: usize = 200;
const MAX_TEXT: usize = 500;

/// Picks programs. All the parts that are given have to match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// The name that its maker recorded inside the program, which stays when the
    /// file is renamed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Signer>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit<T> {
    /// Everything but these is refused.
    Only(Vec<T>),
    /// These are refused.
    Except(Vec<T>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fence {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// The programs that this fence holds.
    pub programs: Vec<Program>,
    /// Records what it would refuse, and refuses nothing.
    #[serde(default)]
    pub watch: bool,
    /// Whether it also holds everything that these programs start, directly or
    /// through each other.
    #[serde(default = "yes")]
    pub children: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Limit<Program>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<Limit<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<Limit<String>>,
    /// Changes only. Reading the registry is never limited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<Limit<String>>,
    /// Addresses such as `10.0.0.0/8` or `[fd00::]/8`, with a port after a colon
    /// if only that one counts. It covers both directions, and network shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Limit<String>>,
}

fn yes() -> bool {
    true
}

/// What a program did that a fence is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Deed {
    Start,
    Read,
    Write,
    Registry,
    Network,
    /// Asked for control over a program outside the fence.
    Control,
}

impl Deed {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Read => "read",
            Self::Write => "write",
            Self::Registry => "registry",
            Self::Network => "network",
            Self::Control => "control",
        }
    }
}

/// Everything about a program that a fence can go by.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<File>,
}

impl<T> Limit<T> {
    fn items(&self) -> &[T] {
        match self {
            Self::Only(items) | Self::Except(items) => items,
        }
    }

    fn permits(&self, listed: impl Fn(&T) -> bool) -> bool {
        match self {
            Self::Only(items) => items.iter().any(listed),
            Self::Except(items) => !items.iter().any(listed),
        }
    }

    fn validate(&self, check: impl Fn(&T) -> Result<()>) -> Result<()> {
        ensure!(self.items().len() <= MAX_ITEMS, "a list is too long");
        if matches!(self, Self::Except(items) if items.is_empty()) {
            bail!("a list of what is refused is empty");
        }
        self.items().iter().try_for_each(check)
    }
}

/// Windows adds this to the recorded name when the text is in a language file.
pub(crate) fn plain_name(name: &str) -> String {
    let name = name.trim().to_lowercase();
    name.strip_suffix(".mui").unwrap_or(&name).to_owned()
}

impl Program {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.name.is_some() || self.sha256.is_some() || self.signer.is_some(),
            "a program needs a name, a hash or a signer"
        );
        if let Some(name) = &self.name {
            ensure!(
                !name.trim().is_empty() && name.len() <= MAX_TEXT && !name.contains(['\\', '/']),
                "a program goes by the name recorded in it, not by its path"
            );
        }
        self.sha256.as_deref().map_or(Ok(()), check_sha256)?;
        self.signer.as_ref().map_or(Ok(()), Signer::validate)
    }

    /// `file` is only called when the contents of the program matter.
    pub fn matches<'a>(&self, name: &str, file: impl FnOnce() -> Option<&'a File>) -> bool {
        if let Some(wanted) = &self.name
            && plain_name(wanted) != plain_name(name)
        {
            return false;
        }
        if self.sha256.is_none() && self.signer.is_none() {
            return self.name.is_some();
        }
        let Some(file) = file() else {
            return false;
        };
        self.sha256
            .as_ref()
            .is_none_or(|sha256| *sha256 == file.sha256)
            && self
                .signer
                .as_ref()
                .is_none_or(|signer| file.signers.contains(signer))
    }
}

/// Whether the name is what the pattern says, or lies below it. A star stands
/// for any number of any characters.
///
/// Nothing lies below a pattern such as `*.pdf`, or a folder with that ending
/// could hold anything.
pub(crate) fn covers(pattern: &str, name: &str) -> bool {
    let is_folder = !pattern.rsplit('\\').next().unwrap_or(pattern).contains('*');
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let name: Vec<char> = name.to_lowercase().chars().collect();
    let (mut p, mut n) = (0, 0);
    // Where the last star was, and how much of the name it has taken so far.
    let mut star = None;
    loop {
        if p == pattern.len() && (n == name.len() || is_folder && name[n] == '\\') {
            return true;
        }
        if pattern.get(p) == Some(&'*') {
            star = Some((p, n));
            p += 1;
        } else if n < name.len() && pattern.get(p) == Some(&name[n]) {
            p += 1;
            n += 1;
        } else {
            match &mut star {
                Some((at, taken)) if *taken < name.len() => {
                    *taken += 1;
                    p = *at + 1;
                    n = *taken;
                }
                _ => return false,
            }
        }
    }
}

/// The other names under which the same file can be reached. Another data stream
/// in a file counts as that file.
pub(crate) fn file_names(path: &str) -> Vec<String> {
    let start = path.find(':').map_or(0, |colon| match colon {
        1 => 2,
        _ => colon,
    });
    let end = path[start..].find(':').map_or(path.len(), |at| start + at);
    let path = path[..end].trim_end_matches('\\');
    let mut names = vec![path.to_owned()];
    // The hidden share that every disk has: \\computer\C$\folder.
    if let Some(rest) = path.strip_prefix(r"\\")
        && let Some((_, rest)) = rest.split_once('\\')
    {
        let (share, below) = rest.split_once('\\').unwrap_or((rest, ""));
        if let Some(drive) = share.strip_suffix('$')
            && drive.len() == 1
        {
            names.push(format!(r"{drive}:\{below}").trim_end_matches('\\').into());
        }
    }
    // An old copy of a disk that Windows kept.
    if let Some((before, rest)) = path.split_once("HarddiskVolumeShadowCopy")
        && before == r"\Device\"
        && let Some((_, below)) = rest.split_once('\\')
    {
        names.extend(('C'..='Z').map(|drive| format!(r"{drive}:\{below}")));
    }
    names
}

/// A key can also be written the way that 32-bit programs reach it.
fn key_names(key: &str) -> Vec<String> {
    const OLD: &str = r"\wow6432node";
    let mut names = vec![key.to_owned()];
    // These letters are as long in lower case as in upper case.
    let lower = key.to_ascii_lowercase();
    if let Some(at) = lower.find(OLD)
        && matches!(lower.as_bytes().get(at + OLD.len()), None | Some(b'\\'))
    {
        names.push(format!("{}{}", &key[..at], &key[at + OLD.len()..]));
    }
    names
}

fn permits_names(limit: &Limit<String>, names: &[String]) -> bool {
    match limit {
        // Only the real name counts as permission.
        Limit::Only(_) => {
            limit.permits(|pattern| covers(pattern.trim_end_matches('\\'), &names[0]))
        }
        Limit::Except(_) => limit.permits(|pattern| {
            let pattern = pattern.trim_end_matches('\\');
            names.iter().any(|name| covers(pattern, name))
        }),
    }
}

fn check_path(path: &String) -> Result<()> {
    let mut start = path.chars();
    let drive = start.next().is_some_and(|c| c.is_ascii_alphabetic())
        && start.next() == Some(':')
        && start.next() == Some('\\');
    ensure!(
        path.len() <= MAX_TEXT && (drive || path.starts_with(r"\\") || path.starts_with('*')),
        "{path}: a path starts with a drive, two backslashes or a star"
    );
    ensure!(
        !path[2.min(path.len())..].contains([':', '/']),
        "{path}: not a usable path"
    );
    Ok(())
}

fn check_key(key: &String) -> Result<()> {
    let root = key.split('\\').next().unwrap_or_default();
    ensure!(
        key.len() <= MAX_TEXT && ["HKLM", "HKCU", "*"].contains(&root),
        "{key}: a registry key starts with HKLM, HKCU or a star"
    );
    Ok(())
}

/// A range of addresses, all in the longer form that has room for both kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub first: u128,
    pub last: u128,
    /// All ports when there is none.
    pub port: Option<u16>,
}

impl Range {
    pub fn parse(text: &str) -> Result<Self> {
        let parse = || -> Option<Self> {
            let (rest, port) = match text.rsplit_once(':') {
                Some((rest, port)) if !rest.contains(':') || rest.contains(']') => {
                    (rest, Some(port.parse().ok()?))
                }
                _ => (text, None),
            };
            let (address, length) = match rest.split_once('/') {
                Some((address, length)) => (address, Some(length.parse::<u32>().ok()?)),
                None => (rest, None),
            };
            let address = address
                .strip_prefix('[')
                .and_then(|address| address.strip_suffix(']'))
                .unwrap_or(address);
            let address: IpAddr = address.parse().ok()?;
            let most = if address.is_ipv4() { 32 } else { 128 };
            let length = length.unwrap_or(most);
            if length > most {
                return None;
            }
            let rest = most - length;
            let mask = 1u128.checked_shl(rest).map_or(u128::MAX, |size| size - 1);
            let first = number(address) & !mask;
            Some(Self {
                first,
                last: first | mask,
                port,
            })
        };
        parse()
            .with_context(|| format!("{text}: not an address such as 10.0.0.0/8 or 10.1.2.3:443"))
    }

    pub(crate) fn holds(&self, address: IpAddr, port: u16) -> bool {
        (self.first..=self.last).contains(&number(address))
            && self.port.is_none_or(|wanted| wanted == port)
    }
}

/// The address as one number, in the longer form.
fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped(),
        IpAddr::V6(address) => address,
    }
    .to_bits()
}

/// The reverse, for an address that the driver reports.
pub fn address(number: u128) -> IpAddr {
    Ipv6Addr::from_bits(number).to_canonical()
}

impl Fence {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.trim().is_empty() && self.name.len() <= 100,
            "a fence needs a name of 1 to 100 characters"
        );
        ensure!(
            (1..=MAX_ITEMS).contains(&self.programs.len()),
            "a fence holds 1 to {MAX_ITEMS} programs"
        );
        self.programs.iter().try_for_each(Program::validate)?;
        ensure!(
            self.start.is_some()
                || self.read.is_some()
                || self.write.is_some()
                || self.registry.is_some()
                || self.network.is_some(),
            "a fence needs at least one limit"
        );
        if let Some(limit) = &self.start {
            limit.validate(Program::validate)?;
        }
        for limit in [&self.read, &self.write].into_iter().flatten() {
            limit.validate(check_path)?;
        }
        if let Some(limit) = &self.registry {
            limit.validate(check_key)?;
        }
        if let Some(limit) = &self.network {
            limit.validate(|text| Range::parse(text).map(drop))?;
        }
        Ok(())
    }

    pub fn addresses(&self) -> usize {
        self.network.as_ref().map_or(0, |limit| limit.items().len())
    }

    /// Whether the network list holds what is refused, and the list itself.
    pub fn network(&self) -> Option<(bool, Vec<Range>)> {
        let limit = self.network.as_ref()?;
        // The policy was checked, so every one of them can be read.
        let ranges = limit
            .items()
            .iter()
            .filter_map(|text| Range::parse(text).ok());
        Some((matches!(limit, Limit::Except(_)), ranges.collect()))
    }

    pub fn permits_start<'a>(&self, name: &str, file: impl Fn() -> Option<&'a File>) -> bool {
        self.start
            .as_ref()
            .is_none_or(|limit| limit.permits(|program| program.matches(name, &file)))
    }

    pub fn permits_read(&self, path: &str) -> bool {
        self.read
            .as_ref()
            .is_none_or(|limit| permits_names(limit, &file_names(path)))
    }

    pub fn permits_write(&self, path: &str) -> bool {
        self.write
            .as_ref()
            .is_none_or(|limit| permits_names(limit, &file_names(path)))
    }

    pub fn permits_key(&self, key: &str) -> bool {
        self.registry
            .as_ref()
            .is_none_or(|limit| permits_names(limit, &key_names(key)))
    }

    pub fn permits_address(&self, address: IpAddr, port: u16) -> bool {
        let holds =
            |text: &String| Range::parse(text).is_ok_and(|range| range.holds(address, port));
        self.network
            .as_ref()
            .is_none_or(|limit| limit.permits(holds))
    }

    /// Judges something that was recorded earlier, to tell whether it still
    /// matters. `target` is the text that was recorded.
    pub fn permits(&self, deed: Deed, target: &str, program: Option<&Identity>) -> bool {
        match deed {
            Deed::Start => program
                .is_some_and(|program| self.permits_start(&program.name, || program.file.as_ref())),
            Deed::Read => self.permits_read(target),
            Deed::Write => self.permits_write(target),
            Deed::Registry => self.permits_key(target),
            Deed::Network => match target.parse::<std::net::SocketAddr>() {
                Ok(target) => self.permits_address(target.ip(), target.port()),
                Err(_) => self.network.is_none(),
            },
            Deed::Control => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fence() -> Fence {
        Fence {
            id: "f".into(),
            name: "Word".into(),
            programs: vec![named("WinWord.exe")],
            watch: false,
            children: true,
            start: None,
            read: None,
            write: None,
            registry: None,
            network: None,
        }
    }

    fn named(name: &str) -> Program {
        Program {
            name: Some(name.into()),
            ..Program::default()
        }
    }

    fn only(items: &[&str]) -> Option<Limit<String>> {
        Some(Limit::Only(
            items.iter().map(|item| (*item).into()).collect(),
        ))
    }

    fn except(items: &[&str]) -> Option<Limit<String>> {
        Some(Limit::Except(
            items.iter().map(|item| (*item).into()).collect(),
        ))
    }

    #[test]
    fn patterns() {
        for (pattern, name, expected) in [
            (r"C:\Data", r"c:\data", true),
            (r"C:\Data", r"C:\DATA\a\b.txt", true),
            (r"C:\Data", r"C:\Database", false),
            (
                r"C:\Users\*\Documents",
                r"C:\Users\ann\Documents\a.txt",
                true,
            ),
            (
                r"C:\Users\*\Documents",
                r"C:\Users\ann\Desktop\a.txt",
                false,
            ),
            ("*.pdf", r"C:\a\b.pdf", true),
            ("*.pdf", r"C:\a\b.pdf.exe", false),
            ("*.pdf", r"C:\a.pdf\b.exe", false),
            ("*a*b*", r"C:\xaxxbx", true),
            ("*a*b", r"C:\xaxxbxc", false),
            ("*", "", true),
            (r"\\*", r"\\server\share\a", true),
            (r"\\*", r"C:\a", false),
        ] {
            assert_eq!(covers(pattern, name), expected, "{pattern} {name}");
        }
    }

    #[test]
    fn files_have_other_names() {
        let mut fence = fence();
        fence.read = except(&[r"C:\Secret\"]);
        fence.write = only(&[r"C:\Work", "*.log"]);
        for path in [
            r"C:\Secret",
            r"C:\secret\a.txt",
            r"C:\Secret\a.txt:stream",
            r"\\localhost\C$\Secret\a.txt",
            r"\Device\HarddiskVolumeShadowCopy12\Secret\a.txt",
        ] {
            assert!(!fence.permits_read(path), "{path}");
        }
        assert!(fence.permits_read(r"C:\Other\a.txt"));
        assert!(fence.permits_read(r"\\server\share\Secret\a.txt"));
        assert!(fence.permits_write(r"C:\Work\a.txt:stream"));
        assert!(fence.permits_write(r"D:\a.log"));
        // A stream's name does not decide, and a share is not the folder that
        // was meant.
        assert!(!fence.permits_write(r"D:\a.txt:b.log"));
        assert!(!fence.permits_write(r"\\other\C$\Work\a.txt"));
    }

    #[test]
    fn keys_have_other_names() {
        let mut fence = fence();
        fence.registry = except(&[r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run*"]);
        for key in [
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ] {
            assert!(!fence.permits_key(key), "{key}");
        }
        assert!(fence.permits_key(r"HKLM\SOFTWARE\Microsoft\Windows"));
    }

    #[test]
    fn addresses() {
        let permits = |limit: Option<Limit<String>>, address: &str| {
            let fence = Fence {
                network: limit,
                ..fence()
            };
            fence.validate().unwrap();
            fence.permits(Deed::Network, address, None)
        };
        let office = || only(&["10.0.0.0/8", "192.0.2.7:443", "[fd00::]/8", "::1"]);
        assert!(permits(office(), "10.255.0.1:80"));
        assert!(permits(office(), "192.0.2.7:443"));
        assert!(!permits(office(), "192.0.2.7:80"));
        assert!(!permits(office(), "11.0.0.1:80"));
        assert!(permits(office(), "[fd12::1]:80"));
        assert!(permits(office(), "[::1]:80"));
        assert!(!permits(office(), "[2001:db8::1]:80"));
        assert!(!permits(only(&[]), "127.0.0.1:80"));
        assert!(!permits(except(&["0.0.0.0/0"]), "127.0.0.1:80"));
        assert!(permits(except(&["0.0.0.0/0"]), "[::1]:80"));
        assert!(!permits(except(&["[::]/0:53"]), "8.8.8.8:53"));
        for bad in [
            "",
            "10.0.0.0/33",
            "a.example",
            "10.0.0.1:x",
            "[::1",
            "10.0.0.1:",
        ] {
            assert!(Range::parse(bad).is_err(), "{bad}");
        }
        let there = "[2001:db8::1]:80".parse::<std::net::SocketAddr>().unwrap();
        assert_eq!(address(number(there.ip())), there.ip());
        assert_eq!(
            address(number("10.0.0.1".parse().unwrap())).to_string(),
            "10.0.0.1"
        );
    }

    #[test]
    fn programs() {
        let file = File {
            sha256: "a".repeat(64),
            name: String::new(),
            signers: vec![],
        };
        let mut fence = fence();
        fence.start = Some(Limit::Except(vec![named("cmd.exe")]));
        assert!(!fence.permits_start("Cmd.Exe.MUI", || None));
        assert!(fence.permits_start("splwow64.exe", || None));
        let exact = Program {
            sha256: Some(file.sha256.clone()),
            ..Program::default()
        };
        fence.start = Some(Limit::Only(vec![exact]));
        assert!(fence.permits_start("", || Some(&file)));
        assert!(!fence.permits_start("", || None));
    }

    #[test]
    fn bad_fences_are_refused() {
        let good = Fence {
            read: only(&["*.pdf"]),
            ..fence()
        };
        good.validate().unwrap();
        let bad = [
            fence(),
            Fence {
                programs: vec![],
                ..good.clone()
            },
            Fence {
                programs: vec![Program::default()],
                ..good.clone()
            },
            Fence {
                programs: vec![named(r"C:\a.exe")],
                ..good.clone()
            },
            Fence {
                read: except(&[]),
                ..good.clone()
            },
            Fence {
                read: only(&["Documents"]),
                ..good.clone()
            },
            Fence {
                write: only(&[r"%TEMP%\a"]),
                ..good.clone()
            },
            Fence {
                registry: only(&[r"HKCR\a"]),
                ..good.clone()
            },
            Fence {
                network: only(&["example.com"]),
                ..good.clone()
            },
        ];
        for fence in bad {
            assert!(fence.validate().is_err(), "{fence:?}");
        }
    }
}
