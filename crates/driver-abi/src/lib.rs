//! Messages exchanged between the kernel driver and the agent.
//!
//! Both sides are built from this one file, so the layouts cannot drift apart
//! without a version bump. Every field is a plain integer, so any byte pattern
//! is a valid value and nothing here needs parsing in the kernel.
#![no_std]

/// Raised whenever a layout below changes. The driver refuses an agent that
/// was built for a different version.
pub const ABI_VERSION: u32 = 11;

/// The port on which the driver asks for verdicts.
pub const VERDICT_PORT: &str = "\\EndpointAllowlistVerdict";
/// The port on which the agent sends a [`Command`]. A command is carried
/// by the act of connecting, because the filter manager copies the connection
/// context into kernel memory first. The usual message path hands the driver a
/// raw user-mode pointer, which needs structured exception handling to read
/// safely, and Rust has none.
pub const CONTROL_PORT: &str = "\\EndpointAllowlistControl";

/// Longest path sent to the agent, in UTF-16 units. Windows allows 32,767, but
/// longer paths than this are reported as truncated and never allowed.
pub const MAX_PATH_UNITS: usize = 1024;

/// How long the driver waits for a verdict.
pub const VERDICT_TIMEOUT_SECONDS: i64 = 30;

/// The driver asks nothing and blocks nothing.
pub const MODE_OFF: u32 = 0;
/// The driver asks the agent but never blocks, whatever the answer.
pub const MODE_MONITOR: u32 = 1;
/// The driver blocks what the agent denies.
pub const MODE_ENFORCE: u32 = 2;

pub const VERDICT_ALLOW: u32 = 1;
pub const VERDICT_DENY: u32 = 2;

/// The path did not fit in the request.
pub const FLAG_PATH_TRUNCATED: u32 = 1;
/// The file is on a network share, so its verdict is never cached.
pub const FLAG_NETWORK: u32 = 2;
/// The driver could not read the file's name.
pub const FLAG_NO_PATH: u32 = 4;
/// `file_index` holds the file's identity.
pub const FLAG_FILE_INDEX: u32 = 8;
/// The file was opened inside a file system transaction, so other processes,
/// the agent included, may see different contents. Never allowed.
pub const FLAG_TRANSACTED: u32 = 16;

/// The file was reached through a symbolic link with a script's name, and what
/// the link leads to is not known yet. Never allowed.
pub const FLAG_LINK: u32 = 32;
/// The command line is missing or did not fit.
pub const FLAG_NO_COMMAND: u32 = 64;

/// For [`REPORT_RULE`]: another computer started the connection.
pub const FLAG_INCOMING: u32 = 128;
/// For [`ASK_VISIT`]: this is all there will be to go by, because the other
/// computer has already begun to answer.
pub const FLAG_LAST: u32 = 256;
/// For [`ASK_VISIT`]: the program sent UDP packets. Each comes after its length, which
/// takes [`VISIT_PACKET_HEADER`] bytes. The driver only watches these, so the verdict
/// changes nothing.
pub const FLAG_PACKETS: u32 = 512;
/// For [`ASK_SCRIPT`]: the name is not one of a script. Python and Java run archives
/// with any name, so only the contents tell.
pub const FLAG_ANY_NAME: u32 = 1024;

/// A file is about to be mapped as executable code.
pub const ASK_CODE: u32 = 1;
/// A script host opened a script.
pub const ASK_SCRIPT: u32 = 2;
/// A program is starting. The path is the program's, and its command line
/// follows the request in a [`StartRequest`].
pub const ASK_START: u32 = 3;
/// What is this process? Only asked about one that started while no agent was
/// connected.
pub const ASK_PROCESS: u32 = 4;
/// A program opens, renames or links a file that a fence or a storage rule may be
/// about. `section` holds the `OPEN_*` flags and `other` the thread. If there is
/// no telling which file it is, `path` is just the drive's name.
pub const ASK_OPEN: u32 = 5;
/// A program inside a fence changes the registry key that `path` names.
pub const ASK_KEY: u32 = 6;
/// A program inside a fence made a connection that its fences do not allow. The
/// driver has already decided and waits for no reply. The address is in the
/// first 16 bytes of `path`, and `section` holds the port.
pub const REPORT_CONNECT: u32 = 7;
/// A program inside a fence asked for control over the process `other`, which is
/// outside. No reply either.
pub const REPORT_CONTROL: u32 = 8;
/// Can the drive that `path` names be unplugged? The answer is one of the
/// `DRIVE_*` values, in `host`.
pub const ASK_DRIVE: u32 = 9;
/// A network rule is against a connection. No reply either. The other computer's
/// address is in the first 16 bytes of `path`, `section` holds the port, and
/// `other` has one bit for each rule. [`FLAG_INCOMING`] tells the direction.
pub const REPORT_RULE: u32 = 10;
/// Which website is this connection for, and may it go on? The other computer's
/// address is in the first 16 bytes of `path`, `section` holds the port, and
/// `other` the number of bytes that the program has sent so far. Those follow the
/// request in a [`StartRequest`], two in each unit. If they do not tell yet, the
/// answer has [`VISIT_MORE`] in `host`.
pub const ASK_VISIT: u32 = 11;

pub const VISIT_MORE: u32 = 1;
/// The most bytes that a program can send before the website has to be clear.
pub const MAX_VISIT_BYTES: usize = 16_384;
pub const VISIT_PACKET_HEADER: usize = 8;

/// Not known, so ask again next time.
pub const DRIVE_UNKNOWN: u32 = 0;
/// Built in. No storage rule is about it.
pub const DRIVE_FIXED: u32 = 1;
pub const DRIVE_PLUGGED_IN: u32 = 2;

pub const OPEN_READ: u32 = 1;
pub const OPEN_WRITE: u32 = 2;
/// The file is on a network share.
pub const OPEN_SHARE: u32 = 4;
/// These are for storage rules, and also say in a [`Command`] what there are
/// rules about.
pub const OPEN_DRIVE_READ: u32 = 8;
pub const OPEN_DRIVE_WRITE: u32 = 16;
pub const OPEN_SHARE_READ: u32 = 32;
pub const OPEN_SHARE_WRITE: u32 = 64;
pub const OPEN_STORAGE: u32 =
    OPEN_DRIVE_READ | OPEN_DRIVE_WRITE | OPEN_SHARE_READ | OPEN_SHARE_WRITE;

/// Programs that run scripts, which are bits so that a script type can name
/// several of them.
pub const HOST_COMMAND_PROMPT: u32 = 1;
pub const HOST_POWERSHELL: u32 = 2;
pub const HOST_SCRIPT_HOST: u32 = 4;
pub const HOST_HTML_APPLICATION: u32 = 8;
pub const HOST_PYTHON: u32 = 16;
pub const HOST_NODE: u32 = 32;
pub const HOST_JAVA: u32 = 64;
/// Any other program with Java inside, such as the compiler. The agent finds out when the
/// program loads Java's library.
pub const HOST_JAVA_TOOL: u32 = 128;
/// Java's own programs that run what somebody types.
pub const HOST_JAVA_CONSOLE: u32 = 256;
/// Windows Installer. Its packages can hold scripts and commands.
pub const HOST_INSTALLER: u32 = 512;
/// Windows' management console. Its files can hold scripts.
pub const HOST_MANAGEMENT: u32 = 1024;
/// Programs for other languages, such as Ruby, Perl and PHP.
pub const HOST_OTHER_LANGUAGE: u32 = 2048;
/// These also run files whose name does not tell.
pub const HOSTS_ANY_NAME: u32 =
    HOST_PYTHON | HOST_JAVA | HOST_JAVA_TOOL | HOST_JAVA_CONSOLE | HOST_INSTALLER | HOST_MANAGEMENT;
/// Not a host. In the answer to [`ASK_CODE`] and [`ASK_SCRIPT`] it says that the answer
/// holds for this process only, so the driver has to ask every time.
pub const ASK_AGAIN: u32 = 1 << 31;

const HTML: u32 = HOST_HTML_APPLICATION;
const SCRIPT: u32 = HOST_SCRIPT_HOST | HOST_HTML_APPLICATION;
const OTHER: u32 = HOST_OTHER_LANGUAGE;
/// Bun and Deno run these too.
const NODE: u32 = HOST_NODE | OTHER;

/// The endings of the files that each host runs, in lower case.
const SCRIPTS: [(&str, u32); 59] = [
    ("bat", HOST_COMMAND_PROMPT),
    ("cmd", HOST_COMMAND_PROMPT),
    ("ps1", HOST_POWERSHELL),
    ("psm1", HOST_POWERSHELL),
    ("psd1", HOST_POWERSHELL),
    // Both can hold PowerShell code.
    ("ps1xml", HOST_POWERSHELL),
    ("cdxml", HOST_POWERSHELL),
    ("pssc", HOST_POWERSHELL),
    ("psrc", HOST_POWERSHELL),
    ("vbs", SCRIPT),
    ("vbe", SCRIPT),
    ("js", SCRIPT | NODE),
    ("jse", SCRIPT),
    ("wsf", SCRIPT),
    ("wsh", SCRIPT),
    ("wsc", SCRIPT),
    ("sct", SCRIPT),
    ("hta", HTML),
    ("htm", HTML),
    ("html", HTML),
    ("py", HOST_PYTHON),
    ("pyw", HOST_PYTHON),
    ("pyc", HOST_PYTHON),
    ("pyz", HOST_PYTHON),
    ("pyzw", HOST_PYTHON),
    // Python runs the lines that begin with "import" in the first, and takes the places
    // to look for modules from both.
    ("pth", HOST_PYTHON),
    ("_pth", HOST_PYTHON),
    // Archives with modules. The last one is a program with such an archive at its end.
    ("zip", HOST_PYTHON),
    ("egg", HOST_PYTHON),
    ("whl", HOST_PYTHON),
    ("exe", HOST_PYTHON),
    ("mjs", NODE),
    ("cjs", NODE),
    ("ts", NODE),
    ("mts", NODE),
    ("cts", NODE),
    ("wasm", NODE),
    ("jsx", OTHER),
    ("tsx", OTHER),
    ("rb", OTHER),
    ("rbw", OTHER),
    ("ru", OTHER),
    ("gemspec", OTHER),
    ("pl", OTHER),
    ("pm", OTHER),
    ("ph", OTHER),
    ("al", OTHER),
    ("php", OTHER),
    ("phtml", OTHER),
    ("phar", OTHER),
    ("inc", OTHER),
    ("lua", OTHER),
    ("tcl", OTHER),
    ("r", OTHER),
    ("jl", OTHER),
    ("ahk", OTHER),
    ("au3", OTHER),
    ("a3x", OTHER),
    // Java compiles these on the spot.
    ("java", HOST_JAVA | HOST_JAVA_CONSOLE),
];

/// Settings of PHP, R, Bun and Perl's debugger that are code or can name a file to run first.
/// They count for the other languages, in lower case. Many programs keep their own data under
/// the same endings, so these are whole names.
const SETTINGS: [&str; 11] = [
    "php.ini",
    ".user.ini",
    "bunfig.toml",
    ".bunfig.toml",
    ".rprofile",
    "rprofile.site",
    ".renviron",
    "renviron.site",
    // What R saved when it was left. It can hold a function that runs first.
    ".rdata",
    "perldb.ini",
    "perl5db.ini",
];

/// The hosts that would run a file with this name. A name can hold a second one
/// after a colon, for an extra data stream, and either one counts.
///
/// Node runs files without an ending too, and `package.json` tells it which file to run,
/// whatever that one is called. Below the folders where it looks for modules, the name of a
/// module can lead to a file with any ending. Node reads those that end in `.json` as data only.
pub fn hosts_of(name: &[u16]) -> u32 {
    const DOT: u16 = b'.' as u16;
    let is = |ending: &[u16], text: &str| {
        ending.len() == text.len()
            && ending.iter().zip(text.bytes()).all(|(unit, byte)| {
                u8::try_from(*unit).is_ok_and(|u| u.eq_ignore_ascii_case(&byte))
            })
    };
    let mut parts = name.rsplit(|unit| *unit == u16::from(b'\\'));
    let file = parts.next().unwrap_or(name);
    // All but the first are for every script: two in the home folder, and `lib\node` in
    // the folder of Node.
    let mut below_node = false;
    let module = parts.any(|folder| {
        let found = ["node_modules", ".node_modules", ".node_libraries"]
            .iter()
            .any(|known| is(folder, known))
            || below_node && is(folder, "lib");
        below_node = is(folder, "node");
        found
    });
    file.split(|unit| *unit == u16::from(b':'))
        .filter(|part| !part.is_empty())
        .map(|part| {
            if !part.contains(&DOT) || is(part, "package.json") {
                return HOST_NODE;
            }
            let ending = part.rsplit(|unit| *unit == DOT).next().unwrap_or(part);
            let mut known = SCRIPTS.iter().filter(|(text, _)| is(ending, text));
            let hosts = known.next().map_or(0, |(_, hosts)| *hosts);
            let of_node = module && !is(ending, "json");
            // `php-cgi.ini` is for one of PHP's programs, and `.Renviron.x64` for one kind of R.
            let begins = |start: &str| part.get(..start.len()).is_some_and(|p| is(p, start));
            let setting = SETTINGS.iter().any(|name| is(part, name))
                || begins("php-") && is(ending, "ini")
                || begins(".renviron.");
            hosts | if of_node { HOST_NODE } else { 0 } | if setting { OTHER } else { 0 }
        })
        .fold(0, |hosts, more| hosts | more)
}

/// One question. [`ASK_START`] adds a command line after it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VerdictRequest {
    pub version: u32,
    pub flags: u32,
    /// One of the `ASK_*` values.
    pub ask: u32,
    /// Zero, except for [`ASK_START`].
    pub command_units: u32,
    pub process_id: u64,
    /// The file's 64-bit index on its volume. The agent opens the file by path
    /// and must confirm it reached the same file.
    pub file_index: u64,
    /// For [`ASK_START`], the process that really started the program. For
    /// [`REPORT_CONTROL`], the process it is about. For [`ASK_OPEN`], the thread.
    pub other: u64,
    /// For [`ASK_START`], the process that counts as the parent. The starter can
    /// name any process it has control over.
    pub parent: u64,
    pub path_units: u32,
    /// The page protection and section flags Windows was asked for, combined.
    /// For the log only.
    pub section: u32,
    pub path: [u16; MAX_PATH_UNITS],
}

/// Room for the longest command line that Windows allows.
pub const MAX_COMMAND_UNITS: usize = 32_768;

/// [`ASK_START`] comes in this longer form.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StartRequest {
    pub request: VerdictRequest,
    pub command: [u16; MAX_COMMAND_UNITS],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VerdictReply {
    pub version: u32,
    pub verdict: u32,
    /// The `HOST_*` value of the program, or zero for any other program. Used for
    /// [`ASK_START`] and [`ASK_PROCESS`], like the next one, and for
    /// [`ASK_DRIVE`]. For [`ASK_CODE`], anything but zero means that the process becomes
    /// this kind of host too, by loading the file. The driver asks every time then. See also [`ASK_AGAIN`].
    pub host: u32,
    /// Always zero. It fills the reply up to a multiple of eight bytes, because
    /// the agent sends it behind a header with that alignment, and the filter
    /// manager refuses a reply of any other length.
    pub reserved: u32,
    /// The fences around the process, one bit for each.
    pub fences: u64,
    /// The exceptions from network rules that name this program, one bit for each.
    pub exempt: u64,
}

/// Fences are numbered from 0 up to this.
pub const MAX_FENCES: usize = 64;
/// The most [`Range`]s that a command can bring.
pub const MAX_RANGES: usize = 1000;
/// The most [`Target`]s that a command can bring.
pub const MAX_TARGETS: usize = 1000;
/// The most [`Process`] entries that a command can bring.
pub const MAX_PROCESSES: usize = 1000;

/// Sets the mode, the protection and the limits, and voids cached verdicts.
pub const COMMAND_SETTINGS: u32 = 1;
/// Replaces the limits on network connections. [`Range`]s follow. It fails while
/// Windows' own network filter is not running yet.
pub const COMMAND_NETWORK: u32 = 2;
/// Says what the running processes are. [`Process`] entries follow.
pub const COMMAND_PROCESSES: u32 = 3;
/// Replaces the network rules. [`Target`]s follow. In the command, `network` has
/// a bit for each rule, `held` for those that refuse, `network_except` for those
/// about incoming connections. It can fail like [`COMMAND_NETWORK`].
pub const COMMAND_RULES: u32 = 4;
/// Says whether to look at visits to websites. In the command, `network` is not zero
/// if there are web rules, and `held` is not zero if any of them can refuse. It can
/// fail like [`COMMAND_NETWORK`].
pub const COMMAND_WEB: u32 = 5;

/// The connection context on both ports. On the verdict port only `version`
/// counts, and the driver starts in [`MODE_MONITOR`].
///
/// The fields with 64 bits have one for each fence.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Command {
    pub version: u32,
    /// One of the `COMMAND_*` values.
    pub kind: u32,
    pub mode: u32,
    /// 1 to stop administrators from switching the protection off, or 0.
    pub protect: u32,
    /// Fences that refuse. The others only watch.
    pub held: u64,
    /// Fences that limit which files may be read.
    pub reads: u64,
    pub writes: u64,
    pub registry: u64,
    /// Fences that limit the network, which includes files on shares.
    pub network: u64,
    /// Fences for which the ranges say what is refused. For the others they say
    /// what is allowed.
    pub network_except: u64,
    /// How many entries follow.
    pub count: u32,
    /// What there are storage rules about, as `OPEN_*` flags.
    pub storage: u32,
}

/// Addresses that a fence is about. Each is one number in two halves, the high
/// one first, and an IPv4 address takes its mapped IPv6 form.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Range {
    pub first: [u64; 2],
    pub last: [u64; 2],
    pub fence: u32,
    pub first_port: u16,
    pub last_port: u16,
}

/// What a network rule is about, or what it leaves out.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Target {
    pub first: [u64; 2],
    pub last: [u64; 2],
    pub rule: u32,
    /// 1 for an exception, or 0.
    pub except: u32,
    /// For an exception, the number of the bit that a program must have, or
    /// [`ANY_PROGRAM`].
    pub program: u32,
    pub first_port: u16,
    pub last_port: u16,
}

pub const ANY_PROGRAM: u32 = u32::MAX;

/// One new connection, or the first packet to or from an address.
#[derive(Clone, Copy)]
pub struct Connection {
    pub incoming: bool,
    /// The other computer's, as in a [`Target`].
    pub address: [u64; 2],
    /// Of the computer that the connection goes to.
    pub port: u16,
}

impl Connection {
    /// Connections inside this computer, and those that it needs to get an address
    /// (DHCP) and to find others by name (DNS). No rule can refuse them, so that a
    /// computer can always reach its server for a better rule.
    pub fn is_vital(&self) -> bool {
        let [high, low] = self.address;
        let is_loopback = high == 0 && (low == 1 || low >> 24 == 0x00FF_FF7F);
        is_loopback || matches!(self.port, 67 | 68 | 546 | 547) || !self.incoming && self.port == 53
    }
}

/// The network rules that are against this connection, one bit for each.
/// `incoming` has the bits of the rules about incoming connections, and `exempt`
/// those of the exceptions that name the program. The driver asks this.
pub fn against(targets: &[Target], incoming: u64, connection: &Connection, exempt: u64) -> u64 {
    if connection.is_vital() {
        return 0;
    }
    let bit = |number: u32| 1u64.checked_shl(number).unwrap_or(0);
    let (mut about, mut spared) = (0, 0);
    for target in targets {
        if target.first > connection.address
            || connection.address > target.last
            || !(target.first_port..=target.last_port).contains(&connection.port)
        {
            continue;
        }
        if target.except == 0 {
            about |= bit(target.rule);
        } else if target.program == ANY_PROGRAM || exempt & bit(target.program) != 0 {
            spared |= bit(target.rule);
        }
    }
    let direction = if connection.incoming {
        incoming
    } else {
        !incoming
    };
    about & !spared & direction
}

/// Whether a program that sends this first may be on its way to a website: it starts
/// encryption or names an HTTP method, or this is a port for websites. The agent
/// takes the closer look.
pub fn may_be_visit(first: u8, port: u16) -> bool {
    const TLS_HANDSHAKE: u8 = 22;
    matches!(port, 80 | 443) || first == TLS_HANDSHAKE || first.is_ascii_uppercase()
}

/// Whether a UDP packet begins a connection for HTTP/3, by its first five bytes.
/// Programs can also use that port for something else, such as a VPN.
pub fn starts_quic(packet: [u8; 5]) -> bool {
    let [first, version @ ..] = packet;
    first & 0xC0 == 0xC0 && version != [0; 4]
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Process {
    pub process_id: u64,
    pub fences: u64,
    /// As in [`VerdictReply`].
    pub exempt: u64,
    pub host: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<VerdictRequest>() == 56 + MAX_PATH_UNITS * 2);
const _: () =
    assert!(size_of::<StartRequest>() == size_of::<VerdictRequest>() + MAX_COMMAND_UNITS * 2);
const _: () = assert!(size_of::<VerdictReply>() == 32);
const _: () = assert!(size_of::<Command>() == 72);
const _: () = assert!(size_of::<Range>() == 40);
const _: () = assert!(size_of::<Process>() == 32);
// Windows gives the length of a connection context 16 bits.
const _: () = assert!(size_of::<Command>() + MAX_RANGES * size_of::<Range>() < 60_000);
const _: () = assert!(size_of::<Target>() == 48);
const _: () = assert!(size_of::<Command>() + MAX_TARGETS * size_of::<Target>() < 60_000);
const _: () = assert!(size_of::<Command>() + MAX_PROCESSES * size_of::<Process>() < 60_000);

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn what_may_lead_to_a_website() {
        assert!(may_be_visit(22, 8443) && may_be_visit(b'G', 8080) && may_be_visit(0, 443));
        assert!(!may_be_visit(0, 445) && !may_be_visit(b'g', 25));
        assert!(starts_quic([0xC3, 0, 0, 0, 1]));
        assert!(starts_quic([0xD0, 0x6B, 0x33, 0x43, 0xCF]));
        // DTLS, WireGuard, OpenVPN, STUN, and a later packet of QUIC.
        for other in [
            [22, 0xFE, 0xFF, 0, 0],
            [1, 0, 0, 0, 9],
            [0x38, 1, 2, 3, 4],
            [0, 1, 0, 8, 0x21],
            [0x45, 1, 2, 3, 4],
        ] {
            assert!(!starts_quic(other), "{other:?}");
        }
    }

    #[test]
    fn script_names() {
        let hosts = |name: &str| hosts_of(&name.encode_utf16().collect::<Vec<_>>());
        for (name, expected) in [
            (r"\a\Setup.BAT", HOST_COMMAND_PROMPT),
            (r"\a\b.txt.ps1", HOST_POWERSHELL),
            (r"\a\b.txt:c.ps1", HOST_POWERSHELL),
            (r"\a\b.ps1:zone", HOST_POWERSHELL | HOST_NODE),
            (r"\a\b.ps1::$DATA", HOST_POWERSHELL | HOST_NODE),
            (r"\a\b.vbs", HOST_SCRIPT_HOST | HOST_HTML_APPLICATION),
            (r"\a\pip.EXE", HOST_PYTHON),
            (r"\a\python313._pth", HOST_PYTHON),
            (r"\a.bat\b.txt", 0),
            (r"\a\bat", HOST_NODE),
            (r"\a\b.mJs", HOST_NODE | HOST_OTHER_LANGUAGE),
            (r"\a\b.pl", HOST_OTHER_LANGUAGE),
            (r"\b\.Rprofile", HOST_OTHER_LANGUAGE),
            (r"\b\.Renviron", HOST_OTHER_LANGUAGE),
            (r"\b\.Renviron.x64", HOST_OTHER_LANGUAGE),
            (r"\b\Rprofile.site", HOST_OTHER_LANGUAGE),
            (r"\b\PHP.ini", HOST_OTHER_LANGUAGE),
            (r"\b\php-cli.ini", HOST_OTHER_LANGUAGE),
            (r"\b\bunfig.toml", HOST_OTHER_LANGUAGE),
            (r"\b\settings.ini", 0),
            (r"\b\Project.toml", 0),
            (r"\a\Package.json", HOST_NODE),
            (r"\a\other.json", 0),
            (r"\Node_Modules\socket.io", HOST_NODE),
            (r"\node_modules\a\b.txt", HOST_NODE),
            (r"\a\.node_modules\socket.io", HOST_NODE),
            (r"\a\.Node_Libraries\socket.io", HOST_NODE),
            (r"\a\Lib\Node\socket.io", HOST_NODE),
            (r"\lib\a\node\socket.io", 0),
            (r"\node\lib\socket.io", 0),
            (r"\node_modules\a\b.json", 0),
            (r"\node_modules\a\package.json", HOST_NODE),
            (
                r"\node_modules\a\b.vbs",
                HOST_SCRIPT_HOST | HOST_HTML_APPLICATION | HOST_NODE,
            ),
            (r"\a\node_modules.txt", 0),
            (r"\a\", 0),
            (r"\a\X.java", HOST_JAVA | HOST_JAVA_CONSOLE),
            (r"\a\b.ps1x", 0),
            ("", 0),
        ] {
            assert_eq!(hosts(name), expected, "{name}");
        }
    }
}
