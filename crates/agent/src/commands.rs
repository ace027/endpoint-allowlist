//! Reads the command lines of script hosts.
//!
//! The driver has every script checked that a host opens under a script's name.
//! What is left is code that never is such a file: typed on the command line,
//! piped in, or read from a file with some other name. Code of PowerShell,
//! Python and Node on the command line is judged like a file, by its hash. What cannot be judged
//! that way is refused.
//!
//! The command prompt is not in here. Its own language can only move files and
//! start programs, and those programs are checked when they start.

use driver_abi::{
    HOST_COMMAND_PROMPT, HOST_HTML_APPLICATION, HOST_INSTALLER, HOST_JAVA, HOST_JAVA_CONSOLE,
    HOST_JAVA_TOOL, HOST_MANAGEMENT, HOST_NODE, HOST_OTHER_LANGUAGE, HOST_POWERSHELL, HOST_PYTHON,
    HOST_SCRIPT_HOST, hosts_of,
};
use proto::policy::File;
use sha2::{Digest, Sha256};

use crate::{java, node, other, python};

/// Long enough to recognize a command by, short enough to show in a list.
const MAX_SHOWN: usize = 900;

#[derive(Debug, PartialEq)]
pub enum Command {
    /// Runs nothing, or only scripts that get checked when they are opened.
    ScriptsOnly,
    /// Holds code of its own, which has this identity and description.
    Code(File, String),
    /// Would run something that cannot be checked.
    Unknown(&'static str),
}

/// The host that a program is, going by the name its maker gave it.
pub fn host(original_name: &str) -> u32 {
    let name = original_name.to_ascii_lowercase();
    match name.strip_suffix(".mui").unwrap_or(&name) {
        "cmd.exe" => HOST_COMMAND_PROMPT,
        // The last one runs commands that other computers send.
        "powershell.exe" | "pwsh.exe" | "pwsh.dll" | "powershell_ise.exe" | "wsmprovhost.exe" => {
            HOST_POWERSHELL
        }
        "wscript.exe" | "cscript.exe" => HOST_SCRIPT_HOST,
        "mshta.exe" => HOST_HTML_APPLICATION,
        "msiexec.exe" => HOST_INSTALLER,
        "mmc.exe" => HOST_MANAGEMENT,
        "node.exe" => HOST_NODE,
        "java.exe" | "javaw.exe" => HOST_JAVA,
        "jshell.exe" | "jrunscript.exe" | "jjs.exe" | "jcmd.exe" => HOST_JAVA_CONSOLE,
        name if is_python(name) => HOST_PYTHON,
        name if other::is_program(name) => HOST_OTHER_LANGUAGE,
        _ => 0,
    }
}

/// `python.exe` and `pythonw.exe`, also with a version, such as `python3.13t.exe`.
fn is_python(name: &str) -> bool {
    name.strip_prefix("python")
        .and_then(|rest| rest.strip_suffix(".exe"))
        .is_some_and(|rest| {
            rest.strip_prefix('w')
                .unwrap_or(rest)
                .bytes()
                .all(|byte| byte.is_ascii_digit() || b".t_d".contains(&byte))
        })
}

/// `by_same` tells whether the program was started by one of its own kind.
pub fn read(host: u32, line: &[u16], by_same: bool) -> Command {
    let text = String::from_utf16_lossy(line);
    let arguments = after_program(&text);
    let words = arguments.map(words).unwrap_or_default();
    match host {
        HOST_POWERSHELL if powershell_runs_a_script(&words) => Command::ScriptsOnly,
        HOST_POWERSHELL => code("PowerShell", host, line, arguments),
        HOST_PYTHON => python::read(line, arguments, &words, by_same),
        HOST_NODE => node::read(line, arguments, &words),
        HOST_JAVA => java::read(line, arguments, &words),
        HOST_JAVA_TOOL => java::read_tool(arguments),
        HOST_OTHER_LANGUAGE => other::read(line, arguments, &words),
        HOST_JAVA_CONSOLE => java::read_console(line, arguments, &words),
        HOST_SCRIPT_HOST if script_host_runs_a_script(&words) => Command::ScriptsOnly,
        HOST_SCRIPT_HOST => Command::Unknown("not a plain script file"),
        HOST_HTML_APPLICATION if arguments.is_some_and(html_runs_a_script) => Command::ScriptsOnly,
        HOST_HTML_APPLICATION => Command::Unknown("not a plain HTA file"),
        _ => Command::ScriptsOnly,
    }
}

/// The identity of code on a command line. The program's own path is left out,
/// because the same command can come with a short or a full one.
pub fn code(language: &str, host: u32, line: &[u16], arguments: Option<&str>) -> Command {
    let whole = String::from_utf16_lossy(line);
    let arguments = arguments.unwrap_or(&whole);
    let start = format!("allowlist command, host {host}\0");
    let identity = if String::from_utf16(line).is_ok() {
        identity(format!("{start}{arguments}"))
    } else {
        // Broken text can look alike when shown, so it counts exactly as it is.
        let units = line.iter().flat_map(|unit| unit.to_le_bytes());
        identity(start.bytes().chain([0]).chain(units).collect::<Vec<_>>())
    };
    let shown: String = arguments.chars().take(MAX_SHOWN).collect();
    let shown = if arguments.is_empty() {
        format!("{language}, without a script")
    } else {
        format!("{language} command: {shown}")
    };
    Command::Code(identity, shown)
}

pub fn identity(what: impl AsRef<[u8]>) -> File {
    File {
        sha256: hex::encode(Sha256::digest(what)),
        name: String::new(),
        signers: vec![],
    }
}

/// The command line without the program's own name, or `None` when it is written
/// in an unusual way that programs may read differently.
fn after_program(line: &str) -> Option<&str> {
    let blank = [' ', '\t'];
    let rest = match line.strip_prefix('"') {
        Some(quoted) => {
            let (_, rest) = quoted.split_once('"')?;
            if !rest.is_empty() && !rest.starts_with(blank) {
                return None;
            }
            rest
        }
        None => {
            let (program, rest) = line.split_once(blank).unwrap_or((line, ""));
            if program.is_empty() || program.contains('"') {
                return None;
            }
            rest
        }
    };
    Some(rest.trim_matches(blank))
}

/// Splits at blanks, up to the first word that is not simply plain or simply
/// quoted. That avoids the finer rules on quotes and backslashes, which not all
/// programs share. A caller finds too few words then, never wrong ones.
fn words(arguments: &str) -> Vec<&str> {
    let blank = [' ', '\t'];
    let mut words = vec![];
    let mut rest = arguments.trim_start_matches(blank);
    while !rest.is_empty() {
        let (word, after) = match rest.strip_prefix('"') {
            Some(quoted) => match quoted.split_once('"') {
                Some((word, after)) if !word.ends_with('\\') => (word, after),
                _ => break,
            },
            None => rest.split_at(rest.find(blank).unwrap_or(rest.len())),
        };
        if word.contains('"') || !(after.is_empty() || after.starts_with(blank)) {
            break;
        }
        words.push(word);
        rest = after.trim_start_matches(blank);
    }
    words
}

pub fn is_script(name: &str, host: u32) -> bool {
    let name: Vec<u16> = name.encode_utf16().collect();
    hosts_of(&name) & host != 0
}

/// Whether this is the name of a file on a disk or a share, and not an address
/// or code. Only a name in quotes may have more behind it.
fn html_runs_a_script(arguments: &str) -> bool {
    let name = match arguments.strip_prefix('"') {
        Some(quoted) => match quoted.split_once('"') {
            Some((name, _)) => name,
            None => return false,
        },
        None if arguments.contains([' ', '\t', '"']) => return false,
        None => arguments,
    };
    let mut parts = name.split(':');
    let drive = parts.next().unwrap_or_default();
    let address = parts.next().is_some() && (drive.len() != 1 || parts.next().is_some());
    name.is_empty() || !address && !name.starts_with("//") && is_script(name, HOST_HTML_APPLICATION)
}

/// Whether the command line is `-File` with a script, after options that change
/// nothing about what runs.
fn powershell_runs_a_script(words: &[&str]) -> bool {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let Some(option) = word.strip_prefix(['-', '/']) else {
            return false;
        };
        match option.to_ascii_lowercase().as_str() {
            "noprofile" | "nop" | "noninteractive" | "noni" | "nologo" | "nol" | "sta" | "mta" => {}
            "executionpolicy" | "ex" | "exec" | "ep" | "windowstyle" | "w" | "win" => {
                if words.next().is_none() {
                    return false;
                }
            }
            "file" | "f" => {
                return words
                    .next()
                    .is_some_and(|name| name.to_ascii_lowercase().ends_with(".ps1"));
            }
            _ => return false,
        }
    }
    false
}

/// Whether the first word that is no option is a script by its name. Without any
/// it only shows its help.
fn script_host_runs_a_script(words: &[&str]) -> bool {
    for word in words {
        let Some(option) = word.strip_prefix('/') else {
            return is_script(word, HOST_SCRIPT_HOST);
        };
        let option = option.strip_prefix('/').unwrap_or(option);
        let name = option.split(':').next().unwrap_or(option);
        const KNOWN: [&str; 11] = [
            "b", "d", "e", "h", "i", "job", "logo", "nologo", "s", "t", "u",
        ];
        if !KNOWN.contains(&name.to_ascii_lowercase().as_str()) {
            return false;
        }
    }
    false
}

/// PowerShell writes a script of its own at every start, to find out whether
/// Windows' own rules let it run. It holds one comment with the time in it, so
/// its hash is never the same twice.
pub fn is_powershell_probe(contents: &[u8]) -> bool {
    const START: &[u8] = b"# PowerShell test file to determine AppLocker lockdown mode ";
    let contents = contents.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(contents);
    contents == b"1"
        || contents
            .strip_prefix(START)
            .is_some_and(|time| time.iter().all(|byte| (b' '..=b'~').contains(byte)))
}

/// Whether the contents start like text. Someone can hide a script in a signed
/// program or archive without breaking the signature, so for those a signature
/// counts for nothing when they are opened as a script.
pub fn looks_like_text(start: &[u8]) -> bool {
    const OTHERS: [&[u8]; 3] = [b"MZ", b"MSCF", b"PK"];
    let marked = [&b"\xEF\xBB\xBF"[..], b"\xFF\xFE", b"\xFE\xFF"]
        .iter()
        .any(|mark| start.starts_with(mark));
    let plain = |byte: &u8| matches!(byte, b' '..=b'~' | b'\t' | b'\r' | b'\n');
    marked
        || start.iter().take(8).all(plain) && !OTHERS.iter().any(|other| start.starts_with(other))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_text(host: u32, line: &str) -> Command {
        read(host, &line.encode_utf16().collect::<Vec<_>>(), false)
    }

    fn identity(line: &str) -> String {
        match read_text(HOST_POWERSHELL, line) {
            Command::Code(file, _) => file.sha256,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn hosts() {
        for name in [
            "python.exe",
            "PythonW.exe",
            "python3.13t.exe",
            "python_d.exe",
        ] {
            assert_eq!(host(name), HOST_PYTHON, "{name}");
        }
        for name in ["pythonservice.exe", "python313.dll", "py.exe", ""] {
            assert_eq!(host(name), 0, "{name}");
        }
        assert_eq!(host("PowerShell.EXE.MUI"), HOST_POWERSHELL);
    }

    #[test]
    fn powershell_with_only_a_script() {
        for line in [
            r"powershell -File a.ps1",
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -nop -ep Bypass -f "C:\my scripts\a.PS1" -x "y""#,
            r"powershell.exe  /NoLogo -NonInteractive -WindowStyle Hidden -file \\share\a.ps1 & b",
        ] {
            assert_eq!(
                read_text(HOST_POWERSHELL, line),
                Command::ScriptsOnly,
                "{line}"
            );
        }
    }

    #[test]
    fn powershell_with_code() {
        for line in [
            "powershell",
            "powershell a.ps1",
            "powershell -Command 1",
            "powershell -enc AAAA",
            "powershell -File -",
            "powershell -File a.txt",
            "powershell -NoExit -File a.ps1",
            "powershell -File",
            "powershell -ep -File a.ps1",
            r#"powershell -ep "a\" -Command "1 -File a.ps1"#,
            r#"powershell -ep a"" -Command 1 -File a.ps1"#,
            r#""powershell"-Command 1 -File a.ps1"#,
            r#"power"shell -Command" -File a.ps1"#,
            r"C:\Program Files\powershell.exe -File a.ps1",
        ] {
            identity(line);
        }
    }

    #[test]
    fn a_command_is_known_by_its_words() {
        let one = identity("powershell -c 1");
        assert_eq!(one, identity(r#""C:\Windows\powershell.exe"  -c 1 "#));
        assert_ne!(one, identity("powershell -c 2"));
        assert_ne!(one, identity("powershell"));
        let broken = |unit| match read(HOST_POWERSHELL, &[0x70, 0x20, unit], false) {
            Command::Code(file, _) => file.sha256,
            other => panic!("{other:?}"),
        };
        assert_ne!(broken(0xD800), broken(0xD801));
    }

    #[test]
    fn script_host_and_html() {
        let only = |host, line| read_text(host, line) == Command::ScriptsOnly;
        for line in [
            r"cscript //nologo C:\a.vbs //e:x",
            r#"wscript /e:jscript "C:\a b.js" 1"#,
        ] {
            assert!(only(HOST_SCRIPT_HOST, line), "{line}");
        }
        for line in [
            "cscript //e:vbscript a.txt",
            "cscript a",
            "cscript //x a.vbs",
            r#"cscript ""a.txt" b.vbs""#,
        ] {
            assert!(!only(HOST_SCRIPT_HOST, line), "{line}");
        }
        for line in [
            "mshta",
            r#"mshta "C:\a b\c.hta""#,
            r"mshta \\share\a.hta",
            r#"mshta "C:\a.hta" {1E}"#,
        ] {
            assert!(only(HOST_HTML_APPLICATION, line), "{line}");
        }
        for line in [
            "mshta https://example.com/a.hta",
            "mshta javascript:close()//a.hta",
            "mshta vbscript:x(\"a.hta\")",
            "mshta a.txt",
            "mshta a.txt b.hta",
        ] {
            assert!(!only(HOST_HTML_APPLICATION, line), "{line}");
        }
    }

    #[test]
    fn contents() {
        let probe = "# PowerShell test file to determine AppLocker lockdown mode ";
        assert!(is_powershell_probe(
            format!("{probe}1/2/2026 3:04:05 PM").as_bytes()
        ));
        assert!(!is_powershell_probe(format!("{probe}1\nevil").as_bytes()));
        assert!(!is_powershell_probe(
            format!("{probe}1\u{85}evil").as_bytes()
        ));
        assert!(!is_powershell_probe(b"12"));
        assert!(
            looks_like_text(b"\xEF\xBB\xBF# x") && looks_like_text(b"x") && looks_like_text(b"")
        );
        assert!(looks_like_text(b"\xFF\xFEa\0"));
        assert!(!looks_like_text(b"MZ\x90\0") && !looks_like_text(b"0\x82\x01\x02"));
        assert!(!looks_like_text(b"\xD0\xCF\x11\xE0"));
    }
}
