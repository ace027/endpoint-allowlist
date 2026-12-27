//! What Python would run.
//!
//! Python takes code from files with several names, from archives, from its command
//! line and from what is piped in. The driver has the files checked when Python opens
//! them, so what is left here are its command line and its environment.

use std::io::{Read, Seek, SeekFrom};

use driver_abi::HOST_PYTHON;

use crate::commands::{Command, code, identity, is_script};

/// Why a start is refused, when the command line is the reason.
const NOT_A_SCRIPT: Command = Command::Unknown("not a plain Python file");

/// `by_python` tells whether another Python started this one.
pub fn read(line: &[u16], arguments: Option<&str>, words: &[&str], by_python: bool) -> Command {
    let typed = || code("Python", HOST_PYTHON, line, arguments);
    let mut rest = words.iter();
    let mut only_tells = false;
    while let Some(word) = rest.next() {
        let Some(options) = word.strip_prefix('-') else {
            // A folder or an archive can also be run. Only the name tells whether what
            // Python opens then gets checked.
            return if is_script(word, HOST_PYTHON) {
                Command::ScriptsOnly
            } else {
                NOT_A_SCRIPT
            };
        };
        match options {
            "" => return typed(),
            "-version" | "-help" | "-help-env" | "-help-xoptions" | "-help-all" => {
                only_tells = true;
                continue;
            }
            "-check-hash-based-pycs" => {
                rest.next();
                continue;
            }
            _ => {}
        }
        // Several options can share one dash, and the last one can have its value
        // right behind it.
        for (at, option) in options.char_indices() {
            let behind = &options[at + option.len_utf8()..];
            let mut value = || match behind {
                "" => rest.next().copied(),
                _ => Some(behind),
            };
            match option {
                'c' if by_python && value().is_some_and(is_helper) => {
                    return Command::ScriptsOnly;
                }
                'm' => {
                    return match value() {
                        Some(name) => module(name),
                        None => typed(),
                    };
                }
                'W' | 'X' => {
                    value();
                    break;
                }
                'V' | 'h' | '?' => only_tells = true,
                'b' | 'B' | 'd' | 'E' | 'I' | 'O' | 'P' | 'q' | 's' | 'S' | 'u' | 'v' | 'x' => {}
                // Code, a prompt after the script, or an option nobody knows.
                _ => return typed(),
            }
        }
    }
    // Words stop early when something about them is odd.
    let odd = arguments.is_none_or(|all| words.last().is_some_and(|last| !ends_with(all, last)));
    if only_tells && !odd {
        Command::ScriptsOnly
    } else {
        typed()
    }
}

fn ends_with(all: &str, word: &str) -> bool {
    all.trim_end_matches('"').ends_with(word)
}

/// The files of a module are checked like any other. But some modules run what comes
/// after them, so each needs approval once.
fn module(name: &str) -> Command {
    let known = !name.is_empty()
        && name.len() <= 200
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "._-".contains(c));
    if !known {
        return NOT_A_SCRIPT;
    }
    Command::Code(
        identity(format!("allowlist command, Python module\0{name}")),
        format!("Python module {name}, with any arguments"),
    )
}

/// Python programs that use several processes start the others like this, with new
/// numbers each time. The rest comes from the process that `parent_pid` names.
fn is_helper(code: &str) -> bool {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    code.strip_prefix("from multiprocessing.spawn import spawn_main; spawn_main(parent_pid=")
        .and_then(|rest| rest.strip_suffix(')'))
        .and_then(|rest| rest.split_once(", pipe_handle="))
        .is_some_and(|(parent, pipe)| number(parent) && number(pipe))
}

/// Looks for settings that make Python run something nobody checks.
pub fn refuses(
    environment: &[(String, String)],
    is_folder: impl Fn(&str) -> bool,
) -> Option<&'static str> {
    let get = |name: &str| {
        let mut all = environment.iter();
        all.find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.as_str())
    };
    if !get("PYTHONINSPECT").is_empty() {
        return Some("PYTHONINSPECT makes Python take commands after the script");
    }
    // Any file in this list counts as an archive with modules, whatever its name.
    let checked =
        |entry: &str| entry.is_empty() || is_script(entry, HOST_PYTHON) || is_folder(entry);
    if !get("PYTHONPATH").split(';').all(checked) {
        return Some("PYTHONPATH names something that is not a folder");
    }
    None
}

/// The files that a compiled one in Python's own cache can come from, or `None` for any
/// other file.
///
/// The cache differs on every computer, so nobody could approve it. Python reads the
/// original when it cannot have the compiled one.
pub fn sources(path: &str) -> Option<[String; 2]> {
    let (folder, name) = path.rsplit_once('\\')?;
    let (folder, cache) = folder.rsplit_once('\\')?;
    let (_, ending) = name.rsplit_once('.')?;
    let module = name.split('.').next()?;
    let cached = cache.eq_ignore_ascii_case("__pycache__")
        && ending.eq_ignore_ascii_case("pyc")
        && !module.is_empty()
        && !name.contains(':');
    cached.then(|| ["py", "pyw"].map(|ending| format!(r"{folder}\{module}.{ending}")))
}

/// Whether Python could run this program file, which it can if a ZIP archive hangs at its
/// end. The small programs that `pip` makes are like that. A signature does not cover
/// everything at the end of a file, so it says nothing about the archive.
pub fn holds_archive(file: &mut (impl Read + Seek)) -> std::io::Result<bool> {
    const END: &[u8] = b"PK\x05\x06";
    const LONGEST: u64 = 22 + 65_535;
    let length = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(length.saturating_sub(LONGEST)))?;
    let mut end = vec![];
    file.take(LONGEST).read_to_end(&mut end)?;
    Ok(end.windows(END.len()).any(|bytes| bytes == END))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::commands;

    fn read(line: &str, by_python: bool) -> Command {
        let line: Vec<u16> = line.encode_utf16().collect();
        commands::read(HOST_PYTHON, &line, by_python)
    }

    fn shown(line: &str) -> String {
        match read(line, false) {
            Command::Code(_, shown) => shown,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn plain_files() {
        for line in [
            "python a.py",
            r#""C:\Program Files\Python313\python.exe" -u -Wd -X utf8 "C:\my things\a.PYW" -c 1"#,
            r"python -W ignore -bIO C:\a\pip.exe install x",
            "python app.pyz",
            "python --check-hash-based-pycs never a.pyc",
            "python -V",
            "python --version",
            "python -h",
        ] {
            assert_eq!(read(line, false), Command::ScriptsOnly, "{line}");
        }
        for line in [
            "python a.txt",
            "python folder",
            r"python .\",
            "python a.py/x",
        ] {
            assert_eq!(read(line, false), NOT_A_SCRIPT, "{line}");
        }
    }

    #[test]
    fn code_and_prompts() {
        for line in [
            "python",
            "python -",
            "python -c 1",
            "python -Ic1",
            "python -i a.py",
            "python -ui a.py",
            "python -W",
            "python -Z a.py",
            "python --what a.py",
            r#"python -V "a"b"#,
            r#"python -W "a\" a.py"#,
            r#"py"thon a.py"#,
        ] {
            assert!(shown(line).starts_with("Python"), "{line}");
        }
        assert_ne!(read("python -c 1", false), read("python -c 2", false));
        assert_ne!(
            read("python", false),
            commands::read(driver_abi::HOST_POWERSHELL, &[0x70], false)
        );
    }

    #[test]
    fn modules_count_without_their_arguments() {
        assert_eq!(read("python -m pip list", false), read("py -Im pip", false));
        assert_eq!(read("python -mpip", false), read("python -m pip", false));
        assert_ne!(read("python -m pip", false), read("python -m pdb", false));
        assert_eq!(
            shown("python -m http.server 80"),
            "Python module http.server, with any arguments"
        );
        assert_eq!(read(r#"python -m "a b""#, false), NOT_A_SCRIPT);
        assert!(shown("python -m").ends_with("-m"));
    }

    #[test]
    fn helpers_of_python_programs() {
        let line = |code: &str| format!(r#"python -E -c "{code}" --multiprocessing-fork"#);
        let good = "from multiprocessing.spawn import spawn_main; spawn_main(parent_pid=12, pipe_handle=345)";
        assert_eq!(read(&line(good), true), Command::ScriptsOnly);
        assert!(matches!(read(&line(good), false), Command::Code(..)));
        for bad in [
            good.replace("345", "3;x()"),
            good.replace("345", ""),
            format!("{good};x()"),
            format!("x();{good}"),
        ] {
            assert!(
                matches!(read(&line(&bad), true), Command::Code(..)),
                "{bad}"
            );
        }
    }

    #[test]
    fn environment() {
        let refuses = |name: &str, value: &str| {
            let all = [("Path".into(), "x".into()), (name.into(), value.into())];
            refuses(&all, |path| path == r"C:\lib").is_some()
        };
        for (name, value) in [
            ("PYTHONPATH", r"C:\lib;;C:\all.zip"),
            ("PYTHONPATH", ""),
            ("PYTHONINSPECT", ""),
            ("PYTHONHOME", r"C:\other"),
        ] {
            assert!(!refuses(name, value), "{name}={value}");
        }
        for (name, value) in [
            ("PYTHONPATH", r"C:\lib;C:\evil.txt"),
            ("PythonPath", "evil"),
            ("PYTHONINSPECT", "1"),
        ] {
            assert!(refuses(name, value), "{name}={value}");
        }
    }

    #[test]
    fn the_cache_leads_to_the_original() {
        let source = |path| sources(path).map(|[first, _]| first);
        assert_eq!(
            source(r"\Device\X\lib\__pycache__\os.cpython-313.opt-1.pyc").unwrap(),
            r"\Device\X\lib\os.py"
        );
        assert!(source(r"\X\__PyCache__\os.PYC").is_some());
        for other in [
            r"\X\lib\os.pyc",
            r"\X\__pycache__\os.py",
            r"\X\__pycache__\a.txt:b.pyc",
            r"\X\__pycache__\.pyc",
            "os.pyc",
        ] {
            assert_eq!(source(other), None, "{other}");
        }
    }

    #[test]
    fn archives_at_the_end() {
        let holds = |bytes: &[u8]| holds_archive(&mut Cursor::new(bytes)).unwrap();
        let archive = [&b"MZ"[..], &[0; 100_000], b"PK\x05\x06", &[0; 18]].concat();
        assert!(holds(&archive));
        assert!(holds(&[&archive[..], &[1; 5000]].concat()));
        assert!(!holds(&archive[..100_002]));
        assert!(!holds(b""));
    }
}
