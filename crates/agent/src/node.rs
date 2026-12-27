//! What Node would run.
//!
//! Node runs a file whatever its name is. The driver has files checked that Node opens
//! under a script's name or without an ending, so what is left here are the other names,
//! the command line and the environment.

use driver_abi::HOST_NODE;

use crate::commands::{Command, code, is_script};

const NOT_A_SCRIPT: Command = Command::Unknown("not a plain Node script");

/// These change how Node works, not what it runs.
const PLAIN: [&str; 22] = [
    "enable-source-maps",
    "experimental-strip-types",
    "experimental-transform-types",
    "experimental-vm-modules",
    "expose-gc",
    "force-color",
    "no-deprecation",
    "no-experimental-strip-types",
    "no-warnings",
    "openssl-legacy-provider",
    "pending-deprecation",
    "preserve-symlinks",
    "preserve-symlinks-main",
    "throw-deprecation",
    "trace-deprecation",
    "trace-exit",
    "trace-uncaught",
    "trace-warnings",
    "use-bundled-ca",
    "use-openssl-ca",
    "use-system-ca",
    "zero-fill-buffers",
];
/// The same, with a value behind an equals sign.
const WITH_VALUE: [&str; 7] = [
    "disable-warning",
    "dns-result-order",
    "max-http-header-size",
    "max-old-space-size",
    "max-semi-space-size",
    "stack-trace-limit",
    "unhandled-rejections",
];
/// These name a script that runs before the main one.
const LOADS: [&str; 5] = ["r", "require", "import", "loader", "experimental-loader"];

enum Next<'a> {
    /// The first word that is no option.
    Main(&'a str),
    End,
    /// An option that brings code of its own, or that nobody knows.
    Other,
    /// A script whose name does not get it checked.
    Unchecked,
}

fn options<'a>(words: &[&'a str]) -> Next<'a> {
    let mut rest = words.iter();
    while let Some(word) = rest.next() {
        if *word == "--" {
            return rest.next().map_or(Next::End, |main| Next::Main(main));
        }
        let Some(option) = word.strip_prefix('-') else {
            return Next::Main(word);
        };
        let option = match option.strip_prefix('-') {
            Some(long) => long,
            // Only this one is known in its short form.
            None if option == "r" => option,
            None => return Next::Other,
        };
        let (name, value) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (option, None),
        };
        let name = name.replace('_', "-");
        let name = name.as_str();
        if LOADS.contains(&name) {
            match value.or_else(|| rest.next().copied()) {
                Some(script) if gets_checked(script) => {}
                Some(_) => return Next::Unchecked,
                None => return Next::Other,
            }
        } else if !(value.is_none() && PLAIN.contains(&name)
            || value.is_some() && WITH_VALUE.contains(&name))
        {
            return Next::Other;
        }
    }
    Next::End
}

/// Whether the driver has the file checked that Node opens for this name. Names can also
/// be addresses, with code in them or with something behind the file's name.
fn gets_checked(name: &str) -> bool {
    let drive =
        matches!(name.as_bytes(), [letter, b':', b'\\' | b'/', ..] if letter.is_ascii_alphabetic());
    let path = if drive { &name[2..] } else { name };
    // Its folder does not count, because Node can take another way to the same file.
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    // For a folder, Node looks for `package.json` and `index.js` in it.
    !path.contains([':', '?', '#', '%'])
        && (matches!(path, "." | "..") || is_script(file, HOST_NODE))
}

pub fn read(line: &[u16], arguments: Option<&str>, words: &[&str]) -> Command {
    if arguments.is_some_and(|all| matches!(all, "-v" | "--version" | "-h" | "--help")) {
        return Command::ScriptsOnly;
    }
    match options(words) {
        // The debugger, which has a prompt.
        Next::Main("inspect" | "debug") | Next::Other | Next::End => {
            code("Node", HOST_NODE, line, arguments)
        }
        Next::Main(script) if gets_checked(script) => Command::ScriptsOnly,
        Next::Main(_) | Next::Unchecked => NOT_A_SCRIPT,
    }
}

/// Looks for a setting that makes Node run something nobody checks, or lets other programs
/// tell it what to run.
pub fn refuses(environment: &[(String, String)]) -> Option<&'static str> {
    environment.iter().find_map(|(name, value)| {
        if name.eq_ignore_ascii_case("NODE_REPL_EXTERNAL_MODULE") && !value.is_empty() {
            return Some("NODE_REPL_EXTERNAL_MODULE makes Node run another file");
        }
        if name.eq_ignore_ascii_case("NODE_PATH") && !value.is_empty() {
            return Some("NODE_PATH makes Node take modules from another folder");
        }
        let words: Vec<_> = value.split_whitespace().collect();
        let known = !name.eq_ignore_ascii_case("NODE_OPTIONS")
            // Quotes have rules of their own there.
            || !value.contains('"') && matches!(options(&words), Next::End);
        (!known).then_some("NODE_OPTIONS holds an option that is not known to be harmless")
    })
}

/// Compiled copies of scripts that Node keeps, and what `npm` has downloaded. Both differ
/// on every computer. Node compiles the original when it cannot have the copy.
pub fn is_cache(path: &str) -> bool {
    let mut parts = path.rsplit('\\');
    let (Some(name), Some(folder)) = (parts.next(), parts.next()) else {
        return false;
    };
    let hex = |text: &str| text.len() == 8 && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    // Such as `v22.24.0-x64-9de703df-0`.
    let pieces: Vec<_> = folder.split('-').collect();
    let compiled = hex(name)
        && pieces.len() >= 3
        && pieces[0].starts_with('v')
        && pieces[2..].iter().any(|piece| hex(piece));
    let downloaded = !name.contains(['.', ':'])
        && (folder.eq_ignore_ascii_case("_cacache")
            || parts.any(|part| part.eq_ignore_ascii_case("_cacache")));
    compiled || downloaded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands;

    fn read(line: &str) -> Command {
        commands::read(HOST_NODE, &line.encode_utf16().collect::<Vec<_>>(), false)
    }

    #[test]
    fn plain_scripts() {
        for line in [
            "node a.js",
            r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs/node_modules/npm/bin/npm-cli.js" -e 1"#,
            "node ./bin/tsc -p .",
            "node .",
            "node -- a.mjs",
            "node --max_old_space_size=4096 --no-warnings a.cjs",
            "node -r ./b.js --import=tsx a.ts",
            "node --require dotenv/config a",
            "node --version",
        ] {
            assert_eq!(read(line), Command::ScriptsOnly, "{line}");
        }
        for line in [
            "node a.txt",
            "node a.json",
            "node a.js/",
            "node my.folder",
            "node a.txt?x.js",
            "node --import data:text/javascript,x a.js",
            "node --import=file:///c:/a.js a.js",
            "node -r ./a.txt a.js",
            r"node \\?\C:\a.js",
        ] {
            assert_eq!(read(line), NOT_A_SCRIPT, "{line}");
        }
    }

    #[test]
    fn code_and_prompts() {
        for line in [
            "node",
            "node -",
            "node -e 1",
            "node -pe 1",
            "node --eval=1",
            "node -i a.js",
            "node inspect a.js",
            "node --inspect a.js",
            "node --env-file=.env a.js",
            "node --run build",
            "node --max-old-space-size 5 a.js",
            "node --no-warnings=1 a.js",
            "node -r",
            r#"no"de a.js"#,
            r#"node "a"b.js"#,
        ] {
            let Command::Code(_, shown) = read(line) else {
                panic!("{line}");
            };
            assert!(shown.starts_with("Node"), "{line}");
        }
        assert_ne!(read("node -e 1"), read("node -e 2"));
    }

    #[test]
    fn environment() {
        let refuses = |name: &str, value: &str| refuses(&[(name.into(), value.into())]).is_some();
        for value in [
            "--inspect",
            "--import data:x",
            "-r ./a.txt",
            "a.js",
            "--require \"./a.js\"",
        ] {
            assert!(refuses("Node_Options", value), "{value}");
        }
        for value in ["", "--max-old-space-size=8192  --no-warnings", "-r ./a.js"] {
            assert!(!refuses("NODE_OPTIONS", value), "{value}");
        }
        assert!(refuses("NODE_REPL_EXTERNAL_MODULE", "a.txt"));
        assert!(refuses("Node_Path", "x y"));
        assert!(!refuses("NODE_PATH", ""));
    }

    #[test]
    fn caches() {
        for path in [
            r"\X\node-compile-cache\v22.24.0-x64-9de703df-0\7913fa26",
            r"\X\npm-cache\_cacache\content-v2\sha512\ab\cd\ef01",
        ] {
            assert!(is_cache(path), "{path}");
        }
        for path in [
            r"\X\bin\tsc",
            r"\X\v22\7913fa26",
            r"\X\_cacache\a.js",
            "7913fa26",
        ] {
            assert!(!is_cache(path), "{path}");
        }
    }
}
