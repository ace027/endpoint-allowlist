//! What the programs for other languages would run.
//!
//! The driver has files checked that they open under a script's name. They run files with
//! any other name as well, so a command line that does not begin with a script is judged as
//! a whole, like code.

use driver_abi::HOST_OTHER_LANGUAGE;

use crate::commands::{Command, code, is_script};

/// The names that their makers gave them, without a version and `.exe`.
const PROGRAMS: [&str; 23] = [
    "ruby",
    "rubyw",
    "perl",
    "wperl",
    "php",
    "php-cgi",
    "php-win",
    "phpdbg",
    "deno",
    "bun",
    "lua",
    "luajit",
    "wlua",
    "tclsh",
    "wish",
    "r",
    "rscript",
    "rterm",
    "rgui",
    "julia",
    "autohotkey",
    "autoit",
    "autoit3_x",
];
/// Settings that make one of them run something else first.
const SETTINGS: [&str; 13] = [
    "RUBYOPT",
    "PERL5OPT",
    "PERL5DB",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "BUN_OPTIONS",
    "BUN_INSPECT_PRELOAD",
    "LUA_INIT",
    "R_PROFILE",
    "R_PROFILE_USER",
    "R_ENVIRON",
    "R_ENVIRON_USER",
    "JULIA_LOAD_PATH",
];

/// `name` is in lower case.
pub fn is_program(name: &str) -> bool {
    let Some(name) = name.strip_suffix(".exe") else {
        return false;
    };
    let known = |name: &str| PROGRAMS.contains(&name);
    known(name) || known(name.trim_end_matches(|c: char| c.is_ascii_digit() || ".tgu".contains(c)))
}

pub fn read(line: &[u16], arguments: Option<&str>, words: &[&str]) -> Command {
    match words.first() {
        // An address would not come past the driver.
        Some(script) if !script.starts_with(['-', '/']) && gets_checked(script) => {
            Command::ScriptsOnly
        }
        _ => code("Script program", HOST_OTHER_LANGUAGE, line, arguments),
    }
}

fn gets_checked(name: &str) -> bool {
    let drive =
        matches!(name.as_bytes(), [letter, b':', b'\\' | b'/', ..] if letter.is_ascii_alphabetic());
    let path = if drive { &name[2..] } else { name };
    !path.contains([':', '?', '#', '%', '|', '<', '>']) && is_script(path, HOST_OTHER_LANGUAGE)
}

/// `program` is the name that its maker gave it.
pub fn refuses(environment: &[(String, String)], program: &str) -> Option<&'static str> {
    // For a web server, this one takes the script from here and not from its command line.
    // It can take a file in the middle of the path, so the name does not tell.
    let names_script = |(name, value): &(String, String)| {
        let is = |known: &str| name.eq_ignore_ascii_case(known);
        !value.is_empty() && (is("SCRIPT_FILENAME") || is("PATH_TRANSLATED"))
    };
    if program.eq_ignore_ascii_case("php-cgi.exe") && environment.iter().any(names_script) {
        return Some("the environment names the script to run");
    }
    environment
        .iter()
        .any(|(name, value)| {
            let is = |known: &str| name.eq_ignore_ascii_case(known);
            // Lua has one more for each version.
            let of_lua = name.to_ascii_uppercase().starts_with("LUA_INIT");
            !value.is_empty() && (of_lua || SETTINGS.iter().any(|known| is(known)))
        })
        .then_some("a setting in the environment names something to run first")
}

/// Whether this library is one of these languages. The programs of some makers have no name
/// inside, but they find their library by its name, so a copy needs it as well.
pub fn is_library(file: &str) -> bool {
    let file = file.to_ascii_lowercase();
    let Some(name) = file.strip_suffix(".dll") else {
        return false;
    };
    let version = |rest: &str| {
        let digit = |c: char| c.is_ascii_digit();
        rest.starts_with(digit) && rest.chars().all(|c| digit(c) || "._ts-".contains(c))
    };
    let after = |start: &str| {
        name.split_once(start)
            .is_some_and(|(_, rest)| version(rest))
    };
    name == "r" || ["perl", "ruby", "php", "lua"].into_iter().any(after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands;

    #[test]
    fn names() {
        for name in [
            "ruby.exe",
            "perl5.40.2.exe",
            "php-cgi.exe",
            "tclsh86t.exe",
            "autohotkeyu64.exe",
        ] {
            assert!(is_program(name), "{name}");
        }
        for name in [
            "php.dll",
            "rubber.exe",
            "bundle.exe",
            "runner.exe",
            "git.exe",
            "gpg.exe",
        ] {
            assert!(!is_program(name), "{name}");
        }
        for name in [
            "msys-perl5_38.dll",
            "PERL540.dll",
            "x64-vcruntime140-ruby340.dll",
            "php8ts.dll",
            "R.dll",
            "lua5.4.dll",
        ] {
            assert!(is_library(name), "{name}");
        }
        for name in [
            "perl.dll",
            "php_curl.dll",
            "msys-2.0.dll",
            "ruby.exe",
            "evaluate.dll",
        ] {
            assert!(!is_library(name), "{name}");
        }
    }

    #[test]
    fn command_lines() {
        let read = |line: &str| {
            commands::read(
                HOST_OTHER_LANGUAGE,
                &line.encode_utf16().collect::<Vec<_>>(),
                false,
            )
        };
        for line in [
            "ruby a.rb -x",
            r"perl C:/a\b.PL",
            "php a.php",
            r#""C:\a b\bun.exe" a.ts"#,
        ] {
            assert_eq!(read(line), Command::ScriptsOnly, "{line}");
        }
        for line in [
            "ruby",
            "ruby a.txt",
            "ruby -e x a.rb",
            "perl -x a.pl",
            "deno run a.ts",
            "deno https://example.com/a.ts",
            "php php://stdin#a.php",
        ] {
            assert!(matches!(read(line), Command::Code(..)), "{line}");
        }
        assert_ne!(read("ruby a.txt"), read("ruby b.txt"));
    }

    #[test]
    fn environment() {
        let refuses =
            |name: &str, value: &str| refuses(&[(name.into(), value.into())], "ruby.exe").is_some();
        assert!(refuses("rubyopt", "-r./evil.txt"));
        assert!(refuses("LUA_INIT_5_4", "x"));
        assert!(!refuses("RUBYOPT", ""));
        assert!(!refuses("RUBYLIB", "x"));
        let script = [("Script_Filename".into(), r"C:\a.php".into())];
        assert!(super::refuses(&script, "PHP-CGI.exe").is_some());
        assert!(super::refuses(&script, "perl.exe").is_none());
    }
}
