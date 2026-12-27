//! What Java would run.
//!
//! Java takes classes from archives and folders. The driver has everything looked at that
//! Java opens, whatever its name, so what is left here are the classes that its command
//! line names, which can be some of Java's own, and options in other files.

use driver_abi::{HOST_JAVA, HOST_JAVA_CONSOLE};

use crate::commands::{Command, code, identity, is_script};

const NOT_A_SCRIPT: Command = Command::Unknown("not a plain Java source file");
const OPTIONS_ELSEWHERE: Command = Command::Unknown("Java options in another file");

/// These come with a value, behind an equals sign or as the next word.
const WITH_VALUE: [&str; 13] = [
    "-cp",
    "-classpath",
    "--class-path",
    "-p",
    "--module-path",
    "--upgrade-module-path",
    "--add-modules",
    "--limit-modules",
    "--add-reads",
    "--add-exports",
    "--add-opens",
    "--patch-module",
    "--enable-native-access",
];
/// Options that begin like this do not change which files get checked. Libraries and
/// archives that some of them name are checked when Java opens them.
const HARMLESS: [&str; 17] = [
    "-D",
    "-X",
    "-ea",
    "-da",
    "-esa",
    "-dsa",
    "-enableassertions",
    "-disableassertions",
    "-server",
    "-client",
    "-verbose",
    "-splash:",
    "-javaagent:",
    "-agentpath:",
    "-agentlib:",
    "-showversion",
    "--enable-preview",
];
/// These let others tell Java what to run.
const REMOTE: [&str; 4] = [
    "-agentlib:jdwp",
    "-Xrunjdwp",
    "-Xdebug",
    "-Dcom.sun.management.",
];
const FILES: [&str; 2] = ["-XX:Flags", "-XX:VMOptionsFile"];

pub fn read(line: &[u16], arguments: Option<&str>, words: &[&str]) -> Command {
    let typed = || code("Java", HOST_JAVA, line, arguments);
    let begins = |word: &str, all: &[&str]| all.iter().any(|start| word.starts_with(start));
    if arguments.is_some_and(|all| matches!(all, "-version" | "--version" | "-help" | "--help")) {
        return Command::ScriptsOnly;
    }
    let mut from_source = false;
    let mut rest = words.iter();
    while let Some(&word) = rest.next() {
        if word.starts_with('@') || begins(word, &FILES) {
            return OPTIONS_ELSEWHERE;
        }
        if !word.starts_with('-') {
            return if !from_source && !word.to_ascii_lowercase().ends_with(".java") {
                class(word)
            } else if is_script(word, HOST_JAVA) {
                Command::ScriptsOnly
            } else {
                NOT_A_SCRIPT
            };
        }
        let (name, value) = match word.split_once('=') {
            Some((name, value)) if word.starts_with("--") => (name, Some(value)),
            _ => (word, None),
        };
        match name {
            // Its contents name the class.
            "-jar" if rest.next().is_some() => return Command::ScriptsOnly,
            "-m" | "--module" => {
                return match value.or_else(|| rest.next().copied()) {
                    Some(name) => class(name),
                    None => typed(),
                };
            }
            "--source" => {
                from_source = true;
                if value.is_none() {
                    rest.next();
                }
            }
            _ if WITH_VALUE.contains(&name) => {
                if value.is_none() {
                    rest.next();
                }
            }
            _ if begins(word, &HARMLESS) && !begins(word, &REMOTE) => {}
            _ => return typed(),
        }
    }
    typed()
}

/// The class is checked like everything else. But some of Java's own run what comes after
/// them, so each needs approval once.
fn class(name: &str) -> Command {
    let known = name.len() <= 300
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "._-$/".contains(c));
    if !known {
        return Command::Unknown("not the name of a Java class");
    }
    Command::Code(
        identity(format!("allowlist command, Java class\0{name}")),
        format!("Java class {name}, with any arguments"),
    )
}

/// Programs with a prompt, and `jcmd`, which can open a running Java to others.
pub fn read_console(line: &[u16], arguments: Option<&str>, words: &[&str]) -> Command {
    // Nobody checks the file behind `-f`. Java also puts the names of files in the place of
    // a pattern, and a file can be called `-f`.
    let in_file = |word: &&str| {
        let plain = word.replace('"', "");
        plain == "-f"
            || ["*", "?", "-*", "-?"]
                .iter()
                .any(|start| plain.starts_with(start))
    };
    if words.iter().any(in_file) {
        return Command::Unknown("Java commands in a file");
    }
    code("Java console", HOST_JAVA_CONSOLE, line, arguments)
}

/// Programs with Java inside, such as the compiler, run nothing but classes, which get
/// checked.
pub fn read_tool(arguments: Option<&str>) -> Command {
    match arguments {
        // That is a command of `jcmd`, which is known by its name otherwise.
        Some(all) if is_harmless(all) && !all.replace('"', "").contains("ManagementAgent") => {
            Command::ScriptsOnly
        }
        _ => Command::Unknown("an option for Java that is not known to be harmless"),
    }
}

/// Looks through options that can have quotes anywhere.
fn is_harmless(options: &str) -> bool {
    let plain = options.replace(['"', '\''], "");
    !REMOTE.iter().chain(&FILES).any(|bad| plain.contains(bad))
}

/// Looks for a setting that lets others tell Java what to run.
pub fn refuses(environment: &[(String, String)]) -> Option<&'static str> {
    const NAMES: [&str; 3] = ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"];
    environment
        .iter()
        .filter(|(name, _)| NAMES.iter().any(|known| name.eq_ignore_ascii_case(known)))
        .any(|(_, value)| {
            let in_file = |word: &str| word.trim_start_matches(['"', '\'']).starts_with('@');
            !is_harmless(value)
                || value.contains("--source")
                || value.split_whitespace().any(in_file)
        })
        .then_some("Java options in the environment that are not known to be harmless")
}

#[cfg(test)]
mod tests {
    use driver_abi::HOST_JAVA_TOOL;

    use super::*;
    use crate::commands;

    fn read_by(host: u32, line: &str) -> Command {
        commands::read(host, &line.encode_utf16().collect::<Vec<_>>(), false)
    }

    fn read(line: &str) -> Command {
        read_by(HOST_JAVA, line)
    }

    fn shown(line: &str) -> String {
        match read(line) {
            Command::Code(_, shown) => shown,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn archives_and_sources() {
        for line in [
            "java -jar a.jar -c x",
            r#""C:\Program Files\Java\bin\javaw.exe" -Xmx1g -Dx=y -XX:+UseG1GC -jar "C:\a b\c.zzz""#,
            "java -cp x --add-opens a/b=ALL-UNNAMED --add-modules=c -jar a.jar",
            r"java C:\a\X.java 1",
            "java -version",
            "java --source 21 X.java",
            "java --source=21 --enable-preview X.java",
        ] {
            assert_eq!(read(line), Command::ScriptsOnly, "{line}");
        }
        assert_eq!(read("java --source 21 a.txt"), NOT_A_SCRIPT);
        assert_eq!(read("java --source=21 a.txt"), NOT_A_SCRIPT);
        for line in [
            "java @a.txt",
            "java -cp x @a.txt X",
            "java -XX:Flags=a.txt -jar a.jar",
            "java -XX:VMOptionsFile=a.txt X",
        ] {
            assert_eq!(read(line), OPTIONS_ELSEWHERE, "{line}");
        }
    }

    #[test]
    fn classes_count_without_their_arguments() {
        assert_eq!(read("java -cp x a.B 1 2"), read("java a.B"));
        assert_ne!(read("java a.B"), read("java a.C"));
        assert_eq!(read("java -m a/b.C 1"), read("java --module=a/b.C"));
        assert_eq!(shown("java a.B 1"), "Java class a.B, with any arguments");
        assert!(matches!(read(r"java C:\a.B"), Command::Unknown(_)));
    }

    #[test]
    fn whole_command_lines() {
        for line in [
            "java",
            "java -jar",
            "java -version X",
            "java --what X",
            "java -agentlib:jdwp=transport=dt_socket,server=y X",
            "java -Xdebug -jar a.jar",
            "java -Dcom.sun.management.jmxremote.port=9 -jar a.jar",
            r#"java -Da="b c" -jar a.jar"#,
        ] {
            assert!(
                shown(line).starts_with("Java command:") || line == "java",
                "{line}"
            );
        }
    }

    #[test]
    fn tools_and_environment() {
        let tool = |line| read_by(HOST_JAVA_TOOL, line) == Command::ScriptsOnly;
        assert!(tool(r"javac --source 21 -d out X.java"));
        assert!(!tool(
            "jar -J-Dcom.sun.management.jmxremote.port=1 tf a.jar"
        ));
        assert!(!tool("javac -J-agentlib:jdwp=x X.java"));
        assert!(!tool(r#"javac -J-XX:Fl"ags=a" X.java"#));
        assert!(!tool(r#"renamed 12 Management"Agent".start"#));

        let console = |line| read_by(HOST_JAVA_CONSOLE, line);
        for line in ["jcmd 12 VM.version", "jcmd", "jshell -s", "jrunscript -e 1"] {
            assert!(matches!(console(line), Command::Code(..)), "{line}");
        }
        for line in [
            "jcmd 12 -f a.txt",
            r#"jcmd 12 "-f" a.txt"#,
            "jcmd 12 -? a",
            "jcmd 1 *",
        ] {
            assert!(matches!(console(line), Command::Unknown(_)), "{line}");
        }

        let refuses = |name: &str, value: &str| refuses(&[(name.into(), value.into())]).is_some();
        assert!(!refuses("JAVA_TOOL_OPTIONS", "-Dx=y -Xmx1g"));
        assert!(refuses("java_tool_options", r#"-Dx=y "-agentlib:jd"wp=x"#));
        assert!(refuses("JDK_JAVA_OPTIONS", "-Dx=y @file"));
        assert!(refuses("JDK_JAVA_OPTIONS", "--source 21"));
        let remote = "-Dx=y -Dcom.sun.management.jmxremote.port=9";
        assert!(refuses("_JAVA_OPTIONS", remote));
        assert!(!refuses("OTHER", "@file"));
    }
}
