//! Windows' own libraries that run scripts, and the programs that would have them run
//! something nobody checked.

/// Runs scripts that a program gives it as text.
const LANGUAGES: [&str; 5] = [
    "jscript.dll",
    "jscript9.dll",
    "jscript9legacy.dll",
    "vbscript.dll",
    "chakra.dll",
];
/// Makes scripts look like libraries, wherever they come from, the internet included.
const SCRIPTLETS: &str = "scrobj.dll";

/// These have no scripts of their own. They only run what their command line, or somebody
/// who changed the settings of Windows, tells them.
const RUNNERS: [&str; 3] = ["regsvr32", "rundll32", "scrcons"];
/// Their command lines and the scripts that they open are checked.
const HOSTS: [&str; 3] = ["wscript", "cscript", "mshta"];

#[derive(Clone, Copy)]
pub enum Engine {
    Language,
    Scriptlets,
}

impl Engine {
    /// `recorded` is the name that its maker gave the library, which a copy keeps.
    pub fn of(file: &str, recorded: &str) -> Option<Self> {
        let is = |name: &str| file.eq_ignore_ascii_case(name) || plain(recorded) == name;
        if is(SCRIPTLETS) {
            Some(Self::Scriptlets)
        } else {
            LANGUAGES.into_iter().any(is).then_some(Self::Language)
        }
    }

    /// `program` is the name that its maker gave it, and `file` the one of its file, which
    /// anybody can change.
    pub fn may_run_in(self, program: &str, file: &str) -> bool {
        let is_one = |name: &str, of: &[&str]| {
            let name = plain(name);
            of.contains(&name.strip_suffix(".exe").unwrap_or(&name))
        };
        match self {
            Self::Language => !is_one(program, &RUNNERS) && !is_one(file, &RUNNERS),
            Self::Scriptlets => is_one(program, &HOSTS),
        }
    }
}

/// Windows records some names with another ending, after the file with the texts.
fn plain(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    name.strip_suffix(".mui").unwrap_or(&name).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_run_what() {
        let runs = |file, recorded, program| {
            Engine::of(file, recorded).is_none_or(|engine| engine.may_run_in(program, "a.exe"))
        };
        assert!(!runs("ScrObj.dll", "", "REGSVR32.EXE.MUI"));
        assert!(!runs("copy.dll", "scrobj.dll", "explorer.exe"));
        assert!(!runs("copy.dll", "vbscript.dll.mui", "rundll32.exe"));
        assert!(!Engine::Language.may_run_in("", "ScrCons.exe"));
        assert!(runs("scrobj.dll", "", "cscript.exe"));
        assert!(runs("vbscript.dll", "vbscript.dll", "msiexec.exe"));
        assert!(runs("version.dll", "VERSION.DLL.MUI", "rundll32.exe"));
    }
}
