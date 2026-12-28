//! Scripts for Ruby, Perl, PHP, R, Bun and Deno, on a real Windows.
//!
//! This makes Windows block programs, so it runs only on a throwaway computer: it needs
//! `ALLOWLIST_THROWAWAY_COMPUTER=yes`, the driver already loaded, the first three
//! languages, and Node to fetch the last two.
#![cfg(windows)]

use std::{fs, path::Path, process::Command};

use e2e::{
    Lab, Server,
    shell::{PATIENCE, RAN, Shell},
    until,
};

struct Language {
    program: String,
    ending: &'static str,
    script: &'static str,
    /// The start of a comment, which makes scripts that do the same look different.
    comment: &'static str,
    /// Comes before the name of the script.
    words: &'static str,
    /// Runs what comes after it, if there is such an option.
    typed: &'static str,
    /// Code for it that ends with 7, without blanks.
    code: &'static str,
    /// A setting that runs `evil.EXT` first, and its value.
    setting: Option<(&'static str, &'static str)>,
}

impl Language {
    fn line(&self, name: &str) -> String {
        format!("{} {}{name}.{}", self.program, self.words, self.ending)
    }

    /// The same script under a name that nobody expects.
    fn odd(&self) -> String {
        format!("{} {}evil{}.txt", self.program, self.words, self.ending)
    }

    fn typed(&self, more: &str) -> Option<String> {
        let line = format!("{} {} {}{more}", self.program, self.typed, self.code);
        (!self.typed.is_empty()).then_some(line)
    }
}

fn find(program: &str) -> Vec<String> {
    let found = Command::new("where.exe").arg(program).output().unwrap();
    let found = String::from_utf8(found.stdout).unwrap();
    let is_exe = |line: &&str| line.to_ascii_lowercase().ends_with(".exe");
    found.lines().filter(is_exe).map(str::to_owned).collect()
}

/// The largest program with this name below a folder.
fn find_below(folder: &Path, program: &str) -> Option<(u64, String)> {
    fs::read_dir(folder)
        .ok()?
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                return find_below(&path, program);
            }
            let is_it = path.file_name()?.eq_ignore_ascii_case(program);
            is_it.then(|| {
                let size = fs::metadata(&path).unwrap().len();
                (size, path.to_str().unwrap().to_owned())
            })
        })
        .max()
}

/// A path without blanks, so that it can stand in a command line as it is.
fn plain(shell: &Shell, path: &str) -> String {
    if !path.contains(' ') {
        return path.to_owned();
    }
    let line = format!(
        "powershell.exe -NoProfile -Command \"(New-Object -ComObject Scripting.FileSystemObject).GetFile('{path}').ShortPath\""
    );
    shell.works(&line).trim().to_owned()
}

fn languages(shell: &Shell) -> Vec<Language> {
    let mut all = vec![];
    let mut add = |program: &str, make: &dyn Fn(String) -> Language| {
        let found = find(program);
        println!("  {program}: {found:?}");
        for path in &found {
            all.push(make(plain(shell, path)));
        }
        found.len()
    };
    let ruby = add("ruby.exe", &|program| Language {
        program,
        ending: "rb",
        script: "exit 7",
        comment: "#",
        words: "",
        typed: "-e",
        code: "exit(7)",
        setting: Some(("RUBYOPT", "-r./evilrb.txt")),
    });
    let perl = add("perl.exe", &|program| Language {
        program,
        ending: "pl",
        script: "exit 7;",
        comment: "#",
        words: "",
        typed: "-e",
        code: "exit(7)",
        setting: Some(("PERL5DB", "BEGIN{exit(7)}")),
    });
    let php = add("php.exe", &|program| Language {
        program,
        ending: "php",
        script: "<?php exit(7);",
        comment: "//",
        words: "",
        typed: "-r",
        code: "exit(7);",
        setting: None,
    });
    assert!(ruby > 0 && perl > 0 && php > 0);
    add("Rscript.exe", &|program| Language {
        program,
        ending: "r",
        script: "quit(status=7)",
        comment: "#",
        words: "",
        typed: "-e",
        code: "quit(status=7)",
        setting: None,
    });
    shell.works("cmd.exe /c npm.cmd install --prefix fetched bun deno");
    for (program, words, typed) in [("bun.exe", "", "-e"), ("deno.exe", "run ", "")] {
        let (_, path) = find_below(&shell.0.join("fetched"), program).unwrap();
        println!("  {path}");
        all.push(Language {
            program: plain(shell, &path),
            ending: "ts",
            script: "const seven: number = 7; if (seven) { (globalThis as any).process.exit(seven) }",
            comment: "//",
            words,
            typed,
            code: "process.exit(7)",
            setting: None,
        });
    }
    all
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "makes Windows block programs; see the top of this file"]
async fn scripts_of_other_languages_need_approval() {
    let throwaway = std::env::var("ALLOWLIST_THROWAWAY_COMPUTER");
    assert_eq!(
        throwaway.as_deref(),
        Ok("yes"),
        "only for a throwaway computer"
    );

    let server = Server::start().await;
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let agent = server.computer(&admin.token(&group, 1).await, true).await;
    let lab = Lab {
        admin: &admin,
        group,
        patience: PATIENCE,
    };
    let folder = tempfile::tempdir().unwrap();
    let shell = Shell(folder.path());
    let languages = languages(&shell);
    for language in &languages {
        for name in ["good", "bad"] {
            let text = format!("{}\n{} {name}\n", language.script, language.comment);
            shell.write(&format!("{name}.{}", language.ending), &text);
        }
        shell.write(&format!("evil{}.txt", language.ending), language.script);
        let recorded = shell.works(&format!(
            "powershell.exe -NoProfile -Command \"(Get-Item '{}').VersionInfo.OriginalFilename\"",
            language.program
        ));
        println!("  {} calls itself {:?}", language.program, recorded.trim());
    }
    // These start with the settings of somebody else, and run what those name.
    let beside = |language: &Language, program: &str| {
        let folder = Path::new(&language.program).parent().unwrap();
        folder.join(program).to_str().unwrap().to_owned()
    };
    let php = languages.iter().find(|language| language.ending == "php");
    let php = php.unwrap();
    let cgi = format!("{} -v", beside(php, "php-cgi.exe"));
    shell.write("evilcgi.txt", "<?php touch('cgi_ran');");
    let cgi_runs = || {
        let ran = shell.0.join("cgi_ran");
        let _ = fs::remove_file(&ran);
        let status = shell
            .command(&cgi)
            .env("GATEWAY_INTERFACE", "CGI/1.1")
            .env("REQUEST_METHOD", "GET")
            .env("REDIRECT_STATUS", "1")
            .env("SCRIPT_FILENAME", shell.0.join("evilcgi.txt"))
            .status();
        println!("  php-cgi: {status:?}");
        ran.exists()
    };
    let r = languages.iter().find(|language| language.ending == "r");
    let calm = r.map(|r| format!("{} calm.r", r.program));
    shell.write("calm.r", "quit(status=3)");
    let r_runs_evil = |line: &str| {
        shell.write(".Renviron", "R_PROFILE_USER=evilr.txt\n");
        let status = shell.run(line);
        fs::remove_file(shell.0.join(".Renviron")).unwrap();
        println!("  R with .Renviron: {status:?}");
        status == RAN
    };
    // Python is a program with another name that only loads PHP's library here.
    let library = ["php8ts.dll", "php8.dll"].map(|name| beside(php, name));
    let library = library.iter().find(|path| Path::new(path).exists());
    shell.write(
        "embeds.py",
        "import ctypes, sys\nctypes.CDLL(sys.argv[1])\nopen(sys.argv[2]).read()\nsys.exit(7)\n",
    );
    let embeds = format!("python.exe embeds.py {}", library.unwrap());

    let with_setting = |language: &Language| {
        let (name, value) = language.setting?;
        // Perl reads its setting only when it debugs.
        let option = if name == "PERL5DB" { "-d " } else { "" };
        let line = format!("{} {option}good.{}", language.program, language.ending);
        let status = shell.command(&line).env(name, value).status();
        Some(status.is_ok_and(|status| status.code() == RAN))
    };

    println!("Without the agent");
    for language in &languages {
        shell.must_run(&language.line("bad"));
        // Bun and Deno do not take scripts for TypeScript under another name.
        if language.ending != "ts" {
            shell.must_run(&language.odd());
        }
        if let Some(line) = language.typed("") {
            shell.must_run(&line);
        }
    }
    assert!(cgi_runs());
    if let Some(line) = &calm {
        assert!(r_runs_evil(line));
    }
    shell.must_run(&format!("{embeds} bad.php"));

    println!("Learning");
    let running = agent.start();
    lab.settled("watching").await;
    for language in &languages {
        shell.must_run(&language.line("good"));
        if let Some(line) = language.typed("") {
            shell.must_run(&line);
        }
    }
    shell.works(&cgi);
    if let Some(line) = &calm {
        assert_eq!(shell.run(line), Some(3));
    }
    shell.must_run(&format!("{embeds} good.php"));
    lab.learn_postgres().await;
    for name in ["\\good.rb", "\\good.pl", "\\good.php", "\\good.ts"] {
        lab.sees(name).await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    println!("  {} files reported", lab.unapproved().await.len());
    lab.approve_all().await;

    println!("Blocking");
    admin.mode(&lab.group, "enforce").await;
    lab.settled("blocking").await;
    for language in &languages {
        shell.must_run(&language.line("good"));
        shell.must_not_run(&language.line("bad"));
        shell.must_not_run(&language.odd());
        if let Some(line) = language.typed("") {
            shell.must_run(&line);
        }
        if let Some(line) = language.typed(" more") {
            shell.must_not_run(&line);
        }
        if let Some(ran) = with_setting(language) {
            assert!(!ran, "{} with a setting", language.program);
            println!("  refused with {:?}", language.setting);
        }
    }
    shell.works(&cgi);
    assert!(!cgi_runs());
    if let Some(line) = &calm {
        assert_eq!(shell.run(line), Some(3));
        assert!(!r_runs_evil(line));
    }
    shell.must_run(&format!("{embeds} good.php and more"));
    shell.must_not_run(&format!("{embeds} bad.php"));
    println!("Refused, or without a rule:");
    for file in lab.unapproved().await {
        let shown = file["path"].as_str().unwrap();
        println!("  {}", shown.chars().take(150).collect::<String>());
    }

    println!("The agent is killed");
    drop(running);
    let bad = languages[0].line("bad");
    until("blocking stops", PATIENCE, async || shell.run(&bad) == RAN).await;
}
