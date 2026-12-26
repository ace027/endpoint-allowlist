//! A small program for the demo. It says that it runs, or tries one thing.
use std::{env, fs, process::Command};

fn main() {
    let own = env::current_exe().unwrap();
    let own = own.file_name().unwrap().to_string_lossy().into_owned();
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = match *arguments {
        ["read", path] => fs::read_to_string(path).map(|text| format!("read: {}", text.trim())),
        ["start", program] => Command::new(program)
            .args(["/c", "exit"])
            .status()
            .map(|_| format!("started {program}")),
        ["window"] => return window(),
        _ => Ok("I am running.".to_owned()),
    };
    match result {
        Ok(text) => println!("{own}: {text}"),
        Err(error) => println!("{own}: {error}"),
    }
}

/// Runs the commands in this program's own console, not in the pipes of the test.
fn window() {
    use std::os::windows::process::CommandExt;
    let console = |name| {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).open(name).unwrap()
    };
    Command::new("cmd.exe")
        .raw_arg(env::var("DEMO_WINDOW").unwrap())
        .stdin(console("CONIN$"))
        .stdout(console("CONOUT$"))
        .stderr(console("CONOUT$"))
        .status()
        .unwrap();
}
