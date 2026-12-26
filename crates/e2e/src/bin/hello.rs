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
        _ => Ok("I am running.".to_owned()),
    };
    match result {
        Ok(text) => println!("{own}: {text}"),
        Err(error) => println!("{own}: {error}"),
    }
}
