//! Something to see for whoever tries the kit in `try-it`: a program that nobody
//! has approved.

fn main() {
    println!("Hello! This program was allowed to run.");
    // Keeps the window open when it was started with a double click.
    if std::env::args().len() == 1 {
        println!("Press Enter to close it.");
        drop(std::io::stdin().read_line(&mut String::new()));
    }
}
