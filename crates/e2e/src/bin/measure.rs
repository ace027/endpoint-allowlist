//! Scratch: how many popular sites a list of dangerous sites flags. Never merge.
use proto::web;
use std::{collections::HashSet, fs};
fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let list = String::from_utf8_lossy(&fs::read(&arguments[1]).unwrap()).into_owned();
    let popular = fs::read_to_string(&arguments[2]).unwrap();
    let (mut names, mut shared, mut bad) = (HashSet::new(), vec![], 0);
    for line in list.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match web::host(line) {
            Some(host) if web::site(&host).is_some() => {
                if web::is_shared(&host) { shared.push(host) } else { names.insert(host); }
            }
            _ => bad += 1,
        }
    }
    let whole = names.iter().filter(|name| web::site(name) == Some(name)).count();
    println!("{} names used, {whole} of them whole registered sites; {bad} lines not names; {} shared names left out: {shared:?}", names.len(), shared.len());
    let popular: Vec<(usize, &str)> = popular.lines().filter_map(|line| {
        let (rank, name) = line.trim().split_once(',')?;
        Some((rank.parse().ok()?, name))
    }).collect();
    println!("{} popular sites", popular.len());
    let flagged = |host: &str| web::covered_by(host).find(|name| names.contains(*name)).map(str::to_owned);
    let mut hits = vec![];
    for (rank, name) in &popular {
        let www = format!("www.{name}");
        if let Some(entry) = flagged(name).or_else(|| flagged(&www)) { hits.push((*rank, *name, entry)); }
    }
    for top in [100, 1_000, 10_000, 100_000, 1_000_000] {
        let of = popular.iter().filter(|(rank, _)| *rank <= top).count();
        let count = hits.iter().filter(|(rank, ..)| *rank <= top).count();
        println!("TOP {top}: {count} of {of} flagged");
    }
    for (rank, name, entry) in hits.iter().take(150) { println!("  {rank} {name} (entry {entry})"); }
    // Well-known sites where only something below them is on the list.
    let top: HashSet<&str> = popular.iter().filter(|(rank, _)| *rank <= 1000).map(|(_, name)| *name).collect();
    let mut below: Vec<&String> = names.iter().filter(|name| web::site(name).is_some_and(|site| site != name.as_str() && top.contains(site))).collect();
    below.sort_by_key(|name| (name.len(), name.as_str()));
    println!("{} entries below one of the top 1000 sites; the shortest:", below.len());
    for name in below.iter().take(120) { println!("  {name}"); }
}
