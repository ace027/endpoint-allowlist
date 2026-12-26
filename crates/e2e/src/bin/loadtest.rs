//! Measures how a server copes with many computers checking in.
//!
//! It fills an empty database with made-up computers, each with its own key,
//! and then sends signed check-ins over the network the way agents do.
//! Usage: DATABASE_URL=... loadtest <server> <computers> <requests a second> <seconds>

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use base64::{Engine, prelude::BASE64_STANDARD};
use chrono::Utc;
use proto::{policy::File, sign::PrivateKey, wire::*};
use serde_json::Value;
use sqlx::PgPool;

struct Computer {
    id: String,
    key: PrivateKey,
    sequence: AtomicU64,
}

struct Load {
    client: reqwest::Client,
    url: String,
    computers: Vec<Computer>,
    next: AtomicUsize,
    version: i64,
}

fn percentile(sorted: &[Duration], percent: usize) -> f64 {
    let index = (sorted.len() * percent / 100).min(sorted.len() - 1);
    sorted[index].as_secs_f64() * 1000.0
}

fn report(name: &str, mut times: Vec<Duration>, failures: usize, elapsed: Duration) {
    times.sort();
    println!(
        "{name}: {:.0} a second, {} ok, {failures} failed, median {:.1} ms, 95% under {:.1} ms, 99% under {:.1} ms",
        times.len() as f64 / elapsed.as_secs_f64(),
        times.len(),
        percentile(&times, 50),
        percentile(&times, 95),
        percentile(&times, 99),
    );
}

impl Load {
    /// One in ten check-ins reports ten files, drawn from a shared pool of 5,000.
    async fn check_in(&self, applied: i64) -> Result<Duration> {
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let computer = &self.computers[number % self.computers.len()];
        let sequence = computer.sequence.fetch_add(1, Ordering::Relaxed) as i64 + 1;
        let mut request = CheckinRequest {
            agent_version: "load".into(),
            applied_version: applied,
            ..Default::default()
        };
        if number.is_multiple_of(10) {
            request.batch_seq = sequence;
            request.events = (0..10)
                .map(|item| Event {
                    file: File {
                        sha256: format!("{:064x}", (number * 7 + item * 131) % 5000),
                        name: String::new(),
                        signers: vec![],
                    },
                    path: r"C:\Program Files\Some Vendor\Some Product\program.exe".into(),
                    outcome: Outcome::Learned,
                    count: 3,
                    first_seen: Utc::now(),
                    last_seen: Utc::now(),
                })
                .collect();
        }
        let body = serde_json::to_vec(&request)?;
        let message = signing_input("POST", PATH_CHECKIN, &computer.id, sequence, &body);
        let signature = BASE64_STANDARD.encode(computer.key.sign_request(&message));
        let started = Instant::now();
        let answer = self
            .client
            .post(format!("{}{PATH_CHECKIN}", self.url))
            .header(HEADER_DEVICE, &computer.id)
            .header(HEADER_SEQUENCE, sequence)
            .header(HEADER_SIGNATURE, signature)
            .body(body)
            .send()
            .await?
            .error_for_status()?;
        let answer: Value = answer.json().await?;
        anyhow::ensure!(answer["policy"].is_object() == (applied != self.version));
        Ok(started.elapsed())
    }

    /// Sends at a fixed rate, whether or not earlier answers have arrived.
    async fn steady(self: &Arc<Self>, name: &str, rate: u32, seconds: u32, applied: i64) {
        let mut ticks = tokio::time::interval(Duration::from_secs(1) / rate);
        let started = Instant::now();
        let mut sent = vec![];
        for _ in 0..rate * seconds {
            ticks.tick().await;
            let load = self.clone();
            sent.push(tokio::spawn(async move { load.check_in(applied).await }));
        }
        let (mut times, mut failures) = (vec![], 0);
        for item in sent {
            match item.await.expect("no panics") {
                Ok(time) => times.push(time),
                Err(error) => {
                    failures += 1;
                    if failures == 1 {
                        println!("first failure: {error:#}");
                    }
                }
            }
        }
        report(name, times, failures, started.elapsed());
    }

    /// Sends as fast as a fixed number of senders can.
    async fn flat_out(self: &Arc<Self>, senders: usize, seconds: u64) {
        let started = Instant::now();
        let tasks: Vec<_> = (0..senders)
            .map(|_| {
                let load = self.clone();
                tokio::spawn(async move {
                    let (mut times, mut failures) = (vec![], 0);
                    while started.elapsed() < Duration::from_secs(seconds) {
                        match load.check_in(load.version).await {
                            Ok(time) => times.push(time),
                            Err(_) => failures += 1,
                        }
                    }
                    (times, failures)
                })
            })
            .collect();
        let (mut times, mut failures) = (vec![], 0);
        for task in tasks {
            let (more, failed) = task.await.expect("no panics");
            times.extend(more);
            failures += failed;
        }
        report("as fast as possible", times, failures, started.elapsed());
    }
}

/// Splits key making over all cores.
fn make_computers(count: usize) -> Vec<Computer> {
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    std::thread::scope(|scope| {
        let parts: Vec<_> = (0..threads)
            .map(|part| {
                scope.spawn(move || {
                    (part..count)
                        .step_by(threads)
                        .map(|number| Computer {
                            id: format!("dev_{number:020}"),
                            key: PrivateKey::generate(),
                            sequence: AtomicU64::new(0),
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        parts
            .into_iter()
            .flat_map(|part| part.join().expect("no panics"))
            .collect()
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [url, count, rate, seconds] = &arguments[..] else {
        anyhow::bail!("usage: loadtest <server> <computers> <requests a second> <seconds>");
    };
    let (rate, seconds): (u32, u32) = (rate.parse()?, seconds.parse()?);
    let db = PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let (group, version): (String, i64) =
        sqlx::query_as("SELECT id, current_version FROM groups ORDER BY name LIMIT 1")
            .fetch_optional(&db)
            .await?
            .context("create a group first")?;

    let computers = make_computers(count.parse()?);
    for part in computers.chunks(5000) {
        let keys = part
            .iter()
            .map(|computer| computer.key.public().to_der())
            .collect::<Result<Vec<_>>>()?;
        sqlx::query(
            "INSERT INTO devices (id, group_id, hostname, platform, lab, agent_version, public_key)
             SELECT id, $1, id, 'windows', false, 'load', key
             FROM unnest($2::text[], $3::bytea[]) AS t(id, key)",
        )
        .bind(&group)
        .bind(
            part.iter()
                .map(|computer| &*computer.id)
                .collect::<Vec<_>>(),
        )
        .bind(keys)
        .execute(&db)
        .await?;
    }
    sqlx::query("ANALYZE devices").execute(&db).await?;
    println!("{} computers enrolled", computers.len());

    let load = Arc::new(Load {
        client: reqwest::Client::builder().no_proxy().build()?,
        url: url.trim_end_matches('/').into(),
        computers,
        next: AtomicUsize::new(0),
        version,
    });
    load.steady("steady", rate, seconds, version).await;
    load.steady(
        "steady, everyone fetching a new policy",
        rate,
        seconds / 2,
        0,
    )
    .await;
    load.flat_out(64, u64::from(seconds / 2)).await;
    Ok(())
}
