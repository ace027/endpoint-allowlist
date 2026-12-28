//! The relay's own part.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use proto::{
    remote::{Pass, Purpose},
    sign::PublicKey,
};
use tokio::{
    io::{copy_bidirectional, split},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Instant, interval, sleep_until, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::link::{
    Hello, News, PATIENCE, Reply, SILENCE, Stay, caller_key, receive, receive_soon, send, tune,
};

type Stream = TlsStream<TcpStream>;
/// A gateway's line, with its place among the connections that there can be.
type Line = (Stream, OwnedSemaphorePermit);

/// The most that there can be at once. Guesses, except that a caller cannot have more
/// than the server gives it tickets for.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Everything that somebody has dialed, also before it is known who it is.
    pub connections: usize,
    /// Calls by one computer, and calls of all computers of one client.
    pub calls_of_computer: usize,
    pub calls_of_client: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 20_000,
            calls_of_computer: proto::remote::MAX_OPEN as usize,
            calls_of_client: 5_000,
        }
    }
}

/// A gateway that waits.
struct Waiting {
    /// Tells it apart from the same gateway's next link.
    number: u64,
    client: String,
    news: mpsc::Sender<News>,
}

/// A caller whose gateway has been told.
struct Expected {
    /// What the gateway has to prove that it has.
    gateway_key: Vec<u8>,
    line: oneshot::Sender<Line>,
}

#[derive(Default)]
struct State {
    links: u64,
    /// By the id of the computer.
    waiting: HashMap<String, (Waiting, Vec<u8>)>,
    /// By the id of the call.
    expected: HashMap<String, Expected>,
    /// Calls whose pass was used, until it runs out anyway.
    used: HashMap<String, DateTime<Utc>>,
    /// How many calls there are, by computer and by client.
    calls: HashMap<String, usize>,
}

pub struct Relay {
    /// The server's. Only what it has signed counts.
    key: PublicKey,
    limits: Limits,
    state: Mutex<State>,
}

/// Counts one call for as long as it lasts.
struct Call<'a> {
    relay: &'a Relay,
    id: String,
    counted: [String; 2],
}

impl Drop for Call<'_> {
    fn drop(&mut self) {
        let mut state = self.relay.state();
        state.expected.remove(&self.id);
        for name in &self.counted {
            if let Some(count) = state.calls.get_mut(name) {
                *count -= 1;
                if *count == 0 {
                    state.calls.remove(name);
                }
            }
        }
    }
}

impl Relay {
    pub fn new(key: PublicKey, limits: Limits) -> Self {
        Self {
            key,
            limits,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Goes on for good.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, tls: TlsAcceptor) {
        let room = Arc::new(Semaphore::new(self.limits.connections));
        loop {
            // Whoever does not fit waits in the system's own queue.
            let Ok(place) = room.clone().acquire_owned().await else {
                return;
            };
            let (stream, from) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    eprintln!("cannot take a connection: {error}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (relay, tls) = (self.clone(), tls.clone());
            tokio::spawn(async move {
                if let Err(error) = relay.meet(stream, from, tls, place).await {
                    eprintln!("{from}: {error:#}");
                }
            });
        }
    }

    async fn meet(
        &self,
        stream: TcpStream,
        from: SocketAddr,
        tls: TlsAcceptor,
        place: OwnedSemaphorePermit,
    ) -> Result<()> {
        tune(&stream)?;
        let mut stream = timeout(PATIENCE, tls.accept(stream))
            .await
            .context("too slow")??;
        let key = caller_key(&stream)?;
        let done = match receive_soon(&mut stream).await? {
            Hello::Wait { pass } => match self.admit(&pass, &key) {
                Ok(pass) => return self.wait(stream, pass, &key, from).await,
                Err(error) => Err(error),
            },
            Hello::Call { pass } => match self.admit(&pass, &key) {
                Ok(pass) => match self.call(&pass) {
                    Ok((call, line)) => return connect(stream, call, line).await,
                    Err(error) => Err(error),
                },
                Err(error) => Err(error),
            },
            Hello::Answer { id } => match self.answer(&id, &key) {
                Ok(line) => {
                    // The caller may have given up in this moment.
                    drop(line.send((stream, place)));
                    return Ok(());
                }
                Err(error) => Err(error),
            },
        };
        let problem = done.as_ref().err().map(ToString::to_string);
        let reply = Reply {
            problem: problem.unwrap_or_default(),
        };
        timeout(PATIENCE, send(&mut stream, &reply)).await??;
        done
    }

    fn admit(&self, pass: &proto::sign::Envelope, key: &[u8]) -> Result<Pass> {
        let pass: Pass = self.key.open_paper(pass)?;
        pass.check(key, Utc::now())?;
        Ok(pass)
    }

    /// Keeps a gateway's link until its pass runs out.
    async fn wait(
        &self,
        mut stream: Stream,
        pass: Pass,
        key: &[u8],
        from: SocketAddr,
    ) -> Result<()> {
        if pass.purpose != Purpose::Wait {
            let problem = "this pass is not for waiting".to_owned();
            send(&mut stream, &Reply { problem }).await?;
            bail!("a pass for a call was used to wait");
        }
        let (news, mut told) = mpsc::channel(100);
        let number = {
            let mut state = self.state();
            state.links += 1;
            let waiting = Waiting {
                number: state.links,
                client: pass.client.clone(),
                news,
            };
            let number = state.links;
            // A second link takes the place of the first, which then ends.
            state
                .waiting
                .insert(pass.computer.clone(), (waiting, key.to_vec()));
            number
        };
        eprintln!("{from}: {} waits", pass.computer);
        let result = self.keep(stream, &pass, key, &mut told).await;
        let mut state = self.state();
        if state
            .waiting
            .get(&pass.computer)
            .is_some_and(|(waiting, _)| waiting.number == number)
        {
            state.waiting.remove(&pass.computer);
        }
        result.with_context(|| format!("{} waits no longer", pass.computer))
    }

    async fn keep(
        &self,
        mut stream: Stream,
        pass: &Pass,
        key: &[u8],
        told: &mut mpsc::Receiver<News>,
    ) -> Result<()> {
        let problem = String::new();
        timeout(PATIENCE, send(&mut stream, &Reply { problem })).await??;
        let (mut from_gateway, mut to_gateway) = split(stream);
        let write = async {
            let mut beat = interval(SILENCE / 3);
            loop {
                let news = tokio::select! {
                    news = told.recv() => match news {
                        Some(news) => news,
                        None => bail!("it has a newer link"),
                    },
                    _ = beat.tick() => News::Nothing,
                };
                timeout(PATIENCE, send(&mut to_gateway, &news)).await??;
            }
        };
        let read = async {
            let mut until = pass.until;
            loop {
                let left = (until - Utc::now()).to_std().unwrap_or_default();
                let end = sleep_until(Instant::now() + left);
                let next: Stay = tokio::select! {
                    next = receive(&mut from_gateway) => next?,
                    () = end => bail!("its pass ran out"),
                };
                let next = self.admit(&next.pass, key)?;
                ensure!(
                    next.purpose == Purpose::Wait
                        && next.computer == pass.computer
                        && next.client == pass.client,
                    "it showed the pass of another computer"
                );
                until = next.until;
            }
        };
        tokio::select! { result = write => result, result = read => result }
    }

    /// Tells the gateway about a caller.
    fn call(&self, pass: &Pass) -> Result<(Call<'_>, oneshot::Receiver<Line>)> {
        let Purpose::Call { gateway, id } = &pass.purpose else {
            bail!("this pass is not for a call");
        };
        let now = Utc::now();
        let counted = [&pass.computer, &pass.client].map(Clone::clone);
        let mut state = self.state();
        state.used.retain(|_, until| *until > now);
        ensure!(!state.used.contains_key(id), "this pass was used before");
        let limits = [self.limits.calls_of_computer, self.limits.calls_of_client];
        for (name, most) in counted.iter().zip(limits) {
            let count = state.calls.get(name).copied().unwrap_or_default();
            ensure!(count < most, "too many connections at once");
        }
        // The server gives out no pass from one client to another. This holds even if
        // it did.
        let (waiting, gateway_key) = state
            .waiting
            .get(gateway)
            .filter(|(waiting, _)| waiting.client == pass.client)
            .context("the gateway is not there")?;
        let gateway_key = gateway_key.clone();
        waiting
            .news
            .try_send(News::Call { id: id.clone() })
            .ok()
            .context("the gateway is too busy")?;
        let (line, answered) = oneshot::channel();
        // Longer than the pass is good for, as clocks differ a little.
        let forget = pass.until + chrono::TimeDelta::minutes(1);
        state.used.insert(id.clone(), forget);
        state
            .expected
            .insert(id.clone(), Expected { gateway_key, line });
        for name in &counted {
            *state.calls.entry(name.clone()).or_default() += 1;
        }
        let call = Call {
            relay: self,
            id: id.clone(),
            counted,
        };
        Ok((call, answered))
    }

    /// Finds the caller that a gateway wants to take.
    fn answer(&self, id: &str, key: &[u8]) -> Result<oneshot::Sender<Line>> {
        let mut state = self.state();
        let known = state.expected.get(id);
        ensure!(
            known.is_some_and(|expected| expected.gateway_key == key),
            "there is no such call"
        );
        let expected = state.expected.remove(id).context("there is no such call")?;
        Ok(expected.line)
    }
}

/// Copies between a caller and its gateway until both are done.
async fn connect(
    mut caller: Stream,
    call: Call<'_>,
    answered: oneshot::Receiver<Line>,
) -> Result<()> {
    let gateway = timeout(PATIENCE, answered).await;
    let problem = match &gateway {
        Ok(Ok(_)) => "",
        _ => "the gateway did not answer",
    };
    let reply = Reply {
        problem: problem.into(),
    };
    timeout(PATIENCE, send(&mut caller, &reply)).await??;
    let (mut gateway, _place) = gateway.context("the gateway did not answer")??;
    timeout(PATIENCE, send(&mut gateway, &reply)).await??;
    // One end often goes without saying so, which is no problem of the relay.
    drop(copy_bidirectional(&mut caller, &mut gateway).await);
    drop(call);
    Ok(())
}
