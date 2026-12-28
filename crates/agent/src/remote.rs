//! Access without a VPN. See `proto::remote` for how the parts fit together.
//!
//! On the computer that wants to connect, every service has an address of its own that
//! only exists inside this computer. Whatever a program sends there goes through a
//! relay to the gateway, which is this same program on another computer.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use proto::{
    network::{Connection, Direction},
    policy::{Bundle, File, Mode},
    random_hex,
    remote::{
        ConnectAnswer, ConnectRequest, GatewayAnswer, GatewayRequest, MAX_REPORTED, PATH_CONNECT,
        PATH_GATEWAY, REPORT_EVERY, RemoteRule, Report, Ticket, may_lead_to,
    },
    sign::{Envelope, PublicKey},
};
use rand::Rng;
use relay::link::{self, Hello, News, SILENCE, Stay, receive, receive_soon, send};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{Domain, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional, split},
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    task::{AbortHandle, spawn_blocking},
    time::{Instant, sleep, sleep_until, timeout},
};

use crate::{
    first,
    judge::Judge,
    os,
    run::{Shared, lock, log},
    state::Agent,
    sync::Client,
};

#[cfg(windows)]
use crate::windows::remote as system;
#[cfg(not(windows))]
mod other;
#[cfg(not(windows))]
use other as system;

/// Addresses inside this computer that nothing else is likely to use.
const NETWORK: [u8; 2] = [127, 80];
/// The most connections that programs here may have open or be waiting for.
const MAX_OPEN: usize = proto::remote::MAX_OPEN as usize;
/// How long a gateway goes on without the server. The server counts it as gone after
/// five minutes.
const ALONE: Duration = Duration::from_secs(240);
/// How soon a gateway tells the server that something is new.
const SOON: Duration = Duration::from_secs(2);

// ---- the computer that wants to connect ----

/// One service that this computer can reach.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Way {
    pub host: String,
    pub port: u16,
    /// Where it is inside this computer.
    pub address: SocketAddrV4,
}

fn is_relay(relays: &[String], host: &str) -> bool {
    let hosts = relays.iter().filter_map(|relay| relay.rsplit_once(':'));
    hosts
        .filter_map(|(host, _)| proto::web::host(host))
        .any(|relay| relay == host)
}

/// The rules that count here.
fn rules<'a>(
    agent: &'a Agent,
    relays: &'a [String],
    policy: &'a Bundle,
) -> impl Iterator<Item = &'a RemoteRule> {
    // The ways to the server and to a relay must never lead through here.
    let server = first::place(&agent.state.server).and_then(|(host, _)| proto::web::host(host));
    policy.remote.iter().filter(move |rule| {
        agent.state.lab
            && rule.gateway != agent.state.device_id
            && server.as_ref() != Some(&rule.host)
            && !is_relay(relays, &rule.host)
    })
}

/// Gives every host an address. It depends on the name, so that it mostly stays the same
/// when other rules come and go.
fn spread<'a>(hosts: impl Iterator<Item = &'a str>) -> Vec<Ipv4Addr> {
    let mut taken = HashSet::new();
    let place = |host| {
        let digest = Sha256::digest(host);
        let mut number = u16::from_be_bytes([digest[0], digest[1]]);
        while [0, 255].contains(&(number & 0xff)) || !taken.insert(number) {
            number = number.wrapping_add(1);
        }
        let [a, b] = number.to_be_bytes();
        Ipv4Addr::new(NETWORK[0], NETWORK[1], a, b)
    };
    hosts.map(place).collect()
}

/// All that this computer can reach.
pub fn ways(agent: &Agent, relays: &[String], policy: &Bundle) -> Vec<Way> {
    let mut ports: BTreeMap<&str, HashSet<u16>> = BTreeMap::new();
    for rule in rules(agent, relays, policy) {
        ports.entry(&rule.host).or_default().extend(&rule.ports);
    }
    let addresses = spread(ports.keys().copied());
    let mut ways = vec![];
    for ((host, ports), ip) in ports.into_iter().zip(addresses) {
        ways.extend(ports.into_iter().map(|port| Way {
            host: host.into(),
            port,
            address: SocketAddrV4::new(ip, port),
        }));
    }
    ways.sort_by(|a, b| (&a.host, a.port).cmp(&(&b.host, b.port)));
    ways
}

/// What the two ends tell each other before the connection itself begins. The caller
/// speaks first, with a ticket.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Say {
    Ticket(Envelope),
    /// The gateway has found the service there.
    Found(IpAddr),
    /// The caller's own rules allow that address.
    Go,
    /// The gateway is connected to the service.
    Open,
    No(String),
}

/// Whether the network rules of this computer refuse a connection to there. What goes
/// through this program would escape them otherwise.
fn refused(judge: &Judge, address: IpAddr, port: u16, program: impl Fn() -> Option<File>) -> bool {
    let connection = Connection {
        direction: Direction::Out,
        address,
        port,
    };
    let rules = judge.policy.iter().flat_map(|policy| &policy.network);
    judge.mode == Mode::Enforce
        && rules
            .filter(|rule| !rule.watch)
            // An exception can only be for a known program. Reading a program takes time,
            // so that comes last.
            .filter(|rule| rule.refuses(&connection, "", || None))
            .any(|rule| {
                program().is_none_or(|file| rule.refuses(&connection, &file.name, || Some(&file)))
            })
}

/// What most of the work here needs.
struct Base {
    shared: Arc<Shared>,
    agent: Agent,
    client: Client,
    relay: relay::link::TlsConnector,
    there: Mutex<HashSet<Way>>,
}

impl Base {
    fn new(shared: &Arc<Shared>) -> Result<Self> {
        let agent = Agent::load(&shared.dir)?;
        let ca_file = agent.state.ca_file.as_deref();
        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> = match ca_file {
            Some(path) => link::trust_only(&std::fs::read(path).context("read the CA file")?)?,
            None => Arc::new(rustls_platform_verifier::Verifier::new(link::provider())?),
        };
        Ok(Self {
            shared: shared.clone(),
            client: Client::new(&agent.state.server, ca_file)?,
            relay: link::to_relay(verifier, &agent.key)?,
            there: Mutex::default(),
            agent,
        })
    }

    /// Asks the server without holding up everything else.
    async fn ask<T: serde::de::DeserializeOwned + Send + 'static>(
        self: &Arc<Self>,
        path: &'static str,
        request: impl Serialize + Send + 'static,
    ) -> Result<T> {
        let base = self.clone();
        spawn_blocking(move || base.client.ask(&base.agent, path, &request)).await?
    }
}

fn bind(address: SocketAddrV4) -> std::io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    #[cfg(windows)]
    system::keep_others_off(&socket)?;
    // Means something else on Windows.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// Counts an address as there for as long as somebody listens on it. Names must not lead
/// to an address where another program could be.
struct There(Arc<Base>, Way);

impl There {
    fn new(base: &Arc<Base>, way: &Way) -> Self {
        lock(&base.there).insert(way.clone());
        Self(base.clone(), way.clone())
    }
}

impl Drop for There {
    fn drop(&mut self) {
        lock(&self.0.there).remove(&self.1);
    }
}

/// Takes what programs here send to one of the addresses.
async fn listen(base: Arc<Base>, way: Way, room: Arc<tokio::sync::Semaphore>) {
    let mut last = String::new();
    let listener = loop {
        match bind(way.address) {
            Ok(listener) => break listener,
            Err(error) => {
                let problem = format!("{}:{} is not there: {error}", way.host, way.port);
                if problem != last {
                    log(&problem);
                }
                last = problem;
                sleep(Duration::from_secs(10)).await;
            }
        }
    };
    let _there = There::new(&base, &way);
    // Connections end with this task, when no rule leads there any more.
    let mut open = tokio::task::JoinSet::new();
    loop {
        while open.try_join_next().is_some() {}
        let Ok((stream, SocketAddr::V4(from))) = listener.accept().await else {
            sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(place) = room.clone().try_acquire_owned() else {
            log("too many connections without a VPN at once");
            continue;
        };
        let (base, way) = (base.clone(), way.clone());
        open.spawn(async move {
            let _place = place;
            if let Err(error) = lead(&base, &way, stream, from).await {
                log(format!("no way to {}:{}: {error:#}", way.host, way.port));
            }
        });
    }
}

async fn lead(base: &Arc<Base>, way: &Way, mut local: TcpStream, from: SocketAddrV4) -> Result<()> {
    local.set_nodelay(true)?;
    let to = way.address;
    // Everybody on this computer can come here, so who it is has to be clear.
    let shared = base.shared.clone();
    let who = spawn_blocking(move || system::who(&shared, from, to))
        .await?
        .context("it is not known who asks")?;
    let judge = base.shared.judge();
    let policy = judge.policy.as_ref().context("there is no policy")?;
    let rule = rules(&base.agent, &judge.relays, policy)
        .find(|rule| rule.allows(&way.host, way.port, |name| who.is(&base.shared, name)))
        .with_context(|| format!("no rule is for {}", who.name))?;
    let request = ConnectRequest {
        id: random_hex(16),
        rule: rule.id.clone(),
        port: way.port,
        person: who.name.clone(),
        sid: who.sid.clone(),
        program: who.program.to_string_lossy().into_owned(),
    };
    let answer: ConnectAnswer = base.ask(PATH_CONNECT, request).await?;
    let hello = Hello::Call { pass: answer.pass };
    let outer = link::dial(&answer.relay, &base.relay, &hello).await?;
    // From here on the relay sees nothing.
    let tls = link::to_gateway(answer.gateway_key, &base.agent.key)?;
    let name = "gateway".try_into()?;
    let mut far = timeout(link::PATIENCE, tls.connect(name, outer)).await??;
    send(&mut far, &Say::Ticket(answer.ticket)).await?;
    let address = match receive_soon(&mut far).await? {
        Say::Found(address) => address,
        Say::No(why) => bail!("the gateway: {why}"),
        _ => bail!("the gateway said something odd"),
    };
    let (shared, port) = (base.shared.clone(), way.port);
    let check = move || who.may_reach(&shared, &shared.judge(), address, port);
    ensure!(
        spawn_blocking(check).await?,
        "a rule of this computer refuses {address}"
    );
    send(&mut far, &Say::Go).await?;
    match timeout(link::PATIENCE * 2, receive(&mut far)).await?? {
        Say::Open => {}
        Say::No(why) => bail!("the gateway: {why}"),
        _ => bail!("the gateway said something odd"),
    }
    // Programs often go without a word, which is nothing to report.
    drop(copy_bidirectional(&mut local, &mut far).await);
    Ok(())
}

/// Keeps the addresses in step with the policy.
struct Callers {
    /// Why names do not lead there.
    #[cfg(windows)]
    problem: String,
    listening: HashMap<Way, AbortHandle>,
    room: Arc<tokio::sync::Semaphore>,
}

impl Callers {
    /// Leads names there. Only the installed agent does, because another cannot promise
    /// to undo it.
    #[cfg(windows)]
    fn lead_names(&mut self, base: &Base, wanted: &[Way]) {
        if !base.shared.installed {
            return;
        }
        let entries = names(wanted, &lock(&base.there));
        let problem = match crate::hosts::set(&entries) {
            Ok(()) => String::new(),
            Err(error) => format!("names do not lead to their services: {error:#}"),
        };
        if !problem.is_empty() && problem != self.problem {
            log(&problem);
        }
        self.problem = problem;
    }

    fn follow(&mut self, base: &Arc<Base>, judge: &Judge) {
        let wanted = match &judge.policy {
            Some(policy) => ways(&base.agent, &judge.relays, policy),
            None => vec![],
        };
        self.listening.retain(|way, task| {
            let keep = wanted.contains(way);
            if !keep {
                task.abort();
            }
            keep
        });
        #[cfg(windows)]
        self.lead_names(base, &wanted);
        for way in wanted {
            self.listening.entry(way.clone()).or_insert_with(|| {
                tokio::spawn(listen(base.clone(), way, self.room.clone())).abort_handle()
            });
        }
    }
}

/// The names that can lead to their addresses now. All of a name's ports have to be taken,
/// or another program could be listening on the one that is missing.
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
fn names(wanted: &[Way], there: &HashSet<Way>) -> Vec<(Ipv4Addr, String)> {
    let missing: HashSet<_> = wanted
        .iter()
        .filter(|way| !there.contains(way))
        .map(|way| &way.host)
        .collect();
    let mut names: Vec<_> = wanted
        .iter()
        .filter(|way| !missing.contains(&way.host))
        .map(|way| (*way.address.ip(), way.host.clone()))
        .collect();
    names.dedup();
    names
}

// ---- the gateway ----

/// One connection that this gateway has made for somebody.
struct Made {
    sent: AtomicI64,
    received: AtomicI64,
    ended: AtomicBool,
    task: Mutex<Option<AbortHandle>>,
}

struct Gateway {
    base: Arc<Base>,
    /// This program, as network rules know it.
    own: File,
    server_key: PublicKey,
    /// The client that this computer belongs to, and how far the server's clock is ahead.
    told: Mutex<(String, TimeDelta)>,
    made: Mutex<HashMap<String, Arc<Made>>>,
    /// Tickets that were used, until they run out anyway.
    used: Mutex<HashMap<String, DateTime<Utc>>>,
    /// The relays where this gateway waits.
    waiting: Mutex<HashSet<String>>,
    pass: watch::Sender<Option<Envelope>>,
    news: Notify,
}

/// Marks the connection as ended, whatever ends it.
struct Ends(Arc<Gateway>, Arc<Made>);

impl Drop for Ends {
    fn drop(&mut self) {
        self.1.ended.store(true, Ordering::SeqCst);
        self.0.news.notify_one();
    }
}

/// Counts what is read from a stream.
struct Counted<'a, S>(S, &'a AtomicI64);

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let done = std::pin::Pin::new(&mut self.0).poll_read(context, buffer);
        let read = buffer.filled().len() - before;
        self.1.fetch_add(read as i64, Ordering::Relaxed);
        done
    }
}

impl Gateway {
    fn now(&self) -> DateTime<Utc> {
        Utc::now() + lock(&self.told).1
    }

    /// Waits at one relay for as long as there is a pass.
    async fn wait_at(self: Arc<Self>, relay: String) {
        let mut pause = Duration::from_secs(1);
        loop {
            let started = Instant::now();
            let result = self.wait_once(&relay).await;
            if lock(&self.waiting).remove(&relay) {
                self.news.notify_one();
            }
            if let Err(error) = result {
                log(format!("not waiting at the relay: {error:#}"));
            }
            if started.elapsed() > SILENCE {
                pause = Duration::from_secs(1);
            }
            // Spread out, so that not all gateways come back at the same moment.
            let share = rand::thread_rng().gen_range(0.5..1.5);
            sleep(pause.mul_f64(share)).await;
            pause = (pause * 2).min(Duration::from_secs(60));
        }
    }

    async fn wait_once(self: &Arc<Self>, relay: &str) -> Result<()> {
        let mut passes = self.pass.subscribe();
        let pass = passes.wait_for(Option::is_some).await?.clone();
        let pass = pass.context("there is no pass")?;
        passes.mark_unchanged();
        let stream = link::dial(relay, &self.base.relay, &Hello::Wait { pass }).await?;
        lock(&self.waiting).insert(relay.into());
        self.news.notify_one();
        let (mut from_relay, mut to_relay) = split(stream);
        let stay = async {
            loop {
                passes.changed().await?;
                let pass = passes.borrow_and_update().clone();
                let pass = pass.context("this is no gateway any more")?;
                timeout(link::PATIENCE, send(&mut to_relay, &Stay { pass })).await??;
            }
        };
        let hear = async {
            loop {
                match timeout(SILENCE, receive(&mut from_relay)).await?? {
                    News::Nothing => {}
                    News::Call { id } => {
                        let (gateway, relay) = (self.clone(), relay.to_owned());
                        tokio::spawn(async move {
                            if let Err(error) = gateway.answer(&relay, id).await {
                                log(format!("a call was not answered: {error:#}"));
                            }
                        });
                    }
                }
            }
        };
        tokio::select! { result = stay => result, result = hear => result }
    }

    /// Takes one call.
    async fn answer(self: &Arc<Self>, relay: &str, id: String) -> Result<()> {
        let outer = link::dial(relay, &self.base.relay, &Hello::Answer { id }).await?;
        let tls = link::as_gateway(&self.base.agent.key)?;
        let mut far = timeout(link::PATIENCE, tls.accept(outer)).await??;
        let key = link::caller_key(&far)?;
        let Say::Ticket(ticket) = receive_soon(&mut far).await? else {
            bail!("the caller said something odd");
        };
        match self.prepare(&ticket, &key, &mut far).await {
            Ok((service, ends)) => {
                send(&mut far, &Say::Open).await?;
                copy(far, service, ends);
                Ok(())
            }
            Err(error) => {
                send(&mut far, &Say::No(format!("{error:#}"))).await?;
                far.shutdown().await?;
                Err(error)
            }
        }
    }

    /// Does all the checks, and then connects to the service.
    async fn prepare(
        self: &Arc<Self>,
        ticket: &Envelope,
        key: &[u8],
        far: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> Result<(TcpStream, Ends)> {
        let ticket: Ticket = self.server_key.open_paper(ticket)?;
        let now = self.now();
        let client = lock(&self.told).0.clone();
        ticket.check(&self.base.agent.state.device_id, &client, key, now)?;
        {
            let mut used = lock(&self.used);
            used.retain(|_, until| *until > now);
            ensure!(!used.contains_key(&ticket.id), "the ticket was used before");
            used.insert(ticket.id.clone(), ticket.until + TimeDelta::minutes(1));
        }
        let address = self.find(&ticket).await?;
        send(far, &Say::Found(address)).await?;
        let Say::Go = receive_soon(far).await? else {
            bail!("the caller said something odd");
        };
        let service = link::reach((address, ticket.port).into())
            .await
            .with_context(|| format!("reach {address}"))?;
        let made = Arc::new(Made {
            sent: AtomicI64::new(0),
            received: AtomicI64::new(0),
            ended: AtomicBool::new(false),
            task: Mutex::default(),
        });
        let mut all = lock(&self.made);
        ensure!(
            all.len() < MAX_REPORTED,
            "the gateway has too many connections"
        );
        all.insert(ticket.id, made.clone());
        Ok((service, Ends(self.clone(), made)))
    }

    /// Finds the service, among the places where a gateway may go at all.
    async fn find(&self, ticket: &Ticket) -> Result<IpAddr> {
        let found: Vec<IpAddr> = match ticket.address {
            Some(address) => vec![address],
            None => timeout(
                link::PATIENCE,
                tokio::net::lookup_host((ticket.host.as_str(), ticket.port)),
            )
            .await?
            .with_context(|| format!("find {}", ticket.host))?
            .map(|address| address.ip())
            .collect(),
        };
        let judge = self.base.shared.judge();
        found
            .into_iter()
            .find(|address| {
                may_lead_to(*address)
                    && !refused(&judge, *address, ticket.port, || Some(self.own.clone()))
            })
            .with_context(|| format!("{} is nowhere that this gateway may go", ticket.host))
    }

    fn close(&self, which: impl Fn(&str) -> bool) {
        for (id, made) in lock(&self.made).iter() {
            if which(id)
                && let Some(task) = &*lock(&made.task)
            {
                task.abort();
            }
        }
    }

    /// Tells the server how all is going, and does what it says.
    async fn report(&self) -> Result<GatewayAnswer> {
        let connections: Vec<Report> = lock(&self.made)
            .iter()
            .map(|(id, made)| {
                // Read first, or the last bytes could be missing.
                let ended = made.ended.load(Ordering::SeqCst);
                Report {
                    id: id.clone(),
                    sent: made.sent.load(Ordering::Relaxed),
                    received: made.received.load(Ordering::Relaxed),
                    ended,
                }
            })
            .collect();
        let done: Vec<String> = connections
            .iter()
            .filter(|report| report.ended)
            .map(|report| report.id.clone())
            .collect();
        let request = GatewayRequest {
            relays: lock(&self.waiting).iter().cloned().collect(),
            connections,
        };
        let answer: GatewayAnswer = self.base.ask(PATH_GATEWAY, request).await?;
        lock(&self.made).retain(|id, _| !done.contains(id));
        *lock(&self.told) = (answer.client.clone(), answer.now - Utc::now());
        self.close(|id| answer.close.iter().any(|one| one == id));
        self.pass.send_replace(answer.pass.clone());
        Ok(answer)
    }

    async fn run(self: Arc<Self>) {
        let mut waiting: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
        let mut reached = Instant::now();
        loop {
            let asked = Instant::now();
            let alone = || self.close(|_| true);
            match unless_alone(reached, alone, self.report()).await {
                Ok(answer) => {
                    reached = asked;
                    if answer.pass.is_none() && lock(&self.made).is_empty() {
                        waiting.values().for_each(|task| task.abort());
                        return log("this computer is no gateway any more");
                    }
                    waiting.retain(|relay, task| {
                        let keep = answer.relays.contains(relay);
                        if !keep {
                            task.abort();
                            lock(&self.waiting).remove(relay);
                        }
                        keep
                    });
                    for relay in answer.relays {
                        waiting
                            .entry(relay.clone())
                            .or_insert_with(|| tokio::spawn(self.clone().wait_at(relay)));
                    }
                }
                Err(error) => log(format!("the gateway's report failed: {error:#}")),
            }
            let rest = async {
                sleep(SOON).await;
                let rest = Duration::from_secs(REPORT_EVERY).saturating_sub(SOON);
                drop(timeout(rest, self.news.notified()).await);
            };
            unless_alone(reached, alone, rest).await;
        }
    }
}

/// Goes on with the work, and closes everything once the server has been out of reach for
/// too long. Nobody can tell then whose access was taken away.
async fn unless_alone<T>(reached: Instant, close: impl Fn(), work: impl Future<Output = T>) -> T {
    tokio::pin!(work);
    tokio::select! {
        done = &mut work => return done,
        () = sleep_until(reached + ALONE) => close(),
    }
    work.await
}

/// Passes on what the two say until both are done, or somebody ends it.
fn copy(far: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, service: TcpStream, ends: Ends) {
    let made = ends.1.clone();
    let copying = tokio::spawn(async move {
        ends.0.news.notify_one();
        let (from_far, to_far) = split(far);
        let (from_service, to_service) = service.into_split();
        let there = pour(Counted(from_far, &ends.1.sent), to_service);
        let back = pour(Counted(from_service, &ends.1.received), to_far);
        // Once one direction has failed, the other is of no use.
        drop(tokio::try_join!(there, back));
    });
    *lock(&made.task) = Some(copying.abort_handle());
}

async fn pour(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
) -> std::io::Result<()> {
    let mut buffer = vec![0; 16 << 10];
    loop {
        let read = from.read(&mut buffer).await?;
        if read == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..read]).await?;
        // The other end may be waiting for this before it says more.
        to.flush().await?;
    }
}

// ---- both ----

async fn follow(shared: &Arc<Shared>) -> Result<()> {
    let base = Arc::new(Base::new(shared)?);
    let mut callers = Callers {
        #[cfg(windows)]
        problem: String::new(),
        listening: HashMap::new(),
        room: Arc::new(tokio::sync::Semaphore::new(MAX_OPEN)),
    };
    let mut gateway: Option<AbortHandle> = None;
    loop {
        let judge = shared.judge();
        callers.follow(&base, &judge);
        gateway = gateway.filter(|task| !task.is_finished());
        if judge.gateway && gateway.is_none() {
            let new = Arc::new(Gateway {
                own: spawn_blocking(|| os::inspect(&std::env::current_exe()?)).await??,
                server_key: base.agent.policy_key.clone(),
                base: base.clone(),
                told: Mutex::default(),
                made: Mutex::default(),
                used: Mutex::default(),
                waiting: Mutex::default(),
                pass: watch::Sender::new(None),
                news: Notify::new(),
            });
            log("this computer is a gateway now");
            gateway = Some(tokio::spawn(new.run()).abort_handle());
        }
        sleep(Duration::from_secs(1)).await;
    }
}

/// Runs for as long as the agent does.
pub fn run(shared: &Arc<Shared>) {
    // Left over if the agent crashed, and nobody listens there now.
    forget_names(shared);
    loop {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build();
        let result = runtime.map_err(Into::into).and_then(|runtime| {
            let result = runtime.block_on(follow(shared));
            // Ends all that was started, or it would go on with nobody to stop it, and
            // keep the addresses from the next round.
            runtime.shutdown_timeout(Duration::from_secs(5));
            result
        });
        forget_names(shared);
        if let Err(error) = result {
            log(format!("there is no access without a VPN now: {error:#}"));
        }
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[cfg_attr(not(windows), expect(unused_variables))]
fn forget_names(shared: &Shared) {
    #[cfg(windows)]
    if shared.installed
        && let Err(error) = crate::hosts::set(&[])
    {
        log(format!("names lead nowhere: {error:#}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_gateway_without_the_server_closes_everything() {
        let (reached, closed) = (Instant::now(), std::cell::Cell::new(None));
        let close = || closed.set(Some(reached.elapsed()));
        unless_alone(reached, close, sleep(ALONE - SOON)).await;
        assert_eq!(closed.get(), None);
        // Also in the middle of a report that never gets an answer.
        unless_alone(reached, close, sleep(ALONE)).await;
        let took = closed.get().unwrap();
        assert!(took >= ALONE && took < Duration::from_secs(300), "{took:?}");
    }

    #[test]
    fn the_name_of_a_relay_stays_where_it_is() {
        let relays = ["Relay.example.com:443".into(), "10.0.0.1:443".into()];
        assert!(is_relay(&relays, "relay.example.com"));
        assert!(!is_relay(&relays, "example.com"));
    }

    #[test]
    fn a_name_waits_for_all_of_its_ports() {
        let way = |host: &str, ip: [u8; 4], port| Way {
            host: host.into(),
            port,
            address: SocketAddrV4::new(ip.into(), port),
        };
        let files = [443, 3389].map(|port| way("files.example", [127, 80, 1, 2], port));
        let desk = way("desk.example", [127, 80, 3, 4], 3389);
        let wanted = [files[0].clone(), files[1].clone(), desk.clone()];
        let desk_leads = (*desk.address.ip(), desk.host.clone());
        // Somebody else has the second port.
        let mut there = HashSet::from([files[0].clone(), desk]);
        assert_eq!(names(&wanted, &there), std::slice::from_ref(&desk_leads));
        there.insert(files[1].clone());
        let files_lead = (*files[0].address.ip(), files[0].host.clone());
        assert_eq!(names(&wanted, &there), [files_lead, desk_leads]);
        there.clear();
        assert_eq!(names(&wanted, &there), []);
    }

    #[test]
    fn every_host_has_an_address_of_its_own() {
        let hosts: Vec<String> = (0..2000).map(|n| format!("h{n}.example")).collect();
        let all = spread(hosts.iter().map(String::as_str));
        assert_eq!(all.iter().collect::<HashSet<_>>().len(), hosts.len());
        for ip in &all {
            assert!(ip.is_loopback() && ![0, 255].contains(&ip.octets()[3]));
            assert!(!may_lead_to((*ip).into()));
        }
        // The same one again, next to others or alone.
        assert_eq!(spread([hosts[0].as_str()].into_iter())[0], all[0]);
    }
}
