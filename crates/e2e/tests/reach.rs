//! Access without a VPN from end to end: two real agents, a real relay and server, and
//! a service that only the gateway is told about.
//!
//! Only on Linux so far, because there the agent can tell who is behind a connection.
#![cfg(target_os = "linux")]

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use e2e::{Admin, Agent, RawComputer, Running, Server, until};
use proto::{
    random_hex,
    remote::{
        ConnectAnswer, ConnectRequest, GatewayAnswer, GatewayRequest, PATH_CONNECT, PATH_GATEWAY,
    },
    sign::Envelope,
};
use relay::{
    Limits,
    link::{self, Hello, ToRelay},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const HOST: &str = "files.corp.example";
const SOON: Duration = Duration::from_secs(20);

/// An address of this computer that is not only inside it. A gateway goes nowhere else.
fn own_address() -> IpAddr {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // This sends nothing.
    socket.connect("192.0.2.1:9").unwrap();
    socket.local_addr().unwrap().ip()
}

/// Says everything back, and "bye" at the end.
async fn echo(address: IpAddr) -> SocketAddr {
    let listener = TcpListener::bind((address, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut from, mut to) = stream.split();
                drop(tokio::io::copy(&mut from, &mut to).await);
                drop(to.write_all(b"bye").await);
            });
        }
    });
    address
}

fn rule(gateway: &str, service: SocketAddr) -> Value {
    json!({"name": "Files", "host": HOST, "address": service.ip(), "ports": [service.port()],
        "gateway": gateway})
}

struct Setup<'a> {
    admin: Admin<'a>,
    group: String,
    caller: Agent,
    gateway: Agent,
    service: SocketAddr,
    rule: String,
    _running: [Running; 2],
}

impl<'a> Setup<'a> {
    async fn new(server: &'a Server) -> Self {
        let admin = server.sign_in("ann", "admin").await;
        let group = admin.group("Laptops", true).await;
        let inside = admin.group("Servers", true).await;
        let caller = server.computer(&admin.token(&group, 1).await, true).await;
        let gateway = server.computer(&admin.token(&inside, 1).await, true).await;
        let running = [caller.start(), gateway.start()];
        let service = echo(own_address()).await;
        let mut setup = Self {
            admin,
            group,
            caller,
            gateway,
            service,
            rule: String::new(),
            _running: running,
        };
        setup.save(rule(&setup.gateway.id(), service)).await;
        setup.ready().await;
        setup
    }

    /// Adds the rule, or puts it in place of the last one.
    async fn save(&mut self, rule: Value) {
        let old = (!self.rule.is_empty()).then_some(&self.rule);
        let path = format!("groups/{}/remote", self.group);
        let answer = self
            .admin
            .post(&path, json!({"rule": rule, "replaces": old}))
            .await;
        self.rule = answer["id"].as_str().unwrap().into();
    }

    async fn ready(&self) {
        until("the gateway is ready", SOON, async || {
            let path = format!("groups/{}/remote", self.group);
            self.admin.get(&path).await[0]["ready"] == true
        })
        .await;
        self.up_to_date().await;
    }

    async fn up_to_date(&self) {
        until("the computers have the policy", SOON, async || {
            let all = self.admin.get("devices").await;
            let mut all = all.as_array().unwrap().iter();
            all.all(|one| one["applied_version"] == one["current_version"])
        })
        .await;
    }

    /// Where the service is on the caller.
    async fn place(&self) -> SocketAddr {
        let status = self.caller.ok(&["status"]).await;
        let line = status.lines().find(|line| line.contains(HOST));
        let line = line.unwrap_or_else(|| panic!("{status}"));
        line.rsplit(' ').next().unwrap().parse().unwrap()
    }

    async fn events(&self) -> Vec<Value> {
        let path = format!("remote/{}/events", self.rule);
        self.admin.get(&path).await.as_array().unwrap().clone()
    }
}

/// Whether the connection leads somewhere.
async fn talks(stream: &mut TcpStream) -> bool {
    let mut answer = [0; 5];
    stream.write_all(b"hello").await.is_ok()
        && tokio::time::timeout(SOON, stream.read_exact(&mut answer))
            .await
            .expect("neither an answer nor an end")
            .is_ok()
        && answer == *b"hello"
}

/// Whether a new connection leads somewhere.
async fn reaches(place: SocketAddr) -> bool {
    match TcpStream::connect(place).await {
        Ok(mut stream) => talks(&mut stream).await,
        Err(_) => false,
    }
}

/// Waits until new connections lead somewhere, or no longer do. In a debug build an
/// agent needs seconds to take in a new policy.
async fn turns(place: SocketAddr, wanted: bool) {
    let what = if wanted { "reached" } else { "refused" };
    until(what, SOON, async || reaches(place).await == wanted).await;
}

async fn ends(mut stream: TcpStream, limit: Duration) {
    let mut rest = vec![];
    let end = tokio::time::timeout(limit, stream.read_to_end(&mut rest)).await;
    drop(end.expect("the connection is still open"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_is_reached_and_taken_away() {
    let server = Server::start_with_relay(Limits::default()).await;
    let mut setup = Setup::new(&server).await;
    let place = setup.place().await;
    assert!(place.ip().is_loopback());

    println!("A lot of data both ways, and an end");
    let mut stream = TcpStream::connect(place).await.unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|n| (n / 7) as u8).collect();
    let (mut from, mut to) = stream.split();
    let mut back = vec![];
    let send = async {
        to.write_all(&data).await.unwrap();
        to.shutdown().await.unwrap();
    };
    tokio::join!(send, async { from.read_to_end(&mut back).await.unwrap() });
    assert!(back.ends_with(b"bye") && back[..data.len()] == data);
    until("the end is on record", SOON, async || {
        setup.events().await[0]["ended_at"] != Value::Null
    })
    .await;
    let event = setup.events().await[0].clone();
    assert_eq!(event["sent"], data.len());
    assert_eq!(event["received"], data.len() + 3);
    assert_eq!(event["port"], setup.service.port());
    let person = event["person"].as_str().unwrap();
    assert!(!person.is_empty());
    assert!(event["program"].as_str().unwrap().contains("reach"));

    println!("Many at once");
    let mut many = tokio::task::JoinSet::new();
    (0..30).for_each(|_| drop(many.spawn(reaches(place))));
    assert!(many.join_all().await.into_iter().all(|worked| worked));

    println!("Only for somebody else");
    let mut open = TcpStream::connect(place).await.unwrap();
    assert!(talks(&mut open).await);
    until("it is on record as open", SOON, async || {
        setup
            .events()
            .await
            .iter()
            .any(|event| event["opened_at"] != Value::Null && event["ended_at"] == Value::Null)
    })
    .await;
    let mut other = rule(&setup.gateway.id(), setup.service);
    other["people"] = json!(["somebody-else"]);
    setup.save(other.clone()).await;
    // The gateway asks every half minute.
    ends(open, Duration::from_secs(45)).await;
    turns(place, false).await;
    other["people"] = json!(["somebody-else", person]);
    setup.save(other).await;
    turns(place, true).await;

    println!("The caller's own network rules still count");
    let path = format!("groups/{}/network", setup.group);
    let network = json!({"name": "x", "direction": "out", "targets": [setup.service.ip()]});
    setup.admin.post(&path, json!({"rule": network})).await;
    setup.up_to_date().await;
    assert!(
        reaches(place).await,
        "nothing is refused before blocking is on"
    );
    setup.admin.mode(&setup.group, "enforce").await;
    turns(place, false).await;
    setup.admin.mode(&setup.group, "audit").await;
    turns(place, true).await;
    let mut open = TcpStream::connect(place).await.unwrap();
    assert!(talks(&mut open).await);

    println!("Gone with the rule");
    let path = format!("remote/{}/revoke", setup.rule);
    setup.admin.post(&path, json!({})).await;
    ends(open, SOON).await;
    until("the address is gone", SOON, async || {
        TcpStream::connect(place).await.is_err()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_gateways_own_rules_count() {
    let server = Server::start_with_relay(Limits::default()).await;
    let mut setup = Setup::new(&server).await;
    let place = setup.place().await;
    assert!(reaches(place).await);

    let groups = setup.admin.get("groups").await;
    let mut groups = groups.as_array().unwrap().iter();
    let inside = groups.find(|group| group["name"] == "Servers").unwrap()["id"].clone();
    let inside = inside.as_str().unwrap();
    let network = json!({"name": "x", "direction": "out", "targets": [setup.service.ip()]});
    let path = format!("groups/{inside}/network");
    setup.admin.post(&path, json!({ "rule": network })).await;
    setup.admin.mode(inside, "enforce").await;
    turns(place, false).await;
    setup.admin.mode(inside, "audit").await;
    turns(place, true).await;

    // A name that leads back into the gateway, or on some computers nowhere.
    let mut inward = rule(&setup.gateway.id(), setup.service);
    inward["host"] = json!("ip6-localhost");
    inward.as_object_mut().unwrap().remove("address");
    setup.save(inward).await;
    setup.up_to_date().await;
    let status = setup.caller.ok(&["status"]).await;
    let line = status.lines().find(|line| line.contains("ip6-localhost"));
    let place: SocketAddr = line.unwrap().rsplit(' ').next().unwrap().parse().unwrap();
    until("the address is there", SOON, async || {
        TcpStream::connect(place).await.is_ok()
    })
    .await;
    assert!(!reaches(place).await);
}

/// A computer that the test plays itself.
struct Played<'a> {
    computer: RawComputer<'a>,
    tls: link::TlsConnector,
}

impl<'a> Played<'a> {
    async fn new(server: &'a Server, token: &str) -> Self {
        let computer = server.raw_computer(token, true).await;
        let trust = link::trust_only(&server.ca()).unwrap();
        let tls = link::to_relay(trust, &computer.key).unwrap();
        Self { computer, tls }
    }

    async fn dial(&self, relay: &str, hello: Hello) -> Result<ToRelay, String> {
        let done = link::dial(relay, &self.tls, &hello).await;
        done.map_err(|error| format!("{error:#}"))
    }

    async fn pass_to_wait(&self, relays: Vec<String>) -> Envelope {
        let request = GatewayRequest {
            relays,
            connections: vec![],
        };
        let (_, answer) = self.computer.call(PATH_GATEWAY, &request).await;
        let answer: GatewayAnswer = serde_json::from_value(answer).unwrap();
        answer.pass.unwrap()
    }

    async fn ticket(&self, rule: &str, port: u16) -> ConnectAnswer {
        let request = ConnectRequest {
            id: random_hex(16),
            rule: rule.into(),
            port,
            person: "x".into(),
            sid: "x".into(),
            program: "x".into(),
        };
        let (status, answer) = self.computer.call(PATH_CONNECT, &request).await;
        assert_eq!(status, 200, "{answer}");
        serde_json::from_value(answer).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_relay_takes_nobody_at_their_word() {
    let limits = Limits {
        calls_of_computer: 1,
        ..Limits::default()
    };
    let server = Server::start_with_relay(limits).await;
    let relay = server.app.relays[0].clone();
    let admin = server.sign_in("ann", "admin").await;
    let group = admin.group("Lab", true).await;
    let token = admin.token(&group, 3).await;
    let caller = Played::new(&server, &token).await;
    let gateway = Played::new(&server, &token).await;
    let thief = Played::new(&server, &token).await;
    let body = json!({"rule": rule(&gateway.computer.id, "10.0.0.5:443".parse().unwrap())});
    let id = admin.post(&format!("groups/{group}/remote"), body).await["id"].clone();
    let id = id.as_str().unwrap();

    let pass = gateway.pass_to_wait(vec![relay.clone()]).await;
    let wait = |pass: &Envelope| Hello::Wait { pass: pass.clone() };
    let call = |pass: &Envelope| Hello::Call { pass: pass.clone() };
    let error = thief.dial(&relay, wait(&pass)).await.unwrap_err();
    assert!(error.contains("another computer"), "{error}");
    let mut forged = pass.clone();
    forged.signature = thief.computer.key.sign_request(&forged.payload);
    let error = gateway.dial(&relay, wait(&forged)).await.unwrap_err();
    assert!(error.contains("signature"), "{error}");
    let error = gateway.dial(&relay, call(&pass)).await.unwrap_err();
    assert!(error.contains("not for a call"), "{error}");

    let ticket = caller.ticket(id, 443).await;
    let error = caller.dial(&relay, call(&ticket.pass)).await.unwrap_err();
    assert!(error.contains("not there"), "{error}");
    let error = caller.dial(&relay, wait(&ticket.pass)).await.unwrap_err();
    assert!(error.contains("not for waiting"), "{error}");

    let mut link = gateway.dial(&relay, wait(&pass)).await.unwrap();
    let error = thief.dial(&relay, call(&ticket.pass)).await.unwrap_err();
    assert!(error.contains("another computer"), "{error}");
    let ticket = caller.ticket(id, 443).await;
    let answered = async {
        let told = loop {
            if let link::News::Call { id } = link::receive(&mut link).await.unwrap() {
                break id;
            }
        };
        let answer = |id: &str| Hello::Answer { id: id.into() };
        let error = thief.dial(&relay, answer(&told)).await.unwrap_err();
        assert!(error.contains("no such call"), "{error}");
        gateway.dial(&relay, answer(&told)).await.unwrap()
    };
    let (outer, line) = tokio::join!(caller.dial(&relay, call(&ticket.pass)), answered);
    let outer = outer.unwrap();
    let error = caller.dial(&relay, call(&ticket.pass)).await.unwrap_err();
    assert!(error.contains("used before"), "{error}");
    let second = caller.ticket(id, 443).await;
    let error = caller.dial(&relay, call(&second.pass)).await.unwrap_err();
    assert!(error.contains("too many"), "{error}");

    // The caller only talks to the one computer that the server named.
    let named = link::to_gateway(ticket.gateway_key, &caller.computer.key).unwrap();
    let wrong = link::as_gateway(&thief.computer.key).unwrap();
    let (met, _) = tokio::join!(
        named.connect("gateway".try_into().unwrap(), outer),
        wrong.accept(line)
    );
    assert!(met.is_err());

    // The count goes down again.
    until("there is room again", SOON, async || {
        let next = caller.ticket(id, 443).await;
        let error = caller.dial(&relay, call(&next.pass)).await.unwrap_err();
        error.contains("did not answer")
    })
    .await;
}

/// A real gateway, and callers that do not play by the rules.
#[tokio::test(flavor = "multi_thread")]
async fn the_gateway_takes_nobody_at_their_word() {
    use link::{receive_soon, send};
    let server = Server::start_with_relay(Limits::default()).await;
    let relay = server.app.relays[0].clone();
    let setup = Setup::new(&server).await;
    let token = setup.admin.token(&setup.group, 2).await;
    let caller = Played::new(&server, &token).await;
    let other = Played::new(&server, &token).await;
    let port = setup.service.port();

    /// Comes with one computer's ticket for the relay and another one for the gateway,
    /// and returns what the gateway says.
    async fn say(who: &Played<'_>, relay: &str, way: &ConnectAnswer, ticket: &Envelope) -> Value {
        let hello = Hello::Call {
            pass: way.pass.clone(),
        };
        let outer = who.dial(relay, hello).await.unwrap();
        let tls = link::to_gateway(way.gateway_key.clone(), &who.computer.key).unwrap();
        let mut far = tls
            .connect("gateway".try_into().unwrap(), outer)
            .await
            .unwrap();
        send(&mut far, &json!({ "ticket": ticket })).await.unwrap();
        let first = receive_soon::<Value>(&mut far).await.unwrap();
        if first.get("found").is_none() {
            return first;
        }
        send(&mut far, &json!("go")).await.unwrap();
        receive_soon(&mut far).await.unwrap()
    }

    let first = caller.ticket(&setup.rule, port).await;
    assert_eq!(say(&caller, &relay, &first, &first.ticket).await, "open");

    let second = caller.ticket(&setup.rule, port).await;
    let answer = say(&caller, &relay, &second, &first.ticket).await;
    assert!(answer.to_string().contains("used before"), "{answer}");

    // A stolen ticket is of no use to another computer.
    let (stolen, own) = (
        caller.ticket(&setup.rule, port).await,
        other.ticket(&setup.rule, port).await,
    );
    let answer = say(&other, &relay, &own, &stolen.ticket).await;
    assert!(answer.to_string().contains("another computer"), "{answer}");

    let third = caller.ticket(&setup.rule, port).await;
    let mut changed = third.ticket.clone();
    let text = String::from_utf8(changed.payload).unwrap();
    changed.payload = text.replace(HOST, "other.corp.example").into_bytes();
    let answer = say(&caller, &relay, &third, &changed).await;
    assert!(answer.to_string().contains("signature"), "{answer}");
}
