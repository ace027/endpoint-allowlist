//! Starts a real server on its own database, over TLS with a private CA.
//!
//! Needs `DATABASE_URL` to name a PostgreSQL server on which databases may be
//! created, and `cargo build --workspace` to have built the agent.

use std::{
    net::TcpListener,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Output},
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine, prelude::BASE64_STANDARD};
use chrono::Utc;
use proto::{
    random_hex,
    sign::PrivateKey,
    wire::{
        CheckinRequest, EnrollRequest, EnrollResponse, HEADER_DEVICE, HEADER_SEQUENCE,
        HEADER_SIGNATURE, PATH_CHECKIN, PATH_ENROLL, signing_input,
    },
};
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};
use server::{App, store::Store};
use sqlx::PgPool;
use tempfile::TempDir;

#[cfg(windows)]
pub mod shell;
#[cfg(target_os = "linux")]
pub mod vm;

pub struct Server {
    pub url: String,
    pub db: PgPool,
    pub app: Arc<App>,
    pub folder: TempDir,
    pub client: reqwest::Client,
    /// Its certificate and the key for that, as PEM.
    certificate: [String; 2],
}

pub struct Admin<'a> {
    pub server: &'a Server,
    cookie: String,
}

impl Server {
    pub async fn start() -> Self {
        // Nobody listens there.
        Self::start_with("localhost:1".into()).await
    }

    /// Starts a relay as well.
    pub async fn start_with_relay(limits: relay::Limits) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Self::start_with(format!("localhost:{port}")).await;
        let [certificate, key] = &server.certificate;
        let tls = relay::link::as_relay(certificate.as_bytes(), key.as_bytes()).unwrap();
        let relay = Arc::new(relay::Relay::new(server.app.store.key.public(), limits));
        tokio::spawn(relay.serve(listener, tls));
        server
    }

    /// The certificate authority that the server and the relay have theirs from.
    pub fn ca(&self) -> Vec<u8> {
        std::fs::read(self.folder.path().join("ca.pem")).unwrap()
    }

    async fn start_with(relay: String) -> Self {
        let base = std::env::var("DATABASE_URL").expect("set DATABASE_URL");
        let name = format!("allowlist_test_{}", random_hex(6));
        let setup = PgPool::connect(&base).await.expect("connect to PostgreSQL");
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&setup)
            .await
            .expect("create a database");
        let (address, _) = base.rsplit_once('/').expect("a database URL");
        let store = Store::open(&format!("{address}/{name}"), PrivateKey::generate(), 10)
            .await
            .expect("open the store");
        let db = store.db.clone();
        let app = Arc::new(App {
            store,
            poll_seconds: 1,
            secure_cookies: true,
            sites_per_client: 1000,
            keep_files_days: 180,
            relays: vec![relay],
        });

        let folder = tempfile::tempdir().unwrap();
        let (certificate, key, ca) = certificates();
        std::fs::write(folder.path().join("ca.pem"), &ca).unwrap();
        drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            certificate.clone().into_bytes(),
            key.clone().into_bytes(),
        )
        .await
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let service = server::router(app.clone()).into_make_service();
        tokio::spawn(axum_server::from_tcp_rustls(listener, tls).serve(service));

        let client = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
            .no_proxy()
            .build()
            .unwrap();
        Self {
            url: format!("https://localhost:{port}"),
            db,
            app,
            folder,
            client,
            certificate: [certificate, key],
        }
    }

    /// Makes PostgreSQL start a new process, as it does for each connection.
    pub async fn connect_again(&self) {
        let options = (*self.db.connect_options()).clone();
        let connection = PgPool::connect_with(options).await;
        connection.expect("connect to PostgreSQL").close().await;
    }

    pub async fn sign_in(&self, name: &str, role: &str) -> Admin<'_> {
        let token = self
            .app
            .store
            .set_admin("test", name, role)
            .await
            .expect("add an admin");
        self.sign_in_with(&token).await
    }

    pub async fn sign_in_with(&self, token: &str) -> Admin<'_> {
        let answer = self
            .client
            .post(format!("{}/admin/api/login", self.url))
            .header("x-allowlist-admin", "1")
            .json(&json!({ "token": token }))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let cookie = answer.headers()["set-cookie"].to_str().unwrap();
        assert!(
            ["HttpOnly", "SameSite=Strict", "Secure"]
                .iter()
                .all(|part| cookie.contains(part))
        );
        Admin {
            server: self,
            cookie: cookie.split(';').next().unwrap().into(),
        }
    }

    /// Enrolls a computer and returns the agent running on it.
    pub async fn computer(&self, token: &str, lab: bool) -> Agent {
        let agent = Agent {
            folder: tempfile::tempdir().unwrap(),
        };
        let ca = self.folder.path().join("ca.pem");
        let mut arguments = vec![
            "enroll",
            "--server",
            &self.url,
            "--ca",
            ca.to_str().unwrap(),
            "--token",
            token,
        ];
        if lab {
            arguments.push("--lab");
        }
        agent.ok(&arguments).await;
        agent.ok(&["sync"]).await;
        agent
    }

    /// Enrolls a made-up computer whose requests the test can shape freely.
    pub async fn raw_computer(&self, token: &str, lab: bool) -> RawComputer<'_> {
        let key = PrivateKey::generate();
        let request = EnrollRequest {
            token: token.into(),
            public_key: key.public().to_der().unwrap(),
            hostname: "raw".into(),
            platform: "linux".into(),
            lab,
            agent_version: "test".into(),
        };
        let answer = self
            .client
            .post(format!("{}{PATH_ENROLL}", self.url))
            .json(&request)
            .send()
            .await
            .unwrap();
        let answer: EnrollResponse = answer.error_for_status().unwrap().json().await.unwrap();
        RawComputer {
            server: self,
            key,
            id: answer.device_id,
        }
    }
}

fn certificates() -> (String, String, String) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let mut ca = CertificateParams::new(vec![]).unwrap();
    // Windows takes a certificate with the same name as its issuer for a
    // self-signed one, so the names must differ.
    ca.distinguished_name.push(DnType::CommonName, "Test CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_certificate = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    // The second is this computer, as a virtual machine on it sees it.
    let certificate = CertificateParams::new(vec!["localhost".into(), "10.0.2.2".into()])
        .unwrap()
        .signed_by(&key, &Issuer::new(ca, ca_key))
        .unwrap();
    (certificate.pem(), key.serialize_pem(), ca_certificate.pem())
}

impl Admin<'_> {
    pub async fn get(&self, path: &str) -> Value {
        let (status, answer) = self.try_get(path).await;
        assert_eq!(status, StatusCode::OK, "GET {path}: {answer}");
        answer
    }

    pub async fn try_get(&self, path: &str) -> (StatusCode, Value) {
        let answer = self
            .server
            .client
            .get(format!("{}/admin/api/{path}", self.server.url))
            .header("cookie", &self.cookie)
            .send()
            .await
            .unwrap();
        (answer.status(), answer.json().await.unwrap_or_default())
    }

    pub async fn try_post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let answer = self
            .server
            .client
            .post(format!("{}/admin/api/{path}", self.server.url))
            .header("cookie", &self.cookie)
            .header("x-allowlist-admin", "1")
            .json(&body)
            .send()
            .await
            .unwrap();
        (answer.status(), answer.json().await.unwrap_or_default())
    }

    pub async fn post(&self, path: &str, body: Value) -> Value {
        let (status, answer) = self.try_post(path, body).await;
        assert_eq!(status, StatusCode::OK, "POST {path}: {answer}");
        answer
    }

    /// Returns the id of the client with this name, and creates it if needed.
    pub async fn client(&self, name: &str) -> String {
        let clients = self.get("clients").await;
        let mut clients = clients.as_array().unwrap().iter();
        let id = match clients.find(|client| client["name"] == name) {
            Some(client) => client["id"].clone(),
            None => self.post("clients", json!({ "name": name })).await["id"].clone(),
        };
        id.as_str().unwrap().into()
    }

    pub async fn group(&self, name: &str, lab: bool) -> String {
        let client = self.client("Test client").await;
        self.group_of(&client, name, lab).await
    }

    pub async fn group_of(&self, client: &str, name: &str, lab: bool) -> String {
        let group = json!({"client": client, "name": name, "lab": lab});
        let answer = self.post("groups", group).await;
        answer["id"].as_str().unwrap().into()
    }

    pub async fn token(&self, group: &str, uses: u32) -> String {
        let path = format!("groups/{group}/tokens");
        let answer = self.post(&path, json!({"uses": uses, "hours": 1})).await;
        answer["token"].as_str().unwrap().into()
    }

    pub async fn mode(&self, group: &str, mode: &str) {
        self.post(&format!("groups/{group}/mode"), json!({ "mode": mode }))
            .await;
    }

    pub async fn protect(&self, group: &str, protect: bool) {
        let path = format!("groups/{group}/protect");
        self.post(&path, json!({ "protect": protect })).await;
    }

    pub async fn macros(&self, group: &str, off: bool) {
        let path = format!("groups/{group}/macros");
        self.post(&path, json!({ "off": off })).await;
    }

    /// Makes a one-time code. `kind` is `recovery` or `unlock`.
    pub async fn code(&self, computer: &str, kind: &str, challenge: &str) -> String {
        let path = format!("devices/{computer}/{kind}");
        let answer = self.post(&path, json!({ "challenge": challenge })).await;
        answer["code"].as_str().unwrap().into()
    }

    /// The same request a browser would send if another website made it.
    pub async fn from_another_site(&self, path: &str) -> StatusCode {
        self.server
            .client
            .post(format!("{}/admin/api/{path}", self.server.url))
            .header("cookie", &self.cookie)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
    }
}

pub async fn until(what: &str, limit: Duration, mut done: impl AsyncFnMut() -> bool) {
    let started = Instant::now();
    while !done().await {
        assert!(started.elapsed() < limit, "gave up waiting: {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("  {what}: {:.1} s", started.elapsed().as_secs_f32());
}

/// An address of this computer that is not only inside it. A gateway goes nowhere else.
pub fn own_address() -> IpAddr {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // This sends nothing.
    socket.connect("192.0.2.1:9").unwrap();
    socket.local_addr().unwrap().ip()
}

/// Says everything back, and "bye" at the end.
pub async fn echo(address: IpAddr) -> SocketAddr {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind((address, 0)).await.unwrap();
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

/// A lab group with one computer, which runs the driver.
pub struct Lab<'a> {
    pub admin: &'a Admin<'a>,
    pub group: String,
    /// How long to wait for the computer to do something.
    pub patience: Duration,
}

impl Lab<'_> {
    pub async fn computer(&self) -> Value {
        let path = format!("devices?group={}", self.group);
        self.admin.get(&path).await[0].clone()
    }

    pub async fn settled(&self, driver: &str) {
        let what = format!("the driver is {driver} with the latest policy");
        until(&what, self.patience, async || {
            let computer = self.computer().await;
            computer["driver"] == driver
                && computer["applied_version"] == computer["current_version"]
        })
        .await;
    }

    pub async fn unapproved(&self) -> Vec<Value> {
        let path = format!("groups/{}/unapproved", self.group);
        let page = self.admin.get(&path).await;
        page["files"].as_array().unwrap().clone()
    }

    pub async fn sees(&self, name: &str) {
        until(&format!("{name} is reported"), self.patience, async || {
            let seen = self.unapproved().await;
            seen.iter()
                .any(|file| file["path"].as_str().unwrap().ends_with(name))
        })
        .await;
    }

    /// PostgreSQL starts itself again for every connection, also later on when a
    /// test blocks, so that has to be learned too.
    pub async fn learn_postgres(&self) {
        self.admin.server.connect_again().await;
        self.sees("postgres.exe").await;
        // Its libraries come in later reports, the largest ones last.
        let (mut seen, mut since) = (0, Instant::now());
        until("PostgreSQL is learned", self.patience, async || {
            let files = self.unapproved().await;
            let count = files
                .iter()
                .filter(|file| file["path"].as_str().unwrap().contains("PostgreSQL"))
                .count();
            if count != seen {
                (seen, since) = (count, Instant::now());
            }
            since.elapsed() > Duration::from_secs(8)
        })
        .await;
    }

    /// Adds the ready-made rules for Windows itself.
    pub async fn add_windows_rules(&self) {
        let rules = self.admin.get("rules/windows").await;
        self.add(rules.as_array().unwrap().clone()).await;
    }

    pub async fn add(&self, rules: Vec<Value>) {
        for rules in rules.chunks(1000) {
            let path = format!("groups/{}/rules", self.group);
            self.admin.post(&path, json!({ "rules": rules })).await;
        }
    }

    /// Approves everything seen so far, by publisher where there is one. The server shows
    /// only so many at a time.
    pub async fn approve_all(&self) {
        const SHOWN: usize = 1000;
        while self.unapproved().await.len() >= SHOWN {
            self.approve(|_| true).await;
        }
        self.approve(|_| true).await;
    }

    /// Approves the files that are shown and whose path is wanted.
    pub async fn approve(&self, wanted: impl Fn(&str) -> bool) {
        let mut rules: Vec<Value> = vec![];
        for file in self.unapproved().await {
            if file["denied"] == true || !wanted(file["path"].as_str().unwrap()) {
                continue;
            }
            let rule = match file["signers"].get(0) {
                Some(signer) => json!({"action": "allow", "kind": "publisher", "signer": signer}),
                None => {
                    json!({"action": "allow", "kind": "hash", "sha256": file["sha256"], "note": file["path"]})
                }
            };
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        let publishers = rules.iter().filter(|rule| rule["kind"] == "publisher");
        println!("  {} rules, of which publishers:", rules.len());
        publishers.for_each(|rule| println!("    {}", rule["signer"]["publisher"]));
        self.add(rules).await;
    }
}

/// A real agent process with its own folder.
pub struct Agent {
    pub folder: TempDir,
}

pub fn agent_program() -> PathBuf {
    program("allowlist-agent")
}

/// Another program from the same build. It sits in the build folder, somewhere above this
/// test program, or next to it on a computer that only got the files.
pub fn program(name: &str) -> PathBuf {
    let name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .unwrap()
        .ancestors()
        .map(|folder| folder.join(&name))
        .find(|path| path.is_file())
        .expect("run `cargo build --workspace` first")
}

impl Agent {
    pub async fn run(&self, arguments: &[&str]) -> Output {
        let mut command = Command::new(agent_program());
        command
            .arg("--dir")
            .arg(self.folder.path())
            .args(arguments)
            .env_remove("HTTPS_PROXY");
        tokio::task::spawn_blocking(move || command.output().expect("start the agent"))
            .await
            .unwrap()
    }

    pub async fn ok(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments).await;
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{arguments:?}: {text}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        text
    }

    /// Starts the long-running agent, which answers the driver.
    pub fn start(&self) -> Running {
        let mut command = Command::new(agent_program());
        command.arg("--dir").arg(self.folder.path()).arg("run");
        Running(command.spawn().expect("start the agent"))
    }

    /// Starts a program through the lab gate and returns its exit code.
    pub async fn exec(&self, program: &Path) -> i32 {
        let output = self.run(&["exec", program.to_str().unwrap()]).await;
        output.status.code().unwrap()
    }

    pub fn id(&self) -> String {
        let raw = std::fs::read(self.folder.path().join("state.json")).unwrap();
        let state: Value = serde_json::from_slice(&raw).unwrap();
        state["device_id"].as_str().unwrap().into()
    }
}

/// A running agent. It is killed when a test fails, since one that is left behind
/// goes on blocking the programs that clean up.
pub struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.kill().expect("kill the agent");
        self.0.wait().expect("wait for the agent");
    }
}

pub struct RawComputer<'a> {
    server: &'a Server,
    pub key: PrivateKey,
    pub id: String,
}

impl RawComputer<'_> {
    pub async fn check_in(&self, sequence: i64, request: &CheckinRequest) -> (StatusCode, Value) {
        let body = serde_json::to_vec(request).unwrap();
        self.send(sequence, &body, &body).await
    }

    /// Asks for something where the time takes the place of the counter.
    pub async fn call(&self, path: &str, request: &impl Serialize) -> (StatusCode, Value) {
        self.call_at(path, request, Utc::now().timestamp()).await
    }

    pub async fn call_at(
        &self,
        path: &str,
        request: &impl Serialize,
        time: i64,
    ) -> (StatusCode, Value) {
        let body = serde_json::to_vec(request).unwrap();
        self.send_to(path, time, &body, &body).await
    }

    /// Signs one body and sends another.
    pub async fn send(&self, sequence: i64, signed: &[u8], sent: &[u8]) -> (StatusCode, Value) {
        self.send_to(PATH_CHECKIN, sequence, signed, sent).await
    }

    async fn send_to(
        &self,
        path: &str,
        sequence: i64,
        signed: &[u8],
        sent: &[u8],
    ) -> (StatusCode, Value) {
        let message = signing_input("POST", path, &self.id, sequence, signed);
        let answer = self
            .server
            .client
            .post(format!("{}{path}", self.server.url))
            .header(HEADER_DEVICE, &self.id)
            .header(HEADER_SEQUENCE, sequence)
            .header(
                HEADER_SIGNATURE,
                BASE64_STANDARD.encode(self.key.sign_request(&message)),
            )
            .body(sent.to_vec())
            .send()
            .await
            .unwrap();
        (answer.status(), answer.json().await.unwrap_or_default())
    }
}
