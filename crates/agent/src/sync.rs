//! Enrollment and check-ins.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use chrono::Utc;
use proto::{
    elevation::Wanted,
    random_hex,
    sign::{PrivateKey, PublicKey},
    web::Category,
    wire::*,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use ureq::tls::{PemItem, RootCerts, TlsConfig, TlsProvider, parse_pem};

use crate::{
    dangers::Dangers,
    events::Batch,
    os,
    state::{Agent, State, VERSION, lock, read_json, write_json},
    web::Sites,
};

const MAX_ANSWER: u64 = 64 << 20;
/// How many requests for administrator rights can wait for an answer. Guesses. They keep
/// one person from crowding out the others.
const MAX_WAITING: usize = 50;
const MAX_WAITING_EACH: usize = 5;

pub struct Client {
    agent: ureq::Agent,
    server: String,
}

fn is_loopback(server: &str) -> bool {
    server
        .strip_prefix("http://")
        .and_then(|rest| rest.split('/').next()?.parse::<std::net::SocketAddr>().ok())
        .is_some_and(|address| address.ip().is_loopback())
}

impl Client {
    pub fn new(server: &str, ca_file: Option<&Path>) -> Result<Self> {
        ensure!(
            server.starts_with("https://") || is_loopback(server),
            "the server address must start with https://"
        );
        let roots = match ca_file {
            None => RootCerts::PlatformVerifier,
            Some(path) => {
                let pem = fs::read(path).with_context(|| format!("read {}", path.display()))?;
                let certificates: Vec<_> = parse_pem(&pem)
                    .filter_map(|item| match item {
                        Ok(PemItem::Certificate(certificate)) => Some(certificate),
                        _ => None,
                    })
                    .collect();
                ensure!(
                    !certificates.is_empty(),
                    "the CA file has no certificates in it"
                );
                RootCerts::Specific(Arc::new(certificates))
            }
        };
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            // The server never redirects agents, so a redirect is a mistake or
            // an attack.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .proxy(None)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::Rustls)
                    .root_certs(roots)
                    .build(),
            )
            .build();
        Ok(Self {
            agent: config.into(),
            server: server.trim_end_matches('/').into(),
        })
    }

    fn call<T: DeserializeOwned>(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<T> {
        let mut request = self
            .agent
            .post(format!("{}{path}", self.server))
            .content_type("application/json");
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let mut answer = request.send(body).context("reach the server")?;
        let status = answer.status();
        let raw = answer
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER)
            .read_to_vec()?;
        if status != 200 {
            let reason = serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|answer| answer["error"].as_str().map(str::to_owned))
                .unwrap_or_default();
            bail!("the server answered {}: {reason}", status.as_u16());
        }
        serde_json::from_slice(&raw).context("read the server's answer")
    }
}

impl Client {
    /// Asks for something that goes by the time and not by the counter, so that many
    /// such requests can be on their way at once.
    pub fn ask<T: DeserializeOwned>(
        &self,
        agent: &Agent,
        path: &str,
        request: &impl Serialize,
    ) -> Result<T> {
        let body = serde_json::to_vec(request)?;
        let device = &agent.state.device_id;
        let time = Utc::now().timestamp();
        let message = signing_input("POST", path, device, time, &body);
        self.call(
            path,
            &[
                (HEADER_DEVICE, device.clone()),
                (HEADER_SEQUENCE, time.to_string()),
                (
                    HEADER_SIGNATURE,
                    BASE64_STANDARD.encode(agent.key.sign_request(&message)),
                ),
            ],
            &body,
        )
    }
}

pub struct Enrollment {
    pub server: String,
    pub ca_file: Option<PathBuf>,
    pub token: String,
    pub lab: bool,
}

pub fn enroll(dir: &Path, options: Enrollment) -> Result<()> {
    fs::create_dir_all(dir)?;
    os::protect_folder(dir).context("protect the agent folder")?;
    let _lock = lock(dir)?;
    ensure!(
        !dir.join("state.json").exists(),
        "this computer is already enrolled"
    );
    let ca_file = options.ca_file.map(std::path::absolute).transpose()?;
    let client = Client::new(&options.server, ca_file.as_deref())?;
    // A key left by an earlier failed attempt is used again.
    let key_path = dir.join("device.key");
    if !key_path.exists() {
        PrivateKey::generate().save_new(&key_path)?;
    }
    let key = PrivateKey::load(&key_path)?;
    let request = EnrollRequest {
        token: options.token,
        public_key: key.public().to_der()?,
        hostname: hostname::get()?.to_string_lossy().into_owned(),
        platform: std::env::consts::OS.into(),
        lab: options.lab,
        agent_version: VERSION.into(),
    };
    let answer: EnrollResponse = client.call(PATH_ENROLL, &[], &serde_json::to_vec(&request)?)?;
    PublicKey::from_der(&answer.policy_key).context("the server sent a bad policy key")?;
    write_json(
        &dir.join("state.json"),
        &State {
            server: options.server,
            ca_file,
            lab: options.lab,
            device_id: answer.device_id,
            group_id: answer.group_id,
            policy_key: hex::encode(answer.policy_key),
            sequence: 0,
            batch_seq: 0,
            min_version: 0,
            challenge: None,
            recovered_at: 0,
            proven_network: String::new(),
            gateway: false,
            relays: vec![],
            requests: Default::default(),
        },
    )
}

/// Queues an access request for the next check-in and returns its ID. With `elevate`
/// it is about administrator rights.
pub fn request_access(
    dir: &Path,
    path: &Path,
    reason: &str,
    user: &str,
    elevate: Option<Wanted>,
) -> Result<String> {
    ensure!(
        !reason.trim().is_empty(),
        "give a reason, so the approver can decide"
    );
    Agent::load(dir)?;
    let file = os::inspect(path)?;
    let path = path.to_string_lossy().into_owned();
    let id = random_hex(12);
    // Held until the request has its file. Without one it would look like an answered one
    // to the next, and no longer count.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(wanted) = &elevate {
        wanted.validate(&file, &path)?;
        let asked = Asked {
            id: id.clone(),
            sha256: file.sha256.clone(),
            path: path.clone(),
            wanted: wanted.clone(),
        };
        if let Some(same) = Asked::note(dir, asked)? {
            return Ok(same);
        }
    }
    let request = AccessRequest {
        id,
        file,
        path,
        user: user.into(),
        reason: reason.into(),
        elevate,
    };
    let folder = dir.join("requests");
    fs::create_dir_all(&folder)?;
    write_json(&folder.join(format!("{}.json", request.id)), &request)?;
    Ok(request.id)
}

/// A request for administrator rights that nobody has answered yet. Anyone can make
/// them, unlike the others.
#[derive(Serialize, Deserialize)]
struct Asked {
    id: String,
    sha256: String,
    path: String,
    wanted: Wanted,
}

impl Asked {
    /// Remembers a new request, or returns the ID of the same one from before. One at a
    /// time only.
    fn note(dir: &Path, new: Self) -> Result<Option<String>> {
        let file = dir.join("asked.json");
        let mut all: Vec<Self> = read_json(&file)?.unwrap_or_default();
        // Looked at in this order, because a sent request becomes a pending one before
        // its file goes.
        let unsent = |id: &str| dir.join("requests").join(format!("{id}.json")).exists();
        let not_sent: Vec<bool> = all.iter().map(|asked| unsent(&asked.id)).collect();
        let state = Agent::load(dir)?.state;
        let mut not_sent = not_sent.into_iter();
        all.retain(|asked| {
            let pending = state.requests.get(&asked.id).map(String::as_str) == Some("pending");
            not_sent.next() == Some(true) || pending
        });
        let same = |asked: &&Self| {
            asked.sha256 == new.sha256 && asked.path == new.path && asked.wanted == new.wanted
        };
        if let Some(asked) = all.iter().find(same) {
            return Ok(Some(asked.id.clone()));
        }
        let own = all
            .iter()
            .filter(|asked| asked.wanted.sid == new.wanted.sid);
        ensure!(
            own.count() < MAX_WAITING_EACH,
            "{MAX_WAITING_EACH} of your requests are waiting for an answer already"
        );
        ensure!(
            all.len() < MAX_WAITING,
            "too many requests are waiting for an answer already"
        );
        all.push(new);
        write_json(&file, &all)?;
        Ok(None)
    }
}

fn waiting_requests(folder: &Path) -> Result<Vec<AccessRequest>> {
    if !folder.exists() {
        return Ok(vec![]);
    }
    let mut requests = vec![];
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if requests.len() == MAX_REQUESTS {
            break;
        }
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
            && let Some(request) = read_json(&path)?
        {
            requests.push(request);
        }
    }
    Ok(requests)
}

/// What the running agent adds to a check-in.
#[derive(Default)]
pub struct Report {
    pub driver: String,
    pub protection: String,
    pub error: String,
    /// The network rules that the driver had before this check-in, as
    /// `network::mark` names them. Empty if they refused nothing.
    pub network: String,
}

/// Does one check-in and returns how long to wait before the next.
pub fn check_in(dir: &Path, report: &Report) -> Result<Duration> {
    Agent::locked(dir, |agent| agent.check_in(report))
}

impl Agent {
    fn check_in(&mut self, report: &Report) -> Result<Duration> {
        let client = Client::new(&self.state.server, self.state.ca_file.as_deref())?;
        let policy = self.policy();
        let mut error = report.error.clone();
        if let Err(problem) = &policy
            && self.state.min_version > 0
        {
            // The server sends a fresh copy, because the version below is zero.
            error = format!("{problem:#} {error}").trim().into();
        }
        let web = policy.as_ref().map_or(&[][..], |policy| &policy.web);
        if let Some(rule) = web.iter().find(|rule| !rule.unknown.is_empty()) {
            let problem = format!(
                "this version does not know the category {} in the web rule {}; update the agent",
                rule.unknown[0], rule.name
            );
            error = format!("{problem} {error}").trim().into();
        }
        let batch = Batch::next(self)?;
        let mut sites = Sites::load(&self.dir).unwrap_or_default();
        let had_sites = !sites.is_empty();
        sites.note(&batch.visited, Utc::now());
        let watches = policy.as_ref().is_ok_and(|policy| !policy.web.is_empty());
        let asked = if watches {
            sites.due(Utc::now())
        } else {
            vec![]
        };
        let dangerous = policy.as_ref().is_ok_and(|policy| {
            let mut rules = policy.web.iter();
            rules.any(|rule| rule.categories.contains(&Category::Dangerous))
        });
        let mut dangers = Dangers::load(&self.dir).unwrap_or_default();
        let folder = self.dir.join("requests");
        let requests = waiting_requests(&folder)?;
        let request = CheckinRequest {
            agent_version: VERSION.into(),
            applied_version: policy.as_ref().map_or(0, |policy| policy.version),
            applied_mode: policy.as_ref().ok().map(|policy| self.mode(Some(policy))),
            driver: report.driver.clone(),
            protection: report.protection.clone(),
            error,
            batch_seq: batch.seq,
            events: batch.events.clone(),
            fenced: batch.fenced.clone(),
            stored: batch.stored.clone(),
            connected: batch.connected.clone(),
            elevated: batch.elevated.clone(),
            browsed: batch.browsed.clone(),
            visited: batch.visited.clone(),
            sites: asked.clone(),
            dangers: dangerous.then_some(dangers.seen),
            open_requests: self
                .state
                .requests
                .iter()
                .filter(|(_, status)| *status == "pending")
                .map(|(id, _)| id.clone())
                .take(MAX_OPEN_REQUESTS)
                .collect(),
            requests,
        };
        let body = serde_json::to_vec(&request)?;

        // Saved before sending: a counter must never be used twice, even after
        // a crash.
        self.state.sequence += 1;
        self.save()?;
        let message = signing_input(
            "POST",
            PATH_CHECKIN,
            &self.state.device_id,
            self.state.sequence,
            &body,
        );
        let answer: CheckinResponse = client.call(
            PATH_CHECKIN,
            &[
                (HEADER_DEVICE, self.state.device_id.clone()),
                (HEADER_SEQUENCE, self.state.sequence.to_string()),
                (
                    HEADER_SIGNATURE,
                    BASE64_STANDARD.encode(self.key.sign_request(&message)),
                ),
            ],
            &body,
        )?;

        // Getting here shows that those rules leave a way to the server.
        if !report.network.is_empty() {
            self.state.proven_network.clone_from(&report.network);
        }
        self.state.gateway = answer.gateway;
        self.state.relays = answer.relays;
        batch.confirm(self)?;
        if had_sites || !sites.is_empty() {
            sites.learn(&asked, &answer.sites, Utc::now());
            sites.save(&self.dir)?;
        }
        for sent in &request.requests {
            self.state
                .requests
                .insert(sent.id.clone(), "pending".into());
        }
        for decided in answer.requests {
            if let Some(status) = self.state.requests.get_mut(&decided.id) {
                *status = decided.status;
            }
        }
        self.save()?;
        for sent in &request.requests {
            fs::remove_file(folder.join(format!("{}.json", sent.id)))
                .map_err(|error| anyhow!("remove a sent request: {error}"))?;
        }
        if let Some(envelope) = &answer.policy {
            self.accept(envelope)?;
        }
        let mut more = batch.more;
        if !dangerous {
            Dangers::forget(&self.dir)?;
        } else if let Some(change) = answer.dangers {
            more |= change.more;
            dangers.change(change);
            dangers.save(&self.dir)?;
        }
        if more {
            return Ok(Duration::from_secs(1));
        }
        Ok(Duration::from_secs(answer.poll_seconds.clamp(1, 86_400)))
    }
}
