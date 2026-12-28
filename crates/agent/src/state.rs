//! What the agent keeps on disk, and the checks a policy must pass before use.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use proto::{
    policy::{Bundle, Mode},
    random_hex,
    sign::{Envelope, PrivateKey, PublicKey, Purpose},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub server: String,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// A throwaway test computer. Only these may ever block anything.
    pub lab: bool,
    pub device_id: String,
    pub group_id: String,
    pub policy_key: String,

    #[serde(default)]
    pub sequence: i64,
    #[serde(default)]
    pub batch_seq: i64,
    /// The newest policy ever accepted. Anything older is refused, so an old and
    /// looser policy cannot be put back.
    #[serde(default)]
    pub min_version: i64,

    #[serde(default)]
    pub challenge: Option<String>,
    /// The policy version that a recovery code switched to audit. A newer
    /// version ends the recovery.
    #[serde(default)]
    pub recovered_at: i64,
    /// The network rules under which this computer last reached the server, as
    /// `network::mark` names them.
    #[serde(default)]
    pub proven_network: String,

    /// Whether some rule makes this computer a gateway for access without a VPN.
    #[serde(default)]
    pub gateway: bool,
    /// The relays that computers go through for that.
    #[serde(default)]
    pub relays: Vec<String>,

    /// Status of each access request, by ID.
    #[serde(default)]
    pub requests: BTreeMap<String, String>,
}

pub struct Agent {
    pub dir: PathBuf,
    pub state: State,
    pub key: PrivateKey,
    pub policy_key: PublicKey,
}

/// Replaces a file in one step, so a crash leaves the old or the new contents
/// and never half of each.
pub fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    let temporary = path.with_file_name(format!(".tmp-{}", random_hex(8)));
    let write = || -> Result<()> {
        let mut file = File::create_new(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    };
    write()
        .inspect_err(|_| drop(fs::remove_file(&temporary)))
        .with_context(|| format!("write {}", path.display()))
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_file(path, &serde_json::to_vec(value)?)
}

/// `None` when the file does not exist.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .with_context(|| format!("read {}", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

/// Holds the agent folder's lock until dropped.
pub fn lock(dir: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .context("open the lock file")?;
    file.lock()?;
    Ok(file)
}

impl Agent {
    pub fn load(dir: &Path) -> Result<Self> {
        let state: State = read_json(&dir.join("state.json"))?
            .ok_or_else(|| anyhow!("this computer is not enrolled"))?;
        let policy_key =
            PublicKey::from_der(&hex::decode(&state.policy_key)?).context("read the policy key")?;
        Ok(Self {
            key: PrivateKey::load(&dir.join("device.key"))?,
            dir: dir.into(),
            state,
            policy_key,
        })
    }

    /// Runs `change` while no other agent process is changing the state. The
    /// state is loaded after taking the lock, so it is never an old copy.
    pub fn locked<T>(dir: &Path, change: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let _lock = lock(dir)?;
        change(&mut Self::load(dir)?)
    }

    pub fn save(&self) -> Result<()> {
        write_json(&self.dir.join("state.json"), &self.state)
    }

    /// Applies every rule a policy must pass before it is used.
    fn check(&self, envelope: &Envelope) -> Result<Bundle> {
        let bundle = self.policy_key.open_policy(envelope)?;
        ensure!(
            bundle.group_id == self.state.group_id,
            "the policy is for a different group"
        );
        ensure!(
            bundle.version >= self.state.min_version,
            "policy version {} is older than version {}, which was already accepted",
            bundle.version,
            self.state.min_version
        );
        Ok(bundle)
    }

    /// Loads the saved policy and checks it again, because the file may have
    /// been changed since it arrived.
    pub fn policy(&self) -> Result<Bundle> {
        let envelope = read_json(&self.dir.join("policy.json"))?
            .ok_or_else(|| anyhow!("no policy has arrived yet"))?;
        self.check(&envelope)
    }

    pub fn accept(&mut self, envelope: &Envelope) -> Result<()> {
        let bundle = self.check(envelope).context("the new policy was refused")?;
        // The policy file goes first. If we stop between the two writes, the
        // policy is newer than `min_version`, which is harmless; the reverse
        // would reject it.
        write_json(&self.dir.join("policy.json"), envelope)?;
        self.state.min_version = bundle.version;
        if bundle.version > self.state.recovered_at {
            self.state.recovered_at = 0;
        }
        self.save()
    }

    /// What this agent will really do, which can be milder than the policy.
    /// Without a policy it can trust, it never blocks.
    pub fn mode(&self, policy: Option<&Bundle>) -> Mode {
        let Some(policy) = policy else {
            return Mode::Audit;
        };
        let recovered = policy.version <= self.state.recovered_at;
        if !self.state.lab || recovered {
            return policy.mode.min(Mode::Audit);
        }
        policy.mode
    }

    /// Starts an offline recovery or unlock. Returns the device ID and the challenge.
    pub fn challenge(dir: &Path) -> Result<(String, String)> {
        Self::locked(dir, |agent| {
            let challenge = random_hex(8);
            agent.state.challenge = Some(challenge.clone());
            agent.save()?;
            Ok((agent.state.device_id.clone(), challenge))
        })
    }

    /// Accepts a code once. It needs no network and no clock.
    pub fn use_code(dir: &Path, purpose: Purpose, code: &str) -> Result<()> {
        Self::locked(dir, |agent| {
            let Some(challenge) = &agent.state.challenge else {
                bail!("run the challenge command first");
            };
            agent
                .policy_key
                .verify_code(purpose, &agent.state.device_id, challenge, code)?;
            agent.state.challenge = None;
            if purpose == Purpose::Recovery {
                agent.state.recovered_at = agent.state.min_version.max(1);
            }
            agent.save()
        })
    }
}
