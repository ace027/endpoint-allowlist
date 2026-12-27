//! Keys and signatures. Everything is ECDSA P-256 with SHA-256.

use std::{fs::OpenOptions, io::Write, path::Path};

use anyhow::{Context, Result, anyhow, ensure};
use data_encoding::BASE32_NOPAD;
use p256::{
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer as _, Verifier as _},
    },
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding},
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::{
    policy::Bundle,
    remote::{Pass, Ticket},
};

// Each kind of signature covers a different prefix, so a signature made for one
// purpose can never be used for another.
const POLICY: &str = "endpoint-allowlist/policy/v1\n";
const RECOVERY: &str = "endpoint-allowlist/recovery/v1\n";
const UNLOCK: &str = "endpoint-allowlist/unlock/v1\n";
const REQUEST: &str = "endpoint-allowlist/request/v1\n";

/// Something short-lived that the server signs for one computer to show to another.
pub trait Paper: Serialize + DeserializeOwned {
    const PREFIX: &str;
}

impl Paper for Ticket {
    const PREFIX: &str = "endpoint-allowlist/ticket/v1\n";
}

impl Paper for Pass {
    const PREFIX: &str = "endpoint-allowlist/pass/v1\n";
}

fn with_purpose(purpose: &str, message: &[u8]) -> Vec<u8> {
    [purpose.as_bytes(), message].concat()
}

/// What a one-time code lets a person do at one computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    /// Stop blocking until the next policy.
    Recovery,
    /// Switch off tamper protection for a while, to repair or uninstall.
    Unlock,
}

impl Purpose {
    fn prefix(self) -> &'static str {
        match self {
            Self::Recovery => RECOVERY,
            Self::Unlock => UNLOCK,
        }
    }
}

/// A signed policy. The payload is kept as the exact bytes that were signed, so
/// nothing depends on JSON being written the same way twice.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub key_id: String,
    #[serde(with = "crate::base64_bytes")]
    pub payload: Vec<u8>,
    #[serde(with = "crate::base64_bytes")]
    pub signature: Vec<u8>,
}

#[derive(Clone)]
pub struct PrivateKey(SigningKey);

#[derive(Clone, Debug, PartialEq)]
pub struct PublicKey(VerifyingKey);

impl PrivateKey {
    pub fn generate() -> Self {
        Self(SigningKey::random(&mut OsRng))
    }

    /// Never overwrites: replacing a signing key by accident would cut off every
    /// enrolled computer.
    pub fn save_new(&self, path: &Path) -> Result<()> {
        let pem = self.0.to_pkcs8_pem(LineEnding::LF)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options
            .open(path)
            .with_context(|| format!("create {}", path.display()))?;
        file.write_all(pem.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let pem =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Ok(Self(SigningKey::from_pkcs8_pem(&pem)?))
    }

    /// As PKCS #8, for TLS with the same key. TLS signs under a prefix of its own, so
    /// its signatures never pass for one of those here.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_pkcs8_der()?.as_bytes().to_vec())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(*self.0.verifying_key())
    }

    pub fn sign_policy(&self, payload: Vec<u8>) -> Result<Envelope> {
        self.envelope(POLICY, payload)
    }

    fn envelope(&self, prefix: &str, payload: Vec<u8>) -> Result<Envelope> {
        let signature: Signature = self.0.sign(&with_purpose(prefix, &payload));
        Ok(Envelope {
            key_id: self.public().id()?,
            signature: signature.to_der().as_bytes().to_vec(),
            payload,
        })
    }

    pub fn sign_paper<P: Paper>(&self, paper: &P) -> Result<Envelope> {
        self.envelope(P::PREFIX, serde_json::to_vec(paper)?)
    }

    pub fn sign_request(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.0.sign(&with_purpose(REQUEST, message));
        signature.to_der().as_bytes().to_vec()
    }

    /// Makes a code a person can read out or type in. It is only a signature:
    /// the agent already knows the computer and challenge it must cover.
    pub fn sign_code(&self, purpose: Purpose, device_id: &str, challenge: &str) -> String {
        let message = format!("{device_id}\n{challenge}");
        let signature: Signature = self
            .0
            .sign(&with_purpose(purpose.prefix(), message.as_bytes()));
        let text = BASE32_NOPAD.encode(&signature.to_bytes());
        text.as_bytes()
            .chunks(5)
            .map(|group| std::str::from_utf8(group).expect("base32 is ASCII"))
            .collect::<Vec<_>>()
            .join("-")
    }
}

impl PublicKey {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        Ok(Self(VerifyingKey::from_public_key_der(der)?))
    }

    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_public_key_der()?.into_vec())
    }

    pub fn id(&self) -> Result<String> {
        Ok(hex::encode(&Sha256::digest(self.to_der()?)[..8]))
    }

    /// Checks the signature before looking inside the payload.
    pub fn open_policy(&self, envelope: &Envelope) -> Result<Bundle> {
        ensure!(
            self.signed(POLICY, envelope),
            "the policy signature is not valid"
        );
        Bundle::parse(&envelope.payload)
    }

    /// The same for a paper. Whether it is still good is for the caller to check.
    pub fn open_paper<P: Paper>(&self, envelope: &Envelope) -> Result<P> {
        ensure!(
            self.signed(P::PREFIX, envelope),
            "the server's signature is not valid"
        );
        Ok(serde_json::from_slice(&envelope.payload)?)
    }

    fn signed(&self, prefix: &str, envelope: &Envelope) -> bool {
        Signature::from_der(&envelope.signature).is_ok_and(|signature| {
            self.0
                .verify(&with_purpose(prefix, &envelope.payload), &signature)
                .is_ok()
        })
    }

    pub fn verify_request(&self, message: &[u8], signature: &[u8]) -> bool {
        Signature::from_der(signature).is_ok_and(|signature| {
            self.0
                .verify(&with_purpose(REQUEST, message), &signature)
                .is_ok()
        })
    }

    pub fn verify_code(
        &self,
        purpose: Purpose,
        device_id: &str,
        challenge: &str,
        code: &str,
    ) -> Result<()> {
        let clean: String = code
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let invalid = || anyhow!("that code is not valid for this computer, challenge and purpose");
        let raw = BASE32_NOPAD
            .decode(clean.as_bytes())
            .map_err(|_| invalid())?;
        let signature = Signature::from_slice(&raw).map_err(|_| invalid())?;
        let message = format!("{device_id}\n{challenge}");
        self.0
            .verify(
                &with_purpose(purpose.prefix(), message.as_bytes()),
                &signature,
            )
            .map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::policy::{Mode, SCHEMA};

    fn payload() -> Vec<u8> {
        serde_json::to_vec(&Bundle {
            schema: SCHEMA,
            group_id: "g".into(),
            version: 1,
            mode: Mode::Audit,
            protect: false,
            macros_off: false,
            issued_at: Utc::now(),
            rules: vec![],
            fences: vec![],
            storage: vec![],
            network: vec![],
            elevation: vec![],
            web: vec![],
            remote: vec![],
        })
        .unwrap()
    }

    #[test]
    fn a_policy_opens_only_with_the_right_key_and_bytes() {
        let key = PrivateKey::generate();
        let envelope = key.sign_policy(payload()).unwrap();
        assert!(key.public().open_policy(&envelope).is_ok());
        assert!(
            PrivateKey::generate()
                .public()
                .open_policy(&envelope)
                .is_err()
        );

        let mut changed = envelope.clone();
        let text = String::from_utf8(changed.payload).unwrap();
        changed.payload = text.replace("audit", "learning").into_bytes();
        assert!(key.public().open_policy(&changed).is_err());
    }

    #[test]
    fn a_signature_works_for_one_purpose_only() {
        let key = PrivateKey::generate();
        let mut envelope = key.sign_policy(payload()).unwrap();
        envelope.signature = key.sign_request(&envelope.payload);
        assert!(key.public().open_policy(&envelope).is_err());
    }

    #[test]
    fn a_code_fits_one_computer_challenge_and_purpose() {
        let key = PrivateKey::generate();
        let public = key.public();
        let code = key.sign_code(Purpose::Recovery, "dev_1", "c1");
        assert!(
            public
                .verify_code(Purpose::Recovery, "dev_1", "c1", &code)
                .is_ok()
        );
        let typed = format!(" {} ", code.to_lowercase().replace('-', " "));
        assert!(
            public
                .verify_code(Purpose::Recovery, "dev_1", "c1", &typed)
                .is_ok()
        );
        assert!(
            public
                .verify_code(Purpose::Recovery, "dev_2", "c1", &code)
                .is_err()
        );
        assert!(
            public
                .verify_code(Purpose::Recovery, "dev_1", "c2", &code)
                .is_err()
        );
        assert!(
            public
                .verify_code(Purpose::Recovery, "dev_1", "c1", "")
                .is_err()
        );
        assert!(
            public
                .verify_code(Purpose::Unlock, "dev_1", "c1", &code)
                .is_err()
        );
    }

    #[test]
    fn a_saved_key_is_never_replaced() {
        let path = std::env::temp_dir().join(format!("key-{}", crate::random_hex(8)));
        let key = PrivateKey::generate();
        key.save_new(&path).unwrap();
        assert!(PrivateKey::generate().save_new(&path).is_err());
        assert_eq!(PrivateKey::load(&path).unwrap().public(), key.public());
        std::fs::remove_file(path).unwrap();
    }
}
