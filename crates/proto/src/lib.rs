//! Shared by the server and the agent, so both judge a file the same way.

pub mod elevation;
pub mod fence;
pub mod network;
pub mod policy;
pub mod remote;
pub mod sign;
pub mod storage;
pub mod web;
pub mod wire;

use rand::{RngCore, rngs::OsRng};

/// Random hex from the operating system.
pub fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

/// Lets byte strings travel as base64 inside JSON.
pub(crate) mod base64_bytes {
    use base64::{Engine, prelude::BASE64_STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64_STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        BASE64_STANDARD.decode(text).map_err(D::Error::custom)
    }
}
