//! Lets two computers talk that can both only dial out.
//!
//! A gateway keeps a connection to the relay and waits there. When a caller comes, the
//! relay tells the gateway, which dials in once more, and from then on the relay copies
//! bytes between the two. Those bytes are a TLS connection of their own between the two
//! computers, so the relay learns who talks to whom, when and how much, and nothing else.

pub mod link;
mod serve;

pub use serve::{Limits, Relay};
