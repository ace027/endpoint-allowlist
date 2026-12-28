//! The parts that only exist on Windows: the driver, the service, the pipe
//! people's commands arrive on, and the installer.

mod driver;
mod drives;
mod engines;
mod environment;
pub mod fences;
pub mod guard;
pub mod install;
pub mod known;
pub mod macros;
pub mod network;
mod notice;
pub mod people;
pub mod pipe;
mod place;
pub mod remote;
pub mod rights;
pub mod service;
pub mod storage;
mod temporary;
pub mod web;
