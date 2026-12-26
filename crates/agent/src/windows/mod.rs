//! The parts that only exist on Windows: the driver, the service, the pipe
//! people's commands arrive on, and the installer.

mod driver;
pub mod fences;
pub mod guard;
pub mod install;
pub mod known;
pub mod pipe;
pub mod service;
