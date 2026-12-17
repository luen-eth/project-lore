#![forbid(unsafe_code)]

pub mod node;
pub mod protocol;
#[cfg(feature = "server")]
pub mod relay;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
