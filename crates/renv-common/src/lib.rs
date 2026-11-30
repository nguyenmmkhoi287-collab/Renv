//! Core shared types, diagnostics, shell-free argument parsing, JSON serialization,
//! and cryptographic hashing for Renv.

pub mod args;
pub mod error;
pub mod json;
pub mod sha256;
pub mod types;

pub use args::split_args_no_shell;
pub use error::{RenvError, Result};
pub use json::ToJson;
pub use types::*;
