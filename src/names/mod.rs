//! Domain name types and utilities.

mod name;
pub use name::*;

#[cfg(any(client, test))]
mod writer;
