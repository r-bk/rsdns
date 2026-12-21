//! Domain name types and utilities.

mod name;
pub use name::*;

cfg_any_client! {
    mod writer;
}
