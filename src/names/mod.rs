//! Domain name types and utilities.

mod name;
pub use name::*;

mod utils;
pub(crate) use utils::*;

cfg_any_client! {
    mod writer;
}
