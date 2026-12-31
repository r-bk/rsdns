//! Various client implementations.
//!
//! *rsdns* is first and foremost an asynchronous DNS client. It supports two different
//! async runtimes: `tokio` and `smol`. Additionally, *rsdns* has a synchronous
//! client implemented using the Rust standard library's `std::net` primitives.
//! Each runtime has its own submodule named after the runtime: [`tokio`] and
//! [`smol`]. The synchronous client is implemented in the [`std`] submodule.
//!
//! All clients have exactly the same API. The set of functions is the same, while in
//! asynchronous clients the functions are `async`.
//!
//! Usually an application will use only one of the clients. Hence, none of them is enabled by
//! default. The crate features `net-tokio` and `net-smol` enable the async
//! clients for the corresponding runtime. `net-std` enables the synchronous client.
//! The `clients` module is enabled only if one of the client implementations is enabled.
//!
//! [`tokio`]: crate::clients::tokio
//! [`smol`]: crate::clients::smol
//! [`std`]: crate::clients::std
//! [`std::net`]: https://doc.rust-lang.org/std/net
//! [`clients`]: crate::clients

#[cfg(feature = "net-tokio")]
#[cfg_attr(docsrs, doc(cfg(feature = "net-tokio")))]
/// Client implementation with [`tokio`](https://docs.rs/tokio).
pub mod tokio;

#[cfg(feature = "net-smol")]
#[cfg_attr(docsrs, doc(cfg(feature = "net-smol")))]
/// Client implementation with [`smol`](https://docs.rs/smol).
pub mod smol;

#[cfg(feature = "net-std")]
#[cfg_attr(docsrs, doc(cfg(feature = "net-std")))]
/// Client implementation with [`std::net`](https://doc.rust-lang.org/std/net).
pub mod std;

mod config;
pub use config::*;

mod reply;

mod cookies;

mod query;
