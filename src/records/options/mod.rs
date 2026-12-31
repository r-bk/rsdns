//! EDNS option data.
//!
//! [`EdnsOption::data_as`](crate::records::EdnsOption::data_as) reads the data of an option as
//! one of the types here.

use crate::{
    bytes::Cursor,
    errors::{Result, kind},
    names::{Name, NameBuf},
    records::EdnsOptionCode,
};
use std::{fmt::Debug, hash::Hash};

pub(crate) mod private {
    use crate::{bytes::Cursor, errors::Result};

    pub trait OptionDataBase {
        fn from_cursor(c: &mut Cursor<'_>) -> Result<Self>
        where
            Self: Sized;
    }
}

/// A marker trait for all EDNS option data types.
pub trait OptionData:
    private::OptionDataBase + Clone + Eq + PartialEq + Hash + Debug + Ord + PartialOrd
{
    /// The option code as associated constant.
    const CODE: EdnsOptionCode;
}

fn read_uncompressed_name(c: &mut Cursor<'_>) -> Result<Name> {
    let mut name = NameBuf::new();
    loop {
        match c.u8()? {
            0 => return Ok(name.finish()),
            len if len & 0xC0 != 0 => return kind::BAD_OPTION_DATA.into(),
            len => name.append_label(c.slice(len as usize)?)?,
        }
    }
}

mod rfc7314;
pub use rfc7314::*;

mod rfc7828;
pub use rfc7828::*;

mod rfc7871;
pub use rfc7871::*;

mod rfc7873;
pub use rfc7873::*;

mod rfc7901;
pub use rfc7901::*;

mod rfc8764;
pub use rfc8764::*;

mod rfc8914;
pub use rfc8914::*;

mod rfc9567;
pub use rfc9567::*;

mod rfc9660;
pub use rfc9660::*;

mod rfc9664;
pub use rfc9664::*;

mod rfc10029;
pub use rfc10029::*;
