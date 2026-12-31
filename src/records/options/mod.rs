//! EDNS option data.
//!
//! [`EdnsOption::data_as`](crate::records::EdnsOption::data_as) reads the data of an option as
//! one of the types here.

use crate::records::EdnsOptionCode;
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

mod rfc7314;
pub use rfc7314::*;

mod rfc7828;
pub use rfc7828::*;

mod rfc7871;
pub use rfc7871::*;

mod rfc7873;
pub use rfc7873::*;

mod rfc8914;
pub use rfc8914::*;
