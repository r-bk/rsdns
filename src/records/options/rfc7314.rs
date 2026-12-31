use crate::{
    Result,
    bytes::Cursor,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase},
    },
};

/// An expire timer, the data of the EDNS EXPIRE option.
///
/// An authoritative server tells in it how long its copy of the zone stays valid. A query sends
/// the option empty, with no data to read.
///
/// [RFC 7314 section 3](https://www.rfc-editor.org/rfc/rfc7314.html#section-3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Expire {
    /// The seconds until the zone expires on the server: the SOA EXPIRE field on a primary server,
    /// and the expire timer on a secondary one.
    pub expire: u32,
}

impl Expire {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::EDNS_EXPIRE;
}

impl OptionDataBase for Expire {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        Ok(Self {
            expire: c.u32_be()?,
        })
    }
}

impl OptionData for Expire {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{errors::kind, records::EdnsOption};

    // Reads the data of an EDNS EXPIRE option.
    fn read(data: &[u8]) -> Result<Expire> {
        EdnsOption {
            code: EdnsOptionCode::EDNS_EXPIRE,
            data,
        }
        .data_as()
    }

    // Reads the expire timer of an EXPIRE option. Simulates the response of
    // a primary server of a zone that expires after two weeks.
    #[test]
    fn test_expire() {
        let expire = read(b"\x00\x12\x75\x00").expect("failed to read the option");
        assert_eq!(expire.expire, 1209600);
    }

    // Refuses EXPIRE data of other than four octets. Simulates the empty
    // option of a query, short data and data with an octet more.
    #[test]
    fn test_malformed() {
        for data in [&b""[..], b"\x00\x12\x75"] {
            // data shorter than the timer
            let err = read(data).expect_err("short data is read");
            assert_eq!(err.kind(), kind::END_OF_WINDOW);
        }

        // data longer than the timer
        let err = read(b"\x00\x12\x75\x00\x00").expect_err("long data is read");
        assert_eq!(err.kind(), kind::CURSOR_WINDOW);
    }
}
