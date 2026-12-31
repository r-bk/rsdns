use crate::{
    Result,
    bytes::Cursor,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase},
    },
};

/// A long-lived query, the data of the LLQ option.
///
/// A client sets up and refreshes in it a query whose answer a server keeps sending as it
/// changes, and the server answers with the state of the query.
///
/// [RFC 8764 section 3.2](https://www.rfc-editor.org/rfc/rfc8764.html#section-3.2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct LongLivedQuery {
    /// The version of the LLQ protocol.
    pub version: u16,

    /// The LLQ operation, one of the LLQ opcodes of
    /// [RFC 8764 section 3.1](https://www.rfc-editor.org/rfc/rfc8764.html#section-3.1).
    pub opcode: u16,

    /// The LLQ error, one of the LLQ error codes of
    /// [RFC 8764 section 3.1](https://www.rfc-editor.org/rfc/rfc8764.html#section-3.1).
    pub error: u16,

    /// The identifier of the query.
    pub id: u64,

    /// The requested or granted life of the query, in seconds.
    pub lease: u32,
}

impl LongLivedQuery {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::LLQ;
}

impl OptionDataBase for LongLivedQuery {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        Ok(Self {
            version: c.u16_be()?,
            opcode: c.u16_be()?,
            error: c.u16_be()?,
            id: c.u64_be()?,
            lease: c.u32_be()?,
        })
    }
}

impl OptionData for LongLivedQuery {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{errors::kind, records::EdnsOption};

    // Reads the data of an LLQ option.
    fn read(data: &[u8]) -> Result<LongLivedQuery> {
        EdnsOption {
            code: EdnsOptionCode::LLQ,
            data,
        }
        .data_as()
    }

    // Reads the fields of an LLQ option. Simulates the Setup Challenge of a
    // server, which grants an hour to the query of the given identifier.
    #[test]
    fn test_long_lived_query() {
        let data = b"\x00\x01\x00\x01\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00\x0e\x10";
        let llq = read(data).expect("failed to read the option");
        assert_eq!(llq.version, 1);
        assert_eq!(llq.opcode, 1);
        assert_eq!(llq.error, 0);
        assert_eq!(llq.id, 0x0102030405060708);
        assert_eq!(llq.lease, 3600);
    }

    // Refuses LLQ data of other than 18 octets. Simulates no data, data cut
    // short in the lease, and data with an octet more.
    #[test]
    fn test_malformed() {
        for len in [0, 17] {
            // data shorter than the fields
            let err = read(&vec![0u8; len]).expect_err("short data is read");
            assert_eq!(err.kind(), kind::END_OF_WINDOW, "length {len}");
        }

        // data longer than the fields
        let err = read(&[0u8; 19]).expect_err("long data is read");
        assert_eq!(err.kind(), kind::CURSOR_WINDOW);
    }
}
