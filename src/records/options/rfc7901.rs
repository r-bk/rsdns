use crate::{
    Result,
    bytes::Cursor,
    names::Name,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase, read_uncompressed_name},
    },
};

/// A closest trust point, the data of the CHAIN option.
///
/// A resolver names in it the lowest point of the DNSSEC chain that it has validated, and asks
/// for the rest of the chain down to the query name. A server answers with the lowest trust point
/// of the chain it sends.
///
/// [RFC 7901 section 4](https://www.rfc-editor.org/rfc/rfc7901.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Chain {
    /// The closest trust point, or `None` for an empty option, with which a server tells that it
    /// supports CHAIN or that it refuses to send the chain.
    pub closest_trust_point: Option<Name>,
}

impl Chain {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::CHAIN;
}

impl OptionDataBase for Chain {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        let closest_trust_point = if c.is_empty() {
            None
        } else {
            Some(read_uncompressed_name(c)?)
        };
        Ok(Self {
            closest_trust_point,
        })
    }
}

impl OptionData for Chain {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{errors::kind, records::EdnsOption};
    use std::str::FromStr;

    // Reads the data of a CHAIN option.
    fn read(data: &[u8]) -> Result<Chain> {
        EdnsOption {
            code: EdnsOptionCode::CHAIN,
            data,
        }
        .data_as()
    }

    // Reads the closest trust point of a CHAIN option. Simulates the trust
    // point of the example of RFC 7901 section 8.1, the root, and the empty
    // option of a server that supports CHAIN or refuses the chain.
    #[test]
    fn test_chain() {
        let cases: [(&[u8], Option<&str>); 3] = [
            (b"\x03com\x00", Some("com.")),
            (b"\x00", Some(".")),
            (b"", None),
        ];
        for (data, name) in cases {
            // read the option and compare the trust point
            let chain = read(data).expect("failed to read the option");
            let name = name.map(|n| Name::from_str(n).unwrap());
            assert_eq!(chain.closest_trust_point, name);
        }
    }

    // Refuses malformed CHAIN data. Simulates a name cut short, a
    // compression pointer, which RFC 7901 section 4 rules out, and an octet
    // past the name.
    #[test]
    fn test_malformed() {
        let cases: [(&[u8], _); 3] = [
            (b"\x03com", kind::END_OF_WINDOW),
            (b"\x03com\xc0\x00", kind::BAD_OPTION_DATA),
            (b"\x00\x00", kind::CURSOR_WINDOW),
        ];
        for (data, kind) in cases {
            // the data fails with the expected error kind
            let err = read(data).expect_err("malformed data is read");
            assert_eq!(err.kind(), kind, "data {data:x?}");
        }
    }
}
