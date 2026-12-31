use crate::{
    Result,
    bytes::Cursor,
    errors::kind,
    records::{
        EdnsOptionCode, Type,
        options::{OptionData, private::OptionDataBase},
    },
};

/// The answered query types, the data of the MQTYPE-Response option.
///
/// A client asks with the MQTYPE-Query option for more types of the query name in one query. A
/// server answers with this option, which lists the types whose records the response holds in
/// full, besides the type of the question.
///
/// [RFC 10029 section 3.1](https://www.rfc-editor.org/rfc/rfc10029.html#section-3.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct MqtypeResponse {
    /// The data types answered, each at most once, in the order of the option. It may be empty.
    pub types: Vec<Type>,
}

impl MqtypeResponse {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::MQTYPE_RESPONSE;
}

impl OptionDataBase for MqtypeResponse {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        let mut types = Vec::with_capacity(c.len() / 2);
        while !c.is_empty() {
            let t = Type::from(c.u16_be()?);
            if !t.is_data_type() {
                return kind::BAD_OPTION_DATA.into();
            }
            types.push(t);
        }
        let mut sorted = types.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            return kind::BAD_OPTION_DATA.into();
        }
        Ok(Self { types })
    }
}

impl OptionData for MqtypeResponse {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::EdnsOption;

    // Reads the data of an MQTYPE-Response option.
    fn read(data: &[u8]) -> Result<MqtypeResponse> {
        EdnsOption {
            code: EdnsOptionCode::MQTYPE_RESPONSE,
            data,
        }
        .data_as()
    }

    // Reads the types of an MQTYPE-Response option. Simulates the AAAA and
    // HTTPS records answered with an A query, a type above the meta range,
    // and the empty list of a server that answered no other type.
    #[test]
    fn test_mqtype_response() {
        let cases: [(&[u8], &[Type]); 3] = [
            (b"\x00\x1c\x00\x41", &[Type::AAAA, Type::HTTPS]),
            (b"\x01\x00", &[Type::from(256)]),
            (b"", &[]),
        ];
        for (data, types) in cases {
            // read the option and compare the types
            let mqtype = read(data).expect("failed to read the option");
            assert_eq!(mqtype.types, types);
        }
    }

    // Refuses malformed MQTYPE-Response data. Simulates a type cut short, a
    // duplicate type, which RFC 10029 section 3.5 makes invalid, and the
    // types that are not data types, which section 3.1 rules out: 0, a
    // meta type and a reserved type.
    #[test]
    fn test_malformed() {
        let cases: [(&[u8], _); 5] = [
            (b"\x00\x1c\x00", kind::END_OF_WINDOW),
            (b"\x00\x1c\x00\x41\x00\x1c", kind::BAD_OPTION_DATA),
            (b"\x00\x00", kind::BAD_OPTION_DATA),
            (b"\x00\xff", kind::BAD_OPTION_DATA),
            (b"\xf0\x00", kind::BAD_OPTION_DATA),
        ];
        for (data, kind) in cases {
            // the data fails with the expected error kind
            let err = read(data).expect_err("malformed data is read");
            assert_eq!(err.kind(), kind, "data {data:x?}");
        }
    }
}
