use crate::{
    Result,
    bytes::Cursor,
    errors::kind,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase},
    },
};

/// DNS cookies, the data of the COOKIE option.
///
/// A client sends its cookie, with the server cookie when it knows one, and the server answers
/// with both, so that a client can tell a forged reply, and a server a query from a forged
/// address.
///
/// [RFC 7873 section 4](https://www.rfc-editor.org/rfc/rfc7873.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Cookie {
    /// The client cookie.
    pub client: [u8; 8],

    /// The server cookie, of 8 to 32 octets, or empty when a client does not know it.
    pub server: Vec<u8>,
}

impl Cookie {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::COOKIE;
}

impl OptionDataBase for Cookie {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        let mut client = [0u8; 8];
        client.copy_from_slice(c.slice(8)?);
        let server = c.slice(c.len())?;
        if !server.is_empty() && !(8..=32).contains(&server.len()) {
            return kind::BAD_OPTION_DATA.into();
        }
        Ok(Self {
            client,
            server: server.to_vec(),
        })
    }
}

impl OptionData for Cookie {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::EdnsOption;

    // Reads the data of a COOKIE option.
    fn read(data: &[u8]) -> Result<Cookie> {
        EdnsOption {
            code: EdnsOptionCode::COOKIE,
            data,
        }
        .data_as()
    }

    // Reads the client and server cookies of a COOKIE option. Simulates a
    // query that knows no server cookie, and responses with the shortest
    // and the longest server cookie.
    #[test]
    fn test_cookie() {
        let client = *b"\x01\x02\x03\x04\x05\x06\x07\x08";
        for server_len in [0, 8, 32] {
            // the client cookie followed by a server cookie of the length
            let mut data = client.to_vec();
            data.extend((0..server_len).map(|i| i as u8));

            // read the option and compare the cookies
            let cookie = read(&data).expect("failed to read the option");
            assert_eq!(cookie.client, client);
            assert_eq!(cookie.server, &data[8..]);
        }
    }

    // Refuses malformed COOKIE data. Simulates a client cookie cut short and
    // server cookies of lengths outside 8 to 32 octets.
    #[test]
    fn test_malformed() {
        // a client cookie of seven octets
        let err = read(&[0u8; 7]).expect_err("a short client cookie is read");
        assert_eq!(err.kind(), kind::END_OF_WINDOW);

        for len in [9, 15, 41] {
            // a server cookie of 1, 7 and 33 octets
            let err = read(&vec![0u8; len]).expect_err("a bad server cookie is read");
            assert_eq!(err.kind(), kind::BAD_OPTION_DATA, "length {len}");
        }
    }
}
