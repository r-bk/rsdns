use crate::{
    Result,
    bytes::Cursor,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase},
    },
};

/// An idle timeout, the data of the edns-tcp-keepalive option.
///
/// A server tells in it how long it keeps an idle TCP connection open. A query sends the option
/// empty, with no data to read.
///
/// [RFC 7828 section 3.1](https://www.rfc-editor.org/rfc/rfc7828.html#section-3.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct TcpKeepalive {
    /// The idle timeout, in units of 100 milliseconds.
    pub timeout: u16,
}

impl TcpKeepalive {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::EDNS_TCP_KEEPALIVE;
}

impl OptionDataBase for TcpKeepalive {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        Ok(Self {
            timeout: c.u16_be()?,
        })
    }
}

impl OptionData for TcpKeepalive {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{errors::kind, records::EdnsOption};

    // Reads the data of an edns-tcp-keepalive option.
    fn read(data: &[u8]) -> Result<TcpKeepalive> {
        EdnsOption {
            code: EdnsOptionCode::EDNS_TCP_KEEPALIVE,
            data,
        }
        .data_as()
    }

    // Reads the timeout of a keepalive option. Simulates a response that
    // keeps the connection open for 30 seconds.
    #[test]
    fn test_tcp_keepalive() {
        let keepalive = read(b"\x01\x2c").expect("failed to read the option");
        assert_eq!(keepalive.timeout, 300);
    }

    // Refuses keepalive data of other than two octets. Simulates the empty
    // option of a query, short data and data with an octet more.
    #[test]
    fn test_malformed() {
        for data in [&b""[..], b"\x01"] {
            // data shorter than the timeout
            let err = read(data).expect_err("short data is read");
            assert_eq!(err.kind(), kind::END_OF_WINDOW);
        }

        // data longer than the timeout
        let err = read(b"\x01\x2c\x00").expect_err("long data is read");
        assert_eq!(err.kind(), kind::CURSOR_WINDOW);
    }
}
