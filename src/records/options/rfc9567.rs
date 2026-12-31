use crate::{
    Result,
    bytes::Cursor,
    names::Name,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase, read_uncompressed_name},
    },
};

/// An agent domain, the data of the Report-Channel option.
///
/// An authoritative server tells in it where a resolver reports the errors it finds in the
/// server's zones.
///
/// [RFC 9567 section 5](https://www.rfc-editor.org/rfc/rfc9567.html#section-5)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ReportChannel {
    /// The domain of the agent that receives the reports.
    pub agent_domain: Name,
}

impl ReportChannel {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::REPORT_CHANNEL;
}

impl OptionDataBase for ReportChannel {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        Ok(Self {
            agent_domain: read_uncompressed_name(c)?,
        })
    }
}

impl OptionData for ReportChannel {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{errors::kind, records::EdnsOption};
    use std::str::FromStr;

    // Reads the data of a Report-Channel option.
    fn read(data: &[u8]) -> Result<ReportChannel> {
        EdnsOption {
            code: EdnsOptionCode::REPORT_CHANNEL,
            data,
        }
        .data_as()
    }

    // Reads the agent domain of a Report-Channel option. Simulates the agent
    // domain of the example of RFC 9567 section 4.1, and the root, which a
    // server must not send but a resolver must handle.
    #[test]
    fn test_report_channel() {
        let cases: [(&[u8], &str); 2] = [
            (
                b"\x03a01\x0cagent-domain\x07example\x00",
                "a01.agent-domain.example.",
            ),
            (b"\x00", "."),
        ];
        for (data, name) in cases {
            // read the option and compare the name
            let rc = read(data).expect("failed to read the option");
            assert_eq!(rc.agent_domain, Name::from_str(name).unwrap());
        }
    }

    // Refuses malformed Report-Channel data. Simulates no data, a name cut
    // short, a compression pointer, which RFC 9567 section 5 rules out, an
    // invalid label type, an octet past the name, and a name of more than
    // 255 octets.
    #[test]
    fn test_malformed() {
        // five labels of 63 octets, 321 octets with the root
        let mut long = [b"\x3f".as_slice(), &[b'a'; 63]].concat().repeat(5);
        long.push(0);

        let cases: [(&[u8], _); 7] = [
            (b"", kind::END_OF_WINDOW),
            (b"\x07example", kind::END_OF_WINDOW),
            (b"\xc0\x00", kind::BAD_OPTION_DATA),
            (b"\x05agent\xc0\x00", kind::BAD_OPTION_DATA),
            (b"\x40", kind::BAD_OPTION_DATA),
            (b"\x00\x00", kind::CURSOR_WINDOW),
            (&long, kind::NAME_TOO_LONG),
        ];
        for (data, kind) in cases {
            // the data fails with the expected error kind
            let err = read(data).expect_err("malformed data is read");
            assert_eq!(err.kind(), kind, "data {data:x?}");
        }
    }
}
