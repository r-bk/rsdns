use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Kitchen sink, data of a structure that its coding names.
///
/// [draft-eastlake-kitchen-sink-02 section 2](https://datatracker.ietf.org/doc/html/draft-eastlake-kitchen-sink-02#section-2),
/// which IANA cites
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Sink {
    /// The general structure of the data, such as 65 for MIME structured data.
    pub coding: u8,

    /// More information on the data, which depends on `coding`, such as the content transfer
    /// encoding of MIME structured data.
    pub subcoding: u8,

    /// The data, possibly empty. Its structure depends on `coding` and `subcoding`;
    /// this is not checked.
    pub data: Vec<u8>,
}

rr_data!(Sink, Type::SINK);

impl RrDataReader<Sink> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Sink> {
        let coding = self.u8()?;
        let subcoding = self.u8()?;
        let data_len = self.len();
        Ok(Sink {
            coding,
            subcoding,
            data: self.slice(data_len)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The SINK rdata of coding 66, text tagged data, and subcoding 1, ASCII,
    // with the tag "tag" and the text "value", followed by the bytes of a
    // valid SINK record, standing for the record that follows in a message.
    // The data runs to the end of the rdata, so a parser that ignores the
    // rdata length would read them as data.
    const NEXT: &[u8] = b"\x42\x01\x03tag\x05value\x40\x00";

    // The length of the SINK rdata at the start of NEXT.
    const LEN: usize = 12;

    // Parses the SINK data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Sink> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The coding, the subcoding and the data take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_sink() {
        let sink = read(NEXT, LEN).expect("failed to read SINK record data");
        assert_eq!(
            sink,
            Sink {
                coding: 66,
                subcoding: 1,
                data: b"\x03tag\x05value".to_vec(),
            }
        );
    }

    // Coding 64, DNS records, with subcoding 0 holds no record, and so no
    // data.
    #[test]
    fn test_sink_empty_data() {
        // the record that follows the SINK rdata of NEXT
        let sink: Sink = Cursor::with_pos(NEXT, LEN)
            .read_rdata(2)
            .expect("failed to read SINK record data");
        assert_eq!(sink.coding, 64);
        assert_eq!(sink.subcoding, 0);
        assert!(sink.data.is_empty());
    }

    // An rdata that ends before the coding or the subcoding fails.
    #[test]
    fn test_sink_truncated() {
        for rd_len in [0, 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }
}
