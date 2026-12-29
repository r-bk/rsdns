use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// Uniform resource identifier.
///
/// [RFC 7553 section 4](https://www.rfc-editor.org/rfc/rfc7553.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Uri {
    /// The priority of the target. A client tries the targets of the lowest priority first.
    pub priority: u16,

    /// The relative weight of the target among the targets of the same priority. A client picks
    /// a target of greater weight with greater probability.
    pub weight: u16,

    /// The URI of the target, at least one octet.
    /// Its syntax is that of RFC 3986; this is not checked.
    pub target: Vec<u8>,
}

rr_data!(Uri, Type::URI);

impl RrDataReader<Uri> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Uri> {
        let priority = self.u16_be()?;
        let weight = self.u16_be()?;
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let target_len = self.len();
        let target = self.slice(target_len)?.to_vec();
        Ok(Uri {
            priority,
            weight,
            target,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every buffer below carries the bytes of a valid URI record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x0a\x00\x01ftp://ftp1.example.com/public";

    // Parses the URI data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Uri> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the priority.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 4 holds the priority and the weight, but no target.
    #[test]
    fn test_no_target() {
        assert!(matches!(read(NEXT, 4), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The target takes the octets after the weight up to the rdata length, and
    // none of the octets past it.
    #[test]
    fn test_target_ends_with_rdata() {
        // rdata lengths 5 and 10 cover the targets f and ftp://
        for (rd_len, target) in [(5, &b"f"[..]), (10, b"ftp://")] {
            let uri = read(NEXT, rd_len).expect("failed to read URI record data");
            assert_eq!(
                uri,
                Uri {
                    priority: 10,
                    weight: 1,
                    target: target.to_vec(),
                }
            );
        }
    }
}
