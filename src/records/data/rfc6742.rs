use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Node identifier.
///
/// [RFC 6742 section 2.1](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nid {
    /// The preference of the record among the NID records of its owner. Lower values are
    /// preferred.
    pub preference: u16,

    /// The node identifier, with the syntax of an IPv6 interface identifier.
    pub node_id: u64,
}

rr_data!(Nid, Type::NID);

impl RrDataReader<Nid> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Nid> {
        Ok(Nid {
            preference: self.u16_be()?,
            node_id: self.u64_be()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The NID rdata of 10 0014:4fff:ff20:ee64, the first example of RFC 6742
    // section 2.1.3, followed by the bytes of a valid NID record, standing for
    // the record that follows in a message. A parser that ignores the rdata
    // length would read them.
    const NID_NEXT: &[u8] = b"\x00\x0a\x00\x14\x4f\xff\xff\x20\xee\x64\
        \x00\x14\x00\x15\x5f\xff\xff\x21\xee\x65";

    // The length of the NID rdata at the start of NID_NEXT.
    const NID_LEN: usize = 10;

    // Parses the NID data of the first rd_len bytes of buf.
    fn read_nid(buf: &[u8], rd_len: usize) -> Result<Nid> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the node identifier take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_nid() {
        let nid = read_nid(NID_NEXT, NID_LEN).expect("failed to read NID record data");
        assert_eq!(
            nid,
            Nid {
                preference: 10,
                node_id: 0x0014_4fff_ff20_ee64,
            }
        );
    }

    // An rdata that ends inside the preference or the node identifier fails.
    #[test]
    fn test_nid_truncated() {
        for rd_len in [0, 1, 2, NID_LEN - 1] {
            assert!(
                matches!(read_nid(NID_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the node identifier fails.
    #[test]
    fn test_nid_trailing_octet() {
        assert!(
            matches!(read_nid(NID_NEXT, NID_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }
}
