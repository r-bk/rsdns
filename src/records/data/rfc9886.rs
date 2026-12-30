use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// Hierarchical host identity tag.
///
/// [RFC 9886 section 5.1](https://www.rfc-editor.org/rfc/rfc9886.html#section-5.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Hhit {
    /// The CBOR encoding of the entity type, the abbreviation of the HID and the registration
    /// certificate of the owner, at least one octet; the encoding is not checked.
    pub data: Vec<u8>,
}

rr_data!(Hhit, Type::HHIT);

impl RrDataReader<Hhit> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Hhit> {
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let data_len = self.len();
        Ok(Hhit {
            data: self.slice(data_len)?.to_vec(),
        })
    }
}

/// UAS broadcast remote identification.
///
/// [RFC 9886 section 5.2](https://www.rfc-editor.org/rfc/rfc9886.html#section-5.2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Brid {
    /// The CBOR encoding of the broadcast remote identification of the owner, at least one
    /// octet; the encoding is not checked.
    pub data: Vec<u8>,
}

rr_data!(Brid, Type::BRID);

impl RrDataReader<Brid> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Brid> {
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let data_len = self.len();
        Ok(Brid {
            data: self.slice(data_len)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The HHIT rdata of the CBOR array [16, "000A 0014", h'0102'], followed by
    // the bytes of a valid HHIT record, standing for the record that follows
    // in a message. The data runs to the end of the rdata, so a parser that
    // ignores the rdata length would read them as data.
    const HHIT_NEXT: &[u8] = b"\x83\x10\x69000A 0014\x42\x01\x02\x83\x11\x40\x40";

    // The length of the HHIT rdata at the start of HHIT_NEXT.
    const HHIT_LEN: usize = 15;

    // Parses the HHIT data of the first rd_len bytes of buf.
    fn read_hhit(buf: &[u8], rd_len: usize) -> Result<Hhit> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The data takes the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_hhit() {
        let hhit = read_hhit(HHIT_NEXT, HHIT_LEN).expect("failed to read HHIT record data");
        assert_eq!(hhit.data, HHIT_NEXT[..HHIT_LEN]);
    }

    // An empty rdata holds no CBOR encoding and fails.
    #[test]
    fn test_hhit_empty() {
        assert!(matches!(read_hhit(HHIT_NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The BRID rdata of the CBOR map {0: 1, 1: [[1, h'01']]}, followed by the
    // bytes of a valid BRID record, standing for the record that follows in a
    // message. The data runs to the end of the rdata, so a parser that
    // ignores the rdata length would read them as data.
    const BRID_NEXT: &[u8] = b"\xa2\x00\x01\x01\x81\x82\x01\x41\x01\xa1\x00\x02";

    // The length of the BRID rdata at the start of BRID_NEXT.
    const BRID_LEN: usize = 9;

    // Parses the BRID data of the first rd_len bytes of buf.
    fn read_brid(buf: &[u8], rd_len: usize) -> Result<Brid> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The data takes the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_brid() {
        let brid = read_brid(BRID_NEXT, BRID_LEN).expect("failed to read BRID record data");
        assert_eq!(brid.data, BRID_NEXT[..BRID_LEN]);
    }

    // An empty rdata holds no CBOR encoding and fails.
    #[test]
    fn test_brid_empty() {
        assert!(matches!(read_brid(BRID_NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }
}
