use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};

/// X.400 mail mapping information.
///
/// [RFC 2163 section 4](https://www.rfc-editor.org/rfc/rfc2163.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Px {
    /// The preference of the record among the PX records of its owner. Lower values are
    /// preferred.
    pub preference: u16,

    /// The RFC 822 part of the mapping, a mail domain.
    pub map822: Name,

    /// The X.400 part of the mapping, written as a domain name.
    pub mapx400: Name,
}

rr_data!(Px, Type::PX);

impl RrDataReader<Px> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Px> {
        Ok(Px {
            preference: self.u16_be()?,
            map822: self.read()?,
            mapx400: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The PX rdata of 10 net2.it. PRMD-net2.ADMD-p400.C-it., the example of
    // RFC 2163 section 4.1, followed by the bytes of a valid PX record with
    // two root names, standing for the record that follows in a message. A
    // parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x0a\x04net2\x02it\x00\
        \x09PRMD-net2\x09ADMD-p400\x04C-it\x00\
        \x00\x0a\x00\x00";

    // The length of the PX rdata at the start of NEXT.
    const PX_LEN: usize = 37;

    // Parses the PX data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Px> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the two names take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_px() {
        let px = read(NEXT, PX_LEN).expect("failed to read PX record data");
        assert_eq!(
            px,
            Px {
                preference: 10,
                map822: Name::from_str("net2.it.").unwrap(),
                mapx400: Name::from_str("PRMD-net2.ADMD-p400.C-it.").unwrap(),
            }
        );
    }

    // An rdata that ends inside the preference, before the second name or
    // inside it fails.
    #[test]
    fn test_px_truncated() {
        for rd_len in [0, 1, 11, PX_LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the second name fails.
    #[test]
    fn test_px_trailing_octet() {
        assert!(matches!(read(NEXT, PX_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // Names compressed into pointers to a name earlier in the message are
    // read, as RFC 3597 section 4 asks a receiver to do for PX.
    #[test]
    fn test_px_compressed_names() {
        // net2.it. at offset 0, then a PX rdata whose names end with a
        // pointer to it
        let buf = b"\x04net2\x02it\x00\x00\x0a\x02ab\xc0\x00\x09PRMD-net2\xc0\x00";

        // the rdata starts after net2.it. and ends with the second pointer
        let px: Px = Cursor::with_pos(buf, 9)
            .read_rdata(19)
            .expect("failed to read PX record data");
        assert_eq!(
            px,
            Px {
                preference: 10,
                map822: Name::from_str("ab.net2.it.").unwrap(),
                mapx400: Name::from_str("PRMD-net2.net2.it.").unwrap(),
            }
        );
    }
}
