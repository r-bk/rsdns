use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Geographical position.
///
/// [RFC 1712 section 3](https://www.rfc-editor.org/rfc/rfc1712.html#section-3),
/// [erratum 541](https://www.rfc-editor.org/errata/eid541)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Gpos {
    /// A character-string with the latitude in degrees, positive north of the equator, as a
    /// decimal number; this is not checked.
    pub latitude: Vec<u8>,

    /// A character-string with the longitude in degrees, positive east of the prime meridian,
    /// as a decimal number; this is not checked.
    pub longitude: Vec<u8>,

    /// A character-string with the altitude in meters above the mean sea level, as a decimal
    /// number; this is not checked.
    pub altitude: Vec<u8>,
}

rr_data!(Gpos, Type::GPOS);

impl RrDataReader<Gpos> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Gpos> {
        Ok(Gpos {
            latitude: self.read_character_string()?,
            longitude: self.read_character_string()?,
            altitude: self.read_character_string()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The GPOS rdata of -32.6882 116.8652 10.0, the example of RFC 1712
    // section 4, followed by the bytes of a valid GPOS record with three
    // empty strings, standing for the record that follows in a message. A
    // parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x08-32.6882\x08116.8652\x0410.0\x00\x00\x00";

    // The length of the GPOS rdata at the start of NEXT.
    const GPOS_LEN: usize = 23;

    // Parses the GPOS data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Gpos> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The three strings take the octets up to the rdata length, and none of
    // the octets past it.
    #[test]
    fn test_gpos() {
        let gpos = read(NEXT, GPOS_LEN).expect("failed to read GPOS record data");
        assert_eq!(
            gpos,
            Gpos {
                latitude: b"-32.6882".to_vec(),
                longitude: b"116.8652".to_vec(),
                altitude: b"10.0".to_vec(),
            }
        );
    }

    // Empty strings are read as they are, as BIND reads them.
    #[test]
    fn test_gpos_empty_strings() {
        // the three empty strings that follow the GPOS rdata of NEXT
        let gpos: Gpos = Cursor::with_pos(NEXT, GPOS_LEN)
            .read_rdata(3)
            .expect("failed to read GPOS record data");
        assert_eq!(gpos, Gpos::default());
    }

    // An rdata that ends before the third string, or inside it, fails.
    #[test]
    fn test_gpos_truncated() {
        for rd_len in [0, 18, GPOS_LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the third string fails.
    #[test]
    fn test_gpos_trailing_octet() {
        assert!(matches!(read(NEXT, GPOS_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }
}
