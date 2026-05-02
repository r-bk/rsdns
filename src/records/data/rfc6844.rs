use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Certification Authority Authorization.
///
/// [RFC 6844](https://www.rfc-editor.org/rfc/rfc6844.html)
/// (obsoleted by [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659.html);
/// the wire format is unchanged).
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Caa {
    /// Flags octet. Bit 0 (mask `0x80`) is the Issuer Critical flag;
    /// the other bits are reserved.
    pub flags: u8,

    /// The property tag, e.g. `issue`, `issuewild`, `iodef`.
    /// ASCII alphanumeric. RFC 6844 requires at least 1 octet and recommends
    /// at most 15; neither limit is checked.
    pub tag: Vec<u8>,

    /// The property value. Format depends on `tag`.
    pub value: Vec<u8>,
}

rr_data!(Caa, Type::CAA);

impl RrDataReader<Caa> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Caa> {
        self.window(rd_len)?;
        let flags = self.u8()?;
        let tag_len = self.u8()? as usize;
        let tag = self.slice(tag_len)?.to_vec();
        let value_len = self.len();
        let value = self.slice(value_len)?.to_vec();
        self.close_window()?;
        Ok(Caa { flags, tag, value })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    // Every buffer below carries the bytes of a valid `issue` record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x05issueletsencrypt.org";

    // Parses the CAA data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Caa> {
        Cursor::new(buf).read_rr_data(rd_len)
    }

    // An rdata of length 0 has no room for the flags octet.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(Error::EndOfWindow)));
    }

    // An rdata of length 1 holds the flags octet but not the tag length.
    #[test]
    fn test_no_tag_length() {
        assert!(matches!(read(NEXT, 1), Err(Error::EndOfWindow)));
    }

    // The tag length points past the end of the rdata.
    #[test]
    fn test_tag_beyond_rdata() {
        // flags 0, tag length 9, but only the 5 octets of "issue" fit in the
        // rdata length of 7
        let mut buf = NEXT.to_vec();
        buf[1] = 9;
        assert!(matches!(read(&buf, 7), Err(Error::EndOfWindow)));
    }

    // A record whose tag ends the rdata has an empty value.
    #[test]
    fn test_empty_value() {
        // rdata length 7 covers flags, tag length and "issue" only
        let caa = read(NEXT, 7).expect("failed to read CAA record data");
        assert_eq!(
            caa,
            Caa {
                flags: 0,
                tag: b"issue".to_vec(),
                value: Vec::new(),
            }
        );
    }
}
