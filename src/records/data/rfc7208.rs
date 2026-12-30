use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::{Type, data::Txt},
};

/// Sender Policy Framework.
///
/// [RFC 7208 section 14.1](https://www.rfc-editor.org/rfc/rfc7208.html#section-14.1)
///
/// RFC 7208 discontinued this record type: SPF policies are published as
/// [`Txt`] records, whose data format is identical.
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Spf {
    /// The character-strings of the record, at least one.
    pub strings: Vec<Vec<u8>>,
}

impl Spf {
    /// Returns the character-strings of the record concatenated without
    /// separators, the policy that
    /// [RFC 7208 section 3.3](https://www.rfc-editor.org/rfc/rfc7208.html#section-3.3)
    /// reads.
    pub fn text(&self) -> Vec<u8> {
        self.strings.concat()
    }
}

rr_data!(Spf, Type::SPF);

impl RrDataReader<Spf> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Spf> {
        let txt: Txt = self.read_rr_data(rd_len)?;
        Ok(Spf {
            strings: txt.strings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // Parses the SPF data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Spf> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // A record split into several character-strings keeps them apart, and
    // text() concatenates them with no separator added (RFC 7208 section
    // 3.3).
    #[test]
    fn test_multiple_strings() {
        let buf = b"\x07v=spf1 \x00\x04-all";
        let spf = read(buf, buf.len()).expect("failed to read SPF record data");
        assert_eq!(spf.strings, [b"v=spf1 ".to_vec(), vec![], b"-all".to_vec()]);
        assert_eq!(spf.text(), b"v=spf1 -all");
    }

    // An rdata without a character-string fails, as for a TXT record. The
    // bytes after the rdata stand for the next record of a message.
    #[test]
    fn test_no_strings() {
        let buf = b"\x07v=spf1 \x04-all";
        assert!(matches!(read(buf, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // A character-string whose length points past the end of the rdata,
    // followed by bytes that stand for the next record of a message.
    #[test]
    fn test_string_beyond_rdata() {
        // the string claims 11 octets, but the rdata length of 6 holds 5
        let buf = b"\x0bv=spf1 -all";
        assert!(matches!(read(buf, 6), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }
}
