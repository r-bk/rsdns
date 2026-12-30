use super::rfc1035::Txt;
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Zone status information.
///
/// It has the format of [`Txt`].
///
/// [draft-reid-dnsext-zs-01 section 5](https://datatracker.ietf.org/doc/html/draft-reid-dnsext-zs-01#section-5),
/// which the template that IANA cites refers to
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Ninfo {
    /// The character-strings of the record, at least one.
    pub strings: Vec<Vec<u8>>,
}

impl Ninfo {
    /// Returns the character-strings of the record concatenated without
    /// separators.
    pub fn text(&self) -> Vec<u8> {
        self.strings.concat()
    }
}

rr_data!(Ninfo, Type::NINFO);

impl RrDataReader<Ninfo> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Ninfo> {
        let txt: Txt = self.read_rr_data(rd_len)?;
        Ok(Ninfo {
            strings: txt.strings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // Parses the NINFO data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Ninfo> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The character-strings are kept apart, as those of a TXT record, and
    // text() concatenates them.
    #[test]
    fn test_ninfo() {
        let ninfo =
            read(b"\x06closed\x0a until 9am", 18).expect("failed to read NINFO record data");
        assert_eq!(ninfo.strings, [b"closed".to_vec(), b" until 9am".to_vec()]);
        assert_eq!(ninfo.text(), b"closed until 9am");
    }

    // An rdata without a character-string fails, as for a TXT record, and so
    // does one whose character-string runs past the rdata.
    #[test]
    fn test_ninfo_truncated() {
        for rd_len in [0, 6] {
            let result = read(b"\x06closed", rd_len);
            assert!(matches!(result, Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }
}
