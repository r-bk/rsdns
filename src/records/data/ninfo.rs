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
    /// The character-strings of the record, concatenated without separators.
    pub text: Vec<u8>,
}

rr_data!(Ninfo, Type::NINFO);

impl RrDataReader<Ninfo> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Ninfo> {
        let txt: Txt = self.read_rr_data(rd_len)?;
        Ok(Ninfo { text: txt.text })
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

    // The character-strings are concatenated, as those of a TXT record.
    #[test]
    fn test_ninfo() {
        let ninfo =
            read(b"\x06closed\x0a until 9am", 18).expect("failed to read NINFO record data");
        assert_eq!(ninfo.text, b"closed until 9am");
    }

    // A character-string whose length runs past the rdata fails.
    #[test]
    fn test_ninfo_truncated() {
        assert!(matches!(read(b"\x06closed", 6), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }
}
