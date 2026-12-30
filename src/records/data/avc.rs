use super::rfc1035::Txt;
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Application visibility and control, metadata about an application.
///
/// It has the format of [`Txt`].
///
/// [The template that IANA cites](https://www.iana.org/assignments/dns-parameters/AVC/avc-completed-template)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Avc {
    /// The character-strings of the record, concatenated without separators.
    pub text: Vec<u8>,
}

rr_data!(Avc, Type::AVC);

impl RrDataReader<Avc> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Avc> {
        let txt: Txt = self.read_rr_data(rd_len)?;
        Ok(Avc { text: txt.text })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // Parses the AVC data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Avc> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The character-strings are concatenated, as those of a TXT record.
    #[test]
    fn test_avc() {
        let avc = read(b"\x10app-name:example\x0e|app-class:OAM", 32)
            .expect("failed to read AVC record data");
        assert_eq!(avc.text, b"app-name:example|app-class:OAM");
    }

    // A character-string whose length runs past the rdata fails.
    #[test]
    fn test_avc_truncated() {
        assert!(
            matches!(read(b"\x10app-name:example", 16), Err(e) if e.kind() == kind::END_OF_WINDOW)
        );
    }
}
