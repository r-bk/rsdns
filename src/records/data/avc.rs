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
    /// The character-strings of the record, at least one.
    pub strings: Vec<Vec<u8>>,
}

impl Avc {
    /// Returns the character-strings of the record concatenated without
    /// separators.
    pub fn text(&self) -> Vec<u8> {
        self.strings.concat()
    }
}

rr_data!(Avc, Type::AVC);

impl RrDataReader<Avc> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Avc> {
        let txt: Txt = self.read_rr_data(rd_len)?;
        Ok(Avc {
            strings: txt.strings,
        })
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

    // The character-strings are kept apart, as those of a TXT record, and
    // text() concatenates them.
    #[test]
    fn test_avc() {
        let avc = read(b"\x10app-name:example\x0e|app-class:OAM", 32)
            .expect("failed to read AVC record data");
        assert_eq!(
            avc.strings,
            [b"app-name:example".to_vec(), b"|app-class:OAM".to_vec()]
        );
        assert_eq!(avc.text(), b"app-name:example|app-class:OAM");
    }

    // An rdata without a character-string fails, as for a TXT record, and so
    // does one whose character-string runs past the rdata.
    #[test]
    fn test_avc_truncated() {
        for rd_len in [0, 16] {
            let result = read(b"\x10app-name:example", rd_len);
            assert!(matches!(result, Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }
}
