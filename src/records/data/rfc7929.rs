use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// OpenPGP public key.
///
/// [RFC 7929 section 2](https://www.rfc-editor.org/rfc/rfc7929.html#section-2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Openpgpkey {
    /// The OpenPGP Transferable Public Key of the email address, at least one octet.
    /// Its format is that of RFC 9580 section 10.1; this is not checked.
    pub public_key: Vec<u8>,
}

rr_data!(Openpgpkey, Type::OPENPGPKEY);

impl RrDataReader<Openpgpkey> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Openpgpkey> {
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let key_len = self.len();
        let public_key = self.slice(key_len)?.to_vec();
        Ok(Openpgpkey { public_key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every buffer below carries the bytes of a valid OPENPGPKEY record past
    // the rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x98\x33\x04\x01\x02";

    // Parses the OPENPGPKEY data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Openpgpkey> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 holds no key.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The key takes the octets up to the rdata length, and none of the octets
    // past it.
    #[test]
    fn test_public_key_ends_with_rdata() {
        for rd_len in [1, 3] {
            let key = read(NEXT, rd_len).expect("failed to read OPENPGPKEY record data");
            assert_eq!(key.public_key, NEXT[..rd_len]);
        }
    }
}
