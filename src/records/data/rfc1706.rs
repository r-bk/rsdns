use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// NSAP address.
///
/// [RFC 1706 section 5](https://www.rfc-editor.org/rfc/rfc1706.html#section-5)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nsap {
    /// The NSAP address, at least one octet.
    /// Its encoding is that of the address fields of CLNP; this is not checked.
    pub address: Vec<u8>,
}

rr_data!(Nsap, Type::NSAP);

impl RrDataReader<Nsap> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Nsap> {
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let address_len = self.len();
        let address = self.slice(address_len)?.to_vec();
        Ok(Nsap { address })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The NSAP of the example of RFC 1706 section 5, followed by the bytes of
    // a valid NSAP record, standing for the record that follows in a message.
    // A parser that ignores the rdata length would read them.
    const NEXT: &[u8] =
        b"\x39\x84\x0f\x80\x00\x5a\x00\x00\x00\x00\x01\xe1\x37\x08\x00\x20\x10\x72\x6e\x00\x47";

    // Parses the NSAP data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Nsap> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 holds no address.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The address takes the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_address_ends_with_rdata() {
        for rd_len in [1, 20] {
            let nsap = read(NEXT, rd_len).expect("failed to read NSAP record data");
            assert_eq!(nsap.address, NEXT[..rd_len]);
        }
    }
}
