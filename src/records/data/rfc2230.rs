use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};

/// Key exchanger.
///
/// [RFC 2230 section 3.1](https://www.rfc-editor.org/rfc/rfc2230.html#section-3.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Kx {
    /// The preference of the record among the KX records of its owner. Lower values are
    /// preferred.
    pub preference: u16,

    /// The name of a host that provides key exchange for the owner.
    pub exchanger: Name,
}

rr_data!(Kx, Type::KX);

impl RrDataReader<Kx> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Kx> {
        Ok(Kx {
            preference: self.u16_be()?,
            exchanger: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The KX rdata of 10 kx.example.net., followed by the bytes of a valid KX
    // record with the root name, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x0a\x02kx\x07example\x03net\x00\x00\x14\x00";

    // The length of the KX rdata at the start of NEXT.
    const KX_LEN: usize = 18;

    // Parses the KX data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Kx> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the exchanger take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_kx() {
        let kx = read(NEXT, KX_LEN).expect("failed to read KX record data");
        assert_eq!(
            kx,
            Kx {
                preference: 10,
                exchanger: Name::from_str("kx.example.net.").unwrap(),
            }
        );
    }

    // An rdata that ends inside the preference, before the exchanger or
    // inside it fails.
    #[test]
    fn test_kx_truncated() {
        for rd_len in [0, 1, 2, KX_LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the exchanger fails.
    #[test]
    fn test_kx_trailing_octet() {
        assert!(matches!(read(NEXT, KX_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // An exchanger compressed into a pointer to a name earlier in the message
    // is read, although RFC 2230 forbids a sender to compress it.
    #[test]
    fn test_kx_compressed_exchanger() {
        // example.net. at offset 0, then a KX rdata whose exchanger ends with
        // a pointer to it
        let buf = b"\x07example\x03net\x00\x00\x0a\x02kx\xc0\x00";

        // the rdata starts after example.net. and ends with the pointer
        let kx: Kx = Cursor::with_pos(buf, 13)
            .read_rdata(7)
            .expect("failed to read KX record data");
        assert_eq!(kx.exchanger, Name::from_str("kx.example.net.").unwrap());
    }
}
