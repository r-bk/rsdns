use super::rfc4034::DnssecAlgorithm;
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// Resource key, a key that encrypts NAPTR records.
///
/// [draft-reid-dnsext-rkey-00 section 3](https://datatracker.ietf.org/doc/html/draft-reid-dnsext-rkey-00#section-3),
/// which the template that IANA cites refers to
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Rkey {
    /// The flags, all reserved, which the draft fixes at 0; this is not checked.
    pub flags: u16,

    /// The protocol, which the draft fixes at 1; this is not checked.
    pub protocol: u8,

    /// The algorithm of the public key.
    pub algorithm: DnssecAlgorithm,

    /// The public key, at least one octet.
    /// Its format depends on `algorithm`; this is not checked.
    pub public_key: Vec<u8>,
}

rr_data!(Rkey, Type::RKEY);

impl RrDataReader<Rkey> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Rkey> {
        let flags = self.u16_be()?;
        let protocol = self.u8()?;
        let algorithm = self.u8()?.into();
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let public_key_len = self.len();
        let public_key = self.slice(public_key_len)?.to_vec();
        Ok(Rkey {
            flags,
            protocol,
            algorithm,
            public_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The RKEY rdata of 0 1 15 and a public key of four octets, followed by
    // the bytes of a valid RKEY record, standing for the record that follows
    // in a message. The key runs to the end of the rdata, so a parser that
    // ignores the rdata length would read them as key.
    const NEXT: &[u8] = b"\x00\x00\x01\x0f\x01\x02\x03\x04\x00\x00\x01\x0f\x05";

    // The length of the RKEY rdata at the start of NEXT.
    const LEN: usize = 8;

    // Parses the RKEY data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Rkey> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The flags, the protocol, the algorithm and the key take the octets up
    // to the rdata length, and none of the octets past it.
    #[test]
    fn test_rkey() {
        let rkey = read(NEXT, LEN).expect("failed to read RKEY record data");
        assert_eq!(
            rkey,
            Rkey {
                flags: 0,
                protocol: 1,
                algorithm: DnssecAlgorithm::ED25519,
                public_key: vec![1, 2, 3, 4],
            }
        );
    }

    // Flags and a protocol other than the values that the draft fixes are
    // read as they are.
    #[test]
    fn test_rkey_flags_protocol() {
        let rkey = read(b"\x01\x01\x03\x0f\x01", 5).expect("failed to read RKEY record data");
        assert_eq!(rkey.flags, 0x0101);
        assert_eq!(rkey.protocol, 3);
    }

    // An rdata that ends inside the fixed fields or before the key fails.
    #[test]
    fn test_rkey_truncated() {
        for rd_len in [0, 3, 4] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }
}
