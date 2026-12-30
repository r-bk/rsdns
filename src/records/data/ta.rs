use super::rfc4034::{DnssecAlgorithm, Ds, DsDigestType};
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// DNSSEC trust authority.
///
/// It has the format of [`Ds`].
///
/// [Deploying DNSSEC Without a Signed Root, section 3.1](http://www.watson.org/~weiler/INI1999-19.pdf),
/// which IANA cites
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Ta {
    /// The key tag of the DNSKEY record that this record refers to.
    pub key_tag: u16,

    /// The algorithm of the DNSKEY record that this record refers to.
    pub algorithm: DnssecAlgorithm,

    /// The algorithm of the digest.
    pub digest_type: DsDigestType,

    /// The digest of the DNSKEY record, at least one octet. Its length is the
    /// one that the RFC of `digest_type` fixes, such as 32 octets for
    /// SHA-256, and any length for a digest type without one.
    pub digest: Vec<u8>,
}

rr_data!(Ta, Type::TA);

impl RrDataReader<Ta> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Ta> {
        let Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        } = self.read_rr_data(rd_len)?;
        Ok(Ta {
            key_tag,
            algorithm,
            digest_type,
            digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The TA rdata of 12345 15 253 and a digest of four octets, followed by the
    // bytes of a valid TA record, standing for the record that follows in a
    // message. The digest runs to the end of the rdata, so a parser that
    // ignores the rdata length would read them as digest.
    const NEXT: &[u8] = b"\x30\x39\x0f\xfd\x01\x02\x03\x04\x30\x39\x0f\xfd\x05";

    // The length of the TA rdata at the start of NEXT.
    const LEN: usize = 8;

    // Parses the TA data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Ta> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The fields of the DS format take the octets up to the rdata length, and
    // none of the octets past it.
    #[test]
    fn test_ta() {
        let ta = read(NEXT, LEN).expect("failed to read TA record data");
        assert_eq!(
            ta,
            Ta {
                key_tag: 12345,
                algorithm: DnssecAlgorithm::ED25519,
                digest_type: DsDigestType::from(253),
                digest: vec![1, 2, 3, 4],
            }
        );
    }

    // An rdata that ends inside the fixed fields or before the digest fails.
    #[test]
    fn test_ta_truncated() {
        for rd_len in [0, 3, 4] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }
}
