use super::rfc4034::{Dnskey, DnskeyFlags, DnssecAlgorithm, Ds, DsDigestType};
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Child DS.
///
/// It has the format of [`Ds`]. The record `0 0 0 00`, with algorithm 0 and a digest of one
/// zero octet, asks the parent to delete the DS records of the child when it is the only CDS
/// record of the child
/// ([RFC 8078 section 4](https://www.rfc-editor.org/rfc/rfc8078.html#section-4)).
///
/// [RFC 7344 section 3.1](https://www.rfc-editor.org/rfc/rfc7344.html#section-3.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Cds {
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

rr_data!(Cds, Type::CDS);

impl RrDataReader<Cds> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Cds> {
        let Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        } = self.read_rr_data(rd_len)?;
        Ok(Cds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        })
    }
}

/// Child DNSKEY.
///
/// It has the format of [`Dnskey`]. The record `0 3 0 AA==`, with algorithm 0 and a public key
/// of one zero octet, asks the parent to delete the DS records of the child when it is the
/// only CDNSKEY record of the child
/// ([RFC 8078 section 4](https://www.rfc-editor.org/rfc/rfc8078.html#section-4)).
///
/// [RFC 7344 section 3.2](https://www.rfc-editor.org/rfc/rfc7344.html#section-3.2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Cdnskey {
    /// The flags.
    pub flags: DnskeyFlags,

    /// The protocol, which RFC 4034 fixes at 3; this is not checked.
    pub protocol: u8,

    /// The algorithm of the public key.
    pub algorithm: DnssecAlgorithm,

    /// The public key, at least one octet.
    /// Its format depends on `algorithm`; this is not checked.
    pub public_key: Vec<u8>,
}

rr_data!(Cdnskey, Type::CDNSKEY);

impl RrDataReader<Cdnskey> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Cdnskey> {
        let Dnskey {
            flags,
            protocol,
            algorithm,
            public_key,
        } = self.read_rr_data(rd_len)?;
        Ok(Cdnskey {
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
    use crate::errors::kind;

    // A CDS record reads as the DS record of the same bytes, the delete form
    // of RFC 8078 included, and fails where it fails.
    #[test]
    fn test_cds_reads_as_ds() {
        // (rdata, what it is)
        let cases: &[(&[u8], &str)] = &[
            (b"\x09\x43\x0d\xfd\x01\x02", "a digest of 2 octets"),
            (b"\x00\x00\x00\x00\x00", "the delete form 0 0 0 00"),
        ];
        for (rdata, what) in cases {
            // the record reads with the fields of the DS record of its bytes
            let cds: Cds = Cursor::new(rdata)
                .read_rdata(rdata.len())
                .expect("failed to read CDS record data");
            let ds: Ds = Cursor::new(rdata)
                .read_rdata(rdata.len())
                .expect("failed to read DS record data");
            assert_eq!(
                (cds.key_tag, cds.algorithm, cds.digest_type, cds.digest),
                (ds.key_tag, ds.algorithm, ds.digest_type, ds.digest),
                "{what}"
            );
        }

        // a record without a digest
        let rdata = b"\x09\x43\x0d\x02";
        let res: Result<Cds> = Cursor::new(rdata).read_rdata(rdata.len());
        assert!(matches!(res, Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // A CDNSKEY record reads as the DNSKEY record of the same bytes, the
    // delete form of RFC 8078 included, and fails where it fails.
    #[test]
    fn test_cdnskey_reads_as_dnskey() {
        // (rdata, what it is)
        let cases: &[(&[u8], &str)] = &[
            (b"\x01\x01\x03\x0f\x01\x02", "a public key of 2 octets"),
            (b"\x00\x00\x03\x00\x00", "the delete form 0 3 0 AA=="),
        ];
        for (rdata, what) in cases {
            // the record reads with the fields of the DNSKEY record of its bytes
            let cdnskey: Cdnskey = Cursor::new(rdata)
                .read_rdata(rdata.len())
                .expect("failed to read CDNSKEY record data");
            let dnskey: Dnskey = Cursor::new(rdata)
                .read_rdata(rdata.len())
                .expect("failed to read DNSKEY record data");
            assert_eq!(
                (
                    cdnskey.flags,
                    cdnskey.protocol,
                    cdnskey.algorithm,
                    cdnskey.public_key
                ),
                (
                    dnskey.flags,
                    dnskey.protocol,
                    dnskey.algorithm,
                    dnskey.public_key
                ),
                "{what}"
            );
        }

        // a record without a public key
        let rdata = b"\x01\x01\x03\x0f";
        let res: Result<Cdnskey> = Cursor::new(rdata).read_rdata(rdata.len());
        assert!(matches!(res, Err(e) if e.kind() == kind::END_OF_WINDOW));
    }
}
