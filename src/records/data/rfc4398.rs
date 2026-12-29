use super::rfc4034::DnssecAlgorithm;
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// A CERT certificate type.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [Certificate Types](https://www.iana.org/assignments/cert-rr-types) registry.
/// It displays as a number, and [`CertType::name`] returns its mnemonic.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct CertType(u16);

impl CertType {
    /// X.509 as per PKIX
    pub const PKIX: Self = Self(1);
    /// SPKI certificate
    pub const SPKI: Self = Self(2);
    /// OpenPGP packet
    pub const PGP: Self = Self(3);
    /// The URL of an X.509 data object
    pub const IPKIX: Self = Self(4);
    /// The URL of an SPKI certificate
    pub const ISPKI: Self = Self(5);
    /// The fingerprint and URL of an OpenPGP packet
    pub const IPGP: Self = Self(6);
    /// Attribute Certificate
    pub const ACPKIX: Self = Self(7);
    /// The URL of an Attribute Certificate
    pub const IACPKIX: Self = Self(8);
    /// URI private
    pub const URI: Self = Self(253);
    /// OID private
    pub const OID: Self = Self(254);

    /// Returns the mnemonic that the IANA registry gives the certificate type.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::CertType;
    /// assert_eq!(CertType::PGP.name(), Some("PGP"));
    /// assert_eq!(CertType::from(9).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::PKIX => Some("PKIX"),
            Self::SPKI => Some("SPKI"),
            Self::PGP => Some("PGP"),
            Self::IPKIX => Some("IPKIX"),
            Self::ISPKI => Some("ISPKI"),
            Self::IPGP => Some("IPGP"),
            Self::ACPKIX => Some("ACPKIX"),
            Self::IACPKIX => Some("IACPKIX"),
            Self::URI => Some("URI"),
            Self::OID => Some("OID"),
            _ => None,
        }
    }
}

registry!(CertType, u16);

/// Certificate.
///
/// [RFC 4398 section 2](https://www.rfc-editor.org/rfc/rfc4398.html#section-2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Cert {
    /// The format of `certificate`.
    pub cert_type: CertType,

    /// The key tag of the key in the certificate, as a DNSKEY record of the key would have it.
    pub key_tag: u16,

    /// The algorithm of the key in the certificate, or 0 when DNSSEC defines none for it.
    pub algorithm: DnssecAlgorithm,

    /// The certificate, the CRL or the URL, at least one octet.
    /// Its format depends on `cert_type`; this is not checked.
    pub certificate: Vec<u8>,
}

rr_data!(Cert, Type::CERT);

impl RrDataReader<Cert> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Cert> {
        let cert_type = self.u16_be()?.into();
        let key_tag = self.u16_be()?;
        let algorithm = self.u8()?.into();
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let cert_len = self.len();
        let certificate = self.slice(cert_len)?.to_vec();
        Ok(Cert {
            cert_type,
            key_tag,
            algorithm,
            certificate,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every buffer below carries the bytes of a valid CERT record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x03\x09\x43\x0d\x01\x02\x03\x04";

    // Parses the CERT data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Cert> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the certificate type.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 5 holds the certificate type, the key tag and the
    // algorithm, but no certificate.
    #[test]
    fn test_no_certificate() {
        assert!(matches!(read(NEXT, 5), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The certificate takes the octets after the algorithm up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_certificate_ends_with_rdata() {
        // rdata length 7 covers a certificate of 2 octets
        let cert = read(NEXT, 7).expect("failed to read CERT record data");
        assert_eq!(
            cert,
            Cert {
                cert_type: CertType::PGP,
                key_tag: 2371,
                algorithm: DnssecAlgorithm::ECDSAP256SHA256,
                certificate: vec![0x01, 0x02],
            }
        );
    }

    // The certificate type converts from and to u16 and displays as a number,
    // whether a constant names the value or not.
    #[test]
    fn test_registry() {
        // a value with a constant
        assert_eq!(CertType::from(1), CertType::PKIX);
        assert_eq!(u16::from(CertType::OID), 254);
        assert_eq!(CertType::URI.to_string(), "253");

        // a value without a constant
        assert_eq!(CertType::from(65280).value(), 65280);
        assert_eq!(CertType::from(9).to_string(), "9");
    }

    // Every constant has the mnemonic that the IANA registry gives its value,
    // and any other value has none.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_names() {
        // (value, mnemonic) of every constant
        let names = [
            (1, "PKIX"),
            (2, "SPKI"),
            (3, "PGP"),
            (4, "IPKIX"),
            (5, "ISPKI"),
            (6, "IPGP"),
            (7, "ACPKIX"),
            (8, "IACPKIX"),
            (253, "URI"),
            (254, "OID"),
        ];
        // every value has the mnemonic of its constant, or none
        for v in 0..=u16::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(CertType::from(v).name(), name);
        }
    }
}
