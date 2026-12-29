use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// A TLSA certificate usage.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [TLSA Certificate Usages](https://www.iana.org/assignments/dane-parameters) registry.
/// It displays as a number, and [`TlsaCertificateUsage::name`] returns its acronym.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct TlsaCertificateUsage(u8);

impl TlsaCertificateUsage {
    /// CA constraint
    pub const PKIX_TA: Self = Self(0);
    /// Service certificate constraint
    pub const PKIX_EE: Self = Self(1);
    /// Trust anchor assertion
    pub const DANE_TA: Self = Self(2);
    /// Domain-issued certificate
    pub const DANE_EE: Self = Self(3);
    /// Reserved for Private Use
    pub const PRIV_CERT: Self = Self(255);

    /// Returns the acronym that the IANA registry gives the certificate usage.
    ///
    /// The acronyms come from [RFC 7218](https://www.rfc-editor.org/rfc/rfc7218.html).
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::TlsaCertificateUsage;
    /// assert_eq!(TlsaCertificateUsage::DANE_EE.name(), Some("DANE-EE"));
    /// assert_eq!(TlsaCertificateUsage::from(4).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::PKIX_TA => Some("PKIX-TA"),
            Self::PKIX_EE => Some("PKIX-EE"),
            Self::DANE_TA => Some("DANE-TA"),
            Self::DANE_EE => Some("DANE-EE"),
            Self::PRIV_CERT => Some("PrivCert"),
            _ => None,
        }
    }
}

registry!(TlsaCertificateUsage, u8);

/// A TLSA selector.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [TLSA Selectors](https://www.iana.org/assignments/dane-parameters) registry.
/// It displays as a number, and [`TlsaSelector::name`] returns its acronym.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct TlsaSelector(u8);

impl TlsaSelector {
    /// Full certificate
    pub const CERT: Self = Self(0);
    /// SubjectPublicKeyInfo
    pub const SPKI: Self = Self(1);
    /// Reserved for Private Use
    pub const PRIV_SEL: Self = Self(255);

    /// Returns the acronym that the IANA registry gives the selector.
    ///
    /// The acronyms come from [RFC 7218](https://www.rfc-editor.org/rfc/rfc7218.html).
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::TlsaSelector;
    /// assert_eq!(TlsaSelector::SPKI.name(), Some("SPKI"));
    /// assert_eq!(TlsaSelector::from(2).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::CERT => Some("Cert"),
            Self::SPKI => Some("SPKI"),
            Self::PRIV_SEL => Some("PrivSel"),
            _ => None,
        }
    }
}

registry!(TlsaSelector, u8);

/// A TLSA matching type.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [TLSA Matching Types](https://www.iana.org/assignments/dane-parameters) registry.
/// It displays as a number, and [`TlsaMatchingType::name`] returns its acronym.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct TlsaMatchingType(u8);

impl TlsaMatchingType {
    /// No hash used
    pub const FULL: Self = Self(0);
    /// 256 bit hash by SHA2
    pub const SHA2_256: Self = Self(1);
    /// 512 bit hash by SHA2
    pub const SHA2_512: Self = Self(2);
    /// Reserved for Private Use
    pub const PRIV_MATCH: Self = Self(255);

    /// Returns the acronym that the IANA registry gives the matching type.
    ///
    /// The acronyms come from [RFC 7218](https://www.rfc-editor.org/rfc/rfc7218.html).
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::TlsaMatchingType;
    /// assert_eq!(TlsaMatchingType::SHA2_256.name(), Some("SHA2-256"));
    /// assert_eq!(TlsaMatchingType::from(3).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::FULL => Some("Full"),
            Self::SHA2_256 => Some("SHA2-256"),
            Self::SHA2_512 => Some("SHA2-512"),
            Self::PRIV_MATCH => Some("PrivMatch"),
            _ => None,
        }
    }
}

registry!(TlsaMatchingType, u8);

/// TLS certificate association.
///
/// [RFC 6698 section 2.1](https://www.rfc-editor.org/rfc/rfc6698.html#section-2.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Tlsa {
    /// How the association applies to the certificate that the server presents.
    pub certificate_usage: TlsaCertificateUsage,

    /// Which part of the certificate is matched.
    pub selector: TlsaSelector,

    /// How `association_data` is presented.
    pub matching_type: TlsaMatchingType,

    /// The certificate association data, at least one octet.
    /// Its length depends on `matching_type`; this is not checked.
    pub association_data: Vec<u8>,
}

rr_data!(Tlsa, Type::TLSA);

impl RrDataReader<Tlsa> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Tlsa> {
        let certificate_usage = self.u8()?.into();
        let selector = self.u8()?.into();
        let matching_type = self.u8()?.into();
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let data_len = self.len();
        let association_data = self.slice(data_len)?.to_vec();
        Ok(Tlsa {
            certificate_usage,
            selector,
            matching_type,
            association_data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every buffer below carries the bytes of a valid TLSA record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x03\x01\x01\x01\x02\x03\x04\x05\x06\x07\x08";

    // Parses the TLSA data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Tlsa> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the certificate usage.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 3 holds the certificate usage, the selector and the
    // matching type, but no association data.
    #[test]
    fn test_no_association_data() {
        assert!(matches!(read(NEXT, 3), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The association data takes the octets after the matching type up to the
    // rdata length, and none of the octets past it.
    #[test]
    fn test_association_data_ends_with_rdata() {
        // rdata length 5 covers association data of 2 octets
        let tlsa = read(NEXT, 5).expect("failed to read TLSA record data");
        assert_eq!(
            tlsa,
            Tlsa {
                certificate_usage: TlsaCertificateUsage::DANE_EE,
                selector: TlsaSelector::SPKI,
                matching_type: TlsaMatchingType::SHA2_256,
                association_data: vec![0x01, 0x02],
            }
        );
    }

    // The certificate usage, the selector and the matching type convert from
    // and to u8 and display as numbers, whether a constant names the value or
    // not.
    #[test]
    fn test_registries() {
        // a value with a constant
        assert_eq!(TlsaCertificateUsage::from(3), TlsaCertificateUsage::DANE_EE);
        assert_eq!(u8::from(TlsaSelector::PRIV_SEL), 255);
        assert_eq!(TlsaMatchingType::SHA2_512.to_string(), "2");

        // a value without a constant
        assert_eq!(TlsaSelector::from(2).value(), 2);
        assert_eq!(TlsaMatchingType::from(3).to_string(), "3");
    }

    // Every constant has the acronym that the IANA registry gives its value, and
    // any other value has none.
    #[test]
    fn test_names() {
        // the names of the TlsaCertificateUsage constants, and no name for any other value
        let names = [
            (0, "PKIX-TA"),
            (1, "PKIX-EE"),
            (2, "DANE-TA"),
            (3, "DANE-EE"),
            (255, "PrivCert"),
        ];
        for v in 0..=u8::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(TlsaCertificateUsage::from(v).name(), name);
        }

        // the names of the TlsaSelector constants, and no name for any other value
        let names = [(0, "Cert"), (1, "SPKI"), (255, "PrivSel")];
        for v in 0..=u8::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(TlsaSelector::from(v).name(), name);
        }

        // the names of the TlsaMatchingType constants, and no name for any other value
        let names = [
            (0, "Full"),
            (1, "SHA2-256"),
            (2, "SHA2-512"),
            (255, "PrivMatch"),
        ];
        for v in 0..=u8::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(TlsaMatchingType::from(v).name(), name);
        }
    }
}
