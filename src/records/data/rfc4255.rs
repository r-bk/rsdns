use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// An SSHFP public key algorithm.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [SSHFP RR Types for public key algorithms](https://www.iana.org/assignments/dns-sshfp-rr-parameters)
/// registry. It displays as a number, and [`SshfpAlgorithm::name`] returns its name.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct SshfpAlgorithm(u8);

impl SshfpAlgorithm {
    /// RSA
    pub const RSA: Self = Self(1);
    /// DSA
    pub const DSA: Self = Self(2);
    /// ECDSA
    pub const ECDSA: Self = Self(3);
    /// Ed25519
    pub const ED25519: Self = Self(4);
    /// Ed448
    pub const ED448: Self = Self(6);

    /// Returns the name that the IANA registry gives the algorithm.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::SshfpAlgorithm;
    /// assert_eq!(SshfpAlgorithm::ED25519.name(), Some("Ed25519"));
    /// assert_eq!(SshfpAlgorithm::from(5).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::RSA => Some("RSA"),
            Self::DSA => Some("DSA"),
            Self::ECDSA => Some("ECDSA"),
            Self::ED25519 => Some("Ed25519"),
            Self::ED448 => Some("Ed448"),
            _ => None,
        }
    }
}

registry!(SshfpAlgorithm, u8);

/// An SSHFP fingerprint type.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [SSHFP RR types for fingerprint types](https://www.iana.org/assignments/dns-sshfp-rr-parameters)
/// registry. It displays as a number, and [`SshfpFingerprintType::name`] returns its name.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct SshfpFingerprintType(u8);

impl SshfpFingerprintType {
    /// SHA-1
    pub const SHA1: Self = Self(1);
    /// SHA-256
    pub const SHA256: Self = Self(2);

    /// Returns the name that the IANA registry gives the fingerprint type.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::SshfpFingerprintType;
    /// assert_eq!(SshfpFingerprintType::SHA256.name(), Some("SHA-256"));
    /// assert_eq!(SshfpFingerprintType::from(3).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::SHA1 => Some("SHA-1"),
            Self::SHA256 => Some("SHA-256"),
            _ => None,
        }
    }
}

registry!(SshfpFingerprintType, u8);

/// SSH key fingerprint.
///
/// [RFC 4255 section 3.1](https://www.rfc-editor.org/rfc/rfc4255.html#section-3.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Sshfp {
    /// The algorithm of the public key.
    pub algorithm: SshfpAlgorithm,

    /// The algorithm of the fingerprint.
    pub fingerprint_type: SshfpFingerprintType,

    /// The fingerprint of the public key.
    /// Its length depends on `fingerprint_type`; this is not checked.
    pub fingerprint: Vec<u8>,
}

rr_data!(Sshfp, Type::SSHFP);

impl RrDataReader<Sshfp> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Sshfp> {
        let algorithm = self.u8()?.into();
        let fingerprint_type = self.u8()?.into();
        let fingerprint_len = self.len();
        let fingerprint = self.slice(fingerprint_len)?.to_vec();
        Ok(Sshfp {
            algorithm,
            fingerprint_type,
            fingerprint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // Every buffer below carries the bytes of a valid SSHFP record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x04\x03\x01\x02\x03\x04\x05\x06\x07\x08";

    // Parses the SSHFP data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Sshfp> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the algorithm.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 2 holds the algorithm and the fingerprint type, and
    // an empty fingerprint, which BIND accepts for a fingerprint type it does
    // not know. IANA assigns no fingerprint type 3.
    #[test]
    fn test_empty_fingerprint() {
        let sshfp = read(NEXT, 2).expect("failed to read SSHFP record data");
        assert_eq!(
            sshfp,
            Sshfp {
                algorithm: SshfpAlgorithm::ED25519,
                fingerprint_type: SshfpFingerprintType::from(3),
                fingerprint: Vec::new(),
            }
        );
    }

    // The fingerprint takes the octets after the fingerprint type up to the
    // rdata length, and none of the octets past it.
    #[test]
    fn test_fingerprint_ends_with_rdata() {
        // rdata length 5 covers a fingerprint of 3 octets
        let sshfp = read(NEXT, 5).expect("failed to read SSHFP record data");
        assert_eq!(
            sshfp,
            Sshfp {
                algorithm: SshfpAlgorithm::ED25519,
                fingerprint_type: SshfpFingerprintType::from(3),
                fingerprint: vec![0x01, 0x02, 0x03],
            }
        );
    }

    // The algorithm and the fingerprint type convert from and to u8 and
    // display as numbers, whether a constant names the value or not.
    #[test]
    fn test_registries() {
        // a value with a constant
        assert_eq!(SshfpAlgorithm::from(4), SshfpAlgorithm::ED25519);
        assert_eq!(u8::from(SshfpFingerprintType::SHA256), 2);
        assert_eq!(SshfpAlgorithm::ED448.to_string(), "6");

        // a value without a constant
        assert_eq!(SshfpAlgorithm::from(5).value(), 5);
        assert_eq!(SshfpFingerprintType::from(3).to_string(), "3");
    }

    // Every constant has the name that the IANA registry gives its value, and
    // any other value has none.
    #[test]
    fn test_names() {
        // the names of the SshfpAlgorithm constants, and no name for any other value
        let names = [
            (1, "RSA"),
            (2, "DSA"),
            (3, "ECDSA"),
            (4, "Ed25519"),
            (6, "Ed448"),
        ];
        for v in 0..=u8::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(SshfpAlgorithm::from(v).name(), name);
        }

        // the names of the SshfpFingerprintType constants, and no name for any other value
        let names = [(1, "SHA-1"), (2, "SHA-256")];
        for v in 0..=u8::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(SshfpFingerprintType::from(v).name(), name);
        }
    }
}
