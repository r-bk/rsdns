use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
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

    fn fingerprint_len(self) -> Option<usize> {
        match self {
            Self::SHA1 => Some(20),
            Self::SHA256 => Some(32),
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

    /// The fingerprint of the public key, at least one octet. Its length is
    /// that of the hash that `fingerprint_type` names, such as 32 octets for
    /// SHA-256, and any length for the other fingerprint types.
    pub fingerprint: Vec<u8>,
}

rr_data!(Sshfp, Type::SSHFP);

impl RrDataReader<Sshfp> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Sshfp> {
        let algorithm = self.u8()?.into();
        let fingerprint_type: SshfpFingerprintType = self.u8()?.into();
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let fingerprint_len = self.len();
        if fingerprint_type
            .fingerprint_len()
            .is_some_and(|len| len != fingerprint_len)
        {
            return kind::BAD_RECORD_DATA.into();
        }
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

    // An rdata of length 2 holds the algorithm and the fingerprint type, but
    // no fingerprint, which no message-digest algorithm outputs. IANA assigns
    // no fingerprint type 3, so the type does not decide it.
    #[test]
    fn test_no_fingerprint() {
        assert!(matches!(read(NEXT, 2), Err(e) if e.kind() == kind::END_OF_WINDOW));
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

    // A fingerprint of the length of the hash that its fingerprint type names
    // reads, one an octet shorter or longer fails, and a record without a
    // fingerprint fails as for any fingerprint type. Simulates SHA-1 and
    // SHA-256, and the unassigned fingerprint type 3, whose fingerprint reads
    // at any length.
    #[test]
    fn test_fingerprint_length() {
        // (fingerprint type, the length of its hash)
        let cases = [
            (SshfpFingerprintType::SHA1, 20),
            (SshfpFingerprintType::SHA256, 32),
        ];
        for (fingerprint_type, len) in cases {
            // a record of the algorithm, the fingerprint type and a
            // fingerprint of the given length
            let rdata = |fingerprint_len: usize| {
                let mut rdata = vec![0x04, u8::from(fingerprint_type)];
                rdata.resize(2 + fingerprint_len, 0xab);
                rdata
            };

            // the fixed length reads
            let sshfp = read(&rdata(len), 2 + len).expect("failed to read SSHFP record data");
            assert_eq!(sshfp.fingerprint, vec![0xab; len], "{fingerprint_type}");

            // a shorter or a longer fingerprint fails
            for fingerprint_len in [len - 1, len + 1] {
                let res = read(&rdata(fingerprint_len), 2 + fingerprint_len);
                assert!(
                    matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA),
                    "{fingerprint_type} {fingerprint_len}"
                );
            }

            // a record without a fingerprint fails as for any fingerprint type
            let res = read(&rdata(0), 2);
            assert!(
                matches!(res, Err(e) if e.kind() == kind::END_OF_WINDOW),
                "{fingerprint_type}"
            );
        }

        // the unassigned fingerprint type 3 reads a fingerprint of any length
        for fingerprint_len in [1, 20, 33] {
            let mut rdata = vec![0x04, 0x03];
            rdata.resize(2 + fingerprint_len, 0xab);
            let sshfp = read(&rdata, rdata.len()).expect("failed to read SSHFP record data");
            assert_eq!(sshfp.fingerprint.len(), fingerprint_len);
        }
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
