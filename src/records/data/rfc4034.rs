use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    errors::kind,
    names::Name,
    records::Type,
};

/// A DNSSEC algorithm number.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [DNS Security Algorithm Numbers](https://www.iana.org/assignments/dns-sec-alg-numbers)
/// registry. It displays as a number, and [`DnssecAlgorithm::name`] returns its mnemonic.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct DnssecAlgorithm(u8);

impl DnssecAlgorithm {
    /// Delete DS
    pub const DELETE: Self = Self(0);
    /// RSA/MD5, deprecated
    pub const RSAMD5: Self = Self(1);
    /// Diffie-Hellman
    pub const DH: Self = Self(2);
    /// DSA/SHA1
    pub const DSA: Self = Self(3);
    /// RSA/SHA-1
    pub const RSASHA1: Self = Self(5);
    /// DSA-NSEC3-SHA1
    pub const DSA_NSEC3_SHA1: Self = Self(6);
    /// RSASHA1-NSEC3-SHA1
    pub const RSASHA1_NSEC3_SHA1: Self = Self(7);
    /// RSA/SHA-256
    pub const RSASHA256: Self = Self(8);
    /// RSA/SHA-512
    pub const RSASHA512: Self = Self(10);
    /// GOST R 34.10-2001, deprecated
    pub const ECC_GOST: Self = Self(12);
    /// ECDSA Curve P-256 with SHA-256
    pub const ECDSAP256SHA256: Self = Self(13);
    /// ECDSA Curve P-384 with SHA-384
    pub const ECDSAP384SHA384: Self = Self(14);
    /// Ed25519
    pub const ED25519: Self = Self(15);
    /// Ed448
    pub const ED448: Self = Self(16);
    /// SM2 signing algorithm with SM3 hashing algorithm
    pub const SM2SM3: Self = Self(17);
    /// GOST R 34.10-2012
    pub const ECC_GOST12: Self = Self(23);
    /// Reserved for Indirect Keys
    pub const INDIRECT: Self = Self(252);
    /// private algorithm
    pub const PRIVATEDNS: Self = Self(253);
    /// private algorithm OID
    pub const PRIVATEOID: Self = Self(254);

    /// Returns the mnemonic that the IANA registry gives the algorithm.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::DnssecAlgorithm;
    /// assert_eq!(DnssecAlgorithm::RSASHA256.name(), Some("RSASHA256"));
    /// assert_eq!(DnssecAlgorithm::from(200).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::DELETE => Some("DELETE"),
            Self::RSAMD5 => Some("RSAMD5"),
            Self::DH => Some("DH"),
            Self::DSA => Some("DSA"),
            Self::RSASHA1 => Some("RSASHA1"),
            Self::DSA_NSEC3_SHA1 => Some("DSA-NSEC3-SHA1"),
            Self::RSASHA1_NSEC3_SHA1 => Some("RSASHA1-NSEC3-SHA1"),
            Self::RSASHA256 => Some("RSASHA256"),
            Self::RSASHA512 => Some("RSASHA512"),
            Self::ECC_GOST => Some("ECC-GOST"),
            Self::ECDSAP256SHA256 => Some("ECDSAP256SHA256"),
            Self::ECDSAP384SHA384 => Some("ECDSAP384SHA384"),
            Self::ED25519 => Some("ED25519"),
            Self::ED448 => Some("ED448"),
            Self::SM2SM3 => Some("SM2SM3"),
            Self::ECC_GOST12 => Some("ECC-GOST12"),
            Self::INDIRECT => Some("INDIRECT"),
            Self::PRIVATEDNS => Some("PRIVATEDNS"),
            Self::PRIVATEOID => Some("PRIVATEOID"),
            _ => None,
        }
    }
}

u8_registry!(DnssecAlgorithm);

/// A DS digest type.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [Digest Algorithms](https://www.iana.org/assignments/ds-rr-types) registry.
/// It displays as a number, and [`DsDigestType::name`] returns its name.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct DsDigestType(u8);

impl DsDigestType {
    /// SHA-1
    pub const SHA1: Self = Self(1);
    /// SHA-256
    pub const SHA256: Self = Self(2);
    /// GOST R 34.11-94, deprecated
    pub const GOST_R_34_11_94: Self = Self(3);
    /// SHA-384
    pub const SHA384: Self = Self(4);
    /// GOST R 34.11-2012
    pub const GOST_R_34_11_2012: Self = Self(5);
    /// SM3
    pub const SM3: Self = Self(6);

    /// Returns the name that the IANA registry gives the digest type.
    ///
    /// The name leaves out the notes that the registry adds to it, such as `(DEPRECATED)`.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::DsDigestType;
    /// assert_eq!(DsDigestType::SHA256.name(), Some("SHA-256"));
    /// assert_eq!(DsDigestType::from(100).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::SHA1 => Some("SHA-1"),
            Self::SHA256 => Some("SHA-256"),
            Self::GOST_R_34_11_94 => Some("GOST R 34.11-94"),
            Self::SHA384 => Some("SHA-384"),
            Self::GOST_R_34_11_2012 => Some("GOST R 34.11-2012"),
            Self::SM3 => Some("SM3"),
            _ => None,
        }
    }
}

u8_registry!(DsDigestType);

/// The flags of a DNSKEY record.
///
/// It holds any value. The constants name the flags that a published RFC assigns in the IANA
/// [DNSKEY RR Flags](https://www.iana.org/assignments/dnskey-flags) registry. It displays as a
/// number.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct DnskeyFlags(u16);

impl DnskeyFlags {
    /// The Zone Key flag, bit 7 (mask `0x0100`).
    pub const ZONE_KEY: Self = Self(0x0100);

    /// The Revoke flag, bit 8 (mask `0x0080`).
    ///
    /// [RFC 5011 section 3](https://www.rfc-editor.org/rfc/rfc5011.html#section-3)
    pub const REVOKE: Self = Self(0x0080);

    /// The Secure Entry Point flag, bit 15 (mask `0x0001`).
    pub const SECURE_ENTRY_POINT: Self = Self(0x0001);

    /// Returns the Zone Key flag, which marks a key that signs the records of a zone.
    #[inline]
    pub const fn zone_key(self) -> bool {
        self.contains(Self::ZONE_KEY)
    }

    /// Returns the Revoke flag, which marks a revoked trust anchor.
    #[inline]
    pub const fn revoke(self) -> bool {
        self.contains(Self::REVOKE)
    }

    /// Returns the Secure Entry Point flag, which marks a key signing key.
    #[inline]
    pub const fn secure_entry_point(self) -> bool {
        self.contains(Self::SECURE_ENTRY_POINT)
    }
}

bit_flags!(DnskeyFlags, u16);

/// DNS public key.
///
/// [RFC 4034 section 2](https://www.rfc-editor.org/rfc/rfc4034.html#section-2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Dnskey {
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

rr_data!(Dnskey, Type::DNSKEY);

impl RrDataReader<Dnskey> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Dnskey> {
        let flags = self.u16_be()?.into();
        let protocol = self.u8()?;
        let algorithm = self.u8()?.into();
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let public_key_len = self.len();
        let public_key = self.slice(public_key_len)?.to_vec();
        Ok(Dnskey {
            flags,
            protocol,
            algorithm,
            public_key,
        })
    }
}

/// Resource record signature.
///
/// [RFC 4034 section 3](https://www.rfc-editor.org/rfc/rfc4034.html#section-3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Rrsig {
    /// The type of the records that the signature covers.
    pub type_covered: Type,

    /// The algorithm of the signature.
    pub algorithm: DnssecAlgorithm,

    /// The number of labels of the owner name of the signed records as the zone holds them,
    /// counting neither the root label nor a leading wildcard label. The owner name of an
    /// answer synthesized from a wildcard has more labels.
    pub labels: u8,

    /// The TTL of the signed records, as in the zone.
    pub original_ttl: u32,

    /// The time when the signature expires, in seconds since 1 January 1970 00:00:00 UTC,
    /// modulo 2<sup>32</sup>. Compare it using serial number arithmetic
    /// ([RFC 1982](https://www.rfc-editor.org/rfc/rfc1982.html)), since it wraps around.
    pub signature_expiration: u32,

    /// The time when the signature becomes valid, in the format of `signature_expiration`.
    pub signature_inception: u32,

    /// The key tag of the DNSKEY record that validates the signature.
    pub key_tag: u16,

    /// The owner name of the DNSKEY record that validates the signature, which is the name of
    /// the zone of the signed records.
    pub signer_name: Name,

    /// The signature, at least one octet.
    /// Its format depends on `algorithm`; this is not checked.
    pub signature: Vec<u8>,
}

rr_data!(Rrsig, Type::RRSIG);

impl RrDataReader<Rrsig> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Rrsig> {
        let type_covered = self.u16_be()?.into();
        let algorithm = self.u8()?.into();
        let labels = self.u8()?;
        let original_ttl = self.u32_be()?;
        let signature_expiration = self.u32_be()?;
        let signature_inception = self.u32_be()?;
        let key_tag = self.u16_be()?;
        let signer_name = self.read()?;
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let signature_len = self.len();
        let signature = self.slice(signature_len)?.to_vec();
        Ok(Rrsig {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            signature_expiration,
            signature_inception,
            key_tag,
            signer_name,
            signature,
        })
    }
}

/// Delegation signer.
///
/// [RFC 4034 section 5](https://www.rfc-editor.org/rfc/rfc4034.html#section-5)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Ds {
    /// The key tag of the DNSKEY record that this record refers to.
    pub key_tag: u16,

    /// The algorithm of the DNSKEY record that this record refers to.
    pub algorithm: DnssecAlgorithm,

    /// The algorithm of the digest.
    pub digest_type: DsDigestType,

    /// The digest of the DNSKEY record, at least one octet.
    /// Its length depends on `digest_type`; this is not checked.
    pub digest: Vec<u8>,
}

rr_data!(Ds, Type::DS);

impl RrDataReader<Ds> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Ds> {
        let key_tag = self.u16_be()?;
        let algorithm = self.u8()?.into();
        let digest_type = self.u8()?.into();
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let digest_len = self.len();
        let digest = self.slice(digest_len)?.to_vec();
        Ok(Ds {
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
    use std::str::FromStr;

    // Every buffer below carries the bytes of a valid DS record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x09\x43\x0d\x02\x01\x02\x03\x04\x05\x06\x07\x08";

    // Parses the DS data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Ds> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the key tag.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 4 holds the key tag, the algorithm and the digest
    // type, but no digest.
    #[test]
    fn test_no_digest() {
        assert!(matches!(read(NEXT, 4), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The digest takes the octets after the digest type up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_digest_ends_with_rdata() {
        // rdata length 6 covers a digest of 2 octets
        let ds = read(NEXT, 6).expect("failed to read DS record data");
        assert_eq!(
            ds,
            Ds {
                key_tag: 2371,
                algorithm: DnssecAlgorithm::ECDSAP256SHA256,
                digest_type: DsDigestType::SHA256,
                digest: vec![0x01, 0x02],
            }
        );
    }

    // DNSKEY_NEXT carries the bytes of a valid DNSKEY record past the rdata
    // length that a test reads it with, standing for the record that follows in
    // a message. A parser that ignores the rdata length would read them.
    const DNSKEY_NEXT: &[u8] = b"\x01\x01\x03\x0f\x01\x02\x03\x04\x05\x06\x07\x08";

    // Parses the DNSKEY data of the first rd_len bytes of buf.
    fn read_dnskey(buf: &[u8], rd_len: usize) -> Result<Dnskey> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the flags.
    #[test]
    fn test_dnskey_empty_rdata() {
        assert!(matches!(read_dnskey(DNSKEY_NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 4 holds the flags, the protocol and the algorithm,
    // but no public key.
    #[test]
    fn test_dnskey_no_public_key() {
        assert!(matches!(read_dnskey(DNSKEY_NEXT, 4), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The public key takes the octets after the algorithm up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_dnskey_public_key_ends_with_rdata() {
        // rdata length 6 covers a public key of 2 octets
        let dnskey = read_dnskey(DNSKEY_NEXT, 6).expect("failed to read DNSKEY record data");
        assert_eq!(
            dnskey,
            Dnskey {
                flags: DnskeyFlags::from(257),
                protocol: 3,
                algorithm: DnssecAlgorithm::ED25519,
                public_key: vec![0x01, 0x02],
            }
        );
    }

    // Each flag accessor reads its own bit of the flags, whatever the other
    // bits hold, and the flags display as a number, as dig prints them.
    #[test]
    fn test_dnskey_flags() {
        // (flags, zone key, revoke, secure entry point)
        let cases = [
            (0x0000, false, false, false),
            (0x0100, true, false, false),
            (0x0101, true, false, true),
            (0x0181, true, true, true),
            (0x0080, false, true, false),
            (0x0001, false, false, true),
            (0xfe7e, false, false, false),
            (0xffff, true, true, true),
        ];
        for (bits, zone_key, revoke, secure_entry_point) in cases {
            let flags = DnskeyFlags::from(bits);
            assert_eq!(flags.zone_key(), zone_key, "{bits:#06x}");
            assert_eq!(flags.revoke(), revoke, "{bits:#06x}");
            assert_eq!(
                flags.secure_entry_point(),
                secure_entry_point,
                "{bits:#06x}"
            );
        }

        // the flags of a key signing key display in decimal
        assert_eq!(DnskeyFlags::from(0x0101).to_string(), "257");
    }

    // RRSIG_NEXT carries the bytes of a valid RRSIG record past the rdata
    // length that a test reads it with, standing for the record that follows in
    // a message. A parser that ignores the rdata length would read them.
    const RRSIG_NEXT: &[u8] = b"\x00\x30\x0f\x02\x00\x00\x0e\x10\x6b\x57\x1d\x00\x6b\x2f\x90\x00\
        \x12\x34\x07example\x03com\x00\x01\x02\x03\x04\x05\x06\x07\x08";

    // Parses the RRSIG data of the first rd_len bytes of buf.
    fn read_rrsig(buf: &[u8], rd_len: usize) -> Result<Rrsig> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the type covered.
    #[test]
    fn test_rrsig_empty_rdata() {
        assert!(matches!(read_rrsig(RRSIG_NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 31 holds the fixed fields and the signer's name, but
    // no signature.
    #[test]
    fn test_rrsig_no_signature() {
        assert!(matches!(read_rrsig(RRSIG_NEXT, 31), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The signature takes the octets after the signer's name up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_rrsig_signature_ends_with_rdata() {
        // rdata length 33 covers a signature of 2 octets
        let rrsig = read_rrsig(RRSIG_NEXT, 33).expect("failed to read RRSIG record data");
        assert_eq!(
            rrsig,
            Rrsig {
                type_covered: Type::DNSKEY,
                algorithm: DnssecAlgorithm::ED25519,
                labels: 2,
                original_ttl: 3600,
                signature_expiration: 1800871168,
                signature_inception: 1798279168,
                key_tag: 0x1234,
                signer_name: Name::from_str("example.com.").unwrap(),
                signature: vec![0x01, 0x02],
            }
        );
    }

    // A signer's name compressed into a pointer to a name earlier in the
    // message is read, although RFC 4034 forbids a sender to compress it.
    #[test]
    fn test_rrsig_compressed_signer_name() {
        // example.com. at offset 0, then an RRSIG rdata whose signer's name
        // points to it
        let buf = b"\x07example\x03com\x00\x00\x01\x0f\x02\x00\x00\x0e\x10\x6b\x57\x1d\x00\
            \x6b\x2f\x90\x00\x12\x34\xc0\x00\x01\x02";

        // the rdata starts after the name and ends with the signature
        let rrsig: Rrsig = Cursor::with_pos(buf, 13)
            .read_rdata(22)
            .expect("failed to read RRSIG record data");
        assert_eq!(rrsig.signer_name, Name::from_str("example.com.").unwrap());
        assert_eq!(rrsig.signature, [0x01, 0x02]);
    }

    // The algorithm and the digest type convert from and to u8 and display as
    // numbers, whether a constant names the value or not.
    #[test]
    fn test_registries() {
        // a value with a constant
        assert_eq!(DnssecAlgorithm::from(13), DnssecAlgorithm::ECDSAP256SHA256);
        assert_eq!(u8::from(DnssecAlgorithm::ED25519), 15);
        assert_eq!(DsDigestType::SHA384.value(), 4);
        assert_eq!(DnssecAlgorithm::ECDSAP256SHA256.to_string(), "13");

        // a value without a constant
        assert_eq!(DnssecAlgorithm::from(200).value(), 200);
        assert_eq!(DsDigestType::from(100).to_string(), "100");

        // the format width applies to the number
        assert_eq!(format!("{:>3}", DsDigestType::SHA256), "  2");
    }

    // Every constant has the name that the IANA registry gives its value, and
    // any other value has none.
    #[test]
    fn test_names() {
        // the names of the DnssecAlgorithm constants, and no name for any other value
        let names = [
            (0, "DELETE"),
            (1, "RSAMD5"),
            (2, "DH"),
            (3, "DSA"),
            (5, "RSASHA1"),
            (6, "DSA-NSEC3-SHA1"),
            (7, "RSASHA1-NSEC3-SHA1"),
            (8, "RSASHA256"),
            (10, "RSASHA512"),
            (12, "ECC-GOST"),
            (13, "ECDSAP256SHA256"),
            (14, "ECDSAP384SHA384"),
            (15, "ED25519"),
            (16, "ED448"),
            (17, "SM2SM3"),
            (23, "ECC-GOST12"),
            (252, "INDIRECT"),
            (253, "PRIVATEDNS"),
            (254, "PRIVATEOID"),
        ];
        for v in 0..=u8::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(DnssecAlgorithm::from(v).name(), name);
        }

        // the names of the DsDigestType constants, and no name for any other value
        let names = [
            (1, "SHA-1"),
            (2, "SHA-256"),
            (3, "GOST R 34.11-94"),
            (4, "SHA-384"),
            (5, "GOST R 34.11-2012"),
            (6, "SM3"),
        ];
        for v in 0..=u8::MAX {
            let name = names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name);
            assert_eq!(DsDigestType::from(v).name(), name);
        }
    }
}
