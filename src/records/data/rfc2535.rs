use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    names::Name,
    records::{
        Type,
        data::{DnssecAlgorithm, Rrsig},
    },
};

/// The flags of a KEY record.
///
/// It holds any value.
/// [RFC 3445 section 4](https://www.rfc-editor.org/rfc/rfc3445.html#section-4) removed every
/// flag of RFC 2535 but the zone key flag, which the constant names. It displays as a number.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct KeyFlags(u16);

impl KeyFlags {
    /// The zone key flag, bit 7 (mask `0x0100`).
    pub const ZONE_KEY: Self = Self(0x0100);

    /// Returns the zone key flag, which marks the key of a zone.
    #[inline]
    pub const fn zone_key(self) -> bool {
        self.contains(Self::ZONE_KEY)
    }
}

bit_flags!(KeyFlags, u16);

const NO_KEY: KeyFlags = KeyFlags(0xc000);

/// Security key.
///
/// [RFC 2535 section 3.1](https://www.rfc-editor.org/rfc/rfc2535.html#section-3.1),
/// [RFC 3445 section 3](https://www.rfc-editor.org/rfc/rfc3445.html#section-3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Key {
    /// The flags. Both bits of mask `0xc000` set are the "no key" value of RFC 2535 section
    /// 3.1.2, which RFC 3445 removed; only a record with this value may lack a key.
    pub flags: KeyFlags,

    /// The protocol, which RFC 3445 fixes at 3; this is not checked.
    pub protocol: u8,

    /// The algorithm of the key.
    pub algorithm: DnssecAlgorithm,

    /// The public key, which may be empty only when `flags` holds the "no key" value.
    /// Its format depends on `algorithm`; this is not checked.
    pub public_key: Vec<u8>,
}

rr_data!(Key, Type::KEY);

impl RrDataReader<Key> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Key> {
        let flags = KeyFlags::from(self.u16_be()?);
        let protocol = self.u8()?;
        let algorithm = self.u8()?.into();
        let key_len = self.len();
        if key_len == 0 && !flags.contains(NO_KEY) {
            return kind::BAD_RECORD_DATA.into();
        }
        let public_key = self.slice(key_len)?.to_vec();
        Ok(Key {
            flags,
            protocol,
            algorithm,
            public_key,
        })
    }
}

/// Security signature.
///
/// It has the format of [`Rrsig`], which took over the format of SIG
/// ([RFC 3755 section 3](https://www.rfc-editor.org/rfc/rfc3755.html#section-3)). A SIG record
/// now signs a message rather than records, as SIG(0)
/// ([RFC 2931 section 3](https://www.rfc-editor.org/rfc/rfc2931.html#section-3)), whose class
/// should be ANY. The records iterator skips the SIG records of class ANY, as every record of a
/// meta class;
/// [`MessageReader::record_data`](crate::message::reader::MessageReader::record_data) reads
/// them.
///
/// [RFC 2535 section 4.1](https://www.rfc-editor.org/rfc/rfc2535.html#section-4.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Sig {
    /// The type of the records that the signature covers, 0 for a SIG(0) record.
    pub type_covered: Type,

    /// The algorithm of the signature.
    pub algorithm: DnssecAlgorithm,

    /// The number of labels of the owner name of the signed records, counting neither the root
    /// label nor a leading wildcard label.
    pub labels: u8,

    /// The TTL of the signed records, as in the zone.
    pub original_ttl: u32,

    /// The time when the signature expires, in seconds since 1 January 1970 00:00:00 UTC,
    /// modulo 2<sup>32</sup>. Compare it using serial number arithmetic
    /// ([RFC 1982](https://www.rfc-editor.org/rfc/rfc1982.html)), since it wraps around.
    pub signature_expiration: u32,

    /// The time when the signature becomes valid, in the format of `signature_expiration`.
    pub signature_inception: u32,

    /// The key tag of the KEY record that validates the signature.
    pub key_tag: u16,

    /// The owner name of the KEY record that validates the signature.
    pub signer_name: Name,

    /// The signature, at least one octet.
    /// Its format depends on `algorithm`; this is not checked.
    pub signature: Vec<u8>,
}

rr_data!(Sig, Type::SIG);

impl RrDataReader<Sig> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Sig> {
        let Rrsig {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            signature_expiration,
            signature_inception,
            key_tag,
            signer_name,
            signature,
        } = self.read_rr_data(rd_len)?;
        Ok(Sig {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    // The KEY rdata of a host key for DNSSEC, flags 512, protocol 3 and an
    // ED25519 key of three octets, followed by the bytes of a valid KEY
    // record without a key, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x02\x00\x03\x0f\x01\x02\x03\xc0\x00\x03\x0f";

    // Parses the KEY data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Key> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The key takes the octets after the algorithm up to the rdata length,
    // and none of the octets past it.
    #[test]
    fn test_key() {
        for rd_len in [5, 7] {
            let key = read(NEXT, rd_len).expect("failed to read KEY record data");
            assert_eq!(
                key,
                Key {
                    flags: KeyFlags::from(512),
                    protocol: 3,
                    algorithm: DnssecAlgorithm::ED25519,
                    public_key: NEXT[4..rd_len].to_vec(),
                }
            );
        }
    }

    // A record whose flags hold the "no key" value reads with an empty key,
    // as RFC 2535 section 3.1.2 allows.
    #[test]
    fn test_no_key() {
        for flags in [0xc000_u16, 0xc200] {
            // the rdata ends after the algorithm
            let rdata = [&flags.to_be_bytes()[..], b"\x03\x0f"].concat();
            let key = read(&rdata, 4).expect("failed to read KEY record data");
            assert_eq!(key.flags.value(), flags);
            assert!(key.public_key.is_empty());
        }
    }

    // A record whose flags hold the "no key" value but which carries a key
    // reads with that key, as RFC 3445 section 4 asks a receiver to ignore
    // the two bits of the value.
    #[test]
    fn test_no_key_flags_with_key() {
        // one key octet follows the algorithm
        let key = read(b"\xc0\x00\x03\x0f\x01", 5).expect("failed to read KEY record data");
        // the key is read whatever the flags say
        assert_eq!(key.flags.value(), 0xc000);
        assert_eq!(key.public_key, [1]);
    }

    // A record without a key fails when its flags do not hold the "no key"
    // value, including when only one of its two bits is set.
    #[test]
    fn test_empty_key() {
        for flags in [0x0200_u16, 0x4000, 0x8000] {
            // the rdata ends after the algorithm
            let rdata = [&flags.to_be_bytes()[..], b"\x03\x0f\x01"].concat();
            assert!(matches!(read(&rdata, 4), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
        }
    }

    // The zone key flag reads from mask 0x0100, and no other bit sets it.
    #[test]
    fn test_key_flags() {
        // (flags, zone_key)
        for (flags, zone_key) in [(0, false), (0x0100, true), (0xc000, false), (0xfeff, false)] {
            assert_eq!(KeyFlags::from(flags).zone_key(), zone_key);
        }
    }

    // An rdata that ends before the algorithm fails.
    #[test]
    fn test_truncated() {
        for rd_len in 0..4 {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // The SIG rdata of a SIG(0) record: type covered 0, ED25519, labels 0,
    // original TTL 0, expiration 2026-12-30 10:00:00 UTC, inception five
    // minutes earlier, key tag 12345, signer host.example. and a signature of
    // three octets. The bytes of a valid SIG record follow, standing for the
    // record that follows in a message. A parser that ignores the rdata length
    // would read them.
    const SIG_NEXT: &[u8] = b"\x00\x00\x0f\x00\x00\x00\x00\x00\x6b\x34\xd6\x20\x6b\x34\xd4\xf4\
        \x30\x39\x04host\x07example\x00\x01\x02\x03\x00\x00\x0f\x00";

    // The length of the SIG rdata at the start of SIG_NEXT.
    const SIG_LEN: usize = 35;

    // Parses the SIG data of the first rd_len bytes of buf.
    fn read_sig(buf: &[u8], rd_len: usize) -> Result<Sig> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The fields take the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_sig() {
        let sig = read_sig(SIG_NEXT, SIG_LEN).expect("failed to read SIG record data");
        assert_eq!(
            sig,
            Sig {
                type_covered: Type::from(0),
                algorithm: DnssecAlgorithm::ED25519,
                labels: 0,
                original_ttl: 0,
                signature_expiration: 0x6b34d620,
                signature_inception: 0x6b34d4f4,
                key_tag: 12345,
                signer_name: Name::from_str("host.example.").unwrap(),
                signature: vec![1, 2, 3],
            }
        );
    }

    // An rdata that ends inside the fixed fields, before the signer name,
    // inside it or before the signature fails.
    #[test]
    fn test_sig_truncated() {
        for rd_len in [0, 17, 18, 31, 32] {
            assert!(
                matches!(read_sig(SIG_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the signature is read as a longer
    // signature, since the signature runs to the end of the rdata.
    #[test]
    fn test_sig_signature_to_the_end() {
        let sig = read_sig(SIG_NEXT, SIG_LEN + 1).expect("failed to read SIG record data");
        assert_eq!(sig.signature, vec![1, 2, 3, 0]);
    }
}
