use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// A ZONEMD scheme.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [ZONEMD Schemes](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#zonemd-schemes)
/// registry. It displays as a number, and [`ZonemdScheme::name`] returns its mnemonic.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ZonemdScheme(u8);

impl ZonemdScheme {
    /// Simple ZONEMD collation
    pub const SIMPLE: Self = Self(1);

    /// Returns the mnemonic that the IANA registry gives the scheme.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::ZonemdScheme;
    /// assert_eq!(ZonemdScheme::SIMPLE.name(), Some("SIMPLE"));
    /// assert_eq!(ZonemdScheme::from(240).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::SIMPLE => Some("SIMPLE"),
            _ => None,
        }
    }
}

registry!(ZonemdScheme, u8);

/// A ZONEMD hash algorithm.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [ZONEMD Hash Algorithms](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#zonemd-hash-algorithms)
/// registry. It displays as a number, and [`ZonemdHashAlgorithm::name`] returns its mnemonic.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ZonemdHashAlgorithm(u8);

impl ZonemdHashAlgorithm {
    /// SHA-384
    pub const SHA384: Self = Self(1);
    /// SHA-512
    pub const SHA512: Self = Self(2);

    /// Returns the mnemonic that the IANA registry gives the hash algorithm.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::ZonemdHashAlgorithm;
    /// assert_eq!(ZonemdHashAlgorithm::SHA384.name(), Some("SHA384"));
    /// assert_eq!(ZonemdHashAlgorithm::from(240).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::SHA384 => Some("SHA384"),
            Self::SHA512 => Some("SHA512"),
            _ => None,
        }
    }
}

registry!(ZonemdHashAlgorithm, u8);

/// Message digest over zone data.
///
/// [RFC 8976 section 2](https://www.rfc-editor.org/rfc/rfc8976.html#section-2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Zonemd {
    /// The SOA serial of the zone that the digest covers.
    pub serial: u32,

    /// The scheme that collates the records of the zone for the digest.
    pub scheme: ZonemdScheme,

    /// The hash algorithm of the digest.
    pub hash_algorithm: ZonemdHashAlgorithm,

    /// The digest: 48 octets for SHA-384, 64 octets for SHA-512, and at least 12 octets for any
    /// other hash algorithm.
    pub digest: Vec<u8>,
}

rr_data!(Zonemd, Type::ZONEMD);

impl RrDataReader<Zonemd> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Zonemd> {
        let serial = self.u32_be()?;
        let scheme = self.u8()?.into();
        let hash_algorithm = self.u8()?.into();
        let digest_len = match hash_algorithm {
            ZonemdHashAlgorithm::SHA384 => 48,
            ZonemdHashAlgorithm::SHA512 => 64,
            _ => self.len().max(12),
        };
        let digest = self.slice(digest_len)?.to_vec();
        Ok(Zonemd {
            serial,
            scheme,
            hash_algorithm,
            digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // A ZONEMD rdata of serial 2018031900, the given scheme and hash
    // algorithm, and a digest of digest_len octets.
    fn rdata(scheme: u8, hash_algorithm: u8, digest_len: usize) -> Vec<u8> {
        let mut rdata = vec![0x78, 0x48, 0xb9, 0x1c, scheme, hash_algorithm];
        rdata.extend((1..=digest_len).map(|i| i as u8));
        rdata
    }

    // Parses the ZONEMD data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Zonemd> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The digest of SHA-384 and SHA-512 takes 48 and 64 octets, and that of
    // any other hash algorithm the octets up to the rdata length, at least 12,
    // whatever the scheme. Each rdata is followed by one more octet, standing for the record that
    // follows in a message, which a parser that ignores the rdata length
    // would read.
    #[test]
    fn test_zonemd() {
        // (scheme, hash algorithm, digest length)
        for (scheme, hash_algorithm, digest_len) in [
            (1, 1, 48),
            (1, 2, 64),
            (1, 240, 12),
            (1, 240, 16),
            (241, 1, 48),
        ] {
            let buf = rdata(scheme, hash_algorithm, digest_len + 1);
            let zonemd = read(&buf, 6 + digest_len).expect("failed to read ZONEMD record data");
            assert_eq!(
                zonemd,
                Zonemd {
                    serial: 2018031900,
                    scheme: ZonemdScheme::from(scheme),
                    hash_algorithm: ZonemdHashAlgorithm::from(hash_algorithm),
                    digest: buf[6..6 + digest_len].to_vec(),
                }
            );
        }
    }

    // A digest of SHA-384 or SHA-512 that is shorter than the hash fails,
    // whatever the scheme, as erratum 6425 of RFC 8976 says and BIND does,
    // and so does a digest of another hash algorithm shorter than 12 octets.
    #[test]
    fn test_short_digest() {
        // (scheme, hash algorithm, digest length)
        for (scheme, hash_algorithm, digest_len) in
            [(1, 1, 47), (241, 1, 20), (1, 2, 63), (1, 240, 11)]
        {
            let buf = rdata(scheme, hash_algorithm, digest_len);
            assert!(matches!(read(&buf, buf.len()), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // A digest of SHA-384 or SHA-512 that is longer than the hash fails.
    #[test]
    fn test_long_digest() {
        // (hash algorithm, digest length)
        for (hash_algorithm, digest_len) in [(1, 49), (2, 65)] {
            let buf = rdata(1, hash_algorithm, digest_len);
            assert!(matches!(read(&buf, buf.len()), Err(e) if e.kind() == kind::CURSOR_WINDOW));
        }
    }

    // An rdata that ends before the digest fails.
    #[test]
    fn test_truncated() {
        let buf = rdata(1, 240, 12);
        for rd_len in [0, 3, 5, 6] {
            assert!(matches!(read(&buf, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // The constants have the mnemonics of the IANA registries, and other
    // values have none.
    #[test]
    fn test_names() {
        // every scheme and hash algorithm value
        for v in 0..=u8::MAX {
            let scheme = (v == 1).then_some("SIMPLE");
            assert_eq!(ZonemdScheme::from(v).name(), scheme);
            let hash_algorithm = match v {
                1 => Some("SHA384"),
                2 => Some("SHA512"),
                _ => None,
            };
            assert_eq!(ZonemdHashAlgorithm::from(v).name(), hash_algorithm);
        }
    }
}
