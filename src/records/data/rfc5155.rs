use super::rfc4034::read_type_bit_maps;
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// An NSEC3 hash algorithm.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [DNSSEC NSEC3 Hash Algorithms](https://www.iana.org/assignments/dnssec-nsec3-parameters)
/// registry. It displays as a number, and [`Nsec3HashAlgorithm::name`] returns its name.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nsec3HashAlgorithm(u8);

impl Nsec3HashAlgorithm {
    /// SHA-1
    pub const SHA1: Self = Self(1);

    /// Returns the name that the IANA registry gives the hash algorithm.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::Nsec3HashAlgorithm;
    /// assert_eq!(Nsec3HashAlgorithm::SHA1.name(), Some("SHA-1"));
    /// assert_eq!(Nsec3HashAlgorithm::from(2).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::SHA1 => Some("SHA-1"),
            _ => None,
        }
    }
}

registry!(Nsec3HashAlgorithm, u8);

/// The flags of an NSEC3 record.
///
/// It holds any value. The constants name the flags that a published RFC assigns in the IANA
/// [DNSSEC NSEC3 Flags](https://www.iana.org/assignments/dnssec-nsec3-parameters) registry. It
/// displays as a number.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nsec3Flags(u8);

impl Nsec3Flags {
    /// The Opt-Out flag, bit 7 (mask `0x01`).
    pub const OPT_OUT: Self = Self(0x01);

    /// Returns the Opt-Out flag, which marks a record that may cover unsigned delegations.
    #[inline]
    pub const fn opt_out(self) -> bool {
        self.contains(Self::OPT_OUT)
    }
}

bit_flags!(Nsec3Flags, u8);

/// Hashed next secure record.
///
/// [RFC 5155 section 3](https://www.rfc-editor.org/rfc/rfc5155.html#section-3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nsec3 {
    /// The algorithm that hashes the owner names.
    pub hash_algorithm: Nsec3HashAlgorithm,

    /// The flags.
    pub flags: Nsec3Flags,

    /// The number of times the hash is applied after the first one.
    pub iterations: u16,

    /// The salt appended to a name before it is hashed; may be empty.
    pub salt: Vec<u8>,

    /// A hash after the hash of the owner name in the hash order of the zone, in binary, from 1
    /// to 255 octets: the hash of the next owner name of the zone, or the hash of the owner name
    /// plus one, which an online signer computes, as
    /// [RFC 9824 section 4](https://www.rfc-editor.org/rfc/rfc9824.html#section-4) allows.
    /// Its length depends on `hash_algorithm`; this is not checked.
    pub next_hashed_owner_name: Vec<u8>,

    /// The types of the records at the original owner name, in increasing order, as the Type
    /// Bit Maps field lists them. It is empty at an empty non-terminal.
    pub types: Vec<Type>,
}

rr_data!(Nsec3, Type::NSEC3);

impl RrDataReader<Nsec3> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Nsec3> {
        let hash_algorithm = self.u8()?.into();
        let flags = self.u8()?.into();
        let iterations = self.u16_be()?;
        let salt_len = self.u8()? as usize;
        let salt = self.slice(salt_len)?.to_vec();
        let hash_len = self.u8()? as usize;
        if hash_len == 0 {
            return kind::BAD_RECORD_DATA.into();
        }
        let next_hashed_owner_name = self.slice(hash_len)?.to_vec();
        let types = read_type_bit_maps(self)?;
        Ok(Nsec3 {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed_owner_name,
            types,
        })
    }
}

/// The flags of an NSEC3PARAM record.
///
/// It holds any value. The IANA
/// [DNSSEC NSEC3PARAM Flags](https://www.iana.org/assignments/dnssec-nsec3-parameters)
/// registry reserves bit 7 and assigns no flag. It displays as a number.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nsec3paramFlags(u8);

bit_flags!(Nsec3paramFlags, u8);

/// NSEC3 parameters.
///
/// [RFC 5155 section 4](https://www.rfc-editor.org/rfc/rfc5155.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nsec3param {
    /// The algorithm that hashes the owner names.
    pub hash_algorithm: Nsec3HashAlgorithm,

    /// The flags. RFC 5155 asks to ignore a record whose flags are not zero; this is not
    /// checked.
    pub flags: Nsec3paramFlags,

    /// The number of times the hash is applied after the first one.
    pub iterations: u16,

    /// The salt appended to a name before it is hashed; may be empty.
    pub salt: Vec<u8>,
}

rr_data!(Nsec3param, Type::NSEC3PARAM);

impl RrDataReader<Nsec3param> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Nsec3param> {
        let hash_algorithm = self.u8()?.into();
        let flags = self.u8()?.into();
        let iterations = self.u16_be()?;
        let salt_len = self.u8()? as usize;
        let salt = self.slice(salt_len)?.to_vec();
        Ok(Nsec3param {
            hash_algorithm,
            flags,
            iterations,
            salt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // NSEC3_NEXT carries the bytes of a valid NSEC3 record past the rdata
    // length that a test reads it with, standing for the record that follows in
    // a message. A parser that ignores the rdata length would read them.
    const NSEC3_NEXT: &[u8] = b"\x01\x01\x00\x0a\x02\xaa\xbb\x02\x01\x02\x00\x01\x40\x01\x01\x40";

    // Parses the NSEC3 data of the first rd_len bytes of buf.
    fn read_nsec3(buf: &[u8], rd_len: usize) -> Result<Nsec3> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the hash algorithm.
    #[test]
    fn test_nsec3_empty_rdata() {
        assert!(matches!(read_nsec3(NSEC3_NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 6 ends inside the salt.
    #[test]
    fn test_nsec3_truncated_salt() {
        assert!(matches!(read_nsec3(NSEC3_NEXT, 6), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 9 ends inside the next hashed owner name.
    #[test]
    fn test_nsec3_truncated_hash() {
        assert!(matches!(read_nsec3(NSEC3_NEXT, 9), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // A next hashed owner name of length 0 is outside the range of 1 to 255
    // octets that RFC 5155 allows.
    #[test]
    fn test_nsec3_empty_hash() {
        // hash algorithm 1, flags 0, 0 iterations, no salt, hash length 0
        let buf = b"\x01\x00\x00\x00\x00\x00";
        assert!(matches!(read_nsec3(buf, buf.len()), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
    }

    // An rdata that ends with the next hashed owner name is a record without
    // types, which an empty non-terminal has.
    #[test]
    fn test_nsec3_no_types() {
        // rdata length 10 ends with the hash
        let nsec3 = read_nsec3(NSEC3_NEXT, 10).expect("failed to read NSEC3 record data");
        assert_eq!(
            nsec3,
            Nsec3 {
                hash_algorithm: Nsec3HashAlgorithm::SHA1,
                flags: Nsec3Flags::OPT_OUT,
                iterations: 10,
                salt: vec![0xaa, 0xbb],
                next_hashed_owner_name: vec![0x01, 0x02],
                types: vec![],
            }
        );
    }

    // The bitmaps take the octets after the next hashed owner name up to the
    // rdata length, and none of the octets past it.
    #[test]
    fn test_nsec3_types_end_with_rdata() {
        // rdata length 13 covers the bitmap of window 0 alone
        let nsec3 = read_nsec3(NSEC3_NEXT, 13).expect("failed to read NSEC3 record data");
        assert_eq!(nsec3.types, [Type::A]);
    }

    // A malformed bitmap fails the record as it fails an NSEC record.
    #[test]
    fn test_nsec3_malformed_types() {
        // hash algorithm 1, flags 0, 0 iterations, no salt, a hash of 1
        // octet, then a bitmap with a trailing zero octet
        let buf = b"\x01\x00\x00\x00\x00\x01\xff\x00\x02\x40\x00";
        assert!(matches!(read_nsec3(buf, buf.len()), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
    }

    // The Opt-Out accessor reads bit 7 of the flags, whatever the other bits
    // hold.
    #[test]
    fn test_nsec3_opt_out() {
        // (flags, opt-out)
        let cases = [(0x00, false), (0x01, true), (0xfe, false), (0xff, true)];
        for (bits, opt_out) in cases {
            assert_eq!(Nsec3Flags::from(bits).opt_out(), opt_out, "{bits:#04x}");
        }
    }

    // NSEC3PARAM_NEXT carries the bytes of a valid NSEC3PARAM record past the
    // rdata length that a test reads it with, standing for the record that
    // follows in a message. A parser that ignores the rdata length would read
    // them.
    const NSEC3PARAM_NEXT: &[u8] = b"\x01\x00\x00\x0a\x02\xaa\xbb\x01\x00\x00\x00\x00";

    // Parses the NSEC3PARAM data of the first rd_len bytes of buf.
    fn read_nsec3param(buf: &[u8], rd_len: usize) -> Result<Nsec3param> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 4 has no room for the salt length.
    #[test]
    fn test_nsec3param_no_salt_length() {
        assert!(
            matches!(read_nsec3param(NSEC3PARAM_NEXT, 4), Err(e) if e.kind() == kind::END_OF_WINDOW)
        );
    }

    // An rdata of length 6 ends inside the salt.
    #[test]
    fn test_nsec3param_truncated_salt() {
        assert!(
            matches!(read_nsec3param(NSEC3PARAM_NEXT, 6), Err(e) if e.kind() == kind::END_OF_WINDOW)
        );
    }

    // The salt ends where its length says, and the record ends with it.
    #[test]
    fn test_nsec3param_salt_ends_with_rdata() {
        // rdata length 7 ends with a salt of 2 octets
        let nsec3param =
            read_nsec3param(NSEC3PARAM_NEXT, 7).expect("failed to read NSEC3PARAM record data");
        assert_eq!(
            nsec3param,
            Nsec3param {
                hash_algorithm: Nsec3HashAlgorithm::SHA1,
                flags: Nsec3paramFlags::default(),
                iterations: 10,
                salt: vec![0xaa, 0xbb],
            }
        );
    }

    // Octets after the salt are not part of any field, so an rdata that holds
    // them fails.
    #[test]
    fn test_nsec3param_trailing_octets() {
        assert!(
            matches!(read_nsec3param(NSEC3PARAM_NEXT, 8), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // The hash algorithm converts from and to u8, displays as a number, and
    // has the name that the IANA registry gives its value, or none.
    #[test]
    fn test_hash_algorithm() {
        // a value with a constant
        assert_eq!(Nsec3HashAlgorithm::from(1), Nsec3HashAlgorithm::SHA1);
        assert_eq!(u8::from(Nsec3HashAlgorithm::SHA1), 1);
        assert_eq!(Nsec3HashAlgorithm::SHA1.value(), 1);
        assert_eq!(Nsec3HashAlgorithm::SHA1.to_string(), "1");

        // a value without a constant
        assert_eq!(Nsec3HashAlgorithm::from(200).to_string(), "200");

        // the name of SHA1, and no name for any other value
        for v in 0..=u8::MAX {
            let name = (v == 1).then_some("SHA-1");
            assert_eq!(Nsec3HashAlgorithm::from(v).name(), name);
        }
    }
}
