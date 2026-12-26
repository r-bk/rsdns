use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};

/// Naming authority pointer.
///
/// [RFC 3403 section 4.1](https://www.rfc-editor.org/rfc/rfc3403.html#section-4.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Naptr {
    /// The order in which the NAPTR records must be processed, lowest first.
    pub order: u16,

    /// The order in which records with an equal `order` should be processed,
    /// lowest first.
    pub preference: u16,

    /// A character-string with flags that control the rewriting and the
    /// interpretation of the other fields. It may be empty.
    pub flags: Vec<u8>,

    /// A character-string with the service parameters of this delegation path.
    pub services: Vec<u8>,

    /// A character-string with the substitution expression applied to the
    /// original string of the client. It is empty when `replacement` is used.
    pub regexp: Vec<u8>,

    /// The next domain name to query. It is the root when `regexp` is used.
    /// A record that uses both is in error; this is not checked.
    pub replacement: Name,
}

rr_data!(Naptr, Type::NAPTR);

impl RrDataReader<Naptr> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Naptr> {
        Ok(Naptr {
            order: self.u16_be()?,
            preference: self.u16_be()?,
            flags: self.read_character_string()?,
            services: self.read_character_string()?,
            regexp: self.read_character_string()?,
            replacement: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // Every buffer below carries the bytes of a valid NAPTR record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x64\x00\x0a\x01u\x07E2U+sip\x00\x03sip\x07example\x03com\x00\
                          \x00\x64\x00\x14\x01u\x07E2U+sip\x1b!^.*$!sip:info@example.com!\x00\
                          \x00\x64\x00\x1e\x01s\x07SIP+D2U\x00\x00";

    // Parses the NAPTR data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Naptr> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the order.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 4 holds the order and the preference, but none of the
    // character-strings.
    #[test]
    fn test_no_flags() {
        assert!(matches!(read(NEXT, 4), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata that ends inside the replacement leaves the name without its
    // root label.
    #[test]
    fn test_replacement_past_rdata() {
        // the replacement starts at offset 15 and ends at offset 32
        assert!(matches!(read(NEXT, 31), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The replacement takes the name that ends with the rdata, and none of the
    // octets past it.
    #[test]
    fn test_replacement_ends_with_rdata() {
        // rdata length 32 covers the record up to the root label of its name
        let naptr = read(NEXT, 32).expect("failed to read NAPTR record data");
        assert_eq!(
            naptr,
            Naptr {
                order: 100,
                preference: 10,
                flags: b"u".to_vec(),
                services: b"E2U+sip".to_vec(),
                regexp: Vec::new(),
                replacement: Name::from_str("sip.example.com.").unwrap(),
            }
        );
    }

    // A record that uses the regexp has the root as its replacement, which
    // takes the last octet of the rdata.
    #[test]
    fn test_regexp_with_root_replacement() {
        // the second record starts at offset 32 and is 43 octets long
        let naptr = read(&NEXT[32..], 43).expect("failed to read NAPTR record data");
        assert_eq!(
            naptr,
            Naptr {
                order: 100,
                preference: 20,
                flags: b"u".to_vec(),
                services: b"E2U+sip".to_vec(),
                regexp: b"!^.*$!sip:info@example.com!".to_vec(),
                replacement: Name::root(),
            }
        );
    }
}
