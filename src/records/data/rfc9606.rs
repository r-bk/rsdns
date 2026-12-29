use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// A key/value pair of resolver information.
///
/// [RFC 6763 section 6.3](https://www.rfc-editor.org/rfc/rfc6763.html#section-6.3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ResinfoPair {
    /// The octets of the character-string before its first `=`, or all of them when it holds
    /// none; it may be empty.
    pub key: Vec<u8>,

    /// The octets of the character-string after its first `=`, or `None` when it holds none.
    pub value: Option<Vec<u8>>,
}

impl ResinfoPair {
    fn from_string(mut string: Vec<u8>) -> Self {
        match string.iter().position(|&b| b == b'=') {
            Some(i) => {
                let value = string.split_off(i + 1);
                string.truncate(i);
                Self {
                    key: string,
                    value: Some(value),
                }
            }
            None => Self {
                key: string,
                value: None,
            },
        }
    }
}

/// Resolver information.
///
/// [RFC 9606 section 4](https://www.rfc-editor.org/rfc/rfc9606.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Resinfo {
    /// The key/value pairs, one for each character-string of the record and in its order; there
    /// is at least one. A pair whose key is empty, or repeats the key of an earlier pair, is kept,
    /// although [RFC 6763 section 6.4](https://www.rfc-editor.org/rfc/rfc6763.html#section-6.4)
    /// asks a client to ignore it; [`Resinfo::pair`] skips it.
    pub pairs: Vec<ResinfoPair>,
}

impl Resinfo {
    /// Returns the first pair whose key is `key`, ignoring ASCII case, as RFC 6763 section 6.4
    /// asks a client to look a key up.
    ///
    /// Returns `None` if no pair has the key, or if `key` is empty.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::{Resinfo, ResinfoPair};
    /// let resinfo = Resinfo {
    ///     pairs: vec![
    ///         ResinfoPair {
    ///             key: b"qnamemin".to_vec(),
    ///             value: None,
    ///         },
    ///         ResinfoPair {
    ///             key: b"exterr".to_vec(),
    ///             value: Some(b"15-17".to_vec()),
    ///         },
    ///     ],
    /// };
    /// let exterr = resinfo.pair(b"EXTERR").expect("no exterr key");
    /// assert_eq!(exterr.value.as_deref(), Some(&b"15-17"[..]));
    /// assert!(resinfo.pair(b"infourl").is_none());
    /// ```
    pub fn pair(&self, key: &[u8]) -> Option<&ResinfoPair> {
        if key.is_empty() {
            return None;
        }
        self.pairs.iter().find(|p| p.key.eq_ignore_ascii_case(key))
    }
}

rr_data!(Resinfo, Type::RESINFO);

impl RrDataReader<Resinfo> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Resinfo> {
        let mut pairs = Vec::new();
        loop {
            pairs.push(ResinfoPair::from_string(self.read_character_string()?));
            if self.is_empty() {
                break;
            }
        }
        Ok(Resinfo { pairs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The RESINFO rdata of qnamemin exterr=15-17
    // infourl=https://resolver.example.com/guide, the example of RFC 9606
    // section 6, followed by the bytes of a valid RESINFO record of one empty
    // string, standing for the record that follows in a message. A parser
    // that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x08qnamemin\x0cexterr=15-17\
        \x2ainfourl=https://resolver.example.com/guide\x00";

    // The length of the RESINFO rdata at the start of NEXT.
    const RESINFO_LEN: usize = 65;

    // Parses the RESINFO data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Resinfo> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // Builds the pair of key and value.
    fn pair(key: &[u8], value: Option<&[u8]>) -> ResinfoPair {
        ResinfoPair {
            key: key.to_vec(),
            value: value.map(<[u8]>::to_vec),
        }
    }

    // Each string takes one pair, read up to the rdata length and none of
    // the octets past it.
    #[test]
    fn test_resinfo() {
        let resinfo = read(NEXT, RESINFO_LEN).expect("failed to read RESINFO record data");
        assert_eq!(
            resinfo.pairs,
            [
                pair(b"qnamemin", None),
                pair(b"exterr", Some(b"15-17")),
                pair(b"infourl", Some(b"https://resolver.example.com/guide")),
            ]
        );
    }

    // A string splits at its first "=", so that a pair gives back the string:
    // an empty string, a string without key, a key with an empty value and a
    // value that holds "=".
    #[test]
    fn test_resinfo_split() {
        // "", "=", "=x", "k=" and "k=a=b"
        let rdata = b"\x00\x01=\x02=x\x02k=\x05k=a=b";
        let resinfo = read(rdata, rdata.len()).expect("failed to read RESINFO record data");
        assert_eq!(
            resinfo.pairs,
            [
                pair(b"", None),
                pair(b"", Some(b"")),
                pair(b"", Some(b"x")),
                pair(b"k", Some(b"")),
                pair(b"k", Some(b"a=b")),
            ]
        );
    }

    // An rdata without strings fails, as RFC 1035 asks a TXT record for one
    // or more and BIND rejects it.
    #[test]
    fn test_resinfo_empty() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata that ends inside a string fails.
    #[test]
    fn test_resinfo_truncated() {
        for rd_len in [1, 8, 10, 20, RESINFO_LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // A lookup ignores ASCII case, returns the first pair of a repeated key,
    // and finds no pair for an empty key.
    #[test]
    fn test_pair() {
        let resinfo = Resinfo {
            pairs: vec![
                pair(b"", Some(b"x")),
                pair(b"Key", Some(b"1")),
                pair(b"key", Some(b"2")),
            ],
        };
        // the first of the two pairs of the key, whatever the case
        assert_eq!(resinfo.pair(b"KEY"), Some(&resinfo.pairs[1]));
        // no pair for an empty key, although a pair has one
        assert_eq!(resinfo.pair(b""), None);
        // no pair for an absent key
        assert_eq!(resinfo.pair(b"other"), None);
    }
}
