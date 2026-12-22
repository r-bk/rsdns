use crate::{Error, Result, bytes::WCursor, names::NameBuf};

impl WCursor<'_> {
    pub fn write_domain_name(&mut self, name: &str) -> Result<usize> {
        let mut nb = NameBuf::new();
        nb.parse(name)?;
        let wire = nb.wire();
        if self.len() < wire.len() {
            return Err(Error::BufferTooShort(self.pos() + wire.len()));
        }
        // SAFETY: the check above leaves at least wire.len() bytes.
        unsafe { self.bytes_unchecked(wire) };
        Ok(wire.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bytes::{Cursor, Reader},
        names::Name,
    };
    use std::str::FromStr;

    #[test]
    fn test_write_good_flow() {
        let expectations: Vec<(&str, &[u8])> = vec![
            ("sub.example.com", b"\x03sub\x07example\x03com\x00"),
            ("example.com.", b"\x07example\x03com\x00"),
            ("_example.com.", b"\x08_example\x03com\x00"),
            ("-xample-.com", b"\x08-xample-\x03com\x00"),
            (
                "0/26.2.0.192.in-addr.arpa",
                b"\x040/26\x012\x010\x03192\x07in-addr\x04arpa\x00",
            ),
            ("a\\.b\\000.com", b"\x04a.b\x00\x03com\x00"),
            ("com", b"\x03com\x00"),
            ("com.", b"\x03com\x00"),
            (".", b"\x00"),
        ];

        for ex in expectations {
            let mut arr = [0xFFu8; 64];
            let mut wcursor = WCursor::new(&mut arr[..]);

            let len = wcursor.write_domain_name(ex.0).unwrap();

            assert_eq!(len, ex.1.len());
            assert_eq!(&arr[..len], ex.1);

            let mut cursor = Cursor::new(&arr[..len]);
            let dn: Name = cursor.read().unwrap();

            assert_eq!(dn, Name::from_str(ex.0).unwrap());
        }
    }

    #[test]
    fn test_write_domain_too_long() {
        let mut arr = [0xFFu8; 1024];

        let l_63 = "a".repeat(63);

        let long_label = [l_63.as_str(), l_63.as_str(), l_63.as_str(), l_63.as_str()].join(".");
        assert_eq!(long_label.len(), 255);

        {
            let mut wcursor = WCursor::new(&mut arr[..]);
            assert!(matches!(
                wcursor.write_domain_name(&long_label),
                Err(Error::DomainNameTooLong(s)) if s == long_label.len() + 2
            ));
        }

        {
            let mut wcursor = WCursor::new(&mut arr[..]);
            assert!(matches!(
                wcursor.write_domain_name(&long_label[..long_label.len() - 1]),
                Err(Error::DomainNameTooLong(s)) if s == long_label.len() + 1
            ));
        }

        {
            let mut wcursor = WCursor::new(&mut arr[..]);
            let len = wcursor
                .write_domain_name(&long_label[..long_label.len() - 2])
                .unwrap();
            assert_eq!(len, 255);

            let mut cursor = Cursor::new(&arr[..len]);
            let dn: Name = cursor.read().unwrap();

            assert_eq!(
                dn,
                Name::from_str(&long_label[..long_label.len() - 2]).unwrap()
            );
            assert_eq!(dn.as_wire().len(), 255);
        }
    }

    #[test]
    fn test_write_malformed_label() {
        let empty: Vec<&str> = vec![
            "",
            "..",
            "example.com..",
            "example..com",
            "sub..example.com",
        ];

        for e in empty {
            let mut arr = [0xFFu8; 32];
            let mut wcursor = WCursor::new(&mut arr[..]);
            assert!(matches!(
                wcursor.write_domain_name(e),
                Err(Error::DomainNameLabelIsEmpty)
            ));
        }

        let samples: Vec<(&str, u8)> = vec![("exa mple.com", b' '), ("a\\256.com", b'2')];

        for (s, c) in samples {
            let mut arr = [0xFFu8; 32];
            let mut wcursor = WCursor::new(&mut arr[..]);
            assert!(matches!(
                wcursor.write_domain_name(s),
                Err(Error::DomainNameLabelInvalidChar(_, v)) if v == c
            ));
        }
    }
}
