use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};

/// Trust anchor link, a link of a list of old DNSKEY records.
///
/// [draft-wijngaards-dnsop-trust-history-02 section 2](https://datatracker.ietf.org/doc/html/draft-wijngaards-dnsop-trust-history-02#section-2),
/// which the template that IANA cites refers to
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Talink {
    /// The start of the list, or the previous element; the root at the start of the list.
    pub previous_name: Name,

    /// The end of the list, or the next element; the root at the end of the list.
    pub next_name: Name,
}

rr_data!(Talink, Type::TALINK);

impl RrDataReader<Talink> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Talink> {
        Ok(Talink {
            previous_name: self.read()?,
            next_name: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The TALINK rdata of h0.example. h2.example., followed by the bytes of a
    // valid TALINK record, standing for the record that follows in a message.
    // A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x02h0\x07example\x00\x02h2\x07example\x00\x00\x00";

    // The length of the TALINK rdata at the start of NEXT.
    const LEN: usize = 24;

    // Parses the TALINK data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Talink> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The two names take the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_talink() {
        let talink = read(NEXT, LEN).expect("failed to read TALINK record data");
        assert_eq!(
            talink,
            Talink {
                previous_name: Name::from_str("h0.example.").unwrap(),
                next_name: Name::from_str("h2.example.").unwrap(),
            }
        );
    }

    // The root marks the ends of the list.
    #[test]
    fn test_talink_root() {
        // the record that follows the TALINK rdata of NEXT
        let talink: Talink = Cursor::with_pos(NEXT, LEN)
            .read_rdata(2)
            .expect("failed to read TALINK record data");
        assert_eq!(talink.previous_name, Name::from_str(".").unwrap());
        assert_eq!(talink.next_name, Name::from_str(".").unwrap());
    }

    // An rdata that ends inside the first name, before the second one or
    // inside it fails.
    #[test]
    fn test_talink_truncated() {
        for rd_len in [0, 5, 12, LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the second name fails.
    #[test]
    fn test_talink_trailing_octet() {
        assert!(matches!(read(NEXT, LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }
}
