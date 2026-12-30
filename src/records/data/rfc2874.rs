use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    errors::kind,
    names::Name,
    records::Type,
};
use std::net::Ipv6Addr;

const MAX_A6_PREFIX_LEN: u8 = 128;

/// IPv6 address, as a suffix and the name of the records that give the prefix.
///
/// IANA marks the type obsolete: [`Aaaa`](crate::records::data::Aaaa) replaced it
/// ([RFC 6563](https://www.rfc-editor.org/rfc/rfc6563.html)).
///
/// [RFC 2874 section 3.1](https://www.rfc-editor.org/rfc/rfc2874.html#section-3.1)
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
pub struct A6 {
    /// The number of leading bits of the address that the prefix gives, at most 128.
    pub prefix_len: u8,

    /// The suffix of the address, in place: the bits after the first `prefix_len` bits. The
    /// first `prefix_len` bits are zero, including the pad bits of the suffix, which RFC 2874
    /// asks a receiver to ignore.
    pub address_suffix: Ipv6Addr,

    /// The name of the A6 records that give the prefix, absent when `prefix_len` is 0.
    pub prefix_name: Option<Name>,
}

rr_data!(A6, Type::A6);

impl RrDataReader<A6> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<A6> {
        let prefix_len = self.u8()?;
        if prefix_len > MAX_A6_PREFIX_LEN {
            return kind::BAD_RECORD_DATA.into();
        }
        let suffix_len = (usize::from(MAX_A6_PREFIX_LEN - prefix_len)).div_ceil(8);
        let mut octets = [0; 16];
        octets[16 - suffix_len..].copy_from_slice(self.slice(suffix_len)?);
        if suffix_len > 0 {
            octets[16 - suffix_len] &= 0xff >> (prefix_len % 8);
        }
        let prefix_name = if prefix_len == 0 {
            None
        } else {
            Some(self.read()?)
        };
        Ok(A6 {
            prefix_len,
            address_suffix: Ipv6Addr::from(octets),
            prefix_name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    // The A6 rdata of 28 0:0001:CA00:: C.NET.ALPHA-TLA.ORG., an example of RFC
    // 2874 section 5.1.1, followed by the bytes of a valid A6 record of
    // 0 2345:00C0::, another example there, standing for the record that
    // follows in a message. A parser that ignores the rdata length would read
    // them.
    const A6_NEXT: &[u8] = b"\x1c\x01\xca\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
        \x01C\x03NET\x09ALPHA-TLA\x03ORG\x00\
        \x00\x23\x45\x00\xc0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

    // The length of the A6 rdata at the start of A6_NEXT.
    const A6_LEN: usize = 35;

    // Parses the A6 data of the first rd_len bytes of buf.
    fn read_a6(buf: &[u8], rd_len: usize) -> Result<A6> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The prefix length, the 13 octets of a suffix of 100 bits and the prefix
    // name take the octets up to the rdata length, and none of the octets past
    // it.
    #[test]
    fn test_a6() {
        let a6 = read_a6(A6_NEXT, A6_LEN).expect("failed to read A6 record data");
        assert_eq!(
            a6,
            A6 {
                prefix_len: 28,
                address_suffix: Ipv6Addr::from_str("0:1:ca00::").unwrap(),
                prefix_name: Some(Name::from_str("C.NET.ALPHA-TLA.ORG.").unwrap()),
            }
        );
    }

    // A prefix length of 0 holds the whole address and no prefix name.
    #[test]
    fn test_a6_prefix_len_0() {
        // the record that follows the A6 rdata of A6_NEXT
        let a6: A6 = Cursor::with_pos(A6_NEXT, A6_LEN)
            .read_rdata(17)
            .expect("failed to read A6 record data");
        assert_eq!(
            a6,
            A6 {
                prefix_len: 0,
                address_suffix: Ipv6Addr::from_str("2345:c0::").unwrap(),
                prefix_name: None,
            }
        );
    }

    // A prefix length of 128 holds no suffix, and the prefix name alone.
    #[test]
    fn test_a6_prefix_len_128() {
        let a6 = read_a6(b"\x80\x03NET\x00", 6).expect("failed to read A6 record data");
        assert_eq!(
            a6,
            A6 {
                prefix_len: 128,
                address_suffix: Ipv6Addr::UNSPECIFIED,
                prefix_name: Some(Name::from_str("NET.").unwrap()),
            }
        );
    }

    // The pad bits that precede the suffix in its first octet are cleared.
    #[test]
    fn test_a6_pad_bits() {
        // the rdata of A6_NEXT with the four pad bits set
        let mut rdata = A6_NEXT[..A6_LEN].to_vec();
        rdata[1] |= 0xf0;

        let a6 = read_a6(&rdata, A6_LEN).expect("failed to read A6 record data");
        assert_eq!(a6.address_suffix, Ipv6Addr::from_str("0:1:ca00::").unwrap());
    }

    // A prefix length above 128 fails.
    #[test]
    fn test_a6_bad_prefix_len() {
        assert!(matches!(read_a6(b"\x81\x00", 2), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
    }

    // An rdata that ends before the prefix length, before the suffix, inside
    // it, before the prefix name or inside it fails.
    #[test]
    fn test_a6_truncated() {
        for rd_len in [0, 1, 13, 14, A6_LEN - 1] {
            assert!(matches!(read_a6(A6_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the prefix name fails, and so does a
    // prefix length of 0 followed by a name.
    #[test]
    fn test_a6_trailing_octet() {
        assert!(matches!(read_a6(A6_NEXT, A6_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));

        // the whole address, then the root name
        let mut rdata = [0; 18];
        rdata[1] = 0x20;
        assert!(matches!(read_a6(&rdata, 18), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // A prefix name compressed into a pointer to a name earlier in the message
    // is read, although RFC 2874 forbids a sender to compress it.
    #[test]
    fn test_a6_compressed_prefix_name() {
        // ALPHA-TLA.ORG. at offset 0, then an A6 rdata of prefix length 128
        // whose prefix name ends with a pointer to it
        let buf = b"\x09ALPHA-TLA\x03ORG\x00\x80\x03NET\xc0\x00";

        // the rdata starts after ALPHA-TLA.ORG. and ends with the pointer
        let a6: A6 = Cursor::with_pos(buf, 15)
            .read_rdata(7)
            .expect("failed to read A6 record data");
        assert_eq!(
            a6.prefix_name,
            Some(Name::from_str("NET.ALPHA-TLA.ORG.").unwrap())
        );
    }
}
