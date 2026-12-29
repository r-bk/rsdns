use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};
use std::net::Ipv4Addr;

/// Node identifier.
///
/// [RFC 6742 section 2.1](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Nid {
    /// The preference of the record among the NID records of its owner. Lower values are
    /// preferred.
    pub preference: u16,

    /// The node identifier, with the syntax of an IPv6 interface identifier.
    pub node_id: u64,
}

rr_data!(Nid, Type::NID);

impl RrDataReader<Nid> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Nid> {
        Ok(Nid {
            preference: self.u16_be()?,
            node_id: self.u64_be()?,
        })
    }
}

/// 32-bit locator.
///
/// [RFC 6742 section 2.2](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.2)
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
pub struct L32 {
    /// The preference of the record among the L32 records of its owner. Lower values are
    /// preferred.
    pub preference: u16,

    /// The locator, written as the address of an A record.
    pub locator32: Ipv4Addr,
}

rr_data!(L32, Type::L32);

impl RrDataReader<L32> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<L32> {
        Ok(L32 {
            preference: self.u16_be()?,
            locator32: self.read()?,
        })
    }
}

/// 64-bit locator.
///
/// [RFC 6742 section 2.3](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct L64 {
    /// The preference of the record among the L64 records of its owner. Lower values are
    /// preferred.
    pub preference: u16,

    /// The locator, with the syntax of a 64-bit IPv6 routing prefix.
    pub locator64: u64,
}

rr_data!(L64, Type::L64);

impl RrDataReader<L64> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<L64> {
        Ok(L64 {
            preference: self.u16_be()?,
            locator64: self.u64_be()?,
        })
    }
}

/// Locator pointer.
///
/// [RFC 6742 section 2.4](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Lp {
    /// The preference of the record among the LP records of its owner. Lower values are
    /// preferred.
    pub preference: u16,

    /// The name of a subnetwork, whose L32 and L64 records hold its locators.
    pub fqdn: Name,
}

rr_data!(Lp, Type::LP);

impl RrDataReader<Lp> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Lp> {
        Ok(Lp {
            preference: self.u16_be()?,
            fqdn: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The NID rdata of 10 0014:4fff:ff20:ee64, the first example of RFC 6742
    // section 2.1.3, followed by the bytes of a valid NID record, standing for
    // the record that follows in a message. A parser that ignores the rdata
    // length would read them.
    const NID_NEXT: &[u8] = b"\x00\x0a\x00\x14\x4f\xff\xff\x20\xee\x64\
        \x00\x14\x00\x15\x5f\xff\xff\x21\xee\x65";

    // The length of the NID rdata at the start of NID_NEXT.
    const NID_LEN: usize = 10;

    // Parses the NID data of the first rd_len bytes of buf.
    fn read_nid(buf: &[u8], rd_len: usize) -> Result<Nid> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the node identifier take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_nid() {
        let nid = read_nid(NID_NEXT, NID_LEN).expect("failed to read NID record data");
        assert_eq!(
            nid,
            Nid {
                preference: 10,
                node_id: 0x0014_4fff_ff20_ee64,
            }
        );
    }

    // An rdata that ends inside the preference or the node identifier fails.
    #[test]
    fn test_nid_truncated() {
        for rd_len in [0, 1, 2, NID_LEN - 1] {
            assert!(
                matches!(read_nid(NID_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the node identifier fails.
    #[test]
    fn test_nid_trailing_octet() {
        assert!(
            matches!(read_nid(NID_NEXT, NID_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // The L32 rdata of 10 10.1.2.0, the first example of RFC 6742 section
    // 2.2.3, followed by the bytes of a valid L32 record, standing for the
    // record that follows in a message. A parser that ignores the rdata
    // length would read them.
    const L32_NEXT: &[u8] = b"\x00\x0a\x0a\x01\x02\x00\x00\x14\x0a\x01\x04\x00";

    // The length of the L32 rdata at the start of L32_NEXT.
    const L32_LEN: usize = 6;

    // Parses the L32 data of the first rd_len bytes of buf.
    fn read_l32(buf: &[u8], rd_len: usize) -> Result<L32> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the locator take the octets up to the rdata length,
    // and none of the octets past it.
    #[test]
    fn test_l32() {
        let l32 = read_l32(L32_NEXT, L32_LEN).expect("failed to read L32 record data");
        assert_eq!(
            l32,
            L32 {
                preference: 10,
                locator32: Ipv4Addr::new(10, 1, 2, 0),
            }
        );
    }

    // An rdata that ends inside the preference or the locator fails.
    #[test]
    fn test_l32_truncated() {
        for rd_len in [0, 1, 2, L32_LEN - 1] {
            assert!(
                matches!(read_l32(L32_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the locator fails.
    #[test]
    fn test_l32_trailing_octet() {
        assert!(
            matches!(read_l32(L32_NEXT, L32_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // The L64 rdata of 10 2001:0DB8:1140:1000, the first example of RFC 6742
    // section 2.3.3, followed by the bytes of a valid L64 record, standing for
    // the record that follows in a message. A parser that ignores the rdata
    // length would read them.
    const L64_NEXT: &[u8] = b"\x00\x0a\x20\x01\x0d\xb8\x11\x40\x10\x00\
        \x00\x14\x20\x01\x0d\xb8\x21\x40\x20\x00";

    // The length of the L64 rdata at the start of L64_NEXT.
    const L64_LEN: usize = 10;

    // Parses the L64 data of the first rd_len bytes of buf.
    fn read_l64(buf: &[u8], rd_len: usize) -> Result<L64> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the locator take the octets up to the rdata length,
    // and none of the octets past it.
    #[test]
    fn test_l64() {
        let l64 = read_l64(L64_NEXT, L64_LEN).expect("failed to read L64 record data");
        assert_eq!(
            l64,
            L64 {
                preference: 10,
                locator64: 0x2001_0db8_1140_1000,
            }
        );
    }

    // An rdata that ends inside the preference or the locator fails.
    #[test]
    fn test_l64_truncated() {
        for rd_len in [0, 1, 2, L64_LEN - 1] {
            assert!(
                matches!(read_l64(L64_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the locator fails.
    #[test]
    fn test_l64_trailing_octet() {
        assert!(
            matches!(read_l64(L64_NEXT, L64_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // The LP rdata of 10 l64-subnet1.example.com., the first example of RFC
    // 6742 section 2.4.3, followed by the bytes of a valid LP record with the
    // root name, standing for the record that follows in a message. A parser
    // that ignores the rdata length would read them.
    const LP_NEXT: &[u8] = b"\x00\x0a\x0bl64-subnet1\x07example\x03com\x00\x00\x14\x00";

    // The length of the LP rdata at the start of LP_NEXT.
    const LP_LEN: usize = 27;

    // Parses the LP data of the first rd_len bytes of buf.
    fn read_lp(buf: &[u8], rd_len: usize) -> Result<Lp> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the name take the octets up to the rdata length,
    // and none of the octets past it.
    #[test]
    fn test_lp() {
        let lp = read_lp(LP_NEXT, LP_LEN).expect("failed to read LP record data");
        assert_eq!(
            lp,
            Lp {
                preference: 10,
                fqdn: Name::from_str("l64-subnet1.example.com.").unwrap(),
            }
        );
    }

    // An rdata that ends inside the preference, before the name or inside
    // it fails.
    #[test]
    fn test_lp_truncated() {
        for rd_len in [0, 1, 2, LP_LEN - 1] {
            assert!(matches!(read_lp(LP_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the name fails.
    #[test]
    fn test_lp_trailing_octet() {
        assert!(matches!(read_lp(LP_NEXT, LP_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // A name compressed into a pointer to a name earlier in the message is
    // read, although RFC 6742 section 2.4.1.2 forbids a sender to compress
    // it, as for the target of a DNAME record.
    #[test]
    fn test_lp_compressed_fqdn() {
        // example.com. at offset 0, then an LP rdata whose name ends with a
        // pointer to it
        let buf = b"\x07example\x03com\x00\x00\x14\x0bl32-subnet1\xc0\x00";

        // the rdata starts after example.com. and ends with the pointer
        let lp: Lp = Cursor::with_pos(buf, 13)
            .read_rdata(16)
            .expect("failed to read LP record data");
        assert_eq!(
            lp,
            Lp {
                preference: 20,
                fqdn: Name::from_str("l32-subnet1.example.com.").unwrap(),
            }
        );
    }
}
