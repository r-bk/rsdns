use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// EUI-48 address.
///
/// [RFC 7043 section 3](https://www.rfc-editor.org/rfc/rfc7043.html#section-3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Eui48 {
    /// The address, such as the MAC address of a network interface.
    pub address: [u8; 6],
}

rr_data!(Eui48, Type::EUI48);

impl RrDataReader<Eui48> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Eui48> {
        let mut address = [0; 6];
        address.copy_from_slice(self.slice(6)?);
        Ok(Eui48 { address })
    }
}

/// EUI-64 address.
///
/// [RFC 7043 section 4](https://www.rfc-editor.org/rfc/rfc7043.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Eui64 {
    /// The address, such as the address of an IEEE 802.15.4 interface.
    pub address: [u8; 8],
}

rr_data!(Eui64, Type::EUI64);

impl RrDataReader<Eui64> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Eui64> {
        let mut address = [0; 8];
        address.copy_from_slice(self.slice(8)?);
        Ok(Eui64 { address })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The EUI48 rdata of 00-00-5e-00-53-2a, the example of RFC 7043 section 3.3,
    // followed by the bytes of a valid EUI48 record, standing for the record
    // that follows in a message. A parser that ignores the rdata length would
    // read them.
    const EUI48_NEXT: &[u8] = b"\x00\x00\x5e\x00\x53\x2a\x00\x00\x5e\x00\x53\x2b";

    // The length of the EUI48 rdata at the start of EUI48_NEXT.
    const EUI48_LEN: usize = 6;

    // Parses the EUI48 data of the first rd_len bytes of buf.
    fn read_eui48(buf: &[u8], rd_len: usize) -> Result<Eui48> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The address takes the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_eui48() {
        let eui48 = read_eui48(EUI48_NEXT, EUI48_LEN).expect("failed to read EUI48 record data");
        assert_eq!(
            eui48,
            Eui48 {
                address: [0x00, 0x00, 0x5e, 0x00, 0x53, 0x2a],
            }
        );
    }

    // An rdata shorter than the address fails.
    #[test]
    fn test_eui48_truncated() {
        for rd_len in [0, 1, EUI48_LEN - 1] {
            assert!(
                matches!(read_eui48(EUI48_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the address fails.
    #[test]
    fn test_eui48_trailing_octet() {
        assert!(
            matches!(read_eui48(EUI48_NEXT, EUI48_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // The EUI64 rdata of 00-00-5e-ef-10-00-00-2a, the example of RFC 7043 section 4.3,
    // followed by the bytes of a valid EUI64 record, standing for the record
    // that follows in a message. A parser that ignores the rdata length would
    // read them.
    const EUI64_NEXT: &[u8] = b"\x00\x00\x5e\xef\x10\x00\x00\x2a\x00\x00\x5e\xef\x10\x00\x00\x2b";

    // The length of the EUI64 rdata at the start of EUI64_NEXT.
    const EUI64_LEN: usize = 8;

    // Parses the EUI64 data of the first rd_len bytes of buf.
    fn read_eui64(buf: &[u8], rd_len: usize) -> Result<Eui64> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The address takes the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_eui64() {
        let eui64 = read_eui64(EUI64_NEXT, EUI64_LEN).expect("failed to read EUI64 record data");
        assert_eq!(
            eui64,
            Eui64 {
                address: [0x00, 0x00, 0x5e, 0xef, 0x10, 0x00, 0x00, 0x2a],
            }
        );
    }

    // An rdata shorter than the address fails.
    #[test]
    fn test_eui64_truncated() {
        for rd_len in [0, 1, EUI64_LEN - 1] {
            assert!(
                matches!(read_eui64(EUI64_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the address fails.
    #[test]
    fn test_eui64_trailing_octet() {
        assert!(
            matches!(read_eui64(EUI64_NEXT, EUI64_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }
}
