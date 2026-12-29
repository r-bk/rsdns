use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// The address of an [`AplItem`], by address family.
///
/// [RFC 3123 section 4](https://www.rfc-editor.org/rfc/rfc3123.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
#[non_exhaustive]
pub enum AplAddress {
    /// An IPv4 address, address family 1. The octets that the record leaves out are zero.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, address family 2. The octets that the record leaves out are zero.
    Ipv6(Ipv6Addr),
    /// An address of any other family, which RFC 3123 does not define.
    Other {
        /// The address family, from the IANA
        /// [Address Family Numbers](https://www.iana.org/assignments/address-family-numbers)
        /// registry.
        family: u16,
        /// The octets of the address that the record holds, as sent.
        data: Vec<u8>,
    },
}

impl AplAddress {
    /// Returns the address family: 1 for IPv4, 2 for IPv6, or the family of another address.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::AplAddress;
    /// # use std::net::Ipv4Addr;
    /// assert_eq!(AplAddress::Ipv4(Ipv4Addr::LOCALHOST).family(), 1);
    /// ```
    pub fn family(&self) -> u16 {
        match self {
            Self::Ipv4(_) => 1,
            Self::Ipv6(_) => 2,
            Self::Other { family, .. } => *family,
        }
    }
}

/// An address prefix of an [`Apl`] record.
///
/// [RFC 3123 section 4](https://www.rfc-editor.org/rfc/rfc3123.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
pub struct AplItem {
    /// The negation flag, which excludes the prefix from the list.
    pub negation: bool,

    /// The length of the prefix in bits, at most 32 for IPv4 and 128 for IPv6.
    pub prefix: u8,

    /// The address.
    pub address: AplAddress,
}

/// Address prefix list.
///
/// [RFC 3123 section 4](https://www.rfc-editor.org/rfc/rfc3123.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Apl {
    /// The address prefixes, in the order of the record; there may be none.
    pub items: Vec<AplItem>,
}

rr_data!(Apl, Type::APL);

impl RrDataReader<Apl> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Apl> {
        let mut items = Vec::new();
        while !self.is_empty() {
            let family = self.u16_be()?;
            let prefix = self.u8()?;
            let octet = self.u8()?;
            let negation = octet & 0x80 != 0;
            let data_len = (octet & 0x7f) as usize;
            let data = self.slice(data_len)?;
            if data.last() == Some(&0) {
                return kind::BAD_RECORD_DATA.into();
            }
            let address = match family {
                1 => {
                    if prefix > 32 || data_len > 4 {
                        return kind::BAD_RECORD_DATA.into();
                    }
                    let mut octets = [0; 4];
                    octets[..data_len].copy_from_slice(data);
                    AplAddress::Ipv4(Ipv4Addr::from(octets))
                }
                2 => {
                    if prefix > 128 || data_len > 16 {
                        return kind::BAD_RECORD_DATA.into();
                    }
                    let mut octets = [0; 16];
                    octets[..data_len].copy_from_slice(data);
                    AplAddress::Ipv6(Ipv6Addr::from(octets))
                }
                _ => AplAddress::Other {
                    family,
                    data: data.to_vec(),
                },
            };
            items.push(AplItem {
                negation,
                prefix,
                address,
            });
        }
        Ok(Apl { items })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    // The APL rdata of 1:192.168.32.0/21 !1:192.168.38.0/28, the first
    // example of RFC 3123 section 8, followed by the bytes of a valid APL
    // item, standing for the record that follows in a message. A parser that
    // ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x01\x15\x03\xc0\xa8\x20\x00\x01\x1c\x83\xc0\xa8\x26\x00\x01\x00\x00";

    // The length of the APL rdata at the start of NEXT.
    const APL_LEN: usize = 14;

    // Parses the APL data of rdata, the whole buffer.
    fn read(rdata: &[u8]) -> Result<Apl> {
        Cursor::new(rdata).read_rdata(rdata.len())
    }

    // An IPv4 item of the given flag, prefix and address.
    fn ipv4(negation: bool, prefix: u8, address: &str) -> AplItem {
        AplItem {
            negation,
            prefix,
            address: AplAddress::Ipv4(Ipv4Addr::from_str(address).unwrap()),
        }
    }

    // The items take the octets up to the rdata length, and none of the
    // octets past it. The octets that an address leaves out read as zero.
    #[test]
    fn test_apl() {
        let apl: Apl = Cursor::new(NEXT)
            .read_rdata(APL_LEN)
            .expect("failed to read APL record data");
        assert_eq!(
            apl.items,
            [
                ipv4(false, 21, "192.168.32.0"),
                ipv4(true, 28, "192.168.38.0")
            ]
        );
    }

    // An rdata of length 0 holds no items, as RFC 3123 allows.
    #[test]
    fn test_empty_rdata() {
        assert_eq!(
            read(b"").expect("failed to read APL record data"),
            Apl::default()
        );
    }

    // The items of 1:224.0.0.0/4 2:FF00:0:0:0:0:0:0:0/8, the last example of
    // RFC 3123 section 8, followed by an IPv4 item without address octets,
    // which reads as 0.0.0.0.
    #[test]
    fn test_ipv6_and_empty_address() {
        let apl = read(b"\x00\x01\x04\x01\xe0\x00\x02\x08\x01\xff\x00\x01\x00\x00")
            .expect("failed to read APL record data");
        assert_eq!(
            apl.items,
            [
                ipv4(false, 4, "224.0.0.0"),
                AplItem {
                    negation: false,
                    prefix: 8,
                    address: AplAddress::Ipv6(Ipv6Addr::from_str("ff00::").unwrap()),
                },
                ipv4(false, 0, "0.0.0.0"),
            ]
        );
    }

    // A prefix of the largest length and an address of all its octets read,
    // for IPv4 and for IPv6. The first item is 1:127.0.0.1/32 of RFC 3123
    // section 8, the second 2:2001:db8::1/128.
    #[test]
    fn test_full_length() {
        // neither address leaves an octet out
        let apl = read(
            b"\x00\x01\x20\x04\x7f\x00\x00\x01\
              \x00\x02\x80\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
        )
        .expect("failed to read APL record data");
        // both items keep every octet
        assert_eq!(
            apl.items,
            [
                ipv4(false, 32, "127.0.0.1"),
                AplItem {
                    negation: false,
                    prefix: 128,
                    address: AplAddress::Ipv6(Ipv6Addr::from_str("2001:db8::1").unwrap()),
                },
            ]
        );
        // the IPv6 address reports family 2
        assert_eq!(apl.items[1].address.family(), 2);
    }

    // An item of a family that RFC 3123 does not define keeps its octets as
    // they are sent.
    #[test]
    fn test_other_family() {
        let apl = read(b"\x00\x03\xff\x83\x01\x02\x03").expect("failed to read APL record data");
        assert_eq!(
            apl.items,
            [AplItem {
                negation: true,
                prefix: 255,
                address: AplAddress::Other {
                    family: 3,
                    data: vec![1, 2, 3],
                },
            }]
        );
        assert_eq!(apl.items[0].address.family(), 3);
    }

    // An rdata that ends inside the fixed fields of an item, or inside its
    // address, fails.
    #[test]
    fn test_truncated() {
        for rd_len in [1, 3, 6, 8, 13] {
            let r: Result<Apl> = Cursor::new(NEXT).read_rdata(rd_len);
            assert!(matches!(r, Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An address that ends with a zero octet fails: for IPv4 because RFC 3123
    // section 4.1 forbids a sender to write it and BIND rejects it, and for a
    // family that RFC 3123 does not define because BIND rejects it.
    #[test]
    fn test_trailing_zero() {
        for rdata in [
            &b"\x00\x01\x18\x03\xc0\xa8\x00"[..],
            b"\x00\x03\x08\x01\x00",
        ] {
            assert!(matches!(read(rdata), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
        }
    }

    // An IPv4 or IPv6 item whose prefix or address is too long fails.
    #[test]
    fn test_out_of_range() {
        // (rdata, what is out of range)
        let cases: &[(&[u8], &str)] = &[
            (b"\x00\x01\x21\x01\x01", "an IPv4 prefix of 33 bits"),
            (b"\x00\x01\x20\x05\x01\x01\x01\x01\x01", "an IPv4 address of 5 octets"),
            (b"\x00\x02\x81\x01\x01", "an IPv6 prefix of 129 bits"),
            (
                b"\x00\x02\x80\x11\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01",
                "an IPv6 address of 17 octets",
            ),
        ];
        for (rdata, what) in cases {
            assert!(
                matches!(read(rdata), Err(ref e) if e.kind() == kind::BAD_RECORD_DATA),
                "{what}"
            );
        }
    }
}
