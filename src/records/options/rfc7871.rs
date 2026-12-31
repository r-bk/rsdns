use crate::{
    Result,
    bytes::Cursor,
    errors::kind,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase},
    },
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A client subnet, the data of the edns-client-subnet option.
///
/// It tells which part of the client address a resolver may pass on to an authoritative server,
/// and in a response which part of it the answer covers.
///
/// [RFC 7871 section 6](https://www.rfc-editor.org/rfc/rfc7871.html#section-6)
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
pub struct ClientSubnet {
    /// The address, of the family 1 (IPv4) or 2 (IPv6), with every bit past the source prefix
    /// length zero.
    pub address: IpAddr,

    /// The number of leftmost bits of the address that the lookup uses.
    pub source_prefix_length: u8,

    /// The number of leftmost bits of the address that the response covers, zero in a query.
    pub scope_prefix_length: u8,
}

impl ClientSubnet {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::EDNS_CLIENT_SUBNET;

    /// Returns the data of an edns-client-subnet option for a query.
    ///
    /// The data holds the family of `address`, `source_prefix_length`, and a scope prefix length
    /// of zero, which
    /// [RFC 7871 section 7.1.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.1.2) asks
    /// of a stub resolver. The address follows, cut to its leftmost `source_prefix_length` bits,
    /// as section 6 asks. A source prefix length of zero asks a resolver to send no part of the
    /// client address on.
    ///
    /// Fails with [`BAD_OPTION_DATA`] if `source_prefix_length` exceeds the length of the address.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::records::options::ClientSubnet;
    /// # fn foo() -> rsdns::Result<()> {
    /// let data = ClientSubnet::query_data("192.0.2.77".parse().unwrap(), 24)?;
    /// assert_eq!(data, b"\x00\x01\x18\x00\xc0\x00\x02");
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    ///
    /// [`BAD_OPTION_DATA`]: crate::errors::kind::BAD_OPTION_DATA
    pub fn query_data(address: IpAddr, source_prefix_length: u8) -> Result<Vec<u8>> {
        let (family, max_length, bits) = match address {
            IpAddr::V4(a) => (1u16, 32, u128::from(u32::from(a)) << 96),
            IpAddr::V6(a) => (2u16, 128, u128::from(a)),
        };
        if source_prefix_length > max_length {
            return kind::BAD_OPTION_DATA.into();
        }
        let len = source_prefix_length.div_ceil(8) as usize;
        let mask = !u128::MAX
            .checked_shr(source_prefix_length.into())
            .unwrap_or(0);
        let mut data = Vec::with_capacity(4 + len);
        data.extend_from_slice(&family.to_be_bytes());
        data.push(source_prefix_length);
        data.push(0);
        data.extend_from_slice(&(bits & mask).to_be_bytes()[..len]);
        Ok(data)
    }
}

impl OptionDataBase for ClientSubnet {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        let family = c.u16_be()?;
        let source_prefix_length = c.u8()?;
        let scope_prefix_length = c.u8()?;
        let max_length = match family {
            1 => 32,
            2 => 128,
            _ => return kind::BAD_OPTION_DATA.into(),
        };
        if source_prefix_length > max_length || scope_prefix_length > max_length {
            return kind::BAD_OPTION_DATA.into();
        }
        let address_len = source_prefix_length.div_ceil(8) as usize;
        let mut octets = [0u8; 16];
        octets[..address_len].copy_from_slice(c.slice(address_len)?);
        let bits = u128::from_be_bytes(octets);
        if bits.checked_shl(source_prefix_length.into()).unwrap_or(0) != 0 {
            return kind::BAD_OPTION_DATA.into();
        }
        let address = if family == 1 {
            IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(octets))
        };
        Ok(Self {
            address,
            source_prefix_length,
            scope_prefix_length,
        })
    }
}

impl OptionData for ClientSubnet {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::EdnsOption;

    // Reads the data of an edns-client-subnet option.
    fn read(data: &[u8]) -> Result<ClientSubnet> {
        EdnsOption {
            code: EdnsOptionCode::EDNS_CLIENT_SUBNET,
            data,
        }
        .data_as()
    }

    // Reads the address and the prefix lengths of an ECS option. Simulates a
    // query for an IPv4 /24, its response with a scope of /20, an IPv6 /56,
    // a prefix that ends inside an octet, the full length of each family,
    // and the /0 that a stub resolver sends to keep its address private.
    #[test]
    fn test_client_subnet() {
        let cases: [(&[u8], &str, u8, u8); 7] = [
            (b"\x00\x01\x18\x00\xc0\x00\x02", "192.0.2.0", 24, 0),
            (b"\x00\x01\x18\x14\xc0\x00\x02", "192.0.2.0", 24, 20),
            (
                b"\x00\x02\x38\x00\x20\x01\x0d\xb8\x00\x01\x02",
                "2001:db8:1:200::",
                56,
                0,
            ),
            (b"\x00\x01\x0c\x00\xc0\x10", "192.16.0.0", 12, 0),
            (b"\x00\x01\x20\x20\xc0\x00\x02\x01", "192.0.2.1", 32, 32),
            (
                b"\x00\x02\x80\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
                "2001:db8::1",
                128,
                0,
            ),
            (b"\x00\x01\x00\x00", "0.0.0.0", 0, 0),
        ];
        for (data, address, source, scope) in cases {
            // read the option and compare the fields
            let ecs = read(data).expect("failed to read the option");
            assert_eq!(ecs.address, address.parse::<IpAddr>().unwrap());
            assert_eq!(ecs.source_prefix_length, source);
            assert_eq!(ecs.scope_prefix_length, scope);
        }
    }

    // Refuses malformed ECS data. Simulates data shorter than the fixed
    // fields, an address of fewer or more octets than the source prefix
    // length asks for, bits set past the prefix, prefix lengths beyond the
    // family, and families that RFC 7871 section 6 does not define.
    #[test]
    fn test_malformed() {
        let cases: [(&[u8], _); 9] = [
            (b"\x00\x01\x18", kind::END_OF_WINDOW),
            (b"\x00\x01\x18\x00\xc0\x00", kind::END_OF_WINDOW),
            (b"\x00\x01\x18\x00\xc0\x00\x02\x00", kind::CURSOR_WINDOW),
            (b"\x00\x01\x18\x00\xc0\x00\x02\x01", kind::CURSOR_WINDOW),
            (b"\x00\x01\x0c\x00\xc0\x18", kind::BAD_OPTION_DATA),
            (
                b"\x00\x01\x21\x00\xc0\x00\x02\x01\x00",
                kind::BAD_OPTION_DATA,
            ),
            (b"\x00\x01\x18\x21\xc0\x00\x02", kind::BAD_OPTION_DATA),
            (b"\x00\x00\x00\x00", kind::BAD_OPTION_DATA),
            (b"\x00\x03\x00\x00", kind::BAD_OPTION_DATA),
        ];
        for (data, kind) in cases {
            // the data fails with the expected error kind
            let err = read(data).expect_err("malformed data is read");
            assert_eq!(err.kind(), kind, "data {data:x?}");
        }
    }

    // Builds the ECS data of a query and reads it back. Simulates an IPv4
    // /24 whose host bits are cut off, a prefix that ends inside an octet,
    // the /0 that keeps the client address private, the full length of
    // each family, and an IPv6 /56.
    #[test]
    fn test_query_data() {
        let cases: [(&str, u8, &[u8], &str); 6] = [
            (
                "192.0.2.77",
                24,
                b"\x00\x01\x18\x00\xc0\x00\x02",
                "192.0.2.0",
            ),
            (
                "192.31.255.1",
                12,
                b"\x00\x01\x0c\x00\xc0\x10",
                "192.16.0.0",
            ),
            ("192.0.2.77", 0, b"\x00\x01\x00\x00", "0.0.0.0"),
            (
                "192.0.2.77",
                32,
                b"\x00\x01\x20\x00\xc0\x00\x02\x4d",
                "192.0.2.77",
            ),
            (
                "2001:db8:1:2ff::1",
                56,
                b"\x00\x02\x38\x00\x20\x01\x0d\xb8\x00\x01\x02",
                "2001:db8:1:200::",
            ),
            (
                "2001:db8::1",
                128,
                b"\x00\x02\x80\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
                "2001:db8::1",
            ),
        ];
        for (address, source, data, subnet) in cases {
            // build the data of the address and the prefix length
            let built = ClientSubnet::query_data(address.parse().unwrap(), source).unwrap();
            assert_eq!(built, data, "{address}/{source}");

            // read it back: the subnet and a scope of zero
            let ecs = read(&built).expect("failed to read the built data");
            assert_eq!(ecs.address, subnet.parse::<IpAddr>().unwrap());
            assert_eq!(ecs.source_prefix_length, source);
            assert_eq!(ecs.scope_prefix_length, 0);
        }
    }

    // Refuses to build ECS data of a prefix longer than the address.
    // Simulates /33 for IPv4 and /129 for IPv6.
    #[test]
    fn test_query_data_too_long() {
        for (address, source) in [("192.0.2.1", 33), ("2001:db8::1", 129)] {
            // the prefix exceeds the address by one bit
            let err = ClientSubnet::query_data(address.parse().unwrap(), source)
                .expect_err("a prefix longer than the address is built");
            assert_eq!(err.kind(), kind::BAD_OPTION_DATA, "{address}/{source}");
        }
    }
}
