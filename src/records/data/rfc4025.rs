use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    errors::kind,
    names::Name,
    records::Type,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// An IPSECKEY public key algorithm.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [IPSECKEY Resource Record Parameters](https://www.iana.org/assignments/ipseckey-rr-parameters)
/// registry. It displays as a number, as RFC 4025 defines no mnemonics for it.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct IpseckeyAlgorithm(u8);

impl IpseckeyAlgorithm {
    /// No public key is present
    pub const NO_KEY: Self = Self(0);
    /// A DSA public key
    pub const DSA: Self = Self(1);
    /// An RSA public key
    pub const RSA: Self = Self(2);
    /// An ECDSA public key
    pub const ECDSA: Self = Self(3);
    /// An EdDSA public key
    pub const EDDSA: Self = Self(4);
}

registry!(IpseckeyAlgorithm, u8);

/// The gateway of an IPSECKEY record.
///
/// [RFC 4025 section 2.5](https://www.rfc-editor.org/rfc/rfc4025.html#section-2.5)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
#[non_exhaustive]
pub enum IpseckeyGateway {
    /// No gateway, gateway type 0.
    #[default]
    None,
    /// An IPv4 address, gateway type 1.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, gateway type 2.
    Ipv6(Ipv6Addr),
    /// A domain name, gateway type 3.
    Name(Name),
}

impl IpseckeyGateway {
    /// Returns the gateway type of the record: 0 for no gateway, 1 for an IPv4 address, 2 for an
    /// IPv6 address and 3 for a domain name.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::IpseckeyGateway;
    /// # use std::net::Ipv4Addr;
    /// assert_eq!(IpseckeyGateway::None.gateway_type(), 0);
    /// assert_eq!(IpseckeyGateway::Ipv4(Ipv4Addr::LOCALHOST).gateway_type(), 1);
    /// ```
    pub fn gateway_type(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::Ipv4(_) => 1,
            Self::Ipv6(_) => 2,
            Self::Name(_) => 3,
        }
    }
}

/// IPsec keying material.
///
/// [RFC 4025 section 2.1](https://www.rfc-editor.org/rfc/rfc4025.html#section-2.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Ipseckey {
    /// The precedence of the record. The gateway of a record with a lower precedence is tried
    /// first.
    pub precedence: u8,

    /// The gateway to which an IPsec tunnel may be created to reach the owner of the record.
    pub gateway: IpseckeyGateway,

    /// The algorithm of `public_key`.
    pub algorithm: IpseckeyAlgorithm,

    /// The public key, empty when the record holds none.
    /// Its format depends on `algorithm`; this is not checked.
    pub public_key: Vec<u8>,
}

rr_data!(Ipseckey, Type::IPSECKEY);

impl RrDataReader<Ipseckey> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Ipseckey> {
        let precedence = self.u8()?;
        let gateway_type = self.u8()?;
        let algorithm = self.u8()?.into();
        let gateway = match gateway_type {
            0 => IpseckeyGateway::None,
            1 => IpseckeyGateway::Ipv4(self.read()?),
            2 => IpseckeyGateway::Ipv6(self.read()?),
            3 => IpseckeyGateway::Name(self.read()?),
            _ => return kind::BAD_RECORD_DATA.into(),
        };
        let key_len = self.len();
        let public_key = self.slice(key_len)?.to_vec();
        Ok(Ipseckey {
            precedence,
            gateway,
            algorithm,
            public_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    // The bytes of a valid IPSECKEY record without a gateway, standing for
    // the record that follows in a message. read() puts it after the rdata
    // under test. A parser that ignores the rdata length would read it.
    const NEXT: &[u8] = b"\x0a\x00\x02\x01\x02";

    // Parses the IPSECKEY data of rdata, followed by NEXT.
    fn read(rdata: &[u8]) -> Result<Ipseckey> {
        let buf = [rdata, NEXT].concat();
        Cursor::new(&buf).read_rdata(rdata.len())
    }

    // A record of each gateway type reads its gateway, and the public key
    // takes the octets after the gateway up to the rdata length.
    #[test]
    fn test_gateways() {
        // (rdata, the gateway it holds)
        let cases: &[(&[u8], IpseckeyGateway)] = &[
            (b"\x0a\x00\x02\x01\x02", IpseckeyGateway::None),
            (
                b"\x0a\x01\x02\xc0\x00\x02\x26\x01\x02",
                IpseckeyGateway::Ipv4(Ipv4Addr::new(192, 0, 2, 38)),
            ),
            (
                b"\x0a\x02\x02\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x01\x02",
                IpseckeyGateway::Ipv6(Ipv6Addr::from_str("2001:db8::1").unwrap()),
            ),
            (
                b"\x0a\x03\x02\x07example\x03com\x00\x01\x02",
                IpseckeyGateway::Name(Name::from_str("example.com.").unwrap()),
            ),
        ];
        for (rdata, gateway) in cases {
            let ipseckey = read(rdata).expect("failed to read IPSECKEY record data");
            assert_eq!(
                ipseckey,
                Ipseckey {
                    precedence: 10,
                    gateway: gateway.clone(),
                    algorithm: IpseckeyAlgorithm::RSA,
                    public_key: vec![0x01, 0x02],
                }
            );
            assert_eq!(gateway.gateway_type(), rdata[1]);
        }
    }

    // A record without a public key reads with an empty one, as RFC 4025
    // allows, for every gateway type.
    #[test]
    fn test_no_public_key() {
        // (rdata without a public key, the gateway it holds)
        let cases: &[(&[u8], IpseckeyGateway)] = &[
            (b"\x0a\x00\x00", IpseckeyGateway::None),
            (
                b"\x0a\x01\x00\xc0\x00\x02\x26",
                IpseckeyGateway::Ipv4(Ipv4Addr::new(192, 0, 2, 38)),
            ),
            (
                b"\x0a\x02\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
                IpseckeyGateway::Ipv6(Ipv6Addr::from_str("2001:db8::1").unwrap()),
            ),
            (b"\x0a\x03\x00\x00", IpseckeyGateway::Name(Name::root())),
        ];
        for (rdata, gateway) in cases {
            let ipseckey = read(rdata).expect("failed to read IPSECKEY record data");
            assert_eq!(ipseckey.gateway, *gateway);
            assert_eq!(ipseckey.algorithm, IpseckeyAlgorithm::NO_KEY);
            assert!(ipseckey.public_key.is_empty());
        }
    }

    // An rdata that ends before the algorithm, or inside the gateway, fails.
    #[test]
    fn test_truncated() {
        // (truncated rdata, what it holds)
        let cases: &[(&[u8], &str)] = &[
            (b"", "nothing"),
            (b"\x0a\x00", "no algorithm"),
            (b"\x0a\x01\x02\xc0\x00\x02", "3 octets of an IPv4 address"),
            (
                b"\x0a\x02\x02\x20\x01\x0d\xb8",
                "4 octets of an IPv6 address",
            ),
            (b"\x0a\x03\x02\x07example", "a name without its last labels"),
        ];
        for (rdata, what) in cases {
            assert!(
                matches!(read(rdata), Err(e) if e.kind() == kind::END_OF_WINDOW),
                "{what}"
            );
        }
    }

    // A gateway type that RFC 4025 does not define fails, since the format of
    // its gateway is unknown.
    #[test]
    fn test_unknown_gateway_type() {
        for gateway_type in [4, 255] {
            let rdata = [0x0a, gateway_type, 0x02, 0x01, 0x02];
            assert!(matches!(read(&rdata), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
        }
    }

    // A gateway name compressed into a pointer to a name earlier in the
    // message is read, although RFC 4025 forbids a sender to compress it.
    #[test]
    fn test_compressed_gateway_name() {
        // example.com. at offset 0, then an IPSECKEY rdata whose gateway is a
        // pointer to it
        let buf = b"\x07example\x03com\x00\x0a\x03\x02\xc0\x00\x01\x02";

        // the rdata starts after example.com. and ends with the public key
        let ipseckey: Ipseckey = Cursor::with_pos(buf, 13)
            .read_rdata(7)
            .expect("failed to read IPSECKEY record data");
        assert_eq!(
            ipseckey.gateway,
            IpseckeyGateway::Name(Name::from_str("example.com.").unwrap())
        );
        assert_eq!(ipseckey.public_key, [0x01, 0x02]);
    }

    // The algorithm converts from and to u8 and displays as a number, whether
    // a constant names the value or not.
    #[test]
    fn test_registry() {
        // a value with a constant
        assert_eq!(IpseckeyAlgorithm::from(4), IpseckeyAlgorithm::EDDSA);
        assert_eq!(u8::from(IpseckeyAlgorithm::ECDSA), 3);
        assert_eq!(IpseckeyAlgorithm::DSA.to_string(), "1");

        // a value without a constant
        assert_eq!(IpseckeyAlgorithm::from(5).value(), 5);
        assert_eq!(IpseckeyAlgorithm::from(255).to_string(), "255");
    }
}
