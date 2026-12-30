use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// The relay of an AMTRELAY record.
///
/// [RFC 8777 section 4.2.3](https://www.rfc-editor.org/rfc/rfc8777.html#section-4.2.3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
#[non_exhaustive]
pub enum AmtrelayRelay {
    /// No relay, relay type 0.
    #[default]
    None,
    /// An IPv4 address, relay type 1.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, relay type 2.
    Ipv6(Ipv6Addr),
    /// A domain name, relay type 3.
    Name(Name),
    /// A relay of a type that RFC 8777 does not define, which a gateway does not consider: the
    /// relay type and the octets of the relay field.
    Unknown(u8, Vec<u8>),
}

impl AmtrelayRelay {
    /// Returns the relay type of the record: 0 for no relay, 1 for an IPv4 address, 2 for an
    /// IPv6 address, 3 for a domain name, and the type of an unknown relay.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::AmtrelayRelay;
    /// # use std::net::Ipv4Addr;
    /// assert_eq!(AmtrelayRelay::None.relay_type(), 0);
    /// assert_eq!(AmtrelayRelay::Ipv4(Ipv4Addr::LOCALHOST).relay_type(), 1);
    /// assert_eq!(AmtrelayRelay::Unknown(4, vec![]).relay_type(), 4);
    /// ```
    pub fn relay_type(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::Ipv4(_) => 1,
            Self::Ipv6(_) => 2,
            Self::Name(_) => 3,
            Self::Unknown(relay_type, _) => *relay_type,
        }
    }
}

/// Automatic multicast tunneling relay.
///
/// [RFC 8777 section 4](https://www.rfc-editor.org/rfc/rfc8777.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Amtrelay {
    /// The precedence of the record. The relay of a record with a lower precedence is tried
    /// first.
    pub precedence: u8,

    /// The D-bit: whether a gateway may send an AMT request to the relay without discovering
    /// it first.
    pub discovery_optional: bool,

    /// The relay of the multicast traffic of the source that the owner name encodes.
    pub relay: AmtrelayRelay,
}

rr_data!(Amtrelay, Type::AMTRELAY);

impl RrDataReader<Amtrelay> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Amtrelay> {
        let precedence = self.u8()?;
        let octet = self.u8()?;
        let relay = match octet & 0x7f {
            0 => AmtrelayRelay::None,
            1 => AmtrelayRelay::Ipv4(self.read()?),
            2 => AmtrelayRelay::Ipv6(self.read()?),
            3 => AmtrelayRelay::Name(self.read()?),
            relay_type => {
                let relay_len = self.len();
                AmtrelayRelay::Unknown(relay_type, self.slice(relay_len)?.to_vec())
            }
        };
        Ok(Amtrelay {
            precedence,
            discovery_optional: octet & 0x80 != 0,
            relay,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The AMTRELAY rdata of 128 1 3 amtrelays.example.com., an example of RFC
    // 8777 section 4.3.2, followed by the bytes of a valid AMTRELAY record
    // without a relay, standing for the record that follows in a message. A
    // parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x80\x83\x09amtrelays\x07example\x03com\x00\x0a\x00";

    // The length of the AMTRELAY rdata at the start of NEXT.
    const LEN: usize = 25;

    // Parses the AMTRELAY data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Amtrelay> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The precedence, the D-bit and the relay name take the octets up to the
    // rdata length, and none of the octets past it.
    #[test]
    fn test_amtrelay() {
        let amtrelay = read(NEXT, LEN).expect("failed to read AMTRELAY record data");
        assert_eq!(
            amtrelay,
            Amtrelay {
                precedence: 128,
                discovery_optional: true,
                relay: AmtrelayRelay::Name(Name::from_str("amtrelays.example.com.").unwrap()),
            }
        );
    }

    // Each relay type defined by RFC 8777 reads its relay field: none, an
    // IPv4 address and an IPv6 address.
    #[test]
    fn test_amtrelay_relay_types() {
        for (rdata, relay) in [
            (&b"\x0a\x00"[..], AmtrelayRelay::None),
            (
                b"\x0a\x01\xcb\x00\x71\x0f",
                AmtrelayRelay::Ipv4(Ipv4Addr::new(203, 0, 113, 15)),
            ),
            (
                b"\x0a\x02\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x15",
                AmtrelayRelay::Ipv6(Ipv6Addr::from_str("2001:db8::15").unwrap()),
            ),
        ] {
            let amtrelay = read(rdata, rdata.len()).expect("failed to read AMTRELAY record data");
            assert_eq!(amtrelay.precedence, 10);
            assert!(!amtrelay.discovery_optional);
            assert_eq!(amtrelay.relay, relay);
        }
    }

    // A relay type that RFC 8777 does not define keeps its relay field as
    // octets, empty ones included.
    #[test]
    fn test_amtrelay_unknown_relay_type() {
        let amtrelay = read(b"\x0a\x84\x01\x02", 4).expect("failed to read AMTRELAY record data");
        assert!(amtrelay.discovery_optional);
        assert_eq!(amtrelay.relay, AmtrelayRelay::Unknown(4, vec![1, 2]));

        let amtrelay = read(b"\x0a\x7f", 2).expect("failed to read AMTRELAY record data");
        assert_eq!(amtrelay.relay, AmtrelayRelay::Unknown(127, vec![]));
    }

    // An rdata that ends inside the fixed fields or inside a relay fails.
    #[test]
    fn test_amtrelay_truncated() {
        for rd_len in [0, 1, 2, LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
        assert!(
            matches!(read(b"\x0a\x01\xcb\x00\x71", 5), Err(e) if e.kind() == kind::END_OF_WINDOW)
        );
    }

    // An rdata that holds an octet past the relay fails, and so does a relay
    // field after relay type 0.
    #[test]
    fn test_amtrelay_trailing_octet() {
        assert!(matches!(read(NEXT, LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
        assert!(matches!(read(b"\x0a\x00\x01", 3), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // A relay name compressed into a pointer to a name earlier in the message
    // is read, although RFC 8777 section 4.2.3 forbids a sender to compress
    // it.
    #[test]
    fn test_amtrelay_compressed_relay_name() {
        // example.com. at offset 0, then an AMTRELAY rdata of relay type 3
        // whose relay name ends with a pointer to it
        let buf = b"\x07example\x03com\x00\x0a\x03\x05relay\xc0\x00";

        // the rdata starts after example.com. and ends with the pointer
        let amtrelay: Amtrelay = Cursor::with_pos(buf, 13)
            .read_rdata(10)
            .expect("failed to read AMTRELAY record data");
        assert_eq!(
            amtrelay.relay,
            AmtrelayRelay::Name(Name::from_str("relay.example.com.").unwrap())
        );
    }
}
