use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// DHCP information.
///
/// [RFC 4701 section 3](https://www.rfc-editor.org/rfc/rfc4701.html#section-3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Dhcid {
    /// The data of the record, at least one octet.
    ///
    /// RFC 4701 asks DNS software to treat it as opaque. The DHCP software that writes it puts
    /// in it an identifier type of 2 octets, a digest type of 1 octet and a digest of the
    /// identity of the client and the domain name; this is not checked.
    pub data: Vec<u8>,
}

rr_data!(Dhcid, Type::DHCID);

impl RrDataReader<Dhcid> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Dhcid> {
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let data_len = self.len();
        let data = self.slice(data_len)?.to_vec();
        Ok(Dhcid { data })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every buffer below carries the bytes of a valid DHCID record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x02\x01\x63\x6f";

    // Parses the DHCID data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Dhcid> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 holds no data.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The data takes the octets up to the rdata length, and none of the octets
    // past it, whether it holds the identifier and the digest types or not.
    #[test]
    fn test_data_ends_with_rdata() {
        for rd_len in [1, 3, 4] {
            let dhcid = read(NEXT, rd_len).expect("failed to read DHCID record data");
            assert_eq!(dhcid.data, NEXT[..rd_len]);
        }
    }
}
