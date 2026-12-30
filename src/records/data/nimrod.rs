use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Endpoint identifier.
///
/// [draft-ietf-nimrod-dns-01 section 1.1](http://ana-3.lcs.mit.edu/~jnc/nimrod/dns.txt), which IANA cites
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Eid {
    /// The endpoint identifier of the owner in the Nimrod routing architecture, in the binary
    /// encoding of the system that uses it; this is not checked.
    pub endpoint_identifier: Vec<u8>,
}

rr_data!(Eid, Type::EID);

impl RrDataReader<Eid> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Eid> {
        let len = self.len();
        Ok(Eid {
            endpoint_identifier: self.slice(len)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The EID rdata of E32C6F78163A9348, the first example of
    // draft-ietf-nimrod-dns-01 section 3, followed by the bytes of a valid EID
    // record, standing for the record that follows in a message. The
    // identifier runs to the end of the rdata, so a parser that ignores the
    // rdata length would read them as identifier.
    const EID_NEXT: &[u8] = b"\xe3\x2c\x6f\x78\x16\x3a\x93\x48\x01\x02";

    // The length of the EID rdata at the start of EID_NEXT.
    const EID_LEN: usize = 8;

    // Parses the EID data of the first rd_len bytes of buf.
    fn read_eid(buf: &[u8], rd_len: usize) -> Result<Eid> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The identifier takes the octets up to the rdata length, and none of the
    // octets past it, none at all included.
    #[test]
    fn test_eid() {
        let eid = read_eid(EID_NEXT, EID_LEN).expect("failed to read EID record data");
        assert_eq!(eid.endpoint_identifier, EID_NEXT[..EID_LEN]);

        let eid = read_eid(EID_NEXT, 0).expect("failed to read EID record data");
        assert!(eid.endpoint_identifier.is_empty());
    }
}
