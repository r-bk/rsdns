use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    errors::kind,
    names::Name,
    records::{Type, data::IpseckeyAlgorithm},
};

/// Host identity.
///
/// [RFC 8005 section 5](https://www.rfc-editor.org/rfc/rfc8005.html#section-5)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Hip {
    /// The host identity tag (HIT), at least one octet.
    pub hit: Vec<u8>,

    /// The algorithm of the public key, from the algorithms of IPSECKEY records.
    pub algorithm: IpseckeyAlgorithm,

    /// The public key, which is the host identity, at least one octet.
    /// Its format depends on `algorithm`; this is not checked.
    pub public_key: Vec<u8>,

    /// The rendezvous servers of the host, most preferred first; there may be none.
    pub rendezvous_servers: Vec<Name>,
}

rr_data!(Hip, Type::HIP);

impl RrDataReader<Hip> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Hip> {
        let hit_len = self.u8()? as usize;
        let algorithm = self.u8()?.into();
        let key_len = self.u16_be()? as usize;
        if hit_len == 0 || key_len == 0 {
            return kind::BAD_RECORD_DATA.into();
        }
        let hit = self.slice(hit_len)?.to_vec();
        let public_key = self.slice(key_len)?.to_vec();
        let mut rendezvous_servers = Vec::new();
        while !self.is_empty() {
            let pos = self.pos();
            let server: Name = self.read()?;
            if self.pos() - pos != server.as_wire().len() {
                return kind::BAD_RECORD_DATA.into();
            }
            rendezvous_servers.push(server);
        }
        Ok(Hip {
            hit,
            algorithm,
            public_key,
            rendezvous_servers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    // The HIP rdata of an RSA key of three octets, a HIT of two octets and
    // the rendezvous server rvs.example.com., followed by the bytes of a
    // valid HIP record without rendezvous servers, standing for the record
    // that follows in a message. A parser that ignores the rdata length
    // would read them.
    const NEXT: &[u8] = b"\x02\x02\x00\x03\x20\x01\x01\x02\x03\x03rvs\x07example\x03com\x00\
        \x01\x02\x00\x01\xaa\xbb";

    // The length of the HIP rdata at the start of NEXT.
    const HIP_LEN: usize = 26;

    // Parses the HIP data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Hip> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The HIT, the key and the rendezvous servers take the octets up to the
    // rdata length, and none of the octets past it.
    #[test]
    fn test_hip() {
        let hip = read(NEXT, HIP_LEN).expect("failed to read HIP record data");
        assert_eq!(
            hip,
            Hip {
                hit: vec![0x20, 0x01],
                algorithm: IpseckeyAlgorithm::RSA,
                public_key: vec![1, 2, 3],
                rendezvous_servers: vec![Name::from_str("rvs.example.com.").unwrap()],
            }
        );
    }

    // An rdata that ends after the key reads with no rendezvous servers.
    #[test]
    fn test_hip_no_rendezvous_servers() {
        // the HIP record that follows the rdata of NEXT
        let hip: Hip = Cursor::with_pos(NEXT, HIP_LEN)
            .read_rdata(6)
            .expect("failed to read HIP record data");
        assert_eq!(
            hip,
            Hip {
                hit: vec![0xaa],
                algorithm: IpseckeyAlgorithm::RSA,
                public_key: vec![0xbb],
                rendezvous_servers: vec![],
            }
        );
    }

    // A HIT or a key of length 0 fails, as BIND rejects it.
    #[test]
    fn test_hip_zero_length() {
        // a HIT of length 0, then a key of length 0
        for rdata in [&b"\x00\x02\x00\x01\xbb"[..], b"\x01\x02\x00\x00\xaa"] {
            assert!(
                matches!(read(rdata, rdata.len()), Err(e) if e.kind() == kind::BAD_RECORD_DATA)
            );
        }
    }

    // An rdata that ends inside the fixed fields, the HIT, the key or a
    // rendezvous server fails.
    #[test]
    fn test_hip_truncated() {
        for rd_len in [0, 3, 4, 5, 8, HIP_LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // A non-zero label length past the last rendezvous server starts another
    // name, which fails as the rdata ends inside it.
    #[test]
    fn test_hip_trailing_octet() {
        assert!(matches!(read(NEXT, HIP_LEN + 1), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // A rendezvous server compressed into a pointer to a name earlier in the
    // message fails, as RFC 8005 section 5.6 forbids a sender to compress it
    // and BIND rejects it.
    #[test]
    fn test_hip_compressed_rendezvous_server() {
        // example.com. at offset 0, then the fixed fields, the HIT and the key
        // of a HIP rdata at offset 13
        let mut buf = b"\x07example\x03com\x00\x01\x02\x00\x01\xaa\xbb".to_vec();

        // a rendezvous server of a label and a pointer to example.com., then
        // one of the pointer alone
        for server in [&b"\x03rvs\xc0\x00"[..], b"\xc0\x00"] {
            buf.truncate(19);
            buf.extend_from_slice(server);
            let rdata: Result<Hip> = Cursor::with_pos(&buf, 13).read_rdata(buf.len() - 13);
            assert!(matches!(rdata, Err(e) if e.kind() == kind::BAD_RECORD_DATA));
        }
    }
}
