use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Digital object architecture, a digital object or where to get it.
///
/// [draft-durand-doa-over-dns-02 section 3](https://datatracker.ietf.org/doc/html/draft-durand-doa-over-dns-02#section-3),
/// which IANA cites
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Doa {
    /// The private enterprise code of the organization that defines `doa_type`, or 0 when
    /// there is none.
    pub enterprise: u32,

    /// The semantic type of the object, together with `enterprise`.
    pub doa_type: u32,

    /// How to interpret `data`, such as 1 for the object itself and 2 for a URI of it.
    pub location: u8,

    /// The media type of the object, possibly empty.
    pub media_type: Vec<u8>,

    /// The object, or where to get it, as `location` says; this is not checked.
    pub data: Vec<u8>,
}

rr_data!(Doa, Type::DOA);

impl RrDataReader<Doa> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Doa> {
        let enterprise = self.u32_be()?;
        let doa_type = self.u32_be()?;
        let location = self.u8()?;
        let media_type_len = self.u8()? as usize;
        let media_type = self.slice(media_type_len)?.to_vec();
        let data_len = self.len();
        Ok(Doa {
            enterprise,
            doa_type,
            location,
            media_type,
            data: self.slice(data_len)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The DOA rdata of 0 1 2 "text/plain" and the URI https://example.com/,
    // followed by the bytes of a valid DOA record, standing for the record
    // that follows in a message. The data runs to the end of the rdata, so a
    // parser that ignores the rdata length would read them as data.
    const NEXT: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x01\x02\x0atext/plainhttps://example.com/\
        \x00\x00\x00\x00\x00\x00\x00\x01\x01\x00";

    // The length of the DOA rdata at the start of NEXT.
    const LEN: usize = 40;

    // Parses the DOA data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Doa> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The fixed fields, the media type and the data take the octets up to the
    // rdata length, and none of the octets past it.
    #[test]
    fn test_doa() {
        let doa = read(NEXT, LEN).expect("failed to read DOA record data");
        assert_eq!(
            doa,
            Doa {
                enterprise: 0,
                doa_type: 1,
                location: 2,
                media_type: b"text/plain".to_vec(),
                data: b"https://example.com/".to_vec(),
            }
        );
    }

    // An empty media type and empty data are read, and so is a location
    // that the draft does not define.
    #[test]
    fn test_doa_empty() {
        // the record that follows the DOA rdata of NEXT, with location 1
        let doa: Doa = Cursor::with_pos(NEXT, LEN)
            .read_rdata(10)
            .expect("failed to read DOA record data");
        assert!(doa.media_type.is_empty());
        assert!(doa.data.is_empty());

        // the same rdata with location 255
        let mut rdata = NEXT[LEN..].to_vec();
        rdata[8] = 255;
        let doa = read(&rdata, 10).expect("failed to read DOA record data");
        assert_eq!(doa.location, 255);
    }

    // An rdata that ends inside the fixed fields, before the media type or
    // inside it fails.
    #[test]
    fn test_doa_truncated() {
        for rd_len in [0, 4, 8, 9, 15] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }
}
