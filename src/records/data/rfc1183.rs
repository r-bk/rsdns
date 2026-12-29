use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};

/// Responsible person.
///
/// [RFC 1183 section 2.2](https://www.rfc-editor.org/rfc/rfc1183.html#section-2.2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Rp {
    /// The mailbox of the responsible person, encoded as the mailbox of the `rname` field of
    /// [`Soa`](crate::records::data::Soa). The root name means that no mailbox is available.
    pub mbox_dname: Name,

    /// A domain name that has TXT records about the responsible person. The root name means
    /// that no such name exists.
    pub txt_dname: Name,
}

rr_data!(Rp, Type::RP);

impl RrDataReader<Rp> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Rp> {
        Ok(Rp {
            mbox_dname: self.read()?,
            txt_dname: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The RP rdata of louie.trantor.umd.edu. and LAM1.people.umd.edu., the
    // example of RFC 1183 section 2.2, followed by the bytes of a valid RP
    // record with two root names, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const RP_NEXT: &[u8] = b"\x05louie\x07trantor\x03umd\x03edu\x00\
        \x04LAM1\x06people\x03umd\x03edu\x00\
        \x00\x00";

    // The length of the RP rdata at the start of RP_NEXT.
    const RP_LEN: usize = 44;

    // Parses the RP data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Rp> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The two names take the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_rp() {
        let rp = read(RP_NEXT, RP_LEN).expect("failed to read RP record data");
        assert_eq!(
            rp,
            Rp {
                mbox_dname: Name::from_str("louie.trantor.umd.edu.").unwrap(),
                txt_dname: Name::from_str("LAM1.people.umd.edu.").unwrap(),
            }
        );
    }

    // The root name stands for a missing mailbox and a missing TXT name.
    #[test]
    fn test_rp_root_names() {
        // the two root names that follow the RP rdata of RP_NEXT
        let rp: Rp = Cursor::with_pos(RP_NEXT, RP_LEN)
            .read_rdata(2)
            .expect("failed to read RP record data");
        assert_eq!(
            rp,
            Rp {
                mbox_dname: Name::root(),
                txt_dname: Name::root(),
            }
        );
    }

    // An rdata that ends before the second name, or inside it, fails.
    #[test]
    fn test_rp_truncated() {
        // the rdata ends after the first name
        assert!(matches!(read(RP_NEXT, 23), Err(e) if e.kind() == kind::END_OF_WINDOW));

        // the rdata ends inside the second name
        assert!(matches!(read(RP_NEXT, RP_LEN - 1), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // Names compressed into pointers to a name earlier in the message are
    // read, as RFC 3597 section 4 asks a receiver to do for RP.
    #[test]
    fn test_rp_compressed_names() {
        // umd.edu. at offset 0, then an RP rdata whose names end with a
        // pointer to it
        let buf = b"\x03umd\x03edu\x00\x05louie\xc0\x00\x04LAM1\xc0\x00";

        // the rdata starts after umd.edu. and ends with the second pointer
        let rp: Rp = Cursor::with_pos(buf, 9)
            .read_rdata(15)
            .expect("failed to read RP record data");
        assert_eq!(
            rp,
            Rp {
                mbox_dname: Name::from_str("louie.umd.edu.").unwrap(),
                txt_dname: Name::from_str("LAM1.umd.edu.").unwrap(),
            }
        );
    }
}
