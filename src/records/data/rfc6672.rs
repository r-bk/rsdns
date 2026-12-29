use crate::{bytes::Cursor, records::Type};

rr_dn_data!(
    /// Subtree redirection.
    ///
    /// [RFC 6672 section 2.1](https://www.rfc-editor.org/rfc/rfc6672.html#section-2.1)
    Dname,
    Type::DNAME,
    /// The name that replaces the owner of the record as the suffix of every name below the
    /// owner.
    target
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Result, errors::kind, names::Name};
    use std::str::FromStr;

    // The DNAME rdata of example.net., followed by the bytes of a valid DNAME
    // record with the root name, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x07example\x03net\x00\x00";

    // Parses the DNAME data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Dname> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The target takes the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_dname() {
        let dname = read(NEXT, 13).expect("failed to read DNAME record data");
        assert_eq!(dname.target, Name::from_str("example.net.").unwrap());
    }

    // An rdata of length 0 has no room for the target, and one that ends
    // inside the target fails too.
    #[test]
    fn test_dname_truncated() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
        assert!(matches!(read(NEXT, 12), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata that holds an octet past the target fails.
    #[test]
    fn test_dname_trailing_octet() {
        assert!(matches!(read(NEXT, 14), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // A target compressed into a pointer to a name earlier in the message is
    // read, although RFC 6672 forbids a sender to compress it.
    #[test]
    fn test_dname_compressed_target() {
        // example.net. at offset 0, then a DNAME rdata whose target ends with
        // a pointer to it
        let buf = b"\x07example\x03net\x00\x04next\xc0\x00";

        // the rdata starts after example.net. and ends with the pointer
        let dname: Dname = Cursor::with_pos(buf, 13)
            .read_rdata(7)
            .expect("failed to read DNAME record data");
        assert_eq!(dname.target, Name::from_str("next.example.net.").unwrap());
    }
}
