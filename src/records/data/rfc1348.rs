use crate::{bytes::Cursor, records::Type};

rr_dn_data!(
    /// Domain name pointer, NSAP style.
    ///
    /// IANA marks the type deprecated:
    /// [RFC 1706 section 6](https://www.rfc-editor.org/rfc/rfc1706.html#section-6) maps an NSAP
    /// address to a name with a PTR record.
    ///
    /// [RFC 1348](https://www.rfc-editor.org/rfc/rfc1348.html)
    NsapPtr,
    Type::NSAP_PTR,
    /// The name of the host whose NSAP address the owner name encodes.
    owner
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Result, errors::kind, names::Name};
    use std::str::FromStr;

    // The NSAP-PTR rdata of foo.bar.com., the first example of RFC 1348,
    // followed by the bytes of a valid NSAP-PTR record with the root name,
    // standing for the record that follows in a message. A parser that
    // ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x03foo\x03bar\x03com\x00\x00";

    // Parses the NSAP-PTR data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<NsapPtr> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The name takes the octets up to the rdata length, and none of the
    // octets past it.
    #[test]
    fn test_nsap_ptr() {
        let nsap_ptr = read(NEXT, 13).expect("failed to read NSAP-PTR record data");
        assert_eq!(nsap_ptr.owner, Name::from_str("foo.bar.com.").unwrap());
    }

    // An rdata of length 0 has no room for the name, and one that ends inside
    // the name fails too.
    #[test]
    fn test_nsap_ptr_truncated() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
        assert!(matches!(read(NEXT, 12), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata that holds an octet past the name fails.
    #[test]
    fn test_nsap_ptr_trailing_octet() {
        assert!(matches!(read(NEXT, 14), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // A name compressed into a pointer to a name earlier in the message is
    // read.
    #[test]
    fn test_nsap_ptr_compressed_name() {
        // bar.com. at offset 0, then an NSAP-PTR rdata whose name ends with a
        // pointer to it
        let buf = b"\x03bar\x03com\x00\x03foo\xc0\x00";

        // the rdata starts after bar.com. and ends with the pointer
        let nsap_ptr: NsapPtr = Cursor::with_pos(buf, 9)
            .read_rdata(6)
            .expect("failed to read NSAP-PTR record data");
        assert_eq!(nsap_ptr.owner, Name::from_str("foo.bar.com.").unwrap());
    }
}
