use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// The flags of a CAA record.
///
/// It holds any value. The constants name the flags that a published RFC assigns in the IANA
/// [Certification Authority Restriction Flags](https://www.iana.org/assignments/pkix-parameters)
/// registry. It displays as a number.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct CaaFlags(u8);

impl CaaFlags {
    /// The Issuer Critical flag, bit 0 (mask `0x80`).
    pub const ISSUER_CRITICAL: Self = Self(0x80);

    /// Returns the Issuer Critical flag.
    #[inline]
    pub const fn issuer_critical(self) -> bool {
        self.contains(Self::ISSUER_CRITICAL)
    }
}

bit_flags!(CaaFlags, u8);

/// Certification Authority Authorization.
///
/// [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659.html), which obsoletes
/// [RFC 6844](https://www.rfc-editor.org/rfc/rfc6844.html) and keeps its wire format.
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Caa {
    /// The flags.
    pub flags: CaaFlags,

    /// The property tag, e.g. `issue`, `issuewild`, `iodef`.
    /// RFC 8659 requires at least one octet, all ASCII letters and digits;
    /// this is not checked.
    pub tag: Vec<u8>,

    /// The property value. Format depends on `tag`.
    pub value: Vec<u8>,
}

rr_data!(Caa, Type::CAA);

impl Caa {
    /// The `issue` tag: Authorization Entry by Domain.
    pub const TAG_ISSUE: &[u8] = b"issue";

    /// The `issuewild` tag: Authorization Entry by Wildcard Domain.
    pub const TAG_ISSUEWILD: &[u8] = b"issuewild";

    /// The `iodef` tag: Report incident by IODEF report.
    pub const TAG_IODEF: &[u8] = b"iodef";

    /// The `issuemail` tag: Authorization Entry by Email Address.
    ///
    /// [RFC 9495](https://www.rfc-editor.org/rfc/rfc9495.html)
    pub const TAG_ISSUEMAIL: &[u8] = b"issuemail";

    /// Returns whether the tag is `tag`, ignoring ASCII case.
    ///
    /// [RFC 8659 section 4.1](https://www.rfc-editor.org/rfc/rfc8659.html#section-4.1) makes
    /// the matching of tags case insensitive.
    #[inline]
    pub fn has_tag(&self, tag: &[u8]) -> bool {
        self.tag.eq_ignore_ascii_case(tag)
    }
}

impl RrDataReader<Caa> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Caa> {
        let flags = CaaFlags::from(self.u8()?);
        let tag_len = self.u8()? as usize;
        let tag = self.slice(tag_len)?.to_vec();
        let value_len = self.len();
        let value = self.slice(value_len)?.to_vec();
        Ok(Caa { flags, tag, value })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // Every buffer below carries the bytes of a valid `issue` record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x05issueletsencrypt.org";

    // Parses the CAA data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Caa> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // An rdata of length 0 has no room for the flags octet.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // An rdata of length 1 holds the flags octet but not the tag length.
    #[test]
    fn test_no_tag_length() {
        assert!(matches!(read(NEXT, 1), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // The tag length points past the end of the rdata.
    #[test]
    fn test_tag_beyond_rdata() {
        // flags 0, tag length 9, but only the 5 octets of "issue" fit in the
        // rdata length of 7
        let mut buf = NEXT.to_vec();
        buf[1] = 9;
        assert!(matches!(read(&buf, 7), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // A record whose tag ends the rdata has an empty value.
    #[test]
    fn test_empty_value() {
        // rdata length 7 covers flags, tag length and "issue" only
        let caa = read(NEXT, 7).expect("failed to read CAA record data");
        assert_eq!(
            caa,
            Caa {
                flags: CaaFlags::default(),
                tag: b"issue".to_vec(),
                value: Vec::new(),
            }
        );
    }

    // Only bit 0 of the flags octet, the most significant bit, is the Issuer
    // Critical flag.
    #[test]
    fn test_issuer_critical() {
        // the flag alone, and with the other bits set
        for flags in [0x80, 0xff] {
            assert!(CaaFlags::from(flags).issuer_critical());
        }

        // no flag, and every other bit set
        for flags in [0x00, 0x7f] {
            assert!(!CaaFlags::from(flags).issuer_critical());
        }
    }

    // The flags keep the octet they are made of, display it as a number, as
    // dig prints it, and contain a flag only when all of its bits are set.
    #[test]
    fn test_flags() {
        // the octet goes in and out unchanged and displays in decimal
        let flags = CaaFlags::from(0x81);
        assert_eq!(flags.value(), 0x81);
        assert_eq!(u8::from(flags), 0x81);
        assert_eq!(flags.to_string(), "129");

        // the Issuer Critical bit is contained when set and not when clear
        assert!(flags.contains(CaaFlags::ISSUER_CRITICAL));
        assert!(!CaaFlags::from(0x7f).contains(CaaFlags::ISSUER_CRITICAL));

        // no flags are contained in any value, all of an octet only in itself
        assert!(CaaFlags::default().contains(CaaFlags::default()));
        assert!(flags.contains(CaaFlags::default()));
        assert!(CaaFlags::from(0xff).contains(CaaFlags::from(0xff)));
        assert!(!flags.contains(CaaFlags::from(0xff)));
    }

    // A tag matches in any ASCII case, and only as a whole.
    #[test]
    fn test_has_tag() {
        // the tag of a record, in the lower, upper or mixed case that a server may send
        for tag in [&b"issue"[..], b"ISSUE", b"IsSuE"] {
            let caa = Caa {
                tag: tag.to_vec(),
                ..Default::default()
            };
            assert!(caa.has_tag(Caa::TAG_ISSUE));
        }

        // an issuewild record matches its own tag, but neither issue, which is its
        // prefix, nor another tag
        let caa = Caa {
            tag: b"issuewild".to_vec(),
            ..Default::default()
        };
        assert!(!caa.has_tag(Caa::TAG_ISSUE));
        assert!(caa.has_tag(Caa::TAG_ISSUEWILD));
        assert!(!caa.has_tag(Caa::TAG_IODEF));
        assert!(!caa.has_tag(Caa::TAG_ISSUEMAIL));
    }
}
