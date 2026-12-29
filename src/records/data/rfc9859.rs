use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};

/// A DSYNC scheme.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [DSYNC: Location of Synchronization Endpoints](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dsync-location-of-synchronization-endpoints)
/// registry. It displays as a number, and [`DsyncScheme::name`] returns its mnemonic.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct DsyncScheme(u8);

impl DsyncScheme {
    /// A NOTIFY message to the target
    pub const NOTIFY: Self = Self(1);

    /// Returns the mnemonic that the IANA registry gives the scheme.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::DsyncScheme;
    /// assert_eq!(DsyncScheme::NOTIFY.name(), Some("NOTIFY"));
    /// assert_eq!(DsyncScheme::from(0).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::NOTIFY => Some("NOTIFY"),
            _ => None,
        }
    }
}

registry!(DsyncScheme, u8);

/// Location of a synchronization endpoint.
///
/// [RFC 9859 section 2.1](https://www.rfc-editor.org/rfc/rfc9859.html#section-2.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Dsync {
    /// The type of the generalized NOTIFY that the target listens for, such as CDS or CSYNC.
    pub rrtype: Type,

    /// How to contact the target. A consumer ignores a record of scheme 0.
    pub scheme: DsyncScheme,

    /// The port of the target. A consumer ignores a record of port 0.
    pub port: u16,

    /// The name of the host that listens for the notifications.
    pub target: Name,
}

rr_data!(Dsync, Type::DSYNC);

impl RrDataReader<Dsync> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Dsync> {
        Ok(Dsync {
            rrtype: self.u16_be()?.into(),
            scheme: self.u8()?.into(),
            port: self.u16_be()?,
            target: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The DSYNC rdata of CDS NOTIFY 5359 cds-scanner.example.net., the
    // example of RFC 9859 section 2.3, followed by the bytes of a valid DSYNC
    // record with the root name, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them.
    const NEXT: &[u8] = b"\x00\x3b\x01\x14\xef\x0bcds-scanner\x07example\x03net\x00\
        \x00\x3e\x01\x14\xf0\x00";

    // The length of the DSYNC rdata at the start of NEXT.
    const DSYNC_LEN: usize = 30;

    // Parses the DSYNC data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Dsync> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The fixed fields and the target take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_dsync() {
        let dsync = read(NEXT, DSYNC_LEN).expect("failed to read DSYNC record data");
        assert_eq!(
            dsync,
            Dsync {
                rrtype: Type::CDS,
                scheme: DsyncScheme::NOTIFY,
                port: 5359,
                target: Name::from_str("cds-scanner.example.net.").unwrap(),
            }
        );
    }

    // An rdata that ends inside the fixed fields, before the target or
    // inside it fails.
    #[test]
    fn test_dsync_truncated() {
        for rd_len in [0, 1, 2, 3, 4, 5, DSYNC_LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the target fails.
    #[test]
    fn test_dsync_trailing_octet() {
        assert!(matches!(read(NEXT, DSYNC_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // A target compressed into a pointer to a name earlier in the message is
    // read, although RFC 9859 section 2.1 asks for an uncompressed target, as
    // for the target of a DNAME record.
    #[test]
    fn test_dsync_compressed_target() {
        // example.net. at offset 0, then a DSYNC rdata whose target ends with
        // a pointer to it
        let buf = b"\x07example\x03net\x00\x00\x3e\x01\x14\xf0\x0dcsync-scanner\xc0\x00";

        // the rdata starts after example.net. and ends with the pointer
        let dsync: Dsync = Cursor::with_pos(buf, 13)
            .read_rdata(21)
            .expect("failed to read DSYNC record data");
        assert_eq!(
            dsync,
            Dsync {
                rrtype: Type::CSYNC,
                scheme: DsyncScheme::NOTIFY,
                port: 5360,
                target: Name::from_str("csync-scanner.example.net.").unwrap(),
            }
        );
    }

    // NOTIFY is the only mnemonic of a scheme.
    #[test]
    fn test_names() {
        // every scheme value
        for v in 0..=u8::MAX {
            let name = (v == 1).then_some("NOTIFY");
            assert_eq!(DsyncScheme::from(v).name(), name);
        }
    }
}
