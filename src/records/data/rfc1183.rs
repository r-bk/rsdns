use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    names::Name,
    records::Type,
};

/// AFS database location.
///
/// [RFC 1183 section 1](https://www.rfc-editor.org/rfc/rfc1183.html#section-1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Afsdb {
    /// The kind of server that the host runs for the cell named by the owner: 1 for an AFS
    /// cell database server, 2 for a DCE authenticated name server.
    pub subtype: u16,

    /// The name of the host.
    pub hostname: Name,
}

rr_data!(Afsdb, Type::AFSDB);

impl RrDataReader<Afsdb> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Afsdb> {
        Ok(Afsdb {
            subtype: self.u16_be()?,
            hostname: self.read()?,
        })
    }
}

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

/// X.25 PSDN address.
///
/// [RFC 1183 section 3.1](https://www.rfc-editor.org/rfc/rfc1183.html#section-3.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct X25 {
    /// A character-string with the address of the owner in the X.121 numbering plan of a
    /// public switched data network: decimal digits that start with the four digits of the
    /// network identification code; this is not checked.
    pub psdn_address: Vec<u8>,
}

rr_data!(X25, Type::X25);

impl RrDataReader<X25> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<X25> {
        Ok(X25 {
            psdn_address: self.read_character_string()?,
        })
    }
}

/// ISDN address.
///
/// [RFC 1183 section 3.2](https://www.rfc-editor.org/rfc/rfc1183.html#section-3.2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Isdn {
    /// A character-string with the ISDN number of the owner in the E.164 numbering plan,
    /// normally decimal digits that start with the country code; this is not checked.
    pub isdn_address: Vec<u8>,

    /// A character-string with the subaddress in hexadecimal digits, if the record holds one;
    /// this is not checked.
    pub sa: Option<Vec<u8>>,
}

rr_data!(Isdn, Type::ISDN);

impl RrDataReader<Isdn> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Isdn> {
        let isdn_address = self.read_character_string()?;
        let sa = if self.is_empty() {
            None
        } else {
            Some(self.read_character_string()?)
        };
        Ok(Isdn { isdn_address, sa })
    }
}

/// Route through.
///
/// [RFC 1183 section 3.3](https://www.rfc-editor.org/rfc/rfc1183.html#section-3.3)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Rt {
    /// The preference of the route. A route with a lower preference is preferred.
    pub preference: u16,

    /// The name of a host that serves as an intermediate in reaching the owner.
    pub intermediate_host: Name,
}

rr_data!(Rt, Type::RT);

impl RrDataReader<Rt> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Rt> {
        Ok(Rt {
            preference: self.u16_be()?,
            intermediate_host: self.read()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;
    use std::str::FromStr;

    // The AFSDB rdata of 1 bigbird.toaster.com., the example of RFC 1183
    // section 1, followed by the bytes of a valid AFSDB record with the root
    // name, standing for the record that follows in a message. A parser that
    // ignores the rdata length would read them.
    const AFSDB_NEXT: &[u8] = b"\x00\x01\x07bigbird\x07toaster\x03com\x00\x00\x02\x00";

    // The length of the AFSDB rdata at the start of AFSDB_NEXT.
    const AFSDB_LEN: usize = 23;

    // Parses the AFSDB data of the first rd_len bytes of buf.
    fn read_afsdb(buf: &[u8], rd_len: usize) -> Result<Afsdb> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The subtype and the hostname take the octets up to the rdata length, and
    // none of the octets past it.
    #[test]
    fn test_afsdb() {
        let afsdb = read_afsdb(AFSDB_NEXT, AFSDB_LEN).expect("failed to read AFSDB record data");
        assert_eq!(
            afsdb,
            Afsdb {
                subtype: 1,
                hostname: Name::from_str("bigbird.toaster.com.").unwrap(),
            }
        );
    }

    // An rdata that ends inside the subtype, before the hostname or inside
    // it fails.
    #[test]
    fn test_afsdb_truncated() {
        for rd_len in [0, 1, 2, AFSDB_LEN - 1] {
            assert!(
                matches!(read_afsdb(AFSDB_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the hostname fails.
    #[test]
    fn test_afsdb_trailing_octet() {
        assert!(
            matches!(read_afsdb(AFSDB_NEXT, AFSDB_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // A hostname compressed into a pointer to a name earlier in the message is
    // read, as RFC 3597 section 4 asks a receiver to do for AFSDB.
    #[test]
    fn test_afsdb_compressed_hostname() {
        // toaster.com. at offset 0, then an AFSDB rdata whose hostname ends
        // with a pointer to it
        let buf = b"\x07toaster\x03com\x00\x00\x02\x05ernie\xc0\x00";

        // the rdata starts after toaster.com. and ends with the pointer
        let afsdb: Afsdb = Cursor::with_pos(buf, 13)
            .read_rdata(10)
            .expect("failed to read AFSDB record data");
        assert_eq!(
            afsdb,
            Afsdb {
                subtype: 2,
                hostname: Name::from_str("ernie.toaster.com.").unwrap(),
            }
        );
    }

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

    // The X25 rdata of 311061700956, the example of RFC 1183 section 3.1,
    // followed by the bytes of a valid X25 record, standing for the record
    // that follows in a message. A parser that ignores the rdata length would
    // read them.
    const X25_NEXT: &[u8] = b"\x0c311061700956\x0c234219200300";

    // The length of the X25 rdata at the start of X25_NEXT.
    const X25_LEN: usize = 13;

    // Parses the X25 data of the first rd_len bytes of buf.
    fn read_x25(buf: &[u8], rd_len: usize) -> Result<X25> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The PSDN address takes the octets up to the rdata length, and none of
    // the octets past it.
    #[test]
    fn test_x25() {
        let x25 = read_x25(X25_NEXT, X25_LEN).expect("failed to read X25 record data");
        assert_eq!(
            x25,
            X25 {
                psdn_address: b"311061700956".to_vec(),
            }
        );
    }

    // An rdata that ends before the PSDN address or inside it fails.
    #[test]
    fn test_x25_truncated() {
        for rd_len in [0, 1, X25_LEN - 1] {
            assert!(
                matches!(read_x25(X25_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the PSDN address fails.
    #[test]
    fn test_x25_trailing_octet() {
        assert!(
            matches!(read_x25(X25_NEXT, X25_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // The ISDN rdata of 150862028003217 004, the second example of RFC 1183
    // section 3.2, followed by the bytes of a valid ISDN record without a
    // subaddress, standing for the record that follows in a message. A parser
    // that ignores the rdata length would read them.
    const ISDN_NEXT: &[u8] = b"\x0f150862028003217\x03004\x0f150862028003217";

    // The length of the ISDN rdata at the start of ISDN_NEXT.
    const ISDN_LEN: usize = 20;

    // Parses the ISDN data of the first rd_len bytes of buf.
    fn read_isdn(buf: &[u8], rd_len: usize) -> Result<Isdn> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The ISDN address and the subaddress take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_isdn() {
        let isdn = read_isdn(ISDN_NEXT, ISDN_LEN).expect("failed to read ISDN record data");
        assert_eq!(
            isdn,
            Isdn {
                isdn_address: b"150862028003217".to_vec(),
                sa: Some(b"004".to_vec()),
            }
        );
    }

    // An rdata of one character-string holds no subaddress.
    #[test]
    fn test_isdn_without_sa() {
        // the record that follows the ISDN rdata of ISDN_NEXT
        let isdn: Isdn = Cursor::with_pos(ISDN_NEXT, ISDN_LEN)
            .read_rdata(16)
            .expect("failed to read ISDN record data");
        assert_eq!(
            isdn,
            Isdn {
                isdn_address: b"150862028003217".to_vec(),
                sa: None,
            }
        );
    }

    // An rdata that ends before the ISDN address, inside it or inside the
    // subaddress fails.
    #[test]
    fn test_isdn_truncated() {
        for rd_len in [0, 1, 15, 17, ISDN_LEN - 1] {
            assert!(
                matches!(read_isdn(ISDN_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }

    // An rdata that holds an octet past the subaddress fails.
    #[test]
    fn test_isdn_trailing_octet() {
        assert!(
            matches!(read_isdn(ISDN_NEXT, ISDN_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW)
        );
    }

    // The RT rdata of 2 Relay.Prime.COM., the example of RFC 1183 section 3.3,
    // followed by the bytes of a valid RT record with the root name, standing
    // for the record that follows in a message. A parser that ignores the
    // rdata length would read them.
    const RT_NEXT: &[u8] = b"\x00\x02\x05Relay\x05Prime\x03COM\x00\x00\x0a\x00";

    // The length of the RT rdata at the start of RT_NEXT.
    const RT_LEN: usize = 19;

    // Parses the RT data of the first rd_len bytes of buf.
    fn read_rt(buf: &[u8], rd_len: usize) -> Result<Rt> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The preference and the intermediate host take the octets up to the
    // rdata length, and none of the octets past it.
    #[test]
    fn test_rt() {
        let rt = read_rt(RT_NEXT, RT_LEN).expect("failed to read RT record data");
        assert_eq!(
            rt,
            Rt {
                preference: 2,
                intermediate_host: Name::from_str("Relay.Prime.COM.").unwrap(),
            }
        );
    }

    // An rdata that ends inside the preference, before the intermediate host
    // or inside it fails.
    #[test]
    fn test_rt_truncated() {
        for rd_len in [0, 1, 2, RT_LEN - 1] {
            assert!(matches!(read_rt(RT_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // An rdata that holds an octet past the intermediate host fails.
    #[test]
    fn test_rt_trailing_octet() {
        assert!(matches!(read_rt(RT_NEXT, RT_LEN + 1), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // An intermediate host compressed into a pointer to a name earlier in the
    // message is read, as RFC 3597 section 4 asks a receiver to do for RT.
    #[test]
    fn test_rt_compressed_intermediate_host() {
        // Prime.COM. at offset 0, then an RT rdata whose intermediate host
        // ends with a pointer to it
        let buf = b"\x05Prime\x03COM\x00\x00\x0a\x03NET\xc0\x00";

        // the rdata starts after Prime.COM. and ends with the pointer
        let rt: Rt = Cursor::with_pos(buf, 11)
            .read_rdata(8)
            .expect("failed to read RT record data");
        assert_eq!(
            rt,
            Rt {
                preference: 10,
                intermediate_host: Name::from_str("NET.Prime.COM.").unwrap(),
            }
        );
    }
}
