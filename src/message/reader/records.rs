use crate::{
    Result,
    bytes::{Cursor, Reader},
    message::{Header, RecordsSection, reader::SectionTracker},
    records::{Class, ResourceRecord, Type, data::RecordData},
};

/// An iterator over the resource record sections of a message.
///
/// Records are read from the [Answer](RecordsSection::Answer),
/// [Authority](RecordsSection::Authority) and [Additional](RecordsSection::Additional)
/// message sections sequentially in this order. On every iteration a single resource record
/// is read and returned together with its corresponding section type.
/// Records of an unknown type or class, of a meta class such as ANY, of a type
/// that *rsdns* names but does not read, such as UINFO, of a type that *rsdns*
/// does not read in the class of the record (see [`Type::is_read_in`]), of a
/// question or meta type such as ANY, and the OPT pseudo-record, are silently
/// skipped.
///
/// # Returns
///
/// - `Some(Ok((`[`RecordsSection`]`, `[`ResourceRecord`]`)))` - if a record was read successfully
/// - `Some(Err(_))` - on error
/// - `None` - if there is nothing left to read, or a previous call resulted in error
///
/// # Examples
///
/// See [`MessageIterator`] for an example.
///
/// [`MessageIterator`]: crate::message::reader::MessageIterator
pub struct Records<'a> {
    cursor: Cursor<'a>,
    section_tracker: SectionTracker,
    err: bool,
}

macro_rules! rrr {
    ($self:ident, $rt:expr, $rr:ident, $pos:ident, $rclass:ident, $ttl:ident, $rdlen:ident) => {{
        ResourceRecord {
            name: $self.cursor.clone_with_pos($pos).read()?,
            rclass: $rclass,
            rtype: $rt,
            $ttl,
            rdata: RecordData::$rr($self.cursor.read_rdata($rdlen)?),
        }
    }};
}

impl<'a> Records<'a> {
    pub(crate) fn new(cursor: Cursor<'a>, header: &Header) -> Records<'a> {
        Records {
            cursor,
            section_tracker: SectionTracker::new(header),
            err: false,
        }
    }

    fn read(&mut self) -> Option<Result<(RecordsSection, ResourceRecord)>> {
        if !self.err {
            let res = self.read_impl();
            match res {
                Ok(Some(t)) => Some(Ok(t)),
                Ok(None) => None,
                Err(e) => {
                    self.err = true;
                    Some(Err(e))
                }
            }
        } else {
            None
        }
    }

    fn read_impl(&mut self) -> Result<Option<(RecordsSection, ResourceRecord)>> {
        loop {
            let section = self.section_tracker.next_section(self.cursor.pos());

            if let Some(section) = section {
                let domain_name_pos = self.cursor.pos();
                self.cursor.skip_domain_name()?;

                let rtype: Type = self.cursor.u16_be()?.into();
                let rclass: Class = self.cursor.u16_be()?.into();
                let ttl = self.cursor.u32_be()?;
                let rdlen = self.cursor.u16_be()? as usize;

                if rtype == Type::OPT
                    || rtype.is_meta_type()
                    || !rclass.is_defined()
                    || !rclass.is_data_class()
                    || !rtype.is_defined()
                    || !rtype.is_read_in(rclass)
                {
                    /* unsupported RCLASS or RTYPE */
                    self.cursor.skip(rdlen)?;
                    self.section_tracker
                        .section_read(section, self.cursor.pos());
                    continue;
                }

                let rec = match rtype {
                    Type::A => rrr!(self, Type::A, A, domain_name_pos, rclass, ttl, rdlen),
                    Type::NS => rrr!(self, Type::NS, Ns, domain_name_pos, rclass, ttl, rdlen),
                    Type::MD => rrr!(self, Type::MD, Md, domain_name_pos, rclass, ttl, rdlen),
                    Type::MF => rrr!(self, Type::MF, Mf, domain_name_pos, rclass, ttl, rdlen),
                    Type::CNAME => rrr!(
                        self,
                        Type::CNAME,
                        Cname,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::SOA => rrr!(self, Type::SOA, Soa, domain_name_pos, rclass, ttl, rdlen),
                    Type::MB => rrr!(self, Type::MB, Mb, domain_name_pos, rclass, ttl, rdlen),
                    Type::MG => rrr!(self, Type::MG, Mg, domain_name_pos, rclass, ttl, rdlen),
                    Type::MR => rrr!(self, Type::MR, Mr, domain_name_pos, rclass, ttl, rdlen),
                    Type::NULL => rrr!(self, Type::NULL, Null, domain_name_pos, rclass, ttl, rdlen),
                    Type::WKS => rrr!(self, Type::WKS, Wks, domain_name_pos, rclass, ttl, rdlen),
                    Type::PTR => rrr!(self, Type::PTR, Ptr, domain_name_pos, rclass, ttl, rdlen),
                    Type::HINFO => rrr!(
                        self,
                        Type::HINFO,
                        Hinfo,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::MINFO => rrr!(
                        self,
                        Type::MINFO,
                        Minfo,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::MX => rrr!(self, Type::MX, Mx, domain_name_pos, rclass, ttl, rdlen),
                    Type::TXT => rrr!(self, Type::TXT, Txt, domain_name_pos, rclass, ttl, rdlen),
                    Type::SRV => rrr!(self, Type::SRV, Srv, domain_name_pos, rclass, ttl, rdlen),
                    Type::AAAA => rrr!(self, Type::AAAA, Aaaa, domain_name_pos, rclass, ttl, rdlen),
                    Type::CAA => rrr!(self, Type::CAA, Caa, domain_name_pos, rclass, ttl, rdlen),
                    Type::SPF => rrr!(self, Type::SPF, Spf, domain_name_pos, rclass, ttl, rdlen),
                    Type::DS => rrr!(self, Type::DS, Ds, domain_name_pos, rclass, ttl, rdlen),
                    Type::NSEC3PARAM => rrr!(
                        self,
                        Type::NSEC3PARAM,
                        Nsec3param,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::NSEC3 => rrr!(
                        self,
                        Type::NSEC3,
                        Nsec3,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::NSEC => rrr!(self, Type::NSEC, Nsec, domain_name_pos, rclass, ttl, rdlen),
                    Type::RRSIG => rrr!(
                        self,
                        Type::RRSIG,
                        Rrsig,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::CDNSKEY => rrr!(
                        self,
                        Type::CDNSKEY,
                        Cdnskey,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::CDS => rrr!(self, Type::CDS, Cds, domain_name_pos, rclass, ttl, rdlen),
                    Type::DNSKEY => rrr!(
                        self,
                        Type::DNSKEY,
                        Dnskey,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::SSHFP => rrr!(
                        self,
                        Type::SSHFP,
                        Sshfp,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::TLSA => rrr!(self, Type::TLSA, Tlsa, domain_name_pos, rclass, ttl, rdlen),
                    Type::SVCB => rrr!(self, Type::SVCB, Svcb, domain_name_pos, rclass, ttl, rdlen),
                    Type::HTTPS => rrr!(
                        self,
                        Type::HTTPS,
                        Https,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::NAPTR => rrr!(
                        self,
                        Type::NAPTR,
                        Naptr,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::RP => rrr!(self, Type::RP, Rp, domain_name_pos, rclass, ttl, rdlen),
                    Type::LOC => rrr!(self, Type::LOC, Loc, domain_name_pos, rclass, ttl, rdlen),
                    Type::CERT => rrr!(self, Type::CERT, Cert, domain_name_pos, rclass, ttl, rdlen),
                    Type::DNAME => rrr!(
                        self,
                        Type::DNAME,
                        Dname,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::IPSECKEY => rrr!(
                        self,
                        Type::IPSECKEY,
                        Ipseckey,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::DHCID => rrr!(
                        self,
                        Type::DHCID,
                        Dhcid,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::SMIMEA => rrr!(
                        self,
                        Type::SMIMEA,
                        Smimea,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::OPENPGPKEY => rrr!(
                        self,
                        Type::OPENPGPKEY,
                        Openpgpkey,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::URI => rrr!(self, Type::URI, Uri, domain_name_pos, rclass, ttl, rdlen),
                    Type::AFSDB => rrr!(
                        self,
                        Type::AFSDB,
                        Afsdb,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::NSAP => rrr!(self, Type::NSAP, Nsap, domain_name_pos, rclass, ttl, rdlen),
                    Type::KEY => rrr!(self, Type::KEY, Key, domain_name_pos, rclass, ttl, rdlen),
                    Type::PX => rrr!(self, Type::PX, Px, domain_name_pos, rclass, ttl, rdlen),
                    Type::GPOS => rrr!(self, Type::GPOS, Gpos, domain_name_pos, rclass, ttl, rdlen),
                    Type::KX => rrr!(self, Type::KX, Kx, domain_name_pos, rclass, ttl, rdlen),
                    Type::APL => rrr!(self, Type::APL, Apl, domain_name_pos, rclass, ttl, rdlen),
                    Type::CSYNC => rrr!(
                        self,
                        Type::CSYNC,
                        Csync,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::ZONEMD => rrr!(
                        self,
                        Type::ZONEMD,
                        Zonemd,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::HIP => rrr!(self, Type::HIP, Hip, domain_name_pos, rclass, ttl, rdlen),
                    Type::DSYNC => rrr!(
                        self,
                        Type::DSYNC,
                        Dsync,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::NID => rrr!(self, Type::NID, Nid, domain_name_pos, rclass, ttl, rdlen),
                    Type::L32 => rrr!(self, Type::L32, L32, domain_name_pos, rclass, ttl, rdlen),
                    Type::L64 => rrr!(self, Type::L64, L64, domain_name_pos, rclass, ttl, rdlen),
                    Type::LP => rrr!(self, Type::LP, Lp, domain_name_pos, rclass, ttl, rdlen),
                    Type::EUI48 => rrr!(
                        self,
                        Type::EUI48,
                        Eui48,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::EUI64 => rrr!(
                        self,
                        Type::EUI64,
                        Eui64,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::RESINFO => rrr!(
                        self,
                        Type::RESINFO,
                        Resinfo,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::X25 => rrr!(self, Type::X25, X25, domain_name_pos, rclass, ttl, rdlen),
                    Type::ISDN => rrr!(self, Type::ISDN, Isdn, domain_name_pos, rclass, ttl, rdlen),
                    Type::RT => rrr!(self, Type::RT, Rt, domain_name_pos, rclass, ttl, rdlen),
                    Type::NSAP_PTR => rrr!(
                        self,
                        Type::NSAP_PTR,
                        NsapPtr,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::SIG => rrr!(self, Type::SIG, Sig, domain_name_pos, rclass, ttl, rdlen),
                    Type::NXT => rrr!(self, Type::NXT, Nxt, domain_name_pos, rclass, ttl, rdlen),
                    Type::A6 => rrr!(self, Type::A6, A6, domain_name_pos, rclass, ttl, rdlen),
                    Type::AMTRELAY => rrr!(
                        self,
                        Type::AMTRELAY,
                        Amtrelay,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::HHIT => rrr!(self, Type::HHIT, Hhit, domain_name_pos, rclass, ttl, rdlen),
                    Type::BRID => rrr!(self, Type::BRID, Brid, domain_name_pos, rclass, ttl, rdlen),
                    Type::DLV => rrr!(self, Type::DLV, Dlv, domain_name_pos, rclass, ttl, rdlen),
                    Type::EID => rrr!(self, Type::EID, Eid, domain_name_pos, rclass, ttl, rdlen),
                    Type::NIMLOC => rrr!(
                        self,
                        Type::NIMLOC,
                        Nimloc,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::ATMA => rrr!(self, Type::ATMA, Atma, domain_name_pos, rclass, ttl, rdlen),
                    Type::SINK => rrr!(self, Type::SINK, Sink, domain_name_pos, rclass, ttl, rdlen),
                    Type::NINFO => rrr!(
                        self,
                        Type::NINFO,
                        Ninfo,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::AVC => rrr!(self, Type::AVC, Avc, domain_name_pos, rclass, ttl, rdlen),
                    Type::WALLET => rrr!(
                        self,
                        Type::WALLET,
                        Wallet,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::RKEY => rrr!(self, Type::RKEY, Rkey, domain_name_pos, rclass, ttl, rdlen),
                    Type::TALINK => rrr!(
                        self,
                        Type::TALINK,
                        Talink,
                        domain_name_pos,
                        rclass,
                        ttl,
                        rdlen
                    ),
                    Type::DOA => rrr!(self, Type::DOA, Doa, domain_name_pos, rclass, ttl, rdlen),
                    Type::TA => rrr!(self, Type::TA, Ta, domain_name_pos, rclass, ttl, rdlen),
                    _ => {
                        self.cursor.skip(rdlen)?;
                        self.section_tracker
                            .section_read(section, self.cursor.pos());
                        continue;
                    }
                };

                self.section_tracker
                    .section_read(section, self.cursor.pos());
                break Ok(Some((section, rec)));
            } else {
                break Ok(None);
            }
        }
    }
}

impl Iterator for Records<'_> {
    type Item = Result<(RecordsSection, ResourceRecord)>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.read()
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        message::reader::MessageIterator,
        records::{Class, Type, data::RecordData},
    };

    // Builds a message with no question whose answers are records, each
    // given as its type, class and data, with the root name and TTL 300.
    fn message(records: &[(u16, u16, &[u8])]) -> Vec<u8> {
        // the header: QR, no question, the answers
        let mut msg = vec![
            0x12,
            0x34,
            0x80,
            0x00,
            0,
            0,
            0,
            records.len() as u8,
            0,
            0,
            0,
            0,
        ];
        for (rtype, rclass, rdata) in records {
            // the root name, the type, the class, TTL 300, the data length
            // and the data
            msg.push(0);
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&rclass.to_be_bytes());
            msg.extend_from_slice(&300u32.to_be_bytes());
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        msg
    }

    // Exercises the records iterator on records of the meta classes ANY and
    // NONE. Simulates the prerequisites "RRset exists" and "RRset does not
    // exist" of an update (RFC 2136 section 2.4), A records without data,
    // followed by an A record of class IN: the iterator skips the first two
    // and returns the third.
    #[test]
    fn test_meta_classes() {
        // A of class ANY and of class NONE without data, A of class IN
        let msg = message(&[(1, 255, &[]), (1, 254, &[]), (1, 1, &[192, 0, 2, 1])]);

        // the A record of class IN alone is returned
        let mi = MessageIterator::new(&msg).unwrap();
        let records: Vec<_> = mi.records().map(|r| r.unwrap().1).collect();
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].rtype, records[0].rclass), (Type::A, Class::IN));
        assert!(
            matches!(&records[0].rdata, RecordData::A(a) if a.address.octets() == [192, 0, 2, 1])
        );
    }

    // Exercises the records iterator on a record of class 2, which rsdns does
    // not name. Simulates an A record of class 2 followed by an A record of
    // class IN: the iterator skips the first and returns the second.
    #[test]
    fn test_class_2() {
        // A of class 2 and of class IN
        let msg = message(&[(1, 2, &[192, 0, 2, 2]), (1, 1, &[192, 0, 2, 1])]);

        // the A record of class IN alone is returned
        let mi = MessageIterator::new(&msg).unwrap();
        let records: Vec<_> = mi.records().map(|r| r.unwrap().1).collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rclass, Class::IN);
    }

    // Exercises the records iterator on the types that their RFCs define in
    // class IN alone. Simulates a response with an A record of class IN, an A
    // record of class CH, an A and an AAAA record of class HS, and a TXT
    // record of class CH: the iterator returns the A record of class IN and
    // the TXT record, and skips the others.
    #[test]
    fn test_class_specific_types() {
        // A of class IN, A of class CH, A and AAAA of class HS, TXT of class CH
        let aaaa = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg = message(&[
            (1, 1, &[192, 0, 2, 1]),
            (1, 3, b"\x07example\x03com\x00\x01\x2c"),
            (1, 4, &[192, 0, 2, 2]),
            (28, 4, &aaaa),
            (16, 3, b"\x05chaos"),
        ]);

        // the A record of class IN and the TXT record are returned
        let mi = MessageIterator::new(&msg).unwrap();
        let records: Vec<_> = mi.records().map(|r| r.unwrap().1).collect();
        assert_eq!(records.len(), 2);
        assert_eq!((records[0].rtype, records[0].rclass), (Type::A, Class::IN));
        assert!(
            matches!(&records[0].rdata, RecordData::A(a) if a.address.octets() == [192, 0, 2, 1])
        );
        assert_eq!(
            (records[1].rtype, records[1].rclass),
            (Type::TXT, Class::CH)
        );
    }

    // Exercises the records iterator on records of types that rsdns names
    // but does not read. Simulates a UINFO, a UID, a GID and an UNSPEC record
    // followed by an A record: the iterator skips the first four and returns
    // the A record.
    #[test]
    fn test_named_types_without_data() {
        // UINFO, UID, GID and UNSPEC of class IN, then A of class IN
        let msg = message(&[
            (100, 1, b"user"),
            (101, 1, &[0, 0, 0, 1]),
            (102, 1, &[0, 0, 0, 2]),
            (103, 1, &[]),
            (1, 1, &[192, 0, 2, 1]),
        ]);

        // the A record alone is returned
        let mi = MessageIterator::new(&msg).unwrap();
        let records: Vec<_> = mi.records().map(|r| r.unwrap().1).collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rtype, Type::A);
    }
}
