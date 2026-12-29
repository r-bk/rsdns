use crate::{
    Result,
    bytes::{Cursor, Reader},
    errors::kind,
    message::{Header, RecordsSection, reader::SectionTracker},
    records::{Class, ResourceRecord, Type, data::RecordData},
};

/// An iterator over the resource record sections of a message.
///
/// Records are read from the [Answer](RecordsSection::Answer),
/// [Authority](RecordsSection::Authority) and [Additional](RecordsSection::Additional)
/// message sections sequentially in this order. On every iteration a single resource record
/// is read and returned together with its corresponding section type.
/// Records of an unknown type or class, of a question or meta type such as ANY,
/// and the OPT pseudo-record, are silently skipped.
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
    ($self:ident, $rt:expr, $rr:ident, $pos:ident, $rclass:ident, $ttl:ident, $rdlen:ident) => {
        rrr!(
            $self,
            $rt,
            $rr,
            $pos,
            $rclass,
            $ttl,
            $rdlen,
            core::convert::identity
        )
    };
    (
        $self:ident,
        $rt:expr,
        $rr:ident,
        $pos:ident,
        $rclass:ident,
        $ttl:ident,
        $rdlen:ident,
        $wrap:path
    ) => {{
        ResourceRecord {
            name: $self.cursor.clone_with_pos($pos).read()?,
            rclass: $rclass,
            rtype: $rt,
            $ttl,
            rdata: RecordData::$rr($wrap($self.cursor.read_rdata($rdlen)?)),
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
                    || !rtype.is_defined()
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
                        rdlen,
                        Box::new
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
                    _ => {
                        return kind::UNEXPECTED_TYPE.into();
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
