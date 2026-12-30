use crate::{
    Result,
    errors::kind,
    message::{
        MessageType, RCode, RecordsSection,
        reader::{MessageReader, NameRef, RecordHeaderRef},
    },
    names::Name,
    records::{Class, Opt, Type, data::RData},
};

/// A set of similar records.
///
/// [`RecordSet`] (or RRset) is a set of resource records with the same name, class and type,
/// but with different data.
///
/// Defined in:
/// - [RFC 2181 section 5](https://www.rfc-editor.org/rfc/rfc2181#section-5)
/// - [RFC 9499 section 5](https://www.rfc-editor.org/rfc/rfc9499.html#section-5)
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RecordSet<D: RData> {
    /// The name all records in this set belong to.
    pub name: Name,

    /// The class of records in this set.
    pub rclass: Class,

    /// The TTL of records in this set.
    ///
    /// In case an RRSet contains records with different TTL, this is the minimum among them.
    pub ttl: u32,

    /// The various record data of this set.
    pub rdata: Vec<D>,
}

impl<D: RData> RecordSet<D> {
    /// Record type as associated constant.
    pub const RTYPE: Type = D::RTYPE;

    /// Parses a [`RecordSet`] from a response message.
    ///
    /// This method performs *CNAME flattening*, which is the process of traversing a *chain* of
    /// CNAME records until requested record set is found.
    ///
    /// A *CNAME chain* may occur in a DNS message if the question name has a [`CNAME`] record
    /// pointing to its canonical name. The canonical name may have a [`CNAME`] record of its own,
    /// creating a *chain*. The record set belongs to the last name in the *chain*,
    /// which is reflected in the returned record set's [`name`](RecordSet::name) attribute.
    ///
    /// Fails with [`UNSUPPORTED_CLASS`] if *rsdns* does not read the data of
    /// the record type in the class of the question, see [`Type::is_read_in`].
    ///
    /// [`CNAME`]: crate::records::Type::CNAME
    /// [`UNSUPPORTED_CLASS`]: crate::errors::kind::UNSUPPORTED_CLASS
    pub fn from_msg(msg: &[u8]) -> Result<Self> {
        let mut mr = MessageReader::new(msg)?;
        let header = mr.header()?;

        let flags = header.flags;
        if flags.message_type() != MessageType::Response {
            return kind::BAD_MESSAGE_TYPE.into();
        }

        if flags.truncated() {
            return kind::MESSAGE_TRUNCATED.into();
        }

        let question = if mr.has_questions() {
            Some(mr.the_question_ref()?)
        } else {
            None
        };
        let mut headers = Self::read_answer_headers(&mut mr)?;
        let opt = Self::read_opt(&mut mr)?;

        let response_code = if let Some(ref o) = opt {
            RCode::extended(header.flags.response_code(), o.rcode_extension())
        } else {
            header.flags.response_code()
        };

        if response_code != RCode::NOERROR {
            return Err(match response_code {
                RCode::FORMERR => kind::FORMERR,
                RCode::SERVFAIL => kind::SERVFAIL,
                RCode::NXDOMAIN => kind::NXDOMAIN,
                RCode::NOTIMP => kind::NOTIMP,
                RCode::REFUSED => kind::REFUSED,
                RCode::BADVERS => kind::BADVERS,
                _ => kind::BAD_RESPONSE_CODE,
            }
            .into());
        }

        let question = question.ok_or(kind::BAD_QUESTIONS_COUNT)?;
        let rclass = question.qclass;
        if !D::RTYPE.is_read_in(rclass) {
            return kind::UNSUPPORTED_CLASS.into();
        }
        let mut name = question.qname;

        let mut rrset = loop {
            match Self::extract_rrset(&mr, &mut headers, &name, rclass)? {
                Some(rrset) => break rrset,
                None => {
                    if let Some(n) = Self::extract_cname(&mr, &mut headers, &name, rclass)? {
                        name = n;
                    } else {
                        return kind::NO_ANSWER.into();
                    }
                }
            }
        };

        rrset.name = Name::try_from(name)?;
        Ok(rrset)
    }

    #[inline(always)]
    fn extract_rrset<'m, 'a: 'm>(
        mr: &'m MessageReader<'a>,
        headers: &mut [Option<RecordHeaderRef<'a>>],
        name: &NameRef<'a>,
        rclass: Class,
    ) -> Result<Option<RecordSet<D>>> {
        let mut rrset = RecordSet {
            name: Name::default(),
            rclass,
            ttl: u32::MAX,
            rdata: Vec::<D>::default(),
        };

        #[allow(clippy::manual_flatten)]
        for o in headers.iter_mut() {
            if let Some(h) = o
                && h.name().eq(name)?
                && h.rtype() == D::RTYPE
                && h.rclass() == rclass
            {
                rrset.ttl = rrset.ttl.min(h.ttl());
                rrset.rdata.push(mr.record_data_at::<D>(h.marker())?);
                o.take();
            }
        }

        if !rrset.rdata.is_empty() {
            Ok(Some(rrset))
        } else {
            Ok(None)
        }
    }

    #[inline(always)]
    fn extract_cname<'m, 'a: 'm>(
        mr: &'m MessageReader<'a>,
        headers: &mut [Option<RecordHeaderRef<'a>>],
        name: &NameRef<'a>,
        rclass: Class,
    ) -> Result<Option<NameRef<'a>>> {
        #[allow(clippy::manual_flatten)]
        for o in headers.iter_mut() {
            if let Some(h) = o
                && h.name().eq(name)?
                && h.rtype() == Type::CNAME
                && h.rclass() == rclass
            {
                let n = mr.name_ref_at(h.marker())?;
                o.take();
                return Ok(Some(n));
            }
        }
        Ok(None)
    }

    #[inline(always)]
    fn read_answer_headers<'m, 'a: 'm>(
        mr: &'m mut MessageReader<'a>,
    ) -> Result<Vec<Option<RecordHeaderRef<'a>>>> {
        let mut headers = Vec::with_capacity(mr.records_count_in(RecordsSection::Answer));
        while mr.has_records_in(RecordsSection::Answer) {
            let header = mr.record_header_ref()?;
            mr.skip_record_data(header.marker())?;
            headers.push(Some(header));
        }
        Ok(headers)
    }

    #[inline(always)]
    fn read_opt(mr: &mut MessageReader) -> Result<Option<Opt>> {
        let mut opt = None;
        while mr.has_records() {
            let marker = mr.record_marker()?;
            if marker.rtype == Type::OPT {
                opt = Some(mr.opt_record(&marker)?);
                break;
            } else {
                mr.skip_record_data(&marker)?;
            }
        }
        Ok(opt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::data::A;
    use std::net::Ipv4Addr;

    // Builds a response to "example.com A" with rcode in the header and, when
    // ext is given, an OPT record that carries ext as the extended code.
    fn response(rcode: u8, ext: Option<u8>) -> Vec<u8> {
        // the header: QR and RD, RA and rcode, one question, an OPT record or none
        let mut msg = vec![0x12, 0x34, 0x81, 0x80 | rcode, 0, 1, 0, 0, 0, 0, 0];
        msg.push(u8::from(ext.is_some()));
        // the question
        msg.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        if let Some(e) = ext {
            // the OPT record: root name, type 41, payload size 4096, the extended
            // code in the first byte of the TTL, no data
            msg.extend_from_slice(&[0, 0, 41, 0x10, 0, e, 0, 0, 0, 0, 0]);
        }
        msg
    }

    // Checks that a response with an error code fails with the kind of that
    // code, and with BAD_RESPONSE_CODE for a code with no kind of its own.
    #[test]
    fn test_response_code() {
        // NXDOMAIN in the header
        let res = RecordSet::<A>::from_msg(&response(3, None));
        assert!(matches!(&res, Err(e) if e.kind() == kind::NXDOMAIN));
        assert_eq!(
            res.err().unwrap().to_string(),
            "bad response code: NXDOMAIN"
        );

        // BADVERS, 16, from the extended code 1 of the OPT record
        let res = RecordSet::<A>::from_msg(&response(0, Some(1)));
        assert!(matches!(res, Err(e) if e.kind() == kind::BADVERS));

        // 15, a code with no name
        let res = RecordSet::<A>::from_msg(&response(15, None));
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_RESPONSE_CODE));
    }

    // Checks that a response without a question fails with the kind of its
    // code, and with BAD_QUESTIONS_COUNT when the code is NOERROR, simulating
    // a server that sends an error with the header alone.
    #[test]
    fn test_response_without_question() {
        // a header with QR, RD, RA and FORMERR, and no question
        let mut msg = vec![0x12, 0x34, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0];
        let res = RecordSet::<A>::from_msg(&msg);
        assert!(matches!(res, Err(e) if e.kind() == kind::FORMERR));

        // the same header with NOERROR
        msg[3] = 0x80;
        let res = RecordSet::<A>::from_msg(&msg);
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_QUESTIONS_COUNT));
    }

    // Checks that a record set of a type whose data depends on the class
    // fails in another class, simulating a response to "example.com CH AAAA"
    // and to "example.com HS A".
    #[test]
    fn test_class_specific_type() {
        // the header: QR and RD, RA, one question, no answer
        let header = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];

        // the question "example.com CH AAAA"
        let mut msg = header.to_vec();
        msg.extend_from_slice(b"\x07example\x03com\x00\x00\x1c\x00\x03");
        let res = RecordSet::<crate::records::data::Aaaa>::from_msg(&msg);
        assert!(matches!(res, Err(e) if e.kind() == kind::UNSUPPORTED_CLASS));

        // the question "example.com HS A", which has no answer
        let mut msg = header.to_vec();
        msg.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x04");
        let res = RecordSet::<A>::from_msg(&msg);
        assert!(matches!(res, Err(e) if e.kind() == kind::NO_ANSWER));
    }

    // Builds a response to "example.com A" that answers with a CNAME record
    // whose data is rdata, followed by the A record of www.example.com.
    fn cname_response(rdata: &[u8]) -> Vec<u8> {
        // the header: QR and RD, RA, one question, two answers
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        // the question
        msg.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        // the CNAME record: a pointer to the question name, type 5, class IN,
        // TTL 300, the data length and the data
        msg.extend_from_slice(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x01\x2c\x00");
        msg.push(rdata.len() as u8);
        msg.extend_from_slice(rdata);
        // the A record: www and a pointer to the question name, type 1, class
        // IN, TTL 300, the address 1.2.3.4
        msg.extend_from_slice(b"\x03www\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04");
        msg.extend_from_slice(&[1, 2, 3, 4]);
        msg
    }

    // Checks that a CNAME whose name fills its data is followed to the record
    // set of its target.
    #[test]
    fn test_cname() {
        // the data is www and a pointer to the question name
        let rrset = RecordSet::<A>::from_msg(&cname_response(b"\x03www\xc0\x0c")).unwrap();
        assert_eq!(rrset.name.to_string(), "www.example.com.");
        assert_eq!(
            rrset.rdata,
            [A {
                address: Ipv4Addr::new(1, 2, 3, 4)
            }]
        );
    }

    // Checks that the target of a CNAME is read within the data of the
    // record, simulating malformed CNAME records whose data is shorter or
    // longer than their name.
    #[test]
    fn test_cname_data_length() {
        // no data: the name after the record is the owner of the A record
        let res = RecordSet::<A>::from_msg(&cname_response(b""));
        assert!(matches!(res, Err(e) if e.kind() == kind::END_OF_WINDOW));

        // the data ends inside the pointer
        let res = RecordSet::<A>::from_msg(&cname_response(b"\x03www\xc0"));
        assert!(matches!(res, Err(e) if e.kind() == kind::END_OF_WINDOW));

        // a byte follows the name in the data
        let res = RecordSet::<A>::from_msg(&cname_response(b"\x03www\xc0\x0c\x00"));
        assert!(matches!(res, Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }
}
