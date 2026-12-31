use crate::{
    Result,
    bytes::{WCursor, Writer},
    message::{Flags, Header},
    records::{Class, EdnsOption, Opt, Type},
};

pub struct QueryWriter<'a> {
    wcursor: WCursor<'a>,
    id: u16,
}

impl<'a> QueryWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        QueryWriter {
            wcursor: WCursor::new(buf),
            id: rand::random::<u16>(),
        }
    }

    #[inline]
    pub fn message_id(&self) -> u16 {
        self.id
    }

    pub fn write<'o>(
        &mut self,
        qname: &str,
        qtype: Type,
        qclass: Class,
        flags: Flags,
        opt: Option<Opt>,
        options: impl Iterator<Item = EdnsOption<'o>> + Clone,
    ) -> Result<usize> {
        let header = Header {
            id: self.id,
            flags,
            qd_count: 1,
            ar_count: u16::from(opt.is_some()),
            ..Default::default()
        };

        self.wcursor.u16_be(0)?;
        self.wcursor.write(&header)?;
        self.wcursor.write_domain_name(qname)?;
        self.wcursor.u16_be(qtype.value())?;
        self.wcursor.u16_be(qclass.value())?;

        if let Some(opt) = opt {
            self.wcursor.write_opt(&opt, options)?;
        }

        let pos = self.wcursor.reset_pos();
        self.wcursor.u16_be((pos - 2) as u16)?;
        Ok(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bytes::{Cursor, Reader},
        names::Name,
        records::{Class, Type},
    };

    #[test]
    fn test_good_flow() {
        let mut query = [0u8; 512];
        let mut qw = QueryWriter::new(&mut query[..]);

        let size = qw
            .write(
                "host.example.com",
                Type::CNAME,
                Class::IN,
                Flags::new().with_recursion_desired(true),
                None,
                [].into_iter(),
            )
            .unwrap();
        assert_eq!(size, 34 + 2);

        let msg_id = qw.message_id();
        #[allow(clippy::drop_non_drop)]
        drop(qw);

        let mut c = Cursor::new(&query[..size]);

        let size = c.u16_be().unwrap();
        let header: Header = c.read().unwrap();
        let dn: Name = c.read().unwrap();
        let qt = Type::from(c.u16_be().unwrap());
        let qc = Class::from(c.u16_be().unwrap());

        assert_eq!(size, 34);
        assert!(header.flags.recursion_desired());
        assert_eq!(header.id, msg_id);
        assert_eq!(header.qd_count, 1);
        assert_eq!(header.ar_count, 0);
        assert_eq!(dn.to_string(), "host.example.com.");
        assert_eq!(qt, Type::CNAME);
        assert_eq!(qc, Class::IN);
    }

    #[test]
    fn test_opt() {
        let mut query = [0u8; 512];
        let mut qw = QueryWriter::new(&mut query[..]);

        let payload_size = 4096;
        let ttl = 0x0;
        let opt = Opt::from_msg(payload_size, ttl);

        let size = qw
            .write(
                "host.example.com",
                Type::CNAME,
                Class::IN,
                Flags::new(),
                Some(opt),
                [].into_iter(),
            )
            .unwrap();
        assert_eq!(size, 34 + 11 + 2);

        let msg_id = qw.message_id();
        #[allow(clippy::drop_non_drop)]
        drop(qw);

        let mut c = Cursor::new(&query[..size]);

        let size = c.u16_be().unwrap();
        let header: Header = c.read().unwrap();
        let dn: Name = c.read().unwrap();
        let qt = Type::from(c.u16_be().unwrap());
        let qc = Class::from(c.u16_be().unwrap());

        let opt_dn: Name = c.read().unwrap();
        let opt_rtype = Type::from(c.u16_be().unwrap());
        let opt_rclass = c.u16_be().unwrap();
        let opt_ttl = c.u32_be().unwrap();
        let opt_rdlen = c.u16_be().unwrap();
        let opt = Opt::from_msg(opt_rclass, opt_ttl);

        assert_eq!(size, 34 + 11);
        assert!(!header.flags.recursion_desired());
        assert_eq!(header.id, msg_id);
        assert_eq!(header.qd_count, 1);
        assert_eq!(header.ar_count, 1);
        assert_eq!(dn.to_string(), "host.example.com.");
        assert_eq!(qt, Type::CNAME);
        assert_eq!(qc, Class::IN);

        assert_eq!(opt_dn.to_string(), ".");
        assert_eq!(opt_rtype, Type::OPT);
        assert_eq!(opt_rclass, payload_size);
        assert_eq!(opt.version(), 0);
        assert_eq!(opt.rcode_extension(), 0);
        assert!(!opt.dnssec_ok());
        assert_eq!(opt_rdlen, 0);
    }

    // Writes the EDNS options in the OPT record, each with its code and
    // length, and counts them in its RDLEN. Simulates a query that asks for
    // the NSID of a server and sends a client subnet.
    #[test]
    fn test_opt_options() {
        let mut query = [0u8; 512];
        let mut qw = QueryWriter::new(&mut query[..]);

        // write a query with an empty NSID and an ECS option
        let options = [
            EdnsOption {
                code: crate::records::EdnsOptionCode::NSID,
                data: b"",
            },
            EdnsOption {
                code: crate::records::EdnsOptionCode::EDNS_CLIENT_SUBNET,
                data: b"\x00\x01\x18\x00\xc0\x00\x02",
            },
        ];
        let opt = Opt::from_msg(1232, 0);
        let size = qw
            .write(
                "host.example.com",
                Type::A,
                Class::IN,
                Flags::new(),
                Some(opt),
                options.into_iter(),
            )
            .unwrap();
        assert_eq!(size, 2 + 34 + 11 + 15);

        // the OPT record ends the message with the options in its RDATA
        let rdata = &query[size - 15..size];
        let rdlen = &query[size - 17..size - 15];
        assert_eq!(rdlen, b"\x00\x0f");
        assert_eq!(
            rdata,
            b"\x00\x03\x00\x00\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02"
        );
    }
}
