use crate::{
    Result,
    clients::config::{ClientConfig, EDns},
    message::QueryWriter,
    records::{Class, EdnsOption, EdnsOptionCode, Opt, Type},
};
use arrayvec::ArrayVec;
use std::ops::{Deref, DerefMut};

const QUERY_BUFFER_SIZE: usize = 288;

#[allow(clippy::large_enum_variant)]
pub(crate) enum MsgBuf {
    Inline(ArrayVec<u8, QUERY_BUFFER_SIZE>),
    Heap(Vec<u8>),
}

impl MsgBuf {
    fn new(len: usize) -> Self {
        if len <= QUERY_BUFFER_SIZE {
            Self::Inline(ArrayVec::from([0; QUERY_BUFFER_SIZE]))
        } else {
            Self::Heap(vec![0; len])
        }
    }

    fn truncate(&mut self, len: usize) {
        match self {
            Self::Inline(buf) => buf.truncate(len),
            Self::Heap(buf) => buf.truncate(len),
        }
    }
}

impl Deref for MsgBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Inline(buf) => buf,
            Self::Heap(buf) => buf,
        }
    }
}

impl DerefMut for MsgBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Inline(buf) => buf,
            Self::Heap(buf) => buf,
        }
    }
}

pub(crate) fn write_query(
    config: &ClientConfig,
    cookie: Option<&[u8]>,
    qname: &str,
    qtype: Type,
    qclass: Class,
    buf_len: usize,
) -> Result<(u16, MsgBuf)> {
    let opt = match config.edns_ {
        EDns::On {
            version,
            udp_payload_size,
        } => {
            let ups = (udp_payload_size as usize).min(buf_len);
            Some(
                Opt::new(version, ups as u16)
                    .with_dnssec_ok(config.dnssec_ok_)
                    .with_compact_answers_ok(config.compact_answers_ok_),
            )
        }
        EDns::Off => None,
    };

    let cookie = cookie.map(|data| EdnsOption {
        code: EdnsOptionCode::COOKIE,
        data,
    });

    let mut msg = MsgBuf::new(QUERY_BUFFER_SIZE + config.query_options_len());
    let mut qw = QueryWriter::new(&mut msg);
    let msg_id = qw.message_id();
    let msg_len = qw.write(
        qname,
        qtype,
        qclass,
        config.query_flags(),
        opt,
        config.edns_options().chain(cookie),
    )?;
    msg.truncate(msg_len);
    Ok((msg_id, msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        constants::DOMAIN_NAME_MAX_LENGTH,
        records::{EdnsOption, EdnsOptionCode},
    };

    // Writes a query of the longest name in the inline buffer when the
    // configuration has no EDNS options, and in a buffer as long as the
    // options need when it has some. Simulates the default configuration,
    // one with an ECS option, one with an ECS option and cookies, and one
    // with an option that alone exceeds the inline buffer.
    #[test]
    fn test_write_query() {
        // a name of 253 characters, the longest that takes 255 octets
        let label = "a".repeat(63);
        let qname = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(qname.len() + 2, DOMAIN_NAME_MAX_LENGTH);
        let write = |config: &ClientConfig| {
            write_query(config, None, &qname, Type::A, Class::IN, 65535).expect("failed to write")
        };

        // no options: the inline buffer holds the query and an empty OPT
        let config = ClientConfig::new();
        let (_, msg) = write(&config);
        assert!(matches!(msg, MsgBuf::Inline(_)));
        assert_eq!(msg.len(), 2 + 12 + 255 + 4 + 11);
        assert_eq!(&msg[msg.len() - 2..], b"\x00\x00");

        // an ECS option: the query ends with it, in a longer buffer
        let ecs = EdnsOption {
            code: EdnsOptionCode::EDNS_CLIENT_SUBNET,
            data: b"\x00\x01\x18\x00\xc0\x00\x02",
        };
        let (_, msg) = write(&config.clone().set_edns_options([ecs]));
        assert!(matches!(msg, MsgBuf::Heap(_)));
        assert_eq!(msg.len(), 2 + 12 + 255 + 4 + 11 + 11);
        assert_eq!(
            &msg[msg.len() - 13..],
            b"\x00\x0b\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02"
        );

        // an ECS option and the longest COOKIE option: the COOKIE option
        // comes last
        let cookie = [0xaa; 40];
        let cookies_config = config.clone().set_edns_options([ecs]).set_dns_cookies(true);
        let (_, msg) = write_query(
            &cookies_config,
            Some(&cookie),
            &qname,
            Type::A,
            Class::IN,
            65535,
        )
        .expect("failed to write");
        assert!(matches!(msg, MsgBuf::Heap(_)));
        assert_eq!(msg.len(), 2 + 12 + 255 + 4 + 11 + 11 + 44);
        assert_eq!(&msg[msg.len() - 44..msg.len() - 40], b"\x00\x0a\x00\x28");
        assert_eq!(&msg[msg.len() - 40..], cookie);

        // an option of 1000 octets fits too
        let data = [0u8; 1000];
        let padding = EdnsOption {
            code: EdnsOptionCode::PADDING,
            data: &data,
        };
        let (_, msg) = write(&config.set_edns_options([padding]));
        assert_eq!(msg.len(), 2 + 12 + 255 + 4 + 11 + 1004);
    }

    // Writes no OPT record without EDNS. Simulates a configuration with
    // EDNS off.
    #[test]
    fn test_write_query_without_edns() {
        // the query ends with the question
        let config = ClientConfig::new().set_edns(EDns::Off);
        let (_, msg) = write_query(&config, None, "example.com", Type::A, Class::IN, 512).unwrap();
        assert_eq!(msg.len(), 2 + 12 + 13 + 4);
    }

    // Writes a query of 65535 octets, the longest message, for the longest
    // name and options of the longest length that the client check takes.
    // Simulates a configuration at the limit.
    #[test]
    fn test_write_query_longest() {
        // a name of 253 characters, the longest that takes 255 octets
        let label = "a".repeat(63);
        let qname = format!("{label}.{label}.{label}.{}", "a".repeat(61));

        // one option of 65253 octets with its code and length
        let data = vec![0u8; 65253 - 4];
        let padding = EdnsOption {
            code: EdnsOptionCode::PADDING,
            data: &data,
        };
        let config =
            ClientConfig::with_nameserver(([127, 0, 0, 1], 53).into()).set_edns_options([padding]);
        assert!(config.check().is_ok());

        // the message after the length field is 65535 octets
        let (_, msg) = write_query(&config, None, &qname, Type::A, Class::IN, 65535).unwrap();
        assert_eq!(msg.len(), 2 + 65535);
        assert_eq!(&msg[..2], b"\xff\xff");
    }
}
