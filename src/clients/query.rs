use crate::{
    Result,
    clients::config::{ClientConfig, EDns},
    message::QueryWriter,
    records::{Class, Opt, Type},
};

const QUERY_BUFFER_SIZE: usize = 288;

pub(crate) type MsgBuf = arrayvec::ArrayVec<u8, QUERY_BUFFER_SIZE>;

pub(crate) fn write_query(
    config: &ClientConfig,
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

    let mut msg = MsgBuf::from([0; QUERY_BUFFER_SIZE]);
    let mut qw = QueryWriter::new(&mut msg);
    let msg_id = qw.message_id();
    let msg_len = qw.write(qname, qtype, qclass, config.query_flags(), opt)?;
    msg.truncate(msg_len);
    Ok((msg_id, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Writes no OPT record without EDNS. Simulates a configuration with
    // EDNS off.
    #[test]
    fn test_write_query_without_edns() {
        // the query ends with the question
        let config = ClientConfig::new().set_edns(EDns::Off);
        let (_, msg) = write_query(&config, "example.com", Type::A, Class::IN, 512).unwrap();
        assert_eq!(msg.len(), 2 + 12 + 13 + 4);
    }
}
