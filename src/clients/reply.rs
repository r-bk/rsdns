use crate::{
    message::{Flags, MessageType, RCode, reader::MessageReader},
    names::Name,
    records::{Class, Type},
};

pub(crate) fn answer_flags(
    reply: &[u8],
    id: u16,
    name: &Name,
    qtype: Type,
    qclass: Class,
    udp: bool,
) -> Option<Flags> {
    let mut mr = MessageReader::new(reply).ok()?;
    let header = mr.header().ok()?;
    if header.id != id || header.flags.message_type() != MessageType::Response {
        return None;
    }
    if header.qd_count == 0
        && (!udp || matches!(header.flags.response_code(), RCode::FORMERR | RCode::NOTIMP))
    {
        return Some(header.flags);
    }
    let question = mr.the_question().ok()?;
    (question.qtype == qtype && question.qclass == qclass && question.qname == *name)
        .then_some(header.flags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    const QUESTION: &[u8] = b"\x07example\x03com\x00\x00\x01\x00\x01";

    // Builds a response with ID 0x1234, the flags QR, RD and RA, and the
    // question given in wire format.
    fn reply(question: &[u8]) -> Vec<u8> {
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(question);
        msg
    }

    // Checks that a reply is taken as the answer only when it is a response
    // and its ID and its question match the query, or it has no question and
    // comes over TCP or reports FORMERR or NOTIMP. Simulates replies meant for
    // other queries, the query sent back and errors sent with the header
    // alone.
    #[test]
    fn test_answer_flags() {
        // the query: ID 0x1234, example.com. A IN
        let name = Name::from_str("example.com.").unwrap();
        let answer = |msg: &[u8]| answer_flags(msg, 0x1234, &name, Type::A, Class::IN, true);

        // the reply to the query gives its flags
        let flags = answer(&reply(QUESTION)).expect("the reply is not taken");
        assert_eq!(u16::from(flags), 0x8180);

        // the question name is compared without case
        assert!(answer(&reply(b"\x07EXAMPLE\x03com\x00\x00\x01\x00\x01")).is_some());

        // another ID
        let mut msg = reply(QUESTION);
        msg[1] = 0x35;
        assert!(answer(&msg).is_none());

        // the query itself: QR is not set
        let mut msg = reply(QUESTION);
        msg[2] = 0x01;
        assert!(answer(&msg).is_none());

        // another name, type or class
        assert!(answer(&reply(b"\x07example\x03net\x00\x00\x01\x00\x01")).is_none());
        assert!(answer(&reply(b"\x07example\x03com\x00\x00\x1c\x00\x01")).is_none());
        assert!(answer(&reply(b"\x07example\x03com\x00\x00\x01\x00\x03")).is_none());

        // no question with NOERROR, taken over TCP only
        let mut msg = reply(b"");
        msg[5] = 0;
        assert!(answer(&msg).is_none());
        let flags = answer_flags(&msg, 0x1234, &name, Type::A, Class::IN, false);
        assert_eq!(flags.map(u16::from), Some(0x8180));

        // no question with FORMERR or NOTIMP, taken over UDP too
        msg[3] = 0x81;
        assert_eq!(answer(&msg).map(u16::from), Some(0x8181));
        msg[3] = 0x84;
        assert_eq!(answer(&msg).map(u16::from), Some(0x8184));

        // no question with SERVFAIL, taken over TCP only
        msg[3] = 0x82;
        assert!(answer(&msg).is_none());
        let flags = answer_flags(&msg, 0x1234, &name, Type::A, Class::IN, false);
        assert_eq!(flags.map(u16::from), Some(0x8182));

        // a message cut inside the header
        assert!(answer(&reply(QUESTION)[..6]).is_none());
    }
}
