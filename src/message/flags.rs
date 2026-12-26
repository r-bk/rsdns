use crate::message::{MessageType, OpCode, RCode};

macro_rules! get_bit {
    ($e:expr, $l:literal) => {
        ($e & (1 << $l)) != 0
    };
}

#[cfg(any(client, test))]
macro_rules! set_bit {
    ($e:expr, $l:literal, $v:ident) => {
        let mask = 1 << $l;
        if $v {
            $e |= mask;
        } else {
            $e &= !mask;
        }
    };
}

/// Message flags.
///
/// [RFC 1035 section 4.1.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.1)
#[derive(Copy, Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Flags {
    bits: u16,
}

impl Flags {
    /// Creates new (default) [`Flags`].
    ///
    /// Default [`Flags`] have [`MessageType::Query`] and [`OpCode::QUERY`].
    pub fn new() -> Flags {
        Flags { bits: 0 }
    }

    /// Returns the message type.
    pub fn message_type(self) -> MessageType {
        (get_bit!(self.bits, 15)).into()
    }

    /// Sets the message type.
    #[cfg(test)]
    pub(crate) fn set_message_type(&mut self, message_type: MessageType) -> &mut Self {
        let value: bool = message_type.into();
        set_bit!(self.bits, 15, value);
        self
    }

    /// Returns the message opcode.
    #[inline]
    pub fn opcode(self) -> OpCode {
        let bits = ((self.bits & 0b0111_1000_0000_0000) >> 11) as u8;
        bits.into()
    }

    /// Sets the message opcode.
    #[cfg(test)]
    pub(crate) fn set_opcode(&mut self, opcode: OpCode) -> &mut Self {
        let mask = 0b0111_1000_0000_0000;
        self.bits = (self.bits & !mask) | ((opcode.value() as u16) << 11);
        self
    }

    /// Returns the authoritative answer flag.
    ///
    /// This flag is valid in responses, and specifies that
    /// the responding name server is an authority for the domain name in question section.
    pub fn authoritative_answer(self) -> bool {
        get_bit!(self.bits, 10)
    }

    /// Sets the authoritative answer flag.
    #[cfg(test)]
    pub(crate) fn set_authoritative_answer(&mut self, value: bool) -> &mut Self {
        set_bit!(self.bits, 10, value);
        self
    }

    /// Returns the truncated flag.
    ///
    /// This flag specifies that the message was truncated due to length greater than that
    /// permitted on the transmission channel.
    pub fn truncated(self) -> bool {
        get_bit!(self.bits, 9)
    }

    /// Sets the truncated flag.
    #[cfg(test)]
    pub(crate) fn set_truncated(&mut self, value: bool) -> &mut Self {
        set_bit!(self.bits, 9, value);
        self
    }

    /// Returns the recursion desired flag.
    ///
    /// This flag may be set in a query and is copied into the response. When set, it directs
    /// the name server to pursue the query recursively. Recursive query support is optional.
    pub fn recursion_desired(self) -> bool {
        get_bit!(self.bits, 8)
    }

    /// Sets the recursion desired flag.
    #[cfg(any(client, test))]
    pub(crate) fn set_recursion_desired(&mut self, value: bool) -> &mut Self {
        set_bit!(self.bits, 8, value);
        self
    }

    /// Returns the recursion available flag.
    ///
    /// This flag is set or cleared in a response, and denotes whether recursive query support is
    /// available in the name server.
    pub fn recursion_available(self) -> bool {
        get_bit!(self.bits, 7)
    }

    /// Sets the recursion available flag.
    #[cfg(test)]
    pub(crate) fn set_recursion_available(&mut self, value: bool) -> &mut Self {
        set_bit!(self.bits, 7, value);
        self
    }

    /// Returns the Z flag, reserved for future use.
    #[cfg(test)]
    pub(crate) fn z(self) -> bool {
        get_bit!(self.bits, 6)
    }

    /// Sets the Z flag.
    #[cfg(test)]
    pub(crate) fn set_z(&mut self, value: bool) -> &mut Self {
        set_bit!(self.bits, 6, value);
        self
    }

    /// Returns the authentic data flag.
    ///
    /// A validating resolver sets this flag in a response when it considers all record sets in
    /// the answer and authority sections authentic, and only when the query set the DO or the AD
    /// flag. The clients set the AD flag in a query only when `ClientConfig::set_authentic_data`
    /// asks for it, and never set the DO flag. Rely on the flag only for a response from a
    /// trusted resolver over a secure channel.
    ///
    /// [RFC 4035 section 3.2.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.3),
    /// [RFC 4035 section 4.9.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-4.9.3),
    /// [RFC 6840 section 5.8](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8)
    pub fn authentic_data(self) -> bool {
        get_bit!(self.bits, 5)
    }

    /// Sets the authentic data flag.
    #[cfg(any(client, test))]
    pub(crate) fn set_authentic_data(&mut self, value: bool) -> &mut Self {
        set_bit!(self.bits, 5, value);
        self
    }

    /// Returns the checking disabled flag.
    ///
    /// This flag may be set in a query and is copied into the response. When set, it disables
    /// signature validation in a security-aware name server. The clients set it in a query only
    /// when `ClientConfig::set_checking_disabled` asks for it.
    ///
    /// [RFC 4035 section 3.2.2](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.2)
    pub fn checking_disabled(self) -> bool {
        get_bit!(self.bits, 4)
    }

    /// Sets the checking disabled flag.
    #[cfg(any(client, test))]
    pub(crate) fn set_checking_disabled(&mut self, value: bool) -> &mut Self {
        set_bit!(self.bits, 4, value);
        self
    }

    /// Returns the response code.
    pub fn response_code(self) -> RCode {
        let bits = self.bits & 0b0000_0000_0000_1111;
        bits.into()
    }

    /// Sets the response code.
    #[cfg(test)]
    pub(crate) fn set_response_code(&mut self, rcode: RCode) -> &mut Self {
        self.bits |= rcode.value();
        self
    }
}

impl std::fmt::Debug for Flags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#b}", self.bits)
    }
}

impl std::convert::From<u16> for Flags {
    #[inline]
    fn from(flags: u16) -> Flags {
        Flags { bits: flags }
    }
}

impl std::convert::From<Flags> for u16 {
    #[inline]
    fn from(f: Flags) -> u16 {
        f.bits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type FlagGet = fn(Flags) -> bool;
    type FlagSet = fn(&mut Flags, bool) -> &mut Flags;

    fn test_bool_flag(get: FlagGet, set: FlagSet, mask: u16) {
        // from no bit set, the flag sets and clears its own bit only
        let mut f = Flags::default();
        assert_eq!(u16::from(f), 0);
        assert!(!get(f));

        set(&mut f, true);
        assert!(get(f));
        assert_eq!(u16::from(f), mask);

        set(&mut f, false);
        assert!(!get(f));
        assert_eq!(u16::from(f), 0);

        // from every other bit set, the flag reads its own bit only, and
        // leaves the other bits as they are
        let mut f = Flags::from(!mask);
        assert!(!get(f));

        set(&mut f, true);
        assert!(get(f));
        assert_eq!(u16::from(f), 0xffff);

        set(&mut f, false);
        assert!(!get(f));
        assert_eq!(u16::from(f), !mask);
    }

    // Every one-bit flag reads back what was set, and reads and changes its own bit only.
    #[test]
    fn test_bool_flags() {
        test_bool_flag(
            Flags::authoritative_answer,
            Flags::set_authoritative_answer,
            0b0000_0100_0000_0000,
        );
        test_bool_flag(
            Flags::truncated,
            Flags::set_truncated,
            0b0000_0010_0000_0000,
        );
        test_bool_flag(
            Flags::recursion_desired,
            Flags::set_recursion_desired,
            0b0000_0001_0000_0000,
        );
        test_bool_flag(
            Flags::recursion_available,
            Flags::set_recursion_available,
            0b0000_0000_1000_0000,
        );
        test_bool_flag(Flags::z, Flags::set_z, 0b0000_0000_0100_0000);
        test_bool_flag(
            Flags::authentic_data,
            Flags::set_authentic_data,
            0b0000_0000_0010_0000,
        );
        test_bool_flag(
            Flags::checking_disabled,
            Flags::set_checking_disabled,
            0b0000_0000_0001_0000,
        );
    }

    #[test]
    fn test_message_flags() {
        let mut f = Flags::default();
        assert_eq!(f.message_type(), MessageType::Query);

        f.set_message_type(MessageType::Response);
        assert_eq!(f.message_type(), MessageType::Response);

        f.set_message_type(MessageType::Query);
        assert_eq!(f.message_type(), MessageType::Query);
    }

    #[test]
    fn test_opcode() {
        for opcode in OpCode::VALUES {
            let f = Flags {
                bits: (opcode.value() as u16) << 11,
            };
            assert_eq!(f.opcode(), opcode);

            let mut f = Flags::default();
            assert_eq!(u16::from(f), 0);

            f.set_opcode(opcode);
            assert_eq!(f.opcode(), opcode);
            assert_eq!(
                (u16::from(f) & 0b0111_1000_0000_0000) >> 11,
                opcode.value() as u16
            );
        }

        for i in 0..16 {
            if !OpCode::VALUES.iter().any(|oc| oc.value() as u16 == i) {
                let f = Flags { bits: i << 11 };
                assert_eq!(f.opcode(), i as u8);
            }
        }
    }

    #[test]
    fn test_response_code() {
        for rcode in RCode::VALUES {
            if rcode > 15 {
                continue;
            }

            let f = Flags {
                bits: rcode.value(),
            };
            assert_eq!(f.response_code(), rcode);

            let mut f = Flags::default();
            assert_eq!(u16::from(f), 0);

            f.set_response_code(rcode);
            assert_eq!(f.response_code(), rcode);
            assert_eq!(u16::from(f) & 0b0000_0000_0000_1111, rcode.value());
        }

        for i in 0..16 {
            if !RCode::VALUES.iter().any(|rc| *rc == i) {
                let f = Flags { bits: i };
                assert!(!f.response_code().is_defined());
            }
        }
    }
}
