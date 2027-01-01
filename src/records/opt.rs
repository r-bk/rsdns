#[cfg(any(client, test))]
use crate::records::Type;
use crate::{Result, bytes::Cursor, errors::kind, records::options::OptionData};
use core::fmt::{self, Display, Formatter};

/// OPT pseudo-record.
///
/// - [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html)
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct Opt {
    udp_payload_size: u16,
    rcode_extension: u8,
    version: u8,
    flags: u16,
}

impl Opt {
    #[cfg(any(client, test))]
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn new(version: u8, udp_payload_size: u16) -> Opt {
        Opt {
            udp_payload_size,
            version,
            ..Default::default()
        }
    }

    #[cfg(any(client, test))]
    #[must_use]
    pub(crate) fn with_dnssec_ok(mut self, value: bool) -> Self {
        if value {
            self.flags |= 0b1000_0000_0000_0000;
        } else {
            self.flags &= !0b1000_0000_0000_0000;
        }
        self
    }

    #[cfg(any(client, test))]
    #[must_use]
    pub(crate) fn with_compact_answers_ok(mut self, value: bool) -> Self {
        if value {
            self.flags |= 0b0100_0000_0000_0000;
        } else {
            self.flags &= !0b0100_0000_0000_0000;
        }
        self
    }

    #[cfg(any(client, test))]
    fn ttl(&self) -> u32 {
        ((self.rcode_extension as u32) << 24) | ((self.version as u32) << 16) | self.flags as u32
    }

    #[inline]
    pub(crate) fn from_msg(rclass: u16, ttl: u32) -> Opt {
        Opt {
            udp_payload_size: rclass,
            rcode_extension: ((ttl & 0xFF000000u32) >> 24) as u8,
            version: ((ttl & 0x00FF0000u32) >> 16) as u8,
            flags: (ttl & 0x0000FFFF) as u16,
        }
    }

    /// Returns the UDP payload size
    #[inline]
    pub fn udp_payload_size(&self) -> u16 {
        self.udp_payload_size
    }

    /// Returns the EDNS `RCODE` extension value (upper 8 bits).
    ///
    /// See [`RCode::extended`] for a way to combine a base `RCODE` value
    /// from the message header and this extension to a final extended `RCODE` value.
    ///
    /// [RFC 6891 section 6.1.3](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.3)
    ///
    /// [`RCode::extended`]: crate::message::RCode::extended
    #[inline]
    pub fn rcode_extension(&self) -> u8 {
        self.rcode_extension
    }

    /// Returns the `OPT` version.
    #[inline]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Returns the `DNSSEC OK` bit.
    ///
    /// [RFC3225](https://www.rfc-editor.org/rfc/rfc3225.html)
    #[inline]
    pub fn dnssec_ok(&self) -> bool {
        (self.flags & 0b1000_0000_0000_0000) != 0
    }

    /// Returns the `Compact Answers OK` bit.
    ///
    /// [RFC 9824 section 5.1](https://www.rfc-editor.org/rfc/rfc9824.html#section-5.1)
    #[inline]
    pub fn compact_answers_ok(&self) -> bool {
        (self.flags & 0b0100_0000_0000_0000) != 0
    }
}

#[cfg(any(client, test))]
impl crate::bytes::WCursor<'_> {
    pub(crate) fn write_opt<'o>(
        &mut self,
        opt: &Opt,
        options: impl Iterator<Item = EdnsOption<'o>> + Clone,
    ) -> Result<()> {
        let rdlen = options.clone().map(|o| 4 + o.data.len()).sum::<usize>();
        let rdlen = u16::try_from(rdlen).map_err(|_| kind::MESSAGE_TOO_LONG)?;
        self.u8(0)?; // DNAME
        self.u16_be(Type::OPT.value())?; // TYPE
        self.u16_be(opt.udp_payload_size)?; // CLASS
        self.u32_be(opt.ttl())?; // TTL
        self.u16_be(rdlen)?; // RDLEN
        for option in options {
            let len = u16::try_from(option.data.len()).map_err(|_| kind::MESSAGE_TOO_LONG)?;
            self.u16_be(option.code.value())?;
            self.u16_be(len)?;
            self.bytes(option.data)?;
        }
        Ok(())
    }
}

/// An EDNS option code.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [DNS EDNS0 Option Codes (OPT)](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-11)
/// registry. It displays as a number, and [`EdnsOptionCode::name`] returns its name.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct EdnsOptionCode(u16);

impl EdnsOptionCode {
    /// LLQ, long-lived queries
    pub const LLQ: Self = Self(1);
    /// Update Lease
    pub const UPDATE_LEASE: Self = Self(2);
    /// NSID, name server identifier
    pub const NSID: Self = Self(3);
    /// DAU, DNSSEC algorithm understood
    pub const DAU: Self = Self(5);
    /// DHU, DS hash understood
    pub const DHU: Self = Self(6);
    /// N3U, NSEC3 hash understood
    pub const N3U: Self = Self(7);
    /// edns-client-subnet
    pub const EDNS_CLIENT_SUBNET: Self = Self(8);
    /// EDNS EXPIRE
    pub const EDNS_EXPIRE: Self = Self(9);
    /// COOKIE
    pub const COOKIE: Self = Self(10);
    /// edns-tcp-keepalive
    pub const EDNS_TCP_KEEPALIVE: Self = Self(11);
    /// Padding
    pub const PADDING: Self = Self(12);
    /// CHAIN
    pub const CHAIN: Self = Self(13);
    /// edns-key-tag
    pub const EDNS_KEY_TAG: Self = Self(14);
    /// Extended DNS Error
    pub const EXTENDED_DNS_ERROR: Self = Self(15);
    /// Report-Channel
    pub const REPORT_CHANNEL: Self = Self(18);
    /// ZONEVERSION
    pub const ZONEVERSION: Self = Self(19);
    /// MQTYPE-Query
    pub const MQTYPE_QUERY: Self = Self(20);
    /// MQTYPE-Response
    pub const MQTYPE_RESPONSE: Self = Self(21);

    /// Returns the numerical value.
    #[inline]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Returns the name that the IANA registry gives the code.
    ///
    /// Returns `None` if the code doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::EdnsOptionCode;
    /// assert_eq!(EdnsOptionCode::COOKIE.name(), Some("COOKIE"));
    /// assert_eq!(EdnsOptionCode::from(65001).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::LLQ => Some("LLQ"),
            Self::UPDATE_LEASE => Some("Update Lease"),
            Self::NSID => Some("NSID"),
            Self::DAU => Some("DAU"),
            Self::DHU => Some("DHU"),
            Self::N3U => Some("N3U"),
            Self::EDNS_CLIENT_SUBNET => Some("edns-client-subnet"),
            Self::EDNS_EXPIRE => Some("EDNS EXPIRE"),
            Self::COOKIE => Some("COOKIE"),
            Self::EDNS_TCP_KEEPALIVE => Some("edns-tcp-keepalive"),
            Self::PADDING => Some("Padding"),
            Self::CHAIN => Some("CHAIN"),
            Self::EDNS_KEY_TAG => Some("edns-key-tag"),
            Self::EXTENDED_DNS_ERROR => Some("Extended DNS Error"),
            Self::REPORT_CHANNEL => Some("Report-Channel"),
            Self::ZONEVERSION => Some("ZONEVERSION"),
            Self::MQTYPE_QUERY => Some("MQTYPE-Query"),
            Self::MQTYPE_RESPONSE => Some("MQTYPE-Response"),
            _ => None,
        }
    }
}

impl From<u16> for EdnsOptionCode {
    #[inline]
    fn from(v: u16) -> Self {
        Self(v)
    }
}

impl From<EdnsOptionCode> for u16 {
    #[inline]
    fn from(v: EdnsOptionCode) -> Self {
        v.0
    }
}

impl Display for EdnsOptionCode {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

/// An EDNS option of an `OPT` record, borrowed from a message or from the data of a query.
///
/// [RFC 6891 section 6.1.2](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.2)
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct EdnsOption<'a> {
    /// The option code.
    pub code: EdnsOptionCode,

    /// The option data. Its format depends on `code`.
    pub data: &'a [u8],
}

impl EdnsOption<'_> {
    /// Reads the option data as `D`.
    ///
    /// The data is read as `D` whatever the option code is, so match the code with
    /// [`OptionData::CODE`] first.
    ///
    /// Returns an error if the data is malformed or longer than `D` reads.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::{EdnsOption, EdnsOptionCode, options::*};
    /// let option = EdnsOption {
    ///     code: EdnsOptionCode::EXTENDED_DNS_ERROR,
    ///     data: b"\x00\x12denied",
    /// };
    /// let ede = option.data_as::<ExtendedDnsError>().unwrap();
    /// assert_eq!(ede.info_code, ExtendedDnsErrorCode::PROHIBITED);
    /// assert_eq!(ede.extra_text, "denied");
    /// ```
    ///
    /// [`OptionData::CODE`]: crate::records::options::OptionData::CODE
    #[inline]
    pub fn data_as<D: OptionData>(&self) -> Result<D> {
        Cursor::new(self.data).window(self.data.len(), D::from_cursor)
    }
}

/// An iterator over the EDNS options of an `OPT` record.
///
/// [`MessageReader::edns_options_at`] returns it. An option that ends past the record data is an
/// error, after which the iterator returns nothing.
///
/// [`MessageReader::edns_options_at`]: crate::message::reader::MessageReader::edns_options_at
#[derive(Clone, Debug)]
pub struct EdnsOptions<'a> {
    cursor: Cursor<'a>,
    done: bool,
}

impl<'a> EdnsOptions<'a> {
    #[inline]
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            cursor: Cursor::new(data),
            done: false,
        }
    }

    #[cfg(any(client, test))]
    #[inline]
    pub(crate) fn next_code(&self) -> Option<EdnsOptionCode> {
        self.cursor.clone().u16_be().ok().map(Into::into)
    }

    #[inline]
    fn read(&mut self) -> Result<EdnsOption<'a>> {
        let code = self.cursor.u16_be()?.into();
        let len = self.cursor.u16_be()? as usize;
        let data = self.cursor.slice(len)?;
        Ok(EdnsOption { code, data })
    }
}

impl<'a> Iterator for EdnsOptions<'a> {
    type Item = Result<EdnsOption<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.cursor.is_empty() {
            return None;
        }
        let res = self.read().or_else(|_| kind::END_OF_WINDOW.into());
        if res.is_err() {
            self.done = true;
        }
        Some(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The DO flag is bit 15 of the TTL field of the OPT record, and setting or
    // clearing it leaves the version and the extended RCODE as they are.
    #[test]
    fn test_with_dnssec_ok() {
        // a new record leaves the flag clear
        let opt = Opt::new(1, 1232);
        assert!(!opt.dnssec_ok());
        assert_eq!(opt.ttl(), 0x0001_0000);

        // setting it sets bit 15 alone
        let opt = opt.with_dnssec_ok(true);
        assert!(opt.dnssec_ok());
        assert_eq!(opt.ttl(), 0x0001_8000);
        assert_eq!(opt.udp_payload_size(), 1232);

        // clearing it restores the record
        let opt = opt.with_dnssec_ok(false);
        assert!(!opt.dnssec_ok());
        assert_eq!(opt.ttl(), 0x0001_0000);
    }

    // The CO flag is bit 14 of the TTL field of the OPT record, next to the DO
    // flag, and setting or clearing it leaves the DO flag as it is.
    #[test]
    fn test_with_compact_answers_ok() {
        // a new record leaves the flag clear
        let opt = Opt::new(0, 1232);
        assert!(!opt.compact_answers_ok());

        // setting it sets bit 14 alone
        let opt = opt.with_compact_answers_ok(true);
        assert!(opt.compact_answers_ok());
        assert!(!opt.dnssec_ok());
        assert_eq!(opt.ttl(), 0x0000_4000);

        // with the DO flag both bits are set
        let opt = opt.with_dnssec_ok(true);
        assert_eq!(opt.ttl(), 0x0000_c000);

        // clearing it keeps the DO flag
        let opt = opt.with_compact_answers_ok(false);
        assert!(!opt.compact_answers_ok());
        assert!(opt.dnssec_ok());
        assert_eq!(opt.ttl(), 0x0000_8000);
    }

    // The data of an OPT record without options holds no option.
    #[test]
    fn test_no_options() {
        assert!(EdnsOptions::new(&[]).next().is_none());
    }

    // Options are returned in record order with their codes and data, an
    // option without data included.
    #[test]
    fn test_options() {
        // a COOKIE option with an 8-octet client cookie, then a Padding option
        // without data
        let data = b"\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08\x00\x0c\x00\x00";
        let options: Vec<_> = EdnsOptions::new(data)
            .map(|o| o.expect("failed to read EDNS option"))
            .collect();

        // both options, in order
        assert_eq!(
            options,
            vec![
                EdnsOption {
                    code: EdnsOptionCode::COOKIE,
                    data: b"\x01\x02\x03\x04\x05\x06\x07\x08",
                },
                EdnsOption {
                    code: EdnsOptionCode::PADDING,
                    data: b"",
                },
            ]
        );
    }

    // Simulates record data that ends inside the code and length of an option,
    // after a valid one: the iterator returns the valid option, then the error
    // once, then nothing.
    #[test]
    fn test_option_header_past_data() {
        // an NSID option without data, then 3 octets of the next option
        let mut options = EdnsOptions::new(b"\x00\x03\x00\x00\x00\x0a\x00");

        // the valid option comes first
        let nsid = options
            .next()
            .expect("no option")
            .expect("failed to read NSID");
        assert_eq!(nsid.code, EdnsOptionCode::NSID);

        // the truncated one fails, and the iterator stops
        assert!(matches!(options.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
        assert!(options.next().is_none());
    }

    // Simulates an option whose length points past the record data: the
    // iterator returns the error once, then nothing.
    #[test]
    fn test_option_data_past_data() {
        // a COOKIE option of length 8 with only 2 octets of data
        let mut options = EdnsOptions::new(b"\x00\x0a\x00\x08\x01\x02");

        // the option fails, and the iterator stops
        assert!(matches!(options.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
        assert!(options.next().is_none());
    }

    // The option code converts from and to u16 and displays as a number,
    // whether a constant names the value or not.
    #[test]
    fn test_option_code() {
        // a value with a constant
        assert_eq!(EdnsOptionCode::from(15), EdnsOptionCode::EXTENDED_DNS_ERROR);
        assert_eq!(u16::from(EdnsOptionCode::COOKIE), 10);
        assert_eq!(EdnsOptionCode::PADDING.to_string(), "12");

        // a value without a constant
        assert_eq!(EdnsOptionCode::from(65001).value(), 65001);
        assert_eq!(EdnsOptionCode::from(16).to_string(), "16");
    }

    // Every constant has the name of its code in the IANA registry, and a code
    // without a constant has none.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_option_code_name() {
        // the name of every constant, by its code
        let names = [
            (1, "LLQ"),
            (2, "Update Lease"),
            (3, "NSID"),
            (5, "DAU"),
            (6, "DHU"),
            (7, "N3U"),
            (8, "edns-client-subnet"),
            (9, "EDNS EXPIRE"),
            (10, "COOKIE"),
            (11, "edns-tcp-keepalive"),
            (12, "Padding"),
            (13, "CHAIN"),
            (14, "edns-key-tag"),
            (15, "Extended DNS Error"),
            (18, "Report-Channel"),
            (19, "ZONEVERSION"),
            (20, "MQTYPE-Query"),
            (21, "MQTYPE-Response"),
        ];
        for (code, name) in names {
            assert_eq!(EdnsOptionCode::from(code).name(), Some(name));
        }

        // every other code has no name
        for code in 0..=u16::MAX {
            if names.iter().all(|&(c, _)| c != code) {
                assert_eq!(EdnsOptionCode::from(code).name(), None);
            }
        }
    }
}
