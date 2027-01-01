use crate::{
    Result,
    bytes::Cursor,
    errors::kind,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase},
    },
};
use core::fmt::{self, Display, Formatter};

/// An extended DNS error code.
///
/// It holds any value. The constants name every value that the IANA
/// [Extended DNS Error Codes](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#extended-dns-error-codes)
/// registry assigns, those that no RFC defines included. It displays as a number, and
/// [`ExtendedDnsErrorCode::name`] returns its name.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ExtendedDnsErrorCode(u16);

impl ExtendedDnsErrorCode {
    /// Other Error
    pub const OTHER_ERROR: Self = Self(0);
    /// Unsupported DNSKEY Algorithm
    pub const UNSUPPORTED_DNSKEY_ALGORITHM: Self = Self(1);
    /// Unsupported DS Digest Type
    pub const UNSUPPORTED_DS_DIGEST_TYPE: Self = Self(2);
    /// Stale Answer
    pub const STALE_ANSWER: Self = Self(3);
    /// Forged Answer
    pub const FORGED_ANSWER: Self = Self(4);
    /// DNSSEC Indeterminate
    pub const DNSSEC_INDETERMINATE: Self = Self(5);
    /// DNSSEC Bogus
    pub const DNSSEC_BOGUS: Self = Self(6);
    /// Signature Expired
    pub const SIGNATURE_EXPIRED: Self = Self(7);
    /// Signature Not Yet Valid
    pub const SIGNATURE_NOT_YET_VALID: Self = Self(8);
    /// DNSKEY Missing
    pub const DNSKEY_MISSING: Self = Self(9);
    /// RRSIGs Missing
    pub const RRSIGS_MISSING: Self = Self(10);
    /// No Zone Key Bit Set
    pub const NO_ZONE_KEY_BIT_SET: Self = Self(11);
    /// NSEC Missing
    pub const NSEC_MISSING: Self = Self(12);
    /// Cached Error
    pub const CACHED_ERROR: Self = Self(13);
    /// Not Ready
    pub const NOT_READY: Self = Self(14);
    /// Blocked
    pub const BLOCKED: Self = Self(15);
    /// Censored
    pub const CENSORED: Self = Self(16);
    /// Filtered
    pub const FILTERED: Self = Self(17);
    /// Prohibited
    pub const PROHIBITED: Self = Self(18);
    /// Stale NXDomain Answer
    pub const STALE_NXDOMAIN_ANSWER: Self = Self(19);
    /// Not Authoritative
    pub const NOT_AUTHORITATIVE: Self = Self(20);
    /// Not Supported
    pub const NOT_SUPPORTED: Self = Self(21);
    /// No Reachable Authority
    pub const NO_REACHABLE_AUTHORITY: Self = Self(22);
    /// Network Error
    pub const NETWORK_ERROR: Self = Self(23);
    /// Invalid Data
    pub const INVALID_DATA: Self = Self(24);
    /// Signature Expired before Valid
    pub const SIGNATURE_EXPIRED_BEFORE_VALID: Self = Self(25);
    /// Too Early
    pub const TOO_EARLY: Self = Self(26);
    /// Unsupported NSEC3 Iterations Value
    pub const UNSUPPORTED_NSEC3_ITERATIONS_VALUE: Self = Self(27);
    /// Unable to conform to policy
    pub const UNABLE_TO_CONFORM_TO_POLICY: Self = Self(28);
    /// Synthesized
    pub const SYNTHESIZED: Self = Self(29);
    /// Invalid Query Type
    pub const INVALID_QUERY_TYPE: Self = Self(30);
    /// Rate Limited
    pub const RATE_LIMITED: Self = Self(31);
    /// Over Quota
    pub const OVER_QUOTA: Self = Self(32);
    /// Negative Trust Anchor
    pub const NEGATIVE_TRUST_ANCHOR: Self = Self(33);
    /// New Delegation Only
    pub const NEW_DELEGATION_ONLY: Self = Self(34);
    /// Blocked by Upstream DNS Server
    pub const BLOCKED_BY_UPSTREAM_DNS_SERVER: Self = Self(35);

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
    /// # use rsdns::records::options::ExtendedDnsErrorCode;
    /// assert_eq!(ExtendedDnsErrorCode::DNSKEY_MISSING.name(), Some("DNSKEY Missing"));
    /// assert_eq!(ExtendedDnsErrorCode::from(36).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::OTHER_ERROR => Some("Other Error"),
            Self::UNSUPPORTED_DNSKEY_ALGORITHM => Some("Unsupported DNSKEY Algorithm"),
            Self::UNSUPPORTED_DS_DIGEST_TYPE => Some("Unsupported DS Digest Type"),
            Self::STALE_ANSWER => Some("Stale Answer"),
            Self::FORGED_ANSWER => Some("Forged Answer"),
            Self::DNSSEC_INDETERMINATE => Some("DNSSEC Indeterminate"),
            Self::DNSSEC_BOGUS => Some("DNSSEC Bogus"),
            Self::SIGNATURE_EXPIRED => Some("Signature Expired"),
            Self::SIGNATURE_NOT_YET_VALID => Some("Signature Not Yet Valid"),
            Self::DNSKEY_MISSING => Some("DNSKEY Missing"),
            Self::RRSIGS_MISSING => Some("RRSIGs Missing"),
            Self::NO_ZONE_KEY_BIT_SET => Some("No Zone Key Bit Set"),
            Self::NSEC_MISSING => Some("NSEC Missing"),
            Self::CACHED_ERROR => Some("Cached Error"),
            Self::NOT_READY => Some("Not Ready"),
            Self::BLOCKED => Some("Blocked"),
            Self::CENSORED => Some("Censored"),
            Self::FILTERED => Some("Filtered"),
            Self::PROHIBITED => Some("Prohibited"),
            Self::STALE_NXDOMAIN_ANSWER => Some("Stale NXDomain Answer"),
            Self::NOT_AUTHORITATIVE => Some("Not Authoritative"),
            Self::NOT_SUPPORTED => Some("Not Supported"),
            Self::NO_REACHABLE_AUTHORITY => Some("No Reachable Authority"),
            Self::NETWORK_ERROR => Some("Network Error"),
            Self::INVALID_DATA => Some("Invalid Data"),
            Self::SIGNATURE_EXPIRED_BEFORE_VALID => Some("Signature Expired before Valid"),
            Self::TOO_EARLY => Some("Too Early"),
            Self::UNSUPPORTED_NSEC3_ITERATIONS_VALUE => Some("Unsupported NSEC3 Iterations Value"),
            Self::UNABLE_TO_CONFORM_TO_POLICY => Some("Unable to conform to policy"),
            Self::SYNTHESIZED => Some("Synthesized"),
            Self::INVALID_QUERY_TYPE => Some("Invalid Query Type"),
            Self::RATE_LIMITED => Some("Rate Limited"),
            Self::OVER_QUOTA => Some("Over Quota"),
            Self::NEGATIVE_TRUST_ANCHOR => Some("Negative Trust Anchor"),
            Self::NEW_DELEGATION_ONLY => Some("New Delegation Only"),
            Self::BLOCKED_BY_UPSTREAM_DNS_SERVER => Some("Blocked by Upstream DNS Server"),
            _ => None,
        }
    }
}

impl From<u16> for ExtendedDnsErrorCode {
    #[inline]
    fn from(v: u16) -> Self {
        Self(v)
    }
}

impl From<ExtendedDnsErrorCode> for u16 {
    #[inline]
    fn from(v: ExtendedDnsErrorCode) -> Self {
        v.0
    }
}

impl Display for ExtendedDnsErrorCode {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

/// An extended DNS error, the data of the Extended DNS Error option.
///
/// It tells why a server answered with the response code it did. A response may carry more than
/// one.
///
/// [RFC 8914 section 2](https://www.rfc-editor.org/rfc/rfc8914.html#section-2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ExtendedDnsError {
    /// The code of the error.
    pub info_code: ExtendedDnsErrorCode,

    /// The text that the server adds for a human, possibly empty. A NUL character that may end
    /// it is kept.
    pub extra_text: String,
}

impl ExtendedDnsError {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::EXTENDED_DNS_ERROR;
}

impl OptionDataBase for ExtendedDnsError {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        let info_code = c.u16_be()?.into();
        let text = c.slice(c.len())?;
        let extra_text = std::str::from_utf8(text).map_err(|_| kind::BAD_OPTION_DATA)?;
        Ok(Self {
            info_code,
            extra_text: extra_text.to_owned(),
        })
    }
}

impl OptionData for ExtendedDnsError {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{EdnsOption, EdnsOptions};

    // Reads the data of an Extended DNS Error option.
    fn read(data: &[u8]) -> Result<ExtendedDnsError> {
        EdnsOption {
            code: EdnsOptionCode::EXTENDED_DNS_ERROR,
            data,
        }
        .data_as()
    }

    // Reads the info code and the extra text of an EDE option. Simulates the
    // option that 1.1.1.1 sends with a SERVFAIL for dnssec-failed.org, an
    // option without text, text that ends in a NUL as RFC 8914 section 2
    // allows, text beyond ASCII, and a code that no RFC assigns.
    #[test]
    fn test_extended_dns_error() {
        let cases: [(&[u8], u16, &str); 5] = [
            (
                b"\x00\x09no SEP matching the DS found for dnssec-failed.org.",
                9,
                "no SEP matching the DS found for dnssec-failed.org.",
            ),
            (b"\x00\x12", 18, ""),
            (b"\x00\x12bad cookie\x00", 18, "bad cookie\0"),
            (b"\x00\x0fcaf\xc3\xa9", 15, "caf\u{e9}"),
            (b"\xff\xfe x", 65534, " x"),
        ];
        for (data, info_code, extra_text) in cases {
            // read the option and compare the fields
            let ede = read(data).expect("failed to read the option");
            assert_eq!(ede.info_code.value(), info_code);
            assert_eq!(ede.extra_text, extra_text);
        }
    }

    // Refuses malformed EDE data. Simulates data shorter than the info code
    // and text that is not UTF-8.
    #[test]
    fn test_malformed() {
        // no room for the info code
        for data in [&b""[..], b"\x00"] {
            let err = read(data).expect_err("short data is read");
            assert_eq!(err.kind(), kind::END_OF_WINDOW);
        }

        // text that is not UTF-8
        for data in [&b"\x00\x09\xff"[..], b"\x00\x09caf\xc3"] {
            let err = read(data).expect_err("text that is not UTF-8 is read");
            assert_eq!(err.kind(), kind::BAD_OPTION_DATA);
        }
    }

    // Reads the EDE options among the options of an OPT record. Simulates a
    // response with two EDE options and a padding option between them.
    #[test]
    fn test_options() {
        // two EDE options around a padding option of three octets
        let rdata = b"\x00\x0f\x00\x02\x00\x06\
            \x00\x0c\x00\x03\x00\x00\x00\
            \x00\x0f\x00\x05\x00\x16abc";

        // read the data of the EDE options alone
        let edes: Vec<ExtendedDnsError> = EdnsOptions::new(rdata)
            .map(|o| o.expect("failed to read an option"))
            .filter(|o| o.code == ExtendedDnsError::CODE)
            .map(|o| o.data_as().expect("failed to read the EDE data"))
            .collect();
        assert_eq!(edes.len(), 2);
        assert_eq!(edes[0].info_code, ExtendedDnsErrorCode::DNSSEC_BOGUS);
        assert_eq!(edes[0].extra_text, "");
        assert_eq!(
            edes[1].info_code,
            ExtendedDnsErrorCode::NO_REACHABLE_AUTHORITY
        );
        assert_eq!(edes[1].extra_text, "abc");
    }

    // Every constant has the name of its code in the IANA registry, a code
    // without a constant has none, and a code displays as a number.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_names() {
        // the name of every constant, by its code
        let names = [
            (0, "Other Error"),
            (1, "Unsupported DNSKEY Algorithm"),
            (2, "Unsupported DS Digest Type"),
            (3, "Stale Answer"),
            (4, "Forged Answer"),
            (5, "DNSSEC Indeterminate"),
            (6, "DNSSEC Bogus"),
            (7, "Signature Expired"),
            (8, "Signature Not Yet Valid"),
            (9, "DNSKEY Missing"),
            (10, "RRSIGs Missing"),
            (11, "No Zone Key Bit Set"),
            (12, "NSEC Missing"),
            (13, "Cached Error"),
            (14, "Not Ready"),
            (15, "Blocked"),
            (16, "Censored"),
            (17, "Filtered"),
            (18, "Prohibited"),
            (19, "Stale NXDomain Answer"),
            (20, "Not Authoritative"),
            (21, "Not Supported"),
            (22, "No Reachable Authority"),
            (23, "Network Error"),
            (24, "Invalid Data"),
            (25, "Signature Expired before Valid"),
            (26, "Too Early"),
            (27, "Unsupported NSEC3 Iterations Value"),
            (28, "Unable to conform to policy"),
            (29, "Synthesized"),
            (30, "Invalid Query Type"),
            (31, "Rate Limited"),
            (32, "Over Quota"),
            (33, "Negative Trust Anchor"),
            (34, "New Delegation Only"),
            (35, "Blocked by Upstream DNS Server"),
        ];
        for (code, name) in names {
            assert_eq!(ExtendedDnsErrorCode::from(code).name(), Some(name));
        }

        // every other code has no name
        for code in 0..=u16::MAX {
            if names.iter().all(|&(c, _)| c != code) {
                assert_eq!(ExtendedDnsErrorCode::from(code).name(), None);
            }
        }

        // a code displays as its number
        assert_eq!(ExtendedDnsErrorCode::DNSKEY_MISSING.to_string(), "9");
        assert_eq!(ExtendedDnsErrorCode::from(65535).to_string(), "65535");
    }
}
