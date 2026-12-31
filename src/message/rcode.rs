use crate::errors::{Error, kind};
use core::{
    cmp::Ordering,
    fmt::{self, Display, Formatter, Write},
    str::FromStr,
};

const RFC3597_PFX: &str = "RCODE";

#[rustfmt::skip]
static NAMES: [&str; 24] = [
    "NOERROR",          // 0
    "FORMERR",          // 1
    "SERVFAIL",         // 2
    "NXDOMAIN",         // 3
    "NOTIMP",           // 4
    "REFUSED",          // 5
    "YXDOMAIN",         // 6
    "YXRRSET",          // 7
    "NXRRSET",          // 8
    "NOTAUTH",          // 9
    "NOTZONE",          // 10
    "DSOTYPENI",        // 11
    "",                 // 12
    "",                 // 13
    "",                 // 14
    "",                 // 15
    "BADVERS",          // 16
    "BADKEY",           // 17
    "BADTIME",          // 18
    "BADMODE",          // 19
    "BADNAME",          // 20
    "BADALG",           // 21
    "BADTRUNC",         // 22
    "BADCOOKIE",        // 23
];

static KNOWN: [u8; 24] = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1,
];

/// DNS response code.
///
/// This struct represents an `RCODE`[^rfc] value.
///
/// [`RCode`] is a newtype encapsulating a `u16`. It has associated constants
/// that define the values currently supported by `rsdns`. Additionally, it
/// supports values currently not having a defined named constant, following
/// [RFC 3597].
///
/// Although not defined for RCODE, [`RCode`] follows the rules defined in
/// [RFC 3597 section 5] to display unknown values.
///
/// # Examples
///
/// ```rust
/// # use rsdns::message::RCode;
/// # use std::{str::FromStr, error::Error};
/// # fn foo() -> Result<(), Box<dyn Error>> {
/// // RCode can be created from a u16
/// assert_eq!(RCode::from(0), RCode::NOERROR);
/// assert_eq!(RCode::from(3), RCode::NXDOMAIN);
///
/// // RCode can be created from a string
/// assert_eq!(RCode::from_name("NOERROR")?, RCode::NOERROR);
/// assert_eq!(RCode::from_str("NXDOMAIN")?, RCode::NXDOMAIN);
/// assert_eq!(RCode::from_str("RCODE2")?, RCode::SERVFAIL);
/// assert_eq!(RCode::from_str("RCODE200")?, RCode::from(200));
///
/// // RCode numerical value can be obtained as u16
/// assert_eq!(RCode::NOERROR.value(), 0);
/// assert_eq!(RCode::from(777).value(), 777);
///
/// // RCode name is queried in constant time
/// assert_eq!(RCode::NOTIMP.name(), Some("NOTIMP"));
/// assert_eq!(RCode::from(777).name(), None);
///
/// // Display implementation follows RFC3597
/// assert_eq!(format!("{}", RCode::SERVFAIL), "SERVFAIL");
/// assert_eq!(format!("{}", RCode::from(777)), "RCODE777");
/// assert_eq!(RCode::from(333).to_string(), "RCODE333");
///
/// // RCode can be compared to a u16
/// assert_eq!(RCode::FORMERR, 1);
/// assert!(RCode::FORMERR < 2);
/// # Ok(())
/// # }
/// # foo().unwrap();
/// ```
///
/// [^rfc]: [RFC 1035 section 4.1.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.1)
///
/// [RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html
/// [RFC 3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct RCode(u16);

impl RCode {
    /// No error condition
    pub const NOERROR: RCode = RCode::new(0);
    /// Format error - the name server was unable to interpret the query.
    pub const FORMERR: RCode = RCode::new(1);
    /// Server failure - the name server was unable to process this query
    /// due to a problem with the name server.
    pub const SERVFAIL: RCode = RCode::new(2);
    /// Name error - domain name does not exist.
    pub const NXDOMAIN: RCode = RCode::new(3);
    /// Not implemented - the name server doesn't support the requested kind of query.
    pub const NOTIMP: RCode = RCode::new(4);
    /// Refused - the name server refuses to perform the specified operation for policy reasons.
    pub const REFUSED: RCode = RCode::new(5);
    /// Name exists when it should not.
    /// [RFC 2136 section 2.2](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.2),
    /// [RFC 6672](https://www.rfc-editor.org/rfc/rfc6672.html)
    pub const YXDOMAIN: RCode = RCode::new(6);
    /// RR set exists when it should not.
    /// [RFC 2136 section 2.2](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.2)
    pub const YXRRSET: RCode = RCode::new(7);
    /// RR set that should exist does not.
    /// [RFC 2136 section 2.2](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.2)
    pub const NXRRSET: RCode = RCode::new(8);
    /// Server not authoritative for the zone, or not authorized.
    /// [RFC 2136 section 2.2](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.2),
    /// [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html)
    pub const NOTAUTH: RCode = RCode::new(9);
    /// Name not contained in the zone.
    /// [RFC 2136 section 2.2](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.2)
    pub const NOTZONE: RCode = RCode::new(10);
    /// DSO-TYPE not implemented.
    /// [RFC 8490](https://www.rfc-editor.org/rfc/rfc8490.html)
    pub const DSOTYPENI: RCode = RCode::new(11);
    /// Bad version
    /// [RFC 6891 section 6.1.3](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.3)
    pub const BADVERS: RCode = RCode::new(16);
    /// TSIG signature failure, the value of [`BADVERS`](Self::BADVERS) in a TSIG record, whose
    /// name it takes.
    /// [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html)
    pub const BADSIG: RCode = RCode::new(16);
    /// Key not recognized.
    /// [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html)
    pub const BADKEY: RCode = RCode::new(17);
    /// Signature out of time window.
    /// [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html)
    pub const BADTIME: RCode = RCode::new(18);
    /// Bad TKEY mode.
    /// [RFC 2930 section 2.6](https://www.rfc-editor.org/rfc/rfc2930.html#section-2.6)
    pub const BADMODE: RCode = RCode::new(19);
    /// Duplicate key name.
    /// [RFC 2930 section 2.6](https://www.rfc-editor.org/rfc/rfc2930.html#section-2.6)
    pub const BADNAME: RCode = RCode::new(20);
    /// Algorithm not supported.
    /// [RFC 2930 section 2.6](https://www.rfc-editor.org/rfc/rfc2930.html#section-2.6)
    pub const BADALG: RCode = RCode::new(21);
    /// Bad truncation.
    /// [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html)
    pub const BADTRUNC: RCode = RCode::new(22);
    /// Bad or missing server cookie.
    /// [RFC 7873 section 8](https://www.rfc-editor.org/rfc/rfc7873.html#section-8)
    pub const BADCOOKIE: RCode = RCode::new(23);

    #[cfg(test)]
    #[allow(missing_docs)]
    pub const VALUES: [RCode; 20] = [
        Self::NOERROR,
        Self::FORMERR,
        Self::SERVFAIL,
        Self::NXDOMAIN,
        Self::NOTIMP,
        Self::REFUSED,
        Self::YXDOMAIN,
        Self::YXRRSET,
        Self::NXRRSET,
        Self::NOTAUTH,
        Self::NOTZONE,
        Self::DSOTYPENI,
        Self::BADVERS,
        Self::BADKEY,
        Self::BADTIME,
        Self::BADMODE,
        Self::BADNAME,
        Self::BADALG,
        Self::BADTRUNC,
        Self::BADCOOKIE,
    ];

    #[inline]
    const fn new(v: u16) -> Self {
        Self(v)
    }

    /// Returns the name of an RCode in constant time.
    ///
    /// Returns `None` if the RCode doesn't have a defined named constant.
    ///
    /// To convert an RCode to string following rules defined for CLASS and
    /// TYPE in [RFC3597 section 5] see [`RCode::fmt`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::message::RCode;
    /// assert_eq!(RCode::from(3).name(), Some("NXDOMAIN"));
    /// assert_eq!(RCode::REFUSED.name(), Some("REFUSED"));
    /// assert_eq!(RCode::from(u16::MAX).name(), None);
    /// ```
    ///
    /// [RFC3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
    #[inline]
    pub fn name(self) -> Option<&'static str> {
        NAMES
            .get(self.0 as usize)
            .copied()
            .filter(|name| !name.is_empty())
    }

    /// Returns the RCode numerical value as `u16`.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::message::RCode;
    /// assert_eq!(RCode::NXDOMAIN.value(), 3);
    /// assert_eq!(RCode::from(100).value(), 100);
    /// ```
    #[inline]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Creates an extended `RCODE` value.
    ///
    /// An extended `RCODE` value is a 12-bit `RCODE`, whose low 4 bits are taken from the message
    /// header, and high 8 bits are taken from the `OPT` pseudo-record.
    ///
    /// # Parameters
    ///
    /// - `base` - the base `RCODE` value, as returned from [`Flags::response_code`]
    /// - `extension` - the extension value, as returned from [`Opt::rcode_extension`]
    ///
    /// [`Flags::response_code`]: crate::message::Flags::response_code
    /// [`Opt::rcode_extension`]: crate::records::Opt::rcode_extension
    #[inline]
    pub fn extended(base: RCode, extension: u8) -> RCode {
        RCode((base.0 & 0xF) | ((extension as u16) << 4))
    }

    /// Creates an RCode from a return code name.
    ///
    /// `name` is expected to be an all-capital name of a return code,
    /// as returned from [`RCode::name`]. Names of unknown return codes
    /// (codes with no defined named constant) are not recognized.
    /// The comparison is case sensitive.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::{message::RCode, Error};
    /// # fn foo() -> Result<(), Error> {
    /// assert_eq!(RCode::from_name("NOERROR")?, RCode::NOERROR);
    /// assert!(RCode::from_name("UNKNOWN").is_err());
    /// assert!(RCode::from_name("NoError").is_err());
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// - [`UNKNOWN_RCODE_NAME`] - the return code name is not recognized
    ///
    /// [`UNKNOWN_RCODE_NAME`]: crate::errors::kind::UNKNOWN_RCODE_NAME
    pub fn from_name(name: &str) -> Result<Self, Error> {
        match name.len() {
            6 => match name {
                "NOTIMP" => Ok(RCode::NOTIMP),
                "BADKEY" => Ok(RCode::BADKEY),
                "BADALG" => Ok(RCode::BADALG),
                "BADSIG" => Ok(RCode::BADSIG),
                _ => kind::UNKNOWN_RCODE_NAME.into(),
            },
            7 => match name {
                "NOERROR" => Ok(RCode::NOERROR),
                "FORMERR" => Ok(RCode::FORMERR),
                "REFUSED" => Ok(RCode::REFUSED),
                "YXRRSET" => Ok(RCode::YXRRSET),
                "NXRRSET" => Ok(RCode::NXRRSET),
                "NOTAUTH" => Ok(RCode::NOTAUTH),
                "NOTZONE" => Ok(RCode::NOTZONE),
                "BADVERS" => Ok(RCode::BADVERS),
                "BADTIME" => Ok(RCode::BADTIME),
                "BADMODE" => Ok(RCode::BADMODE),
                "BADNAME" => Ok(RCode::BADNAME),
                _ => kind::UNKNOWN_RCODE_NAME.into(),
            },
            8 => match name {
                "SERVFAIL" => Ok(RCode::SERVFAIL),
                "NXDOMAIN" => Ok(RCode::NXDOMAIN),
                "YXDOMAIN" => Ok(RCode::YXDOMAIN),
                "BADTRUNC" => Ok(RCode::BADTRUNC),
                _ => kind::UNKNOWN_RCODE_NAME.into(),
            },
            9 => match name {
                "DSOTYPENI" => Ok(RCode::DSOTYPENI),
                "BADCOOKIE" => Ok(RCode::BADCOOKIE),
                _ => kind::UNKNOWN_RCODE_NAME.into(),
            },
            _ => kind::UNKNOWN_RCODE_NAME.into(),
        }
    }

    /// Checks if the RCode value equals one of the defined named constants.
    ///
    /// This is implemented as an `O(1)` operation.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::message::RCode;
    /// assert!(RCode::NOERROR.is_defined());
    /// assert!(!RCode::from(1000).is_defined());
    /// ```
    #[inline]
    pub fn is_defined(self) -> bool {
        let val = self.value() as usize;
        if val < KNOWN.len() {
            KNOWN[val] != 0
        } else {
            false
        }
    }
}

impl From<u16> for RCode {
    #[inline]
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl Display for RCode {
    /// Formats an RCode following rules similar to [RFC3597 section 5].
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::message::RCode;
    /// let rc = RCode::from(777);
    /// assert_eq!(format!("{}", rc), "RCODE777");
    /// assert_eq!(format!("{}", RCode::NOERROR), "NOERROR");
    /// assert_eq!(rc.to_string(), "RCODE777");
    /// ```
    ///
    /// [RFC3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.pad(name),
            None => {
                let mut buf = arrayvec::ArrayString::<32>::new();
                write!(&mut buf, "{}{}", RFC3597_PFX, self.0)?;
                f.pad(buf.as_str())
            }
        }
    }
}

impl PartialEq<u16> for RCode {
    #[inline]
    fn eq(&self, other: &u16) -> bool {
        self.0 == *other
    }
}

impl PartialOrd<u16> for RCode {
    #[inline]
    fn partial_cmp(&self, other: &u16) -> Option<Ordering> {
        self.0.partial_cmp(other)
    }
}

impl FromStr for RCode {
    type Err = Error;

    /// Creates an RCode from a string.
    ///
    /// The string `s` is expected to be an RCode name or a display value
    /// as returned from [`RCode::fmt`] for unknown codes.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::{message::RCode, Error};
    /// # use core::str::FromStr;
    /// # fn foo() -> Result<(), Error> {
    /// assert_eq!(RCode::from_str("NOERROR")?, RCode::NOERROR);
    /// assert_eq!(RCode::from_str("RCODE3")?, RCode::NXDOMAIN);
    /// assert_eq!(RCode::from_str("RCODE300")?, RCode::from(300));
    ///
    /// assert!(RCode::from_str("NoError").is_err());
    /// assert!(RCode::from_str("RCode3").is_err());
    /// assert!(RCode::from_str("RCODE65536").is_err());  // exceeds u16::MAX
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(rc) = Self::from_name(s) {
            return Ok(rc);
        }
        if let Some(sfx) = s.strip_prefix(RFC3597_PFX) {
            match sfx.parse::<u16>() {
                Ok(v) => Ok(RCode::from(v)),
                _ => kind::BAD_RCODE.into(),
            }
        } else {
            kind::BAD_RCODE.into()
        }
    }
}

#[cfg(test)]
mod test {
    pub use super::*;

    // Every constant has its name, and a value without a constant has none.
    #[test]
    fn test_name() {
        // the name of every constant
        assert_eq!(RCode::NOERROR.name(), Some("NOERROR"));
        assert_eq!(RCode::FORMERR.name(), Some("FORMERR"));
        assert_eq!(RCode::SERVFAIL.name(), Some("SERVFAIL"));
        assert_eq!(RCode::NXDOMAIN.name(), Some("NXDOMAIN"));
        assert_eq!(RCode::NOTIMP.name(), Some("NOTIMP"));
        assert_eq!(RCode::REFUSED.name(), Some("REFUSED"));
        assert_eq!(RCode::BADVERS.name(), Some("BADVERS"));
        assert_eq!(RCode::YXDOMAIN.name(), Some("YXDOMAIN"));
        assert_eq!(RCode::YXRRSET.name(), Some("YXRRSET"));
        assert_eq!(RCode::NXRRSET.name(), Some("NXRRSET"));
        assert_eq!(RCode::NOTAUTH.name(), Some("NOTAUTH"));
        assert_eq!(RCode::NOTZONE.name(), Some("NOTZONE"));
        assert_eq!(RCode::DSOTYPENI.name(), Some("DSOTYPENI"));
        assert_eq!(RCode::BADKEY.name(), Some("BADKEY"));
        assert_eq!(RCode::BADTIME.name(), Some("BADTIME"));
        assert_eq!(RCode::BADMODE.name(), Some("BADMODE"));
        assert_eq!(RCode::BADNAME.name(), Some("BADNAME"));
        assert_eq!(RCode::BADALG.name(), Some("BADALG"));
        assert_eq!(RCode::BADTRUNC.name(), Some("BADTRUNC"));
        assert_eq!(RCode::BADCOOKIE.name(), Some("BADCOOKIE"));

        // BADSIG is the value of BADVERS, and takes its name
        assert_eq!(RCode::BADSIG, RCode::BADVERS);
        assert_eq!(RCode::BADSIG.name(), Some("BADVERS"));

        // every value of the table: the name of its constant, or none
        for (i, name) in NAMES.iter().enumerate() {
            if !name.is_empty() {
                assert_eq!(RCode::from(i as u16).name(), Some(*name));
            } else {
                assert_eq!(RCode::from(i as u16).name(), None);
            }
        }

        // values past the table
        assert_eq!(RCode::from(NAMES.len() as u16).name(), None);
        assert_eq!(RCode::from(u16::MAX).name(), None);
    }

    #[test]
    fn test_from_name() {
        assert_eq!(RCode::from_name("NOERROR").unwrap(), RCode::NOERROR);
        assert_eq!(RCode::from_name("FORMERR").unwrap(), RCode::FORMERR);
        assert_eq!(RCode::from_name("SERVFAIL").unwrap(), RCode::SERVFAIL);
        assert_eq!(RCode::from_name("NXDOMAIN").unwrap(), RCode::NXDOMAIN);
        assert_eq!(RCode::from_name("NOTIMP").unwrap(), RCode::NOTIMP);
        assert_eq!(RCode::from_name("REFUSED").unwrap(), RCode::REFUSED);
        assert_eq!(RCode::from_name("BADVERS").unwrap(), RCode::BADVERS);
        assert_eq!(RCode::from_name("BADSIG").unwrap(), RCode::BADSIG);

        for (i, name) in NAMES.iter().enumerate() {
            if !name.is_empty() {
                assert_eq!(RCode::from(i as u16), RCode::from_name(name).unwrap());
                assert!(RCode::from_name(&name.to_lowercase()).is_err());
            } else {
                assert!(RCode::from_name(name).is_err());
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_from_str() {
        assert_eq!(RCode::from_str("NOERROR").unwrap(), RCode::NOERROR);
        assert_eq!(RCode::from_str("FORMERR").unwrap(), RCode::FORMERR);
        assert_eq!(RCode::from_str("SERVFAIL").unwrap(), RCode::SERVFAIL);
        assert_eq!(RCode::from_str("NXDOMAIN").unwrap(), RCode::NXDOMAIN);
        assert_eq!(RCode::from_str("NOTIMP").unwrap(), RCode::NOTIMP);
        assert_eq!(RCode::from_str("REFUSED").unwrap(), RCode::REFUSED);
        assert_eq!(RCode::from_str("BADVERS").unwrap(), RCode::BADVERS);

        for (i, name) in NAMES.iter().enumerate() {
            if !name.is_empty() {
                assert_eq!(RCode::from(i as u16), RCode::from_str(name).unwrap());
                assert!(RCode::from_str(&name.to_lowercase()).is_err());
            }
        }

        for i in 0..=u16::MAX {
            let s = format!("RCODE{i}");
            assert_eq!(RCode::from_str(&s).unwrap(), RCode::from(i));
            assert!(RCode::from_str(&s.to_lowercase()).is_err());
        }

        assert!(RCode::from_str("RCODE65536").is_err());
    }

    #[test]
    fn test_is_defined() {
        assert!(RCode::NOERROR.is_defined());
        assert!(RCode::FORMERR.is_defined());
        assert!(RCode::SERVFAIL.is_defined());
        assert!(RCode::NXDOMAIN.is_defined());
        assert!(RCode::NOTIMP.is_defined());
        assert!(RCode::REFUSED.is_defined());
        assert!(RCode::BADVERS.is_defined());

        for v in RCode::VALUES {
            assert!(v.is_defined());
        }

        for (i, name) in NAMES.iter().enumerate() {
            assert_eq!(RCode::from(i as u16).is_defined(), !name.is_empty());
        }

        for i in 0..=u8::MAX {
            let rcode = RCode::from(i as u16);
            assert_eq!(rcode.is_defined(), RCode::VALUES.contains(&rcode));
        }
    }
}
