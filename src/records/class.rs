use crate::{
    Result,
    bytes::{Cursor, Reader},
    errors::{Error, kind},
};
use core::{
    cmp::Ordering,
    fmt::{self, Display, Formatter, Write},
    str::FromStr,
};

const RFC3597_PFX: &str = "CLASS";

#[rustfmt::skip]
static NAMES: [&str; 256] = [
    "RESERVED0", "IN", "", "CH", "HS", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "NONE", "ANY",
];

#[rustfmt::skip]
static KNOWN: [u8; 256] = [
    1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
];

/// DNS record class.
///
/// This struct represents a `CLASS`[^rfc1][^rfc2] value.
///
/// [`Class`] is a newtype encapsulating a `u16`. It has associated constants
/// that define the values currently supported by `rsdns`. Additionally, it
/// supports values currently not having a defined named constant, following
/// [RFC 3597].
///
/// [`Class`] follows [RFC 3597 section 5] to display unknown values.
///
/// # Examples
///
/// ```rust
/// # use rsdns::records::Class;
/// # use std::{str::FromStr, error::Error};
/// # fn foo() -> Result<(), Box<dyn Error>> {
/// // Class can be created from a u16
/// assert_eq!(Class::from(1), Class::IN);
/// assert_eq!(Class::from(255), Class::ANY);
///
/// // Class can be created from a string
/// assert_eq!(Class::from_name("IN")?, Class::IN);
/// assert_eq!(Class::from_str("IN")?, Class::IN);
/// assert_eq!(Class::from_str("CLASS1")?, Class::IN);
/// assert_eq!(Class::from_str("CLASS200")?, Class::from(200));
///
/// // Class is comparable to u16
/// assert_eq!(Class::from(1), 1);
/// assert!(Class::from(255) > 1);
///
/// // Class name is queried in constant time
/// assert_eq!(Class::IN.name(), Some("IN"));
/// assert_eq!(Class::ANY.name(), Some("ANY"));
/// assert_eq!(Class::from(5).name(), None);
///
/// // Class numerical value can be obtained as u16
/// assert_eq!(Class::IN.value(), 1);
///
/// // Display implementation follows RFC3597
/// assert_eq!(format!("{}", Class::IN), "IN");
/// assert_eq!(format!("{}", Class::from(17)), "CLASS17");
/// assert_eq!(Class::from(77).to_string(), "CLASS77");
/// # Ok(())
/// # }
/// # foo().unwrap();
/// ```
///
/// [^rfc1]: [RFC 1035 section 3.2.4](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.2.4)
///
/// [^rfc2]: [RFC 1035 section 3.2.5](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.2.5)
///
/// [RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html
/// [RFC 3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct Class(u16);

impl Class {
    /// The reserved class 0
    pub const RESERVED0: Class = Class::new(0);
    /// The internet class
    pub const IN: Class = Class::new(1);
    /// The CHAOS class
    pub const CH: Class = Class::new(3);
    /// Hesiod
    pub const HS: Class = Class::new(4);
    /// No class, in an update request ([RFC 2136 section 2.4])
    ///
    /// [RFC 2136 section 2.4]: https://www.rfc-editor.org/rfc/rfc2136.html#section-2.4
    pub const NONE: Class = Class::new(254);
    /// Any class (*)
    pub const ANY: Class = Class::new(255);

    #[cfg(test)]
    #[allow(missing_docs)]
    pub const VALUES: [Class; 6] = [
        Self::RESERVED0,
        Self::IN,
        Self::CH,
        Self::HS,
        Self::NONE,
        Self::ANY,
    ];

    #[inline]
    const fn new(c: u16) -> Self {
        Self(c)
    }

    /// Returns the name of the record class in constant time.
    ///
    /// Returns `None` if the value doesn't have a defined named constant.
    ///
    /// To convert a Class to string following [RFC3597 section 5] see
    /// [`Class::fmt`].
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Class;
    /// assert_eq!(Class::IN.name(), Some("IN"));
    /// assert_eq!(Class::from(5).name(), None);
    /// ```
    ///
    /// [RFC3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
    #[inline]
    pub fn name(self) -> Option<&'static str> {
        NAMES
            .get(self.value() as usize)
            .copied()
            .filter(|name| !name.is_empty())
    }

    /// Returns the Class numerical value as `u16`.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Class;
    /// assert_eq!(Class::IN.value(), 1);
    /// assert_eq!(Class::from(100).value(), 100);
    /// ```
    #[inline]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Checks if this is a data-class value.
    ///
    /// [RFC 6895 section 3.2](https://www.rfc-editor.org/rfc/rfc6895.html#section-3.2)
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Class;
    /// assert_eq!(Class::IN.is_data_class(), true);
    /// assert_eq!(Class::ANY.is_data_class(), false);
    /// assert_eq!(Class::from(u16::MAX).is_data_class(), false);
    /// ```
    #[inline]
    pub const fn is_data_class(self) -> bool {
        0x0001 <= self.0 && self.0 <= 0x007F
    }

    /// Checks if this a meta-class value.
    ///
    /// [RFC 6895 section 3.2](https://www.rfc-editor.org/rfc/rfc6895.html#section-3.2)
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Class;
    /// assert_eq!(Class::IN.is_meta_class(), false);
    /// assert_eq!(Class::ANY.is_meta_class(), true);
    /// assert_eq!(Class::from(u16::MAX).is_meta_class(), false);
    /// ```
    #[inline]
    pub const fn is_meta_class(self) -> bool {
        0x0080 <= self.0 && self.0 <= 0x00FF
    }

    /// Creates a Class from a class name.
    ///
    /// `name` is expected to be an all-capital name of a class, as returned
    /// from [`Class::name`]. Names of unknown classes (classes with no defined
    /// named constant) are not recognized. The comparison is case sensitive.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::{records::Class, Error};
    /// # fn foo() -> Result<(), Error> {
    /// assert_eq!(Class::from_name("IN")?, Class::IN);
    /// assert!(Class::from_name("UNKNOWN").is_err());
    /// assert!(Class::from_name("In").is_err());
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// - [`UNKNOWN_CLASS_NAME`] - the class name is not recognized
    ///
    /// [`UNKNOWN_CLASS_NAME`]: crate::errors::kind::UNKNOWN_CLASS_NAME
    pub fn from_name(name: &str) -> core::result::Result<Self, Error> {
        match name.len() {
            2 => match name {
                "IN" => Ok(Self::IN),
                "CH" => Ok(Self::CH),
                "HS" => Ok(Self::HS),
                _ => kind::UNKNOWN_CLASS_NAME.into(),
            },
            3 => match name {
                "ANY" => Ok(Self::ANY),
                _ => kind::UNKNOWN_CLASS_NAME.into(),
            },
            4 => match name {
                "NONE" => Ok(Self::NONE),
                _ => kind::UNKNOWN_CLASS_NAME.into(),
            },
            9 => match name {
                "RESERVED0" => Ok(Self::RESERVED0),
                _ => kind::UNKNOWN_CLASS_NAME.into(),
            },
            _ => kind::UNKNOWN_CLASS_NAME.into(),
        }
    }

    /// Checks if the Class value equals one of the defined named constants.
    ///
    /// This is implemented as an `O(1)` operation.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Class;
    /// assert!(Class::IN.is_defined());
    /// assert!(!Class::from(1000).is_defined());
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

impl From<u16> for Class {
    #[inline]
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl Display for Class {
    /// Formats the Class following [RFC3597 (section 5)] rules.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Class;
    /// assert_eq!(format!("{}", Class::IN), "IN");
    /// assert_eq!(format!("{}", Class::from(5)), "CLASS5");
    /// assert_eq!(Class::CH.to_string(), "CH");
    /// ```
    ///
    /// [RFC3597 (section 5)]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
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

impl PartialEq<u16> for Class {
    #[inline]
    fn eq(&self, other: &u16) -> bool {
        self.0 == *other
    }
}

impl PartialOrd<u16> for Class {
    #[inline]
    fn partial_cmp(&self, other: &u16) -> Option<Ordering> {
        self.0.partial_cmp(other)
    }
}

impl Reader<Class> for Cursor<'_> {
    #[inline]
    fn read(&mut self) -> Result<Class> {
        Ok(Class::from(self.u16_be()?))
    }
}

impl Default for Class {
    #[inline]
    fn default() -> Self {
        Self::IN
    }
}

impl FromStr for Class {
    type Err = Error;

    /// Creates a Class from a string.
    ///
    /// The string `s` is expected to be a class name, one of the names CHAOS
    /// and HESIOD that BIND reads too, or a class display value as returned
    /// from [`Class::fmt`] for unknown classes.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::{records::Class, Error};
    /// # use core::str::FromStr;
    /// # fn foo() -> Result<(), Error> {
    /// assert_eq!(Class::from_str("IN")?, Class::IN);
    /// assert_eq!(Class::from_str("CHAOS")?, Class::CH);
    /// assert_eq!(Class::from_str("CLASS1")?, Class::IN);
    /// assert_eq!(Class::from_str("CLASS100")?, Class::from(100));
    ///
    /// assert!(Class::from_str("in").is_err());
    /// assert!(Class::from_str("Class100").is_err());
    /// assert!(Class::from_str("CLASS100000").is_err());  // exceeds u16::MAX
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    ///
    /// [RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
    fn from_str(s: &str) -> core::result::Result<Self, Error> {
        if let Ok(c) = Self::from_name(s) {
            return Ok(c);
        }
        match s {
            "CHAOS" => return Ok(Self::CH),
            "HESIOD" => return Ok(Self::HS),
            _ => {}
        }
        if let Some(sfx) = s.strip_prefix(RFC3597_PFX) {
            match sfx.parse::<u16>() {
                Ok(v) => Ok(Class::from(v)),
                _ => kind::BAD_CLASS.into(),
            }
        } else {
            kind::BAD_CLASS.into()
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_default() {
        assert_eq!(Class::default(), Class::IN);
    }

    // Every constant has its name, and a value without a constant has none.
    #[test]
    fn test_name() {
        // every value of the table: the name of its constant, or none
        for (i, name) in NAMES.iter().enumerate() {
            let class = Class::from(i as u16);
            match class {
                Class::RESERVED0 => assert_eq!(Class::RESERVED0.name(), Some(*name)),
                Class::IN => assert_eq!(Class::IN.name(), Some(*name)),
                Class::CH => assert_eq!(Class::CH.name(), Some(*name)),
                Class::HS => assert_eq!(Class::HS.name(), Some(*name)),
                Class::NONE => assert_eq!(Class::NONE.name(), Some(*name)),
                Class::ANY => assert_eq!(Class::ANY.name(), Some(*name)),
                _ => assert_eq!(class.name(), None),
            }
        }

        // a value past the table
        assert_eq!(Class::from(u16::MAX).name(), None);
    }

    // Exercises the classes 0 and 254, which BIND names RESERVED0 and NONE.
    // Simulates displaying the values and reading the names back.
    #[test]
    fn test_reserved0_and_none() {
        // the values display as their names
        assert_eq!(Class::from(0).to_string(), "RESERVED0");
        assert_eq!(Class::from(254).to_string(), "NONE");

        // the names and the generic forms read back as the values
        assert_eq!(Class::from_str("RESERVED0").unwrap(), Class::from(0));
        assert_eq!(Class::from_str("CLASS0").unwrap(), Class::from(0));
        assert_eq!(Class::from_str("NONE").unwrap(), Class::from(254));
        assert_eq!(Class::from_str("CLASS254").unwrap(), Class::from(254));
    }

    // Exercises the names CHAOS and HESIOD, which BIND reads as the classes
    // CH and HS. Simulates reading them in capitals and in lowercase.
    #[test]
    fn test_from_str_chaos_and_hesiod() {
        // the capital names read as the classes
        assert_eq!(Class::from_str("CHAOS").unwrap(), Class::CH);
        assert_eq!(Class::from_str("HESIOD").unwrap(), Class::HS);

        // the comparison is case sensitive, as for the other names
        assert!(Class::from_str("chaos").is_err());
        assert!(Class::from_str("hesiod").is_err());

        // the names stay readable by from_str alone, and the classes keep
        // their short names
        assert!(Class::from_name("CHAOS").is_err());
        assert!(Class::from_name("HESIOD").is_err());
        assert_eq!(Class::CH.to_string(), "CH");
        assert_eq!(Class::HS.to_string(), "HS");
    }

    // Exercises class 2, which IANA lists as unassigned and BIND does not
    // name. Simulates reading the name CS and displaying the value 2.
    #[test]
    fn test_class_2_has_no_name() {
        // the name CS is not read
        assert!(Class::from_name("CS").is_err());
        assert!(Class::from_str("CS").is_err());

        // the value has no name and displays in the generic form
        assert_eq!(Class::from(2).name(), None);
        assert_eq!(Class::from(2).to_string(), "CLASS2");
    }

    #[test]
    fn test_from_name() {
        assert_eq!(Class::from_name("IN").unwrap(), Class::IN);
        assert_eq!(Class::from_name("CH").unwrap(), Class::CH);
        assert_eq!(Class::from_name("HS").unwrap(), Class::HS);
        assert_eq!(Class::from_name("NONE").unwrap(), Class::NONE);
        assert_eq!(Class::from_name("RESERVED0").unwrap(), Class::RESERVED0);
        assert_eq!(Class::from_name("ANY").unwrap(), Class::ANY);

        for (i, name) in NAMES.iter().enumerate() {
            if !name.is_empty() {
                assert_eq!(Class::from_name(name).unwrap(), Class::from(i as u16));
                assert!(Class::from_name(&name.to_lowercase()).is_err());
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_from_str() {
        assert_eq!(Class::from_str("IN").unwrap(), Class::IN);
        assert_eq!(Class::from_str("CH").unwrap(), Class::CH);
        assert_eq!(Class::from_str("HS").unwrap(), Class::HS);
        assert_eq!(Class::from_str("NONE").unwrap(), Class::NONE);
        assert_eq!(Class::from_str("RESERVED0").unwrap(), Class::RESERVED0);
        assert_eq!(Class::from_str("ANY").unwrap(), Class::ANY);

        for (i, name) in NAMES.iter().enumerate() {
            if !name.is_empty() {
                assert_eq!(Class::from_str(name).unwrap(), Class::from(i as u16));
                assert!(Class::from_str(&name.to_lowercase()).is_err());
            }
        }

        for i in 0..=u16::MAX {
            let s = format!("CLASS{i}");
            assert_eq!(Class::from_str(&s).unwrap(), Class::from(i));
            assert!(Class::from_str(&s.to_lowercase()).is_err());
        }

        assert!(Class::from_str("CLASS65536").is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_is_defined() {
        assert!(Class::IN.is_defined());
        assert!(Class::CH.is_defined());
        assert!(Class::HS.is_defined());
        assert!(Class::NONE.is_defined());
        assert!(Class::RESERVED0.is_defined());
        assert!(Class::ANY.is_defined());

        for (i, name) in NAMES.iter().enumerate() {
            assert_eq!(Class::from(i as u16).is_defined(), !name.is_empty());
        }

        for i in 0..=u16::MAX {
            assert_eq!(
                Class::from(i).is_defined(),
                Class::VALUES.iter().any(|v| *v == i)
            );
        }
    }
}
