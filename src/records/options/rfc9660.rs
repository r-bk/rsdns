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

/// A ZONEVERSION type.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [ZONEVERSION TYPE Values](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#zoneversion-type-values)
/// registry. It displays as a number, and [`ZoneVersionType::name`] returns its name.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ZoneVersionType(u8);

impl ZoneVersionType {
    /// SOA-SERIAL
    pub const SOA_SERIAL: Self = Self(0);

    /// Returns the numerical value.
    #[inline]
    pub const fn value(self) -> u8 {
        self.0
    }

    /// Returns the name that the IANA registry gives the type.
    ///
    /// Returns `None` if the type doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::options::ZoneVersionType;
    /// assert_eq!(ZoneVersionType::SOA_SERIAL.name(), Some("SOA-SERIAL"));
    /// assert_eq!(ZoneVersionType::from(1).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::SOA_SERIAL => Some("SOA-SERIAL"),
            _ => None,
        }
    }

    fn version_len(self) -> Option<usize> {
        match self {
            Self::SOA_SERIAL => Some(4),
            _ => None,
        }
    }
}

impl From<u8> for ZoneVersionType {
    #[inline]
    fn from(v: u8) -> Self {
        Self(v)
    }
}

impl From<ZoneVersionType> for u8 {
    #[inline]
    fn from(v: ZoneVersionType) -> Self {
        v.0
    }
}

impl Display for ZoneVersionType {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

/// A zone version, the data of the ZONEVERSION option.
///
/// An authoritative server tells in it the version of the zone that it answered from. A query
/// sends the option empty, with no data to read.
///
/// [RFC 9660 section 2.1](https://www.rfc-editor.org/rfc/rfc9660.html#section-2.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct ZoneVersion {
    /// The number of labels of the zone name, counted from the end of the query name, without the
    /// root label.
    pub label_count: u8,

    /// The format and meaning of `version`.
    pub version_type: ZoneVersionType,

    /// The version of the zone. Its length is the one that `version_type` fixes, such as four
    /// octets of a SOA serial number for `SOA-SERIAL`, and any length for the other types.
    pub version: Vec<u8>,
}

impl ZoneVersion {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::ZONEVERSION;
}

impl OptionDataBase for ZoneVersion {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        let label_count = c.u8()?;
        let version_type: ZoneVersionType = c.u8()?.into();
        let version = c.slice(c.len())?;
        if version_type
            .version_len()
            .is_some_and(|len| len != version.len())
        {
            return kind::BAD_OPTION_DATA.into();
        }
        Ok(Self {
            label_count,
            version_type,
            version: version.to_vec(),
        })
    }
}

impl OptionData for ZoneVersion {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::EdnsOption;

    // Reads the data of a ZONEVERSION option.
    fn read(data: &[u8]) -> Result<ZoneVersion> {
        EdnsOption {
            code: EdnsOptionCode::ZONEVERSION,
            data,
        }
        .data_as()
    }

    // Reads the label count, the type and the version of a ZONEVERSION
    // option. Simulates the SOA serial 2023073001 of example.com. in the
    // example of RFC 9660 section 5, the root zone, and versions of a type
    // that no RFC assigns.
    #[test]
    fn test_zone_version() {
        let cases: [(&[u8], u8, u8, &[u8]); 4] = [
            (b"\x02\x00\x78\x95\xa4\xe9", 2, 0, b"\x78\x95\xa4\xe9"),
            (b"\x00\x00\x00\x00\x00\x2a", 0, 0, b"\x00\x00\x00\x2a"),
            (b"\x01\xf6", 1, 246, b""),
            (b"\x01\xf6abcdefgh", 1, 246, b"abcdefgh"),
        ];
        for (data, label_count, version_type, version) in cases {
            // read the option and compare the fields
            let zv = read(data).expect("failed to read the option");
            assert_eq!(zv.label_count, label_count);
            assert_eq!(zv.version_type.value(), version_type);
            assert_eq!(zv.version, version);
        }
    }

    // Refuses malformed ZONEVERSION data. Simulates the empty option of a
    // query, data without a type, and SOA serials of other than four octets,
    // which RFC 9660 section 4 rules out.
    #[test]
    fn test_malformed() {
        let cases: [(&[u8], _); 4] = [
            (b"", kind::END_OF_WINDOW),
            (b"\x02", kind::END_OF_WINDOW),
            (b"\x02\x00\x78\x9a\xbc", kind::BAD_OPTION_DATA),
            (b"\x02\x00\x78\x9a\xbc\xde\x00", kind::BAD_OPTION_DATA),
        ];
        for (data, kind) in cases {
            // the data fails with the expected error kind
            let err = read(data).expect_err("malformed data is read");
            assert_eq!(err.kind(), kind, "data {data:x?}");
        }
    }

    // Names the types that an RFC assigns, as the IANA registry does, and
    // displays a type as a number.
    #[test]
    fn test_names() {
        assert_eq!(ZoneVersionType::SOA_SERIAL.name(), Some("SOA-SERIAL"));
        assert_eq!(ZoneVersionType::SOA_SERIAL.to_string(), "0");
        assert_eq!(ZoneVersionType::from(1).name(), None);
        assert_eq!(ZoneVersionType::from(1).to_string(), "1");
    }
}
