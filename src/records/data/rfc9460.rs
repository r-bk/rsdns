use crate::{
    Result,
    bytes::{Cursor, Reader, RrDataReader},
    errors::kind,
    names::Name,
    records::Type,
};
use core::fmt::{self, Display, Formatter, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

/// A service parameter key.
///
/// It holds any value. The constants name the values that a published RFC assigns in the IANA
/// [Service Parameter Keys (SvcParamKeys)](https://www.iana.org/assignments/dns-svcb/dns-svcb.xhtml#dns-svcparamkeys)
/// registry. It displays as the name of its constant in the registry, or as `key` followed by the
/// number, as in the presentation format of RFC 9460. [`SvcParamKey::name`] returns the name alone.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct SvcParamKey(u16);

impl SvcParamKey {
    /// mandatory
    pub const MANDATORY: Self = Self(0);
    /// alpn
    pub const ALPN: Self = Self(1);
    /// no-default-alpn
    pub const NO_DEFAULT_ALPN: Self = Self(2);
    /// port
    pub const PORT: Self = Self(3);
    /// ipv4hint
    pub const IPV4HINT: Self = Self(4);
    /// ech
    pub const ECH: Self = Self(5);
    /// ipv6hint
    pub const IPV6HINT: Self = Self(6);
    /// dohpath
    pub const DOHPATH: Self = Self(7);
    /// ohttp
    pub const OHTTP: Self = Self(8);
    /// docpath
    pub const DOCPATH: Self = Self(10);
    /// pvd
    pub const PVD: Self = Self(11);

    /// Returns the numerical value.
    #[inline]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Returns the name that the IANA registry gives the key.
    ///
    /// Returns `None` if the key doesn't have a defined named constant.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::SvcParamKey;
    /// assert_eq!(SvcParamKey::ALPN.name(), Some("alpn"));
    /// assert_eq!(SvcParamKey::from(65280).name(), None);
    /// ```
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::MANDATORY => Some("mandatory"),
            Self::ALPN => Some("alpn"),
            Self::NO_DEFAULT_ALPN => Some("no-default-alpn"),
            Self::PORT => Some("port"),
            Self::IPV4HINT => Some("ipv4hint"),
            Self::ECH => Some("ech"),
            Self::IPV6HINT => Some("ipv6hint"),
            Self::DOHPATH => Some("dohpath"),
            Self::OHTTP => Some("ohttp"),
            Self::DOCPATH => Some("docpath"),
            Self::PVD => Some("pvd"),
            _ => None,
        }
    }
}

impl From<u16> for SvcParamKey {
    #[inline]
    fn from(v: u16) -> Self {
        Self(v)
    }
}

impl From<SvcParamKey> for u16 {
    #[inline]
    fn from(v: SvcParamKey) -> Self {
        v.0
    }
}

impl Display for SvcParamKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.pad(name),
            None => {
                let mut buf = arrayvec::ArrayString::<16>::new();
                write!(&mut buf, "key{}", self.0)?;
                f.pad(buf.as_str())
            }
        }
    }
}

/// A service parameter of an `SVCB` or `HTTPS` record.
///
/// A parameter whose key has a constant in [`SvcParamKey`] holds its value in the format that the
/// key defines. A parameter of any other key is [`SvcParam::Unknown`].
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
#[non_exhaustive]
pub enum SvcParam {
    /// The keys that a client must recognize to use the record, at least one, in increasing
    /// order. [RFC 9460 section 8](https://www.rfc-editor.org/rfc/rfc9460.html#section-8)
    Mandatory(Vec<SvcParamKey>),

    /// The ALPN protocol identifiers that the endpoint supports, at least one.
    /// [RFC 9460 section 7.1](https://www.rfc-editor.org/rfc/rfc9460.html#section-7.1)
    Alpn(Vec<Vec<u8>>),

    /// The endpoint does not support the default ALPN protocol identifiers of the scheme.
    /// [RFC 9460 section 7.1](https://www.rfc-editor.org/rfc/rfc9460.html#section-7.1)
    NoDefaultAlpn,

    /// The port of the endpoint.
    /// [RFC 9460 section 7.2](https://www.rfc-editor.org/rfc/rfc9460.html#section-7.2)
    Port(u16),

    /// IPv4 addresses of the endpoint, at least one.
    /// [RFC 9460 section 7.3](https://www.rfc-editor.org/rfc/rfc9460.html#section-7.3)
    Ipv4Hint(Vec<Ipv4Addr>),

    /// The ECHConfigList of TLS Encrypted Client Hello, with its length prefix. The ECHConfig
    /// structures in it are not checked.
    /// [RFC 9848 section 3](https://www.rfc-editor.org/rfc/rfc9848.html#section-3)
    Ech(Vec<u8>),

    /// IPv6 addresses of the endpoint, at least one.
    /// [RFC 9460 section 7.3](https://www.rfc-editor.org/rfc/rfc9460.html#section-7.3)
    Ipv6Hint(Vec<Ipv6Addr>),

    /// The relative URI Template of DNS over HTTPS, in UTF-8; this is not checked.
    /// [RFC 9461 section 5](https://www.rfc-editor.org/rfc/rfc9461.html#section-5)
    DohPath(Vec<u8>),

    /// The endpoint is an Oblivious HTTP target.
    /// [RFC 9540 section 4](https://www.rfc-editor.org/rfc/rfc9540.html#section-4)
    Ohttp,

    /// The segments of the path of DNS over CoAP, each at least one octet, none for the root
    /// path.
    /// [RFC 9953 section 3](https://www.rfc-editor.org/rfc/rfc9953.html#section-3)
    DocPath(Vec<Vec<u8>>),

    /// The endpoint supports the discovery of its Provisioning Domain.
    /// [RFC 10088 section 2.1](https://www.rfc-editor.org/rfc/rfc10088.html#section-2.1)
    Pvd,

    /// A parameter whose key has no constant in [`SvcParamKey`].
    Unknown {
        /// The key.
        key: SvcParamKey,

        /// The value.
        value: Vec<u8>,
    },
}

impl SvcParam {
    /// Returns the key.
    pub fn key(&self) -> SvcParamKey {
        match self {
            Self::Mandatory(_) => SvcParamKey::MANDATORY,
            Self::Alpn(_) => SvcParamKey::ALPN,
            Self::NoDefaultAlpn => SvcParamKey::NO_DEFAULT_ALPN,
            Self::Port(_) => SvcParamKey::PORT,
            Self::Ipv4Hint(_) => SvcParamKey::IPV4HINT,
            Self::Ech(_) => SvcParamKey::ECH,
            Self::Ipv6Hint(_) => SvcParamKey::IPV6HINT,
            Self::DohPath(_) => SvcParamKey::DOHPATH,
            Self::Ohttp => SvcParamKey::OHTTP,
            Self::DocPath(_) => SvcParamKey::DOCPATH,
            Self::Pvd => SvcParamKey::PVD,
            Self::Unknown { key, .. } => *key,
        }
    }

    fn from_wire(key: SvcParamKey, value: &[u8]) -> Result<Self> {
        Ok(match key {
            SvcParamKey::MANDATORY => Self::Mandatory(Self::keys(value)?),
            SvcParamKey::ALPN => {
                let ids = Self::segments(value)?;
                if ids.is_empty() || ids.iter().any(Vec::is_empty) {
                    return kind::BAD_RECORD_DATA.into();
                }
                Self::Alpn(ids)
            }
            SvcParamKey::NO_DEFAULT_ALPN => Self::empty(value, Self::NoDefaultAlpn)?,
            SvcParamKey::PORT => match <[u8; 2]>::try_from(value) {
                Ok(port) => Self::Port(u16::from_be_bytes(port)),
                Err(_) => return kind::BAD_RECORD_DATA.into(),
            },
            SvcParamKey::IPV4HINT => Self::Ipv4Hint(Self::addresses::<4, _>(value)?),
            SvcParamKey::ECH => Self::Ech(Self::ech_config_list(value)?),
            SvcParamKey::IPV6HINT => Self::Ipv6Hint(Self::addresses::<16, _>(value)?),
            SvcParamKey::DOHPATH => Self::DohPath(value.to_vec()),
            SvcParamKey::OHTTP => Self::empty(value, Self::Ohttp)?,
            SvcParamKey::DOCPATH => {
                let segments = Self::segments(value)?;
                if segments.iter().any(Vec::is_empty) {
                    return kind::BAD_RECORD_DATA.into();
                }
                Self::DocPath(segments)
            }
            SvcParamKey::PVD => Self::empty(value, Self::Pvd)?,
            _ => Self::Unknown {
                key,
                value: value.to_vec(),
            },
        })
    }

    fn check_consistency(params: &[Self]) -> Result<()> {
        let has = |key| params.binary_search_by_key(&key, Self::key).is_ok();
        let mandatory_missing = match params.first() {
            Some(Self::Mandatory(keys)) => !keys.iter().all(|&key| has(key)),
            _ => false,
        };
        if mandatory_missing || (has(SvcParamKey::NO_DEFAULT_ALPN) && !has(SvcParamKey::ALPN)) {
            return kind::BAD_RECORD_DATA.into();
        }
        Ok(())
    }

    fn empty(value: &[u8], param: Self) -> Result<Self> {
        if value.is_empty() {
            Ok(param)
        } else {
            kind::BAD_RECORD_DATA.into()
        }
    }

    fn ech_config_list(value: &[u8]) -> Result<Vec<u8>> {
        match value.split_first_chunk::<2>() {
            Some((len, list))
                if usize::from(u16::from_be_bytes(*len)) == list.len() && list.len() >= 4 =>
            {
                Ok(value.to_vec())
            }
            _ => kind::BAD_RECORD_DATA.into(),
        }
    }

    fn keys(value: &[u8]) -> Result<Vec<SvcParamKey>> {
        let (chunks, rest) = value.as_chunks::<2>();
        if chunks.is_empty() || !rest.is_empty() {
            return kind::BAD_RECORD_DATA.into();
        }
        let keys: Vec<SvcParamKey> = chunks
            .iter()
            .map(|c| u16::from_be_bytes(*c).into())
            .collect();
        if keys[0] == SvcParamKey::MANDATORY || keys.windows(2).any(|w| w[0] >= w[1]) {
            return kind::BAD_RECORD_DATA.into();
        }
        Ok(keys)
    }

    fn segments(mut value: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut segments = Vec::new();
        while let Some((&len, rest)) = value.split_first() {
            let Some((segment, rest)) = rest.split_at_checked(len as usize) else {
                return kind::BAD_RECORD_DATA.into();
            };
            segments.push(segment.to_vec());
            value = rest;
        }
        Ok(segments)
    }

    fn addresses<const N: usize, A: From<[u8; N]>>(value: &[u8]) -> Result<Vec<A>> {
        let (chunks, rest) = value.as_chunks::<N>();
        if chunks.is_empty() || !rest.is_empty() {
            return kind::BAD_RECORD_DATA.into();
        }
        Ok(chunks.iter().map(|c| A::from(*c)).collect())
    }
}

/// Service binding.
///
/// [RFC 9460 section 2.2](https://www.rfc-editor.org/rfc/rfc9460.html#section-2.2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Svcb {
    /// The priority of the record, lowest first. Priority 0 makes the record an alias
    /// (AliasMode), whose parameters a client ignores.
    pub priority: u16,

    /// The domain name of the alias target, or of the alternative endpoint.
    pub target: Name,

    /// The parameters, in strictly increasing order of their keys. Every key that `mandatory`
    /// lists is present, and `no-default-alpn` comes with `alpn`.
    pub params: Vec<SvcParam>,
}

rr_data!(Svcb, Type::SVCB);

impl RrDataReader<Svcb> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Svcb> {
        let priority = self.u16_be()?;
        let target = self.read()?;
        let mut params: Vec<SvcParam> = Vec::new();
        while !self.is_empty() {
            let key = SvcParamKey::from(self.u16_be()?);
            let len = self.u16_be()? as usize;
            let value = self.slice(len)?;
            if params.last().is_some_and(|last| last.key() >= key) {
                return kind::BAD_RECORD_DATA.into();
            }
            params.push(SvcParam::from_wire(key, value)?);
        }
        SvcParam::check_consistency(&params)?;
        Ok(Svcb {
            priority,
            target,
            params,
        })
    }
}

/// HTTPS service binding, the `SVCB`-compatible type of the `http` and `https` schemes.
///
/// [RFC 9460 section 9](https://www.rfc-editor.org/rfc/rfc9460.html#section-9)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Https {
    /// The priority of the record, lowest first. Priority 0 makes the record an alias
    /// (AliasMode), whose parameters a client ignores.
    pub priority: u16,

    /// The domain name of the alias target, or of the alternative endpoint.
    pub target: Name,

    /// The parameters, in strictly increasing order of their keys. Every key that `mandatory`
    /// lists is present, and `no-default-alpn` comes with `alpn`.
    pub params: Vec<SvcParam>,
}

rr_data!(Https, Type::HTTPS);

impl RrDataReader<Https> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Https> {
        let Svcb {
            priority,
            target,
            params,
        } = self.read_rr_data(rd_len)?;
        Ok(Https {
            priority,
            target,
            params,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    // Every buffer below carries the bytes of a valid SVCB record past the
    // rdata length under test, standing for the record that follows in a
    // message. A parser that ignores the rdata length would read them. The
    // first record is in ServiceMode with a parameter of every key that has a
    // constant, and one of a private key. The second is in AliasMode.
    const NEXT: &[u8] = b"\x00\x01\x03svc\x07example\x03com\x00\x00\x00\x00\x04\x00\x01\x00\x04\
                          \x00\x01\x00\x06\x02h2\x02h3\x00\x02\x00\x00\x00\x03\x00\x02\x20\xfb\x00\
                          \x04\x00\x08\xc0\x00\x02\x01\xc0\x00\x02\x02\x00\x05\x00\x06\x00\x04ech!\
                          \x00\x06\x00\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
                          \x00\x01\x00\x07\x00\x10/dns-query{?dns}\x00\x08\x00\x00\x00\x0a\x00\x04\
                          \x03dns\x00\x0b\x00\x00\xff\x00\x00\x07private\x00\x00\x05alias\x07examp\
                          le\x03net\x00";

    // Parses the SVCB data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Svcb> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The rdata of a ServiceMode record with the root as its target and the
    // parameters params, each a key and a value.
    fn rdata(params: &[(u16, &[u8])]) -> Vec<u8> {
        let mut rdata = vec![0x00, 0x01, 0x00];
        for (key, value) in params {
            rdata.extend_from_slice(&key.to_be_bytes());
            rdata.extend_from_slice(&(value.len() as u16).to_be_bytes());
            rdata.extend_from_slice(value);
        }
        rdata
    }

    // Parses the parameters of the record that rdata builds from params.
    fn read_params(params: &[(u16, &[u8])]) -> Result<Vec<SvcParam>> {
        let rdata = rdata(params);
        read(&rdata, rdata.len()).map(|svcb| svcb.params)
    }

    // An rdata of length 0 has no room for the priority.
    #[test]
    fn test_empty_rdata() {
        assert!(matches!(read(NEXT, 0), Err(e) if e.kind() == kind::END_OF_WINDOW));
    }

    // Every parameter of the first record takes the variant of its key, with
    // the value parsed in the format of the key.
    #[test]
    fn test_service_mode() {
        // the first record is 136 octets long
        let svcb = read(NEXT, 136).expect("failed to read SVCB record data");
        assert_eq!(
            svcb,
            Svcb {
                priority: 1,
                target: Name::from_str("svc.example.com.").unwrap(),
                params: vec![
                    SvcParam::Mandatory(vec![SvcParamKey::ALPN, SvcParamKey::IPV4HINT]),
                    SvcParam::Alpn(vec![b"h2".to_vec(), b"h3".to_vec()]),
                    SvcParam::NoDefaultAlpn,
                    SvcParam::Port(8443),
                    SvcParam::Ipv4Hint(vec![
                        Ipv4Addr::new(192, 0, 2, 1),
                        Ipv4Addr::new(192, 0, 2, 2),
                    ]),
                    SvcParam::Ech(b"\x00\x04ech!".to_vec()),
                    SvcParam::Ipv6Hint(vec![Ipv6Addr::from_str("2001:db8::1").unwrap()]),
                    SvcParam::DohPath(b"/dns-query{?dns}".to_vec()),
                    SvcParam::Ohttp,
                    SvcParam::DocPath(vec![b"dns".to_vec()]),
                    SvcParam::Pvd,
                    SvcParam::Unknown {
                        key: SvcParamKey::from(65280),
                        value: b"private".to_vec(),
                    },
                ],
            }
        );
    }

    // A record in AliasMode has priority 0, and here no parameters.
    #[test]
    fn test_alias_mode() {
        // the second record starts at offset 136 and is 21 octets long
        let svcb = read(&NEXT[136..], 21).expect("failed to read SVCB record data");
        assert_eq!(
            svcb,
            Svcb {
                priority: 0,
                target: Name::from_str("alias.example.net.").unwrap(),
                params: Vec::new(),
            }
        );
    }

    // An rdata that ends with the target holds no parameters, and none of the
    // octets past it are read.
    #[test]
    fn test_target_ends_with_rdata() {
        // the target of the first record ends at offset 19
        let svcb = read(NEXT, 19).expect("failed to read SVCB record data");
        assert_eq!(svcb.target, Name::from_str("svc.example.com.").unwrap());
        assert!(svcb.params.is_empty());
    }

    // An rdata that ends inside a parameter leaves it without its length or
    // without all of its value.
    #[test]
    fn test_param_past_rdata() {
        // the last parameter of the first record starts at offset 125, and its
        // value at offset 129
        for rd_len in [127, 128, 135] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // Simulates parameters whose keys are not in strictly increasing order: a
    // key below the one before it, and a key repeated.
    #[test]
    fn test_keys_out_of_order() {
        // port before alpn
        let res = read_params(&[(3, b"\x01\xbb"), (1, b"\x02h2")]);
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA));

        // port twice
        let res = read_params(&[(3, b"\x01\xbb"), (3, b"\x01\xbb")]);
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA));
    }

    // Simulates a value that does not have the format of its key, for every
    // key with a format to check.
    #[test]
    fn test_bad_values() {
        let bad: &[(u16, &[u8])] = &[
            // mandatory: empty, an odd length, keys out of order, a key
            // repeated, and mandatory listing itself
            (0, b""),
            (0, b"\x00\x01\x00"),
            (0, b"\x00\x04\x00\x01"),
            (0, b"\x00\x01\x00\x01"),
            (0, b"\x00\x00\x00\x01"),
            // alpn: empty, an empty identifier, and an identifier past the
            // value
            (1, b""),
            (1, b"\x02h2\x00"),
            (1, b"\x03h2"),
            // no-default-alpn, ohttp and pvd: not empty
            (2, b"\x00"),
            (8, b"\x00"),
            (11, b"\x00"),
            // port: one octet short and one octet long
            (3, b"\x01"),
            (3, b"\x01\xbb\x00"),
            // ipv4hint and ipv6hint: empty, and a partial address
            (4, b""),
            (4, b"\xc0\x00\x02\x01\xc0"),
            (6, b""),
            (6, &[0x20; 17]),
            // ech: empty, a partial length, a length that does not match
            // the list, and a list shorter than an ECHConfig header
            (5, b""),
            (5, b"\x00"),
            (5, b"\x00\x05ech!"),
            (5, b"\x00\x03ech"),
            // docpath: a segment past the value, and an empty segment
            (10, b"\x04dns"),
            (10, b"\x03dns\x00"),
        ];

        // each fails the record on its own
        for &(key, value) in bad {
            let res = read_params(&[(key, value)]);
            assert!(
                matches!(res, Err(ref e) if e.kind() == kind::BAD_RECORD_DATA),
                "key {key} value {value:?}: {res:?}"
            );
        }
    }

    // Simulates parameters that contradict each other: a key that mandatory
    // lists but the record lacks, and no-default-alpn without alpn. Both fail
    // the record, in AliasMode too.
    #[test]
    fn test_inconsistent_params() {
        // mandatory lists port, which the record lacks
        let res = read_params(&[(0, b"\x00\x03"), (1, b"\x02h2")]);
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA));

        // no-default-alpn without alpn
        let res = read_params(&[(2, b""), (3, b"\x01\xbb")]);
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA));

        // the same in AliasMode, with priority 0
        let mut alias = rdata(&[(2, b"")]);
        alias[1] = 0;
        let res = read(&alias, alias.len());
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA));

        // mandatory with every key it lists, and no-default-alpn with alpn
        let params = read_params(&[
            (0, b"\x00\x01\x00\x03"),
            (1, b"\x02h2"),
            (2, b""),
            (3, b"\x01\xbb"),
        ])
        .expect("failed to read params");
        assert_eq!(params.len(), 4);
    }

    // The URI Template of dohpath is not checked, and the root path of
    // docpath has no segment.
    #[test]
    fn test_unchecked_values() {
        // a URI Template that is not UTF-8, and the root path
        let params = read_params(&[(7, b"\xff"), (10, b"")]).expect("failed to read params");
        assert_eq!(
            params,
            [SvcParam::DohPath(vec![0xff]), SvcParam::DocPath(Vec::new())]
        );
    }

    // The keys with no constant, from drafts, unassigned, private and
    // reserved, keep their values as they are.
    #[test]
    fn test_unknown_keys() {
        let raw: [(u16, &[u8]); 5] = [
            (9, b"\x00\x1d"),
            (12, b""),
            (13, b"\x00"),
            (65280, b"private"),
            (65535, b"reserved"),
        ];

        // a parameter of every such key is Unknown with its key and value
        let params = read_params(&raw).expect("failed to read params");
        let expected: Vec<_> = raw
            .iter()
            .map(|&(key, value)| SvcParam::Unknown {
                key: SvcParamKey::from(key),
                value: value.to_vec(),
            })
            .collect();
        assert_eq!(params, expected);
    }

    // SvcParam::key returns the key of each parameter, the keys with
    // constants and a private one.
    #[test]
    fn test_param_key() {
        let svcb = read(NEXT, 136).expect("failed to read SVCB record data");
        let keys: Vec<u16> = svcb.params.iter().map(|p| p.key().value()).collect();
        assert_eq!(keys, [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 65280]);
    }

    // HTTPS has the format of SVCB: the first record reads with the same
    // fields, and its malformed forms fail the same way.
    #[test]
    fn test_https() {
        // the first record of NEXT read as both types
        let svcb = read(NEXT, 136).expect("failed to read SVCB record data");
        let https: Https = Cursor::new(NEXT)
            .read_rdata(136)
            .expect("failed to read HTTPS record data");
        assert_eq!(https.priority, svcb.priority);
        assert_eq!(https.target, svcb.target);
        assert_eq!(https.params, svcb.params);

        // an rdata cut inside a parameter, and parameters out of order
        let res: Result<Https> = Cursor::new(NEXT).read_rdata(135);
        assert!(matches!(res, Err(e) if e.kind() == kind::END_OF_WINDOW));
        let bad = rdata(&[(3, b"\x01\xbb"), (1, b"\x02h2")]);
        let res: Result<Https> = Cursor::new(&bad).read_rdata(bad.len());
        assert!(matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA));
    }

    // The key converts from and to u16, has the name of its constant, and
    // displays as its name, or as key followed by the number when no constant
    // names it.
    #[test]
    fn test_svc_param_key() {
        // conversions
        assert_eq!(SvcParamKey::from(3), SvcParamKey::PORT);
        assert_eq!(u16::from(SvcParamKey::DOHPATH), 7);
        assert_eq!(SvcParamKey::from(65280).value(), 65280);

        // the names of the constants
        let names = [
            (SvcParamKey::MANDATORY, "mandatory"),
            (SvcParamKey::ALPN, "alpn"),
            (SvcParamKey::NO_DEFAULT_ALPN, "no-default-alpn"),
            (SvcParamKey::PORT, "port"),
            (SvcParamKey::IPV4HINT, "ipv4hint"),
            (SvcParamKey::ECH, "ech"),
            (SvcParamKey::IPV6HINT, "ipv6hint"),
            (SvcParamKey::DOHPATH, "dohpath"),
            (SvcParamKey::OHTTP, "ohttp"),
            (SvcParamKey::DOCPATH, "docpath"),
            (SvcParamKey::PVD, "pvd"),
        ];
        for (key, name) in names {
            assert_eq!(key.name(), Some(name));
            assert_eq!(key.to_string(), name);
        }

        // a key without a constant
        assert_eq!(SvcParamKey::from(9).name(), None);
        assert_eq!(SvcParamKey::from(9).to_string(), "key9");
        assert_eq!(SvcParamKey::from(65535).to_string(), "key65535");

        // width and alignment apply to both forms
        assert_eq!(format!("{:>6}|", SvcParamKey::PORT), "  port|");
        assert_eq!(format!("{:<6}|", SvcParamKey::from(9)), "key9  |");
    }
}
