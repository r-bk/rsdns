use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

const EQUATOR: u32 = 1 << 31;
const PRIME_MERIDIAN: u32 = 1 << 31;
const MAS_PER_DEGREE: u32 = 3_600_000;

/// Location information.
///
/// It holds the fields of version 0 of the format, the only version that RFC 1876 defines. A
/// record of another version fails to read.
///
/// [RFC 1876 section 2](https://www.rfc-editor.org/rfc/rfc1876.html#section-2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Loc {
    /// The diameter of a sphere enclosing the described entity, in centimeters.
    ///
    /// The high four bits are a base and the low four bits a power of ten by which to
    /// multiply it, each from 0 to 9: `0x12` is `1e2` centimeters, 1 meter. A base of zero has
    /// an exponent of zero.
    pub size: u8,

    /// The diameter of the horizontal circle of error, in centimeters, in the representation of
    /// `size`.
    pub horizontal_precision: u8,

    /// The total potential vertical error, in centimeters, in the representation of `size`.
    pub vertical_precision: u8,

    /// The latitude of the center of the sphere, in thousandths of a second of arc.
    ///
    /// 2<sup>31</sup> is the equator, and greater values are north latitudes. It lies within
    /// 90 degrees of the equator.
    pub latitude: u32,

    /// The longitude of the center of the sphere, in thousandths of a second of arc.
    ///
    /// 2<sup>31</sup> is the prime meridian, and greater values are east longitudes. It lies
    /// within 180 degrees of the prime meridian.
    pub longitude: u32,

    /// The altitude of the center of the sphere, in centimeters, from a base of 100,000 meters
    /// below the WGS 84 reference spheroid.
    pub altitude: u32,
}

rr_data!(Loc, Type::LOC);

impl Loc {
    fn precision(c: &mut Cursor<'_>) -> Result<u8> {
        let v = c.u8()?;
        let (base, exponent) = (v >> 4, v & 0x0f);
        if base > 9 || exponent > 9 || (base == 0 && exponent != 0) {
            return kind::BAD_RECORD_DATA.into();
        }
        Ok(v)
    }

    fn angle(c: &mut Cursor<'_>, zero: u32, degrees: u32) -> Result<u32> {
        let v = c.u32_be()?;
        if v.abs_diff(zero) > degrees * MAS_PER_DEGREE {
            return kind::BAD_RECORD_DATA.into();
        }
        Ok(v)
    }
}

impl RrDataReader<Loc> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Loc> {
        if self.u8()? != 0 {
            return kind::BAD_RECORD_DATA.into();
        }
        Ok(Loc {
            size: Loc::precision(self)?,
            horizontal_precision: Loc::precision(self)?,
            vertical_precision: Loc::precision(self)?,
            latitude: Loc::angle(self, EQUATOR, 90)?,
            longitude: Loc::angle(self, PRIME_MERIDIAN, 180)?,
            altitude: self.u32_be()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The LOC rdata of the example of RFC 1876 section 4,
    // 42 21 54 N 71 06 18 W -24m 30m, with the default horizontal and vertical
    // precisions of 10000m and 10m, followed by one more octet, so that an
    // rdata length of 17 reaches past the altitude.
    const LOC_NEXT: &[u8] = b"\x00\x33\x16\x13\x89\x17\x2d\xd0\x70\xbe\x15\xf0\x00\x98\x8d\x20\x00";

    // Parses the LOC data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Loc> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // Parses the LOC data of rdata.
    fn read_all(rdata: &[u8]) -> Result<Loc> {
        read(rdata, rdata.len())
    }

    // The fields take the 16 octets of the rdata, and none of the octets past
    // it.
    #[test]
    fn test_loc() {
        let loc = read(LOC_NEXT, 16).expect("failed to read LOC record data");
        assert_eq!(
            loc,
            Loc {
                size: 0x33,
                horizontal_precision: 0x16,
                vertical_precision: 0x13,
                latitude: EQUATOR + ((42 * 60 + 21) * 60 + 54) * 1000,
                longitude: PRIME_MERIDIAN - ((71 * 60 + 6) * 60 + 18) * 1000,
                altitude: 10_000_000 - 2400,
            }
        );
    }

    // An rdata shorter than 16 octets fails, and so does one longer.
    #[test]
    fn test_loc_length() {
        // the rdata ends inside the altitude
        assert!(matches!(read(LOC_NEXT, 15), Err(e) if e.kind() == kind::END_OF_WINDOW));

        // the rdata holds an octet past the altitude
        assert!(matches!(read(LOC_NEXT, 17), Err(e) if e.kind() == kind::CURSOR_WINDOW));
    }

    // A version other than 0 fails, whatever follows it.
    #[test]
    fn test_loc_version() {
        // version 1 with the fields of version 0, and version 1 alone
        for rdata in [
            &b"\x01\x33\x16\x13\x89\x17\x2d\xd0\x70\xbe\x15\xf0\x00\x98\x8d\x20"[..],
            b"\x01",
        ] {
            assert!(matches!(read_all(rdata), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
        }
    }

    // A size or precision with a base or an exponent above 9, or with a base
    // of 0 and an exponent other than 0, fails, while 0x00 and 0x99 read.
    #[test]
    fn test_loc_precision() {
        // (the octet, whether it reads)
        let cases = [
            (0x00, true),
            (0x10, true),
            (0x99, true),
            (0x01, false),
            (0x0a, false),
            (0x1a, false),
            (0xa0, false),
            (0xf1, false),
        ];
        for (octet, valid) in cases {
            // the octet as the size, as the horizontal and as the vertical precision
            for pos in 1..4 {
                let mut rdata = LOC_NEXT[..16].to_vec();
                rdata[pos] = octet;
                let res = read_all(&rdata);
                if valid {
                    let loc = res.expect("failed to read LOC record data");
                    assert_eq!(
                        [loc.size, loc.horizontal_precision, loc.vertical_precision],
                        rdata[1..4]
                    );
                } else {
                    assert!(
                        matches!(res, Err(e) if e.kind() == kind::BAD_RECORD_DATA),
                        "octet {octet:#04x} at {pos}"
                    );
                }
            }
        }
    }

    // A latitude up to 90 degrees from the equator and a longitude up to 180
    // degrees from the prime meridian read, and any farther one fails.
    #[test]
    fn test_loc_angles() {
        // (the offset of the angle, its limit in degrees)
        for (pos, degrees) in [(4, 90), (8, 180)] {
            let limit = degrees * MAS_PER_DEGREE;

            // (the angle, whether it reads)
            let cases = [
                ((1 << 31) - limit, true),
                ((1 << 31) + limit, true),
                ((1 << 31) - limit - 1, false),
                ((1 << 31) + limit + 1, false),
                (0, false),
                (u32::MAX, false),
            ];
            for (angle, valid) in cases {
                let mut rdata = LOC_NEXT[..16].to_vec();
                rdata[pos..pos + 4].copy_from_slice(&u32::to_be_bytes(angle));
                let res = read_all(&rdata);
                assert_eq!(res.is_ok(), valid, "angle {angle} at {pos}");
                if let Err(e) = res {
                    assert_eq!(e.kind(), kind::BAD_RECORD_DATA);
                }
            }
        }
    }

    // Any altitude reads.
    #[test]
    fn test_loc_altitude() {
        for altitude in [0, u32::MAX] {
            let mut rdata = LOC_NEXT[..16].to_vec();
            rdata[12..16].copy_from_slice(&u32::to_be_bytes(altitude));
            let loc = read_all(&rdata).expect("failed to read LOC record data");
            assert_eq!(loc.altitude, altitude);
        }
    }
}
