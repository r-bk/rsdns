use super::rfc4034::read_type_bit_maps;
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// The flags of a CSYNC record.
///
/// It holds any value. The constants name the flags that a published RFC assigns in the IANA
/// [Child Synchronization (CSYNC) Flags](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#csync-flags)
/// registry. It displays as a number.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct CsyncFlags(u16);

impl CsyncFlags {
    /// The immediate flag (mask `0x0001`).
    pub const IMMEDIATE: Self = Self(0x0001);

    /// The soaminimum flag (mask `0x0002`).
    pub const SOAMINIMUM: Self = Self(0x0002);

    /// Returns the immediate flag, which asks the parent to process the record without waiting
    /// for a manual step.
    #[inline]
    pub const fn immediate(self) -> bool {
        self.contains(Self::IMMEDIATE)
    }

    /// Returns the soaminimum flag, which asks the parent to act only on data of a child zone
    /// whose SOA serial is, in serial number arithmetic
    /// ([RFC 1982](https://www.rfc-editor.org/rfc/rfc1982.html)), not less than the one in the
    /// record.
    #[inline]
    pub const fn soaminimum(self) -> bool {
        self.contains(Self::SOAMINIMUM)
    }
}

bit_flags!(CsyncFlags, u16);

/// Child-to-parent synchronization.
///
/// [RFC 7477 section 2.1.1](https://www.rfc-editor.org/rfc/rfc7477.html#section-2.1.1)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Csync {
    /// A copy of the SOA serial of the child zone, which counts only when `flags` sets the
    /// soaminimum flag.
    pub soa_serial: u32,

    /// The flags.
    pub flags: CsyncFlags,

    /// The types of the records that the parent should copy from the child zone, in increasing
    /// order, as the Type Bit Map field lists them; there may be none.
    pub types: Vec<Type>,
}

rr_data!(Csync, Type::CSYNC);

impl RrDataReader<Csync> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Csync> {
        let soa_serial = self.u32_be()?;
        let flags = self.u16_be()?.into();
        let types = read_type_bit_maps(self)?;
        Ok(Csync {
            soa_serial,
            flags,
            types,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The CSYNC rdata of 66 3 A NS AAAA, the example of RFC 7477 section
    // 2.1.3, followed by the bytes of a valid bitmap, standing for the record
    // that follows in a message. A parser that ignores the rdata length would
    // read them.
    const NEXT: &[u8] = b"\x00\x00\x00\x42\x00\x03\x00\x04\x60\x00\x00\x08\x01\x01\x80";

    // The length of the CSYNC rdata at the start of NEXT.
    const CSYNC_LEN: usize = 12;

    // Parses the CSYNC data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Csync> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The serial, the flags and the types take the octets up to the rdata
    // length, and none of the octets past it.
    #[test]
    fn test_csync() {
        let csync = read(NEXT, CSYNC_LEN).expect("failed to read CSYNC record data");
        assert_eq!(
            csync,
            Csync {
                soa_serial: 66,
                flags: CsyncFlags::from(3),
                types: vec![Type::A, Type::NS, Type::AAAA],
            }
        );
        assert!(csync.flags.immediate());
        assert!(csync.flags.soaminimum());
    }

    // A record without a bitmap reads with no types, as BIND reads it.
    #[test]
    fn test_csync_no_types() {
        let csync = read(NEXT, 6).expect("failed to read CSYNC record data");
        assert!(csync.types.is_empty());
    }

    // Each flag reads only its own bit.
    #[test]
    fn test_csync_flags() {
        // (flags, immediate, soaminimum)
        for (flags, immediate, soaminimum) in
            [(0, false, false), (1, true, false), (2, false, true)]
        {
            let flags = CsyncFlags::from(flags);
            assert_eq!(flags.immediate(), immediate);
            assert_eq!(flags.soaminimum(), soaminimum);
        }
    }

    // An rdata that ends before the bitmap, or inside it, fails.
    #[test]
    fn test_csync_truncated() {
        for rd_len in [0, 3, 5, 7, CSYNC_LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }

    // A bitmap that breaks the rules of RFC 4034 section 4.1.2 fails, as for
    // an NSEC record.
    #[test]
    fn test_csync_bad_bitmap() {
        // a window of length 0 after the serial and the flags
        let rdata = b"\x00\x00\x00\x42\x00\x03\x00\x00";
        assert!(matches!(read(rdata, 8), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
    }
}
