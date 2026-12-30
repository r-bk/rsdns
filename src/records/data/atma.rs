use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    errors::kind,
    records::Type,
};

/// The address of an ATMA record.
///
/// [AF-DANS-0152.000 section 4.3](https://www.broadband-forum.org/download/af-dans-0152.000.pdf)
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
#[non_exhaustive]
pub enum AtmaAddress {
    /// An ATM end system address, format 0: the preferred binary encoding of an ISO NSAP
    /// address; the encoding is not checked.
    Aesa(Vec<u8>),
    /// An E.164 number, format 1: its digits as IA5 characters, in the order of a numeric
    /// keypad; this is not checked.
    E164(Vec<u8>),
}

impl AtmaAddress {
    /// Returns the format of the address: 0 for an ATM end system address and 1 for an E.164
    /// number.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::data::AtmaAddress;
    /// assert_eq!(AtmaAddress::Aesa(vec![0x39; 20]).format(), 0);
    /// assert_eq!(AtmaAddress::E164(b"3584001234567".to_vec()).format(), 1);
    /// ```
    pub fn format(&self) -> u8 {
        match self {
            Self::Aesa(_) => 0,
            Self::E164(_) => 1,
        }
    }
}

/// ATM address.
///
/// [AF-DANS-0152.000 section 4.3](https://www.broadband-forum.org/download/af-dans-0152.000.pdf),
/// the ATM Name System of the ATM Forum, which IANA cites
#[derive(Clone, Eq, PartialEq, Hash, Debug, Ord, PartialOrd)]
pub struct Atma {
    /// The ATM address of the owner, at least one octet.
    pub address: AtmaAddress,
}

rr_data!(Atma, Type::ATMA);

impl RrDataReader<Atma> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Atma> {
        let format = self.u8()?;
        if self.is_empty() {
            return kind::END_OF_BUFFER.into();
        }
        let address_len = self.len();
        let address = self.slice(address_len)?.to_vec();
        let address = match format {
            0 => AtmaAddress::Aesa(address),
            1 => AtmaAddress::E164(address),
            _ => return kind::BAD_RECORD_DATA.into(),
        };
        Ok(Atma { address })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The ATMA rdata of the AESA 39.246f.00.0e7c9c.0312.0001.0001.000012345678.00,
    // an example of AF-DANS-0152.000 section 4.6, followed by the bytes of a
    // valid ATMA record, standing for the record that follows in a message.
    // The address runs to the end of the rdata, so a parser that ignores the
    // rdata length would read them as address.
    const ATMA_NEXT: &[u8] = b"\x00\x39\x24\x6f\x00\x0e\x7c\x9c\x03\x12\x00\x01\x00\x01\x00\x00\
        \x12\x34\x56\x78\x00\x01\x31";

    // The length of the ATMA rdata at the start of ATMA_NEXT.
    const ATMA_LEN: usize = 21;

    // Parses the ATMA data of the first rd_len bytes of buf.
    fn read_atma(buf: &[u8], rd_len: usize) -> Result<Atma> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The format and the address take the octets up to the rdata length, and
    // none of the octets past it.
    #[test]
    fn test_atma() {
        let atma = read_atma(ATMA_NEXT, ATMA_LEN).expect("failed to read ATMA record data");
        assert_eq!(
            atma.address,
            AtmaAddress::Aesa(ATMA_NEXT[1..ATMA_LEN].to_vec())
        );
        assert_eq!(atma.address.format(), 0);
    }

    // Format 1 holds the digits of an E.164 number.
    #[test]
    fn test_atma_e164() {
        // +358.400.1234567, the E.164 number of AF-DANS-0152.000 section 4.6
        let atma = read_atma(b"\x013584001234567", 14).expect("failed to read ATMA record data");
        assert_eq!(atma.address, AtmaAddress::E164(b"3584001234567".to_vec()));
        assert_eq!(atma.address.format(), 1);
    }

    // A format other than the two that AF-DANS-0152.000 defines fails.
    #[test]
    fn test_atma_bad_format() {
        assert!(matches!(read_atma(b"\x02\x01", 2), Err(e) if e.kind() == kind::BAD_RECORD_DATA));
    }

    // An rdata without the format, or without the address after it, fails.
    #[test]
    fn test_atma_empty() {
        for rd_len in [0, 1] {
            assert!(
                matches!(read_atma(ATMA_NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW)
            );
        }
    }
}
