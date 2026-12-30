use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// Public wallet address.
///
/// It has the wire format of [`Txt`](crate::records::data::Txt), but keeps its character-strings
/// apart.
///
/// [The template that IANA cites](https://www.iana.org/assignments/dns-parameters/WALLET/wallet-completed-template)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Wallet {
    /// The character-strings of the record, at least one. An application expects two: the
    /// abbreviation of a cryptocurrency, such as `BTC`, and the display form of a wallet
    /// address; this is not checked.
    pub strings: Vec<Vec<u8>>,
}

rr_data!(Wallet, Type::WALLET);

impl RrDataReader<Wallet> for Cursor<'_> {
    fn read_rr_data(&mut self, _rd_len: usize) -> Result<Wallet> {
        let mut strings = Vec::new();
        loop {
            let len = self.u8()? as usize;
            strings.push(self.slice(len)?.to_vec());
            if self.is_empty() {
                break;
            }
        }
        Ok(Wallet { strings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // The WALLET rdata of "BTC" "bc1qexample", followed by the bytes of a
    // valid WALLET record, standing for the record that follows in a message.
    // The strings run to the end of the rdata, so a parser that ignores the
    // rdata length would read them as another string.
    const NEXT: &[u8] = b"\x03BTC\x0bbc1qexample\x03ETH";

    // The length of the WALLET rdata at the start of NEXT.
    const LEN: usize = 16;

    // Parses the WALLET data of the first rd_len bytes of buf.
    fn read(buf: &[u8], rd_len: usize) -> Result<Wallet> {
        Cursor::new(buf).read_rdata(rd_len)
    }

    // The character-strings take the octets up to the rdata length, each one
    // apart, and none of the octets past it.
    #[test]
    fn test_wallet() {
        let wallet = read(NEXT, LEN).expect("failed to read WALLET record data");
        assert_eq!(wallet.strings, [b"BTC".to_vec(), b"bc1qexample".to_vec()]);
    }

    // Empty character-strings are kept, and so is a record of one string.
    #[test]
    fn test_wallet_empty_strings() {
        let wallet = read(b"\x00\x00", 2).expect("failed to read WALLET record data");
        assert_eq!(wallet.strings, [vec![], vec![]]);

        let wallet = read(b"\x03ETH", 4).expect("failed to read WALLET record data");
        assert_eq!(wallet.strings, [b"ETH".to_vec()]);
    }

    // An rdata without a character-string fails, and so does one whose
    // character-string runs past the rdata.
    #[test]
    fn test_wallet_truncated() {
        for rd_len in [0, LEN - 1] {
            assert!(matches!(read(NEXT, rd_len), Err(e) if e.kind() == kind::END_OF_WINDOW));
        }
    }
}
