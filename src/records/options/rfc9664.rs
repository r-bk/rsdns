use crate::{
    Result,
    bytes::Cursor,
    records::{
        EdnsOptionCode,
        options::{OptionData, private::OptionDataBase},
    },
};

/// Lease durations, the data of the Update Lease option.
///
/// A client asks in it how long the records that a DNS UPDATE adds are kept, and the server
/// answers with the durations it grants.
///
/// [RFC 9664 section 4](https://www.rfc-editor.org/rfc/rfc9664.html#section-4)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct UpdateLease {
    /// The lease of the records, in seconds.
    pub lease: u32,

    /// The lease of the KEY records, in seconds, or `None` when the option leaves it out and
    /// `lease` applies to the KEY records too.
    pub key_lease: Option<u32>,
}

impl UpdateLease {
    /// The option code as associated constant.
    pub const CODE: EdnsOptionCode = EdnsOptionCode::UPDATE_LEASE;
}

impl OptionDataBase for UpdateLease {
    fn from_cursor(c: &mut Cursor<'_>) -> Result<Self> {
        let lease = c.u32_be()?;
        let key_lease = if c.is_empty() {
            None
        } else {
            Some(c.u32_be()?)
        };
        Ok(Self { lease, key_lease })
    }
}

impl OptionData for UpdateLease {
    const CODE: EdnsOptionCode = Self::CODE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{errors::kind, records::EdnsOption};

    // Reads the data of an Update Lease option.
    fn read(data: &[u8]) -> Result<UpdateLease> {
        EdnsOption {
            code: EdnsOptionCode::UPDATE_LEASE,
            data,
        }
        .data_as()
    }

    // Reads the leases of an Update Lease option. Simulates the 4-octet
    // variant with a lease of two hours, and the 8-octet variant that adds
    // a KEY lease of a week.
    #[test]
    fn test_update_lease() {
        let cases: [(&[u8], u32, Option<u32>); 2] = [
            (b"\x00\x00\x1c\x20", 7200, None),
            (b"\x00\x00\x1c\x20\x00\x09\x3a\x80", 7200, Some(604800)),
        ];
        for (data, lease, key_lease) in cases {
            // read the option and compare the leases
            let ul = read(data).expect("failed to read the option");
            assert_eq!(ul.lease, lease);
            assert_eq!(ul.key_lease, key_lease);
        }
    }

    // Refuses Update Lease data of other than 4 or 8 octets. Simulates no
    // data, a lease cut short, a KEY lease cut short, and an octet past the
    // KEY lease.
    #[test]
    fn test_malformed() {
        for len in [0, 3, 5, 7] {
            // data that ends inside a lease
            let err = read(&vec![0u8; len]).expect_err("short data is read");
            assert_eq!(err.kind(), kind::END_OF_WINDOW, "length {len}");
        }

        // data longer than both leases
        let err = read(&[0u8; 9]).expect_err("long data is read");
        assert_eq!(err.kind(), kind::CURSOR_WINDOW);
    }
}
