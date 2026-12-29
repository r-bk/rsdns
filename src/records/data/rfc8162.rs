use super::rfc6698::{Tlsa, TlsaCertificateUsage, TlsaMatchingType, TlsaSelector};
use crate::{
    Result,
    bytes::{Cursor, RrDataReader},
    records::Type,
};

/// S/MIME certificate association.
///
/// It has the format of [`Tlsa`], and associates a certificate with an email address rather
/// than with a TLS server.
///
/// [RFC 8162 section 2](https://www.rfc-editor.org/rfc/rfc8162.html#section-2)
#[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
pub struct Smimea {
    /// How the association applies to the certificate of the email address.
    pub certificate_usage: TlsaCertificateUsage,

    /// Which part of the certificate is matched.
    pub selector: TlsaSelector,

    /// How `association_data` is presented.
    pub matching_type: TlsaMatchingType,

    /// The certificate association data, at least one octet.
    /// Its length depends on `matching_type`; this is not checked.
    pub association_data: Vec<u8>,
}

rr_data!(Smimea, Type::SMIMEA);

impl RrDataReader<Smimea> for Cursor<'_> {
    fn read_rr_data(&mut self, rd_len: usize) -> Result<Smimea> {
        let Tlsa {
            certificate_usage,
            selector,
            matching_type,
            association_data,
        } = self.read_rr_data(rd_len)?;
        Ok(Smimea {
            certificate_usage,
            selector,
            matching_type,
            association_data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::kind;

    // An SMIMEA record reads as the TLSA record of the same bytes, and fails
    // where it fails.
    #[test]
    fn test_smimea_reads_as_tlsa() {
        // association data of 2 octets
        let rdata = b"\x03\x01\x01\x01\x02";
        let smimea: Smimea = Cursor::new(rdata)
            .read_rdata(rdata.len())
            .expect("failed to read SMIMEA record data");
        let tlsa: Tlsa = Cursor::new(rdata)
            .read_rdata(rdata.len())
            .expect("failed to read TLSA record data");
        assert_eq!(
            (
                smimea.certificate_usage,
                smimea.selector,
                smimea.matching_type,
                smimea.association_data
            ),
            (
                tlsa.certificate_usage,
                tlsa.selector,
                tlsa.matching_type,
                tlsa.association_data
            )
        );

        // a record without association data
        let rdata = b"\x03\x01\x01";
        let res: Result<Smimea> = Cursor::new(rdata).read_rdata(rdata.len());
        assert!(matches!(res, Err(e) if e.kind() == kind::END_OF_WINDOW));
    }
}
