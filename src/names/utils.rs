use crate::{Error, Result, constants::DOMAIN_NAME_LABEL_MAX_LENGTH};

pub fn check_label_bytes(label: &[u8]) -> Result<()> {
    if label.is_empty() {
        return Err(Error::DomainNameLabelIsEmpty);
    }

    let len = label.len();

    if len > DOMAIN_NAME_LABEL_MAX_LENGTH {
        return Err(Error::DomainNameLabelTooLong(len));
    }

    for b in label.iter() {
        if !(b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return Err(Error::DomainNameLabelInvalidChar(
                "domain name label invalid character",
                *b,
            ));
        }
    }

    // the slice is not empty (checked at the top of the function)
    // so it is sound to access it unchecked at the first and last bytes
    unsafe {
        let fc = label.get_unchecked(0);
        if *fc == b'-' {
            return Err(Error::DomainNameLabelInvalidChar(
                "domain name label first character is '-'",
                *fc,
            ));
        }

        let lc = label.get_unchecked(len - 1);
        if *lc == b'-' {
            return Err(Error::DomainNameLabelInvalidChar(
                "domain name label last character is '-'",
                *lc,
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_label() {
        let res = check_label_bytes(b"");
        assert!(matches!(res, Err(Error::DomainNameLabelIsEmpty)));

        let malformed: &[(&[u8], u8)] = &[(b"-abel", b'-')];

        for (m, c) in malformed {
            let res = check_label_bytes(m);
            assert!(matches!(
                res,
                Err(Error::DomainNameLabelInvalidChar(
                    "domain name label first character is '-'",
                    v
                )) if v == *c
            ));
        }

        let malformed: &[(&[u8], u8)] = &[(b"label-", b'-')];

        for (m, c) in malformed {
            let res = check_label_bytes(m);
            assert!(matches!(
                res,
                Err(Error::DomainNameLabelInvalidChar(
                    "domain name label last character is '-'",
                    v
                )) if v == *c
            ));
        }

        let invalid_char: &[(&[u8], u8)] = &[(b"la.el", b'.'), (b"\tabel", b'\t')];
        for (ic, c) in invalid_char {
            let res = check_label_bytes(ic);
            assert!(matches!(
                res,
                Err(Error::DomainNameLabelInvalidChar("domain name label invalid character", v)) if v == *c
            ));
        }

        let l_64 = "a".repeat(64);
        let too_large = &[l_64.as_bytes()];
        for tl in too_large {
            let res = check_label_bytes(tl);
            assert!(matches!(res, Err(Error::DomainNameLabelTooLong(l)) if l == tl.len()));
        }

        let l_63 = "a".repeat(63);
        let good: &[&[u8]] = &[b"label", b"labe1", b"1abel", l_63.as_bytes()];
        for g in good {
            assert!(check_label_bytes(g).is_ok());
        }
    }
}
