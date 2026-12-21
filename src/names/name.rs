use crate::{Error, Result, constants::DOMAIN_NAME_MAX_LENGTH};
use std::{
    cmp::Ordering,
    fmt::{self, Debug, Display, Formatter, Write},
    hash::{Hash, Hasher},
    str::FromStr,
};

const INLINE_CAPACITY: usize = 22;

const MAX_LABELS: usize = DOMAIN_NAME_MAX_LENGTH / 2;

const MAX_TEXT_LENGTH: usize = DOMAIN_NAME_MAX_LENGTH - 1;

#[derive(Clone)]
enum Repr {
    Inline { len: u8, buf: [u8; INLINE_CAPACITY] },
    Heap(Box<[u8]>),
}

/// A domain name.
///
/// [Name] holds the name in uncompressed wire format: every label is prefixed by its length, and
/// the name ends with the zero-length label of the root zone. A name of up to 22 bytes in this
/// format is stored inline, a longer one on the heap.
///
/// The text form of a name, written by [Display], is `example.com.`.
/// The trailing period denotes the root zone.
///
/// Domain name max length, as defined in [RFC 1035], is 255 bytes in wire format.
///
/// Names are compared case-insensitively: an ASCII letter matches its other case. Names are
/// ordered in the canonical DNS name order: by labels, starting from the rightmost one.
///
/// Specifications:
///
/// - [RFC 1035 section 2.3.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.1)
/// - [RFC 1035 section 2.3.4](https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.4)
/// - [RFC 1035 section 3.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.1)
/// - [RFC 1101 section 3.1](https://www.rfc-editor.org/rfc/rfc1101.html#section-3.1)
/// - [RFC 2181 section 11](https://www.rfc-editor.org/rfc/rfc2181#section-11)
/// - [RFC 4034 section 6.1](https://www.rfc-editor.org/rfc/rfc4034.html#section-6.1)
///
/// [RFC 1035]: https://www.rfc-editor.org/rfc/rfc1035.html#section-3.1
#[derive(Clone)]
pub struct Name(Repr);

impl Name {
    /// Creates the root domain name.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rsdns::names::Name;
    /// #
    /// let dn = Name::root();
    /// assert!(dn.is_root());
    /// assert_eq!(dn.to_string(), ".");
    /// ```
    pub fn root() -> Self {
        Self::from_wire(&[0])
    }

    fn from_wire(wire: &[u8]) -> Self {
        if wire.len() <= INLINE_CAPACITY {
            let mut buf = [0u8; INLINE_CAPACITY];
            buf[..wire.len()].copy_from_slice(wire);
            Self(Repr::Inline {
                len: wire.len() as u8,
                buf,
            })
        } else {
            Self(Repr::Heap(Box::from(wire)))
        }
    }

    /// Checks if this is the root domain name.
    #[inline]
    pub fn is_root(&self) -> bool {
        self.as_wire() == [0]
    }

    /// Returns the domain name in uncompressed wire format.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rsdns::names::Name;
    /// # use std::str::FromStr;
    /// #
    /// # fn foo() -> Result<(), Box<dyn std::error::Error>> {
    /// #
    /// let dn = Name::from_str("example.com")?;
    /// assert_eq!(dn.as_wire(), b"\x07example\x03com\x00");
    /// #
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    #[inline]
    pub fn as_wire(&self) -> &[u8] {
        match &self.0 {
            Repr::Inline { len, buf } => &buf[..*len as usize],
            Repr::Heap(b) => b,
        }
    }

    /// Returns an iterator over the labels of the domain name, from left to right.
    ///
    /// The zero-length label of the root zone is not returned.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rsdns::names::Name;
    /// # use std::str::FromStr;
    /// #
    /// # fn foo() -> Result<(), Box<dyn std::error::Error>> {
    /// #
    /// let dn = Name::from_str("example.com")?;
    /// let labels: Vec<&[u8]> = dn.labels().collect();
    /// assert_eq!(labels, [&b"example"[..], &b"com"[..]]);
    /// #
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> + '_ {
        let wire = self.as_wire();
        let mut pos = 0;
        std::iter::from_fn(move || {
            let len = *wire.get(pos)? as usize;
            if len == 0 {
                return None;
            }
            let label = wire.get(pos + 1..pos + 1 + len)?;
            pos += 1 + len;
            Some(label)
        })
    }

    /// Returns the length of the text form of the domain name.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rsdns::names::Name;
    /// # use std::str::FromStr;
    /// #
    /// # fn foo() -> Result<(), Box<dyn std::error::Error>> {
    /// #
    /// let dn = Name::from_str("example.com")?;
    /// assert_eq!(dn.text_len(), 12); // includes the root zone
    /// #
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    pub fn text_len(&self) -> usize {
        let mut counter = TextCounter(0);
        let _ = self.write_text(&mut counter);
        counter.0
    }

    fn write_text<W: Write>(&self, w: &mut W) -> fmt::Result {
        if self.is_root() {
            return w.write_char('.');
        }
        for label in self.labels() {
            w.write_str(std::str::from_utf8(label).map_err(|_| fmt::Error)?)?;
            w.write_char('.')?;
        }
        Ok(())
    }

    fn label_offsets(&self, offsets: &mut [u8; MAX_LABELS]) -> usize {
        let wire = self.as_wire();
        let mut n = 0;
        let mut pos = 0;
        while n < MAX_LABELS {
            match wire.get(pos) {
                Some(&len) if len != 0 => {
                    offsets[n] = pos as u8;
                    n += 1;
                    pos += 1 + len as usize;
                }
                _ => break,
            }
        }
        n
    }

    fn label_at(&self, offset: u8) -> &[u8] {
        let wire = self.as_wire();
        let pos = offset as usize;
        let len = wire[pos] as usize;
        &wire[pos + 1..pos + 1 + len]
    }
}

impl Default for Name {
    fn default() -> Self {
        Self::root()
    }
}

impl TryFrom<&str> for Name {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Ok(NameBuf::from_text(value)?.finish())
    }
}

impl FromStr for Name {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Ok(NameBuf::from_text(s)?.finish())
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.as_wire().eq_ignore_ascii_case(other.as_wire())
    }
}

impl Eq for Name {}

impl PartialEq<&str> for Name {
    fn eq(&self, other: &&str) -> bool {
        match NameBuf::from_text(other) {
            Ok(mut nb) => nb.wire().eq_ignore_ascii_case(self.as_wire()),
            Err(_) => false,
        }
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        let mut left = [0u8; MAX_LABELS];
        let mut right = [0u8; MAX_LABELS];
        let mut nl = self.label_offsets(&mut left);
        let mut nr = other.label_offsets(&mut right);

        while nl > 0 && nr > 0 {
            nl -= 1;
            nr -= 1;
            let l = self.label_at(left[nl]).iter().map(u8::to_ascii_lowercase);
            let r = other.label_at(right[nr]).iter().map(u8::to_ascii_lowercase);
            let ord = l.cmp(r);
            if ord != Ordering::Equal {
                return ord;
            }
        }

        nl.cmp(&nr)
    }
}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for b in self.as_wire() {
            state.write_u8(b.to_ascii_lowercase());
        }
    }
}

impl Display for Name {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if f.width().is_none() && f.precision().is_none() {
            return self.write_text(f);
        }
        let mut text = TextBuf {
            buf: [0u8; MAX_TEXT_LENGTH],
            len: 0,
        };
        self.write_text(&mut text)?;
        f.pad(std::str::from_utf8(&text.buf[..text.len]).map_err(|_| fmt::Error)?)
    }
}

impl Debug for Name {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("Name(\"")?;
        self.write_text(f)?;
        f.write_str("\")")
    }
}

impl From<Name> for String {
    fn from(name: Name) -> Self {
        name.to_string()
    }
}

struct TextCounter(usize);

impl Write for TextCounter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        Ok(())
    }
}

struct TextBuf {
    buf: [u8; MAX_TEXT_LENGTH],
    len: usize,
}

impl Write for TextBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.buf
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub(crate) struct NameBuf {
    buf: [u8; DOMAIN_NAME_MAX_LENGTH],
    len: usize,
}

impl NameBuf {
    pub(crate) fn new() -> Self {
        Self {
            buf: [0u8; DOMAIN_NAME_MAX_LENGTH],
            len: 0,
        }
    }

    pub(crate) fn from_text(s: &str) -> Result<Self> {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(Error::DomainNameLabelIsEmpty);
        }

        let mut nb = Self::new();
        if bytes == b"." {
            return Ok(nb);
        }

        let body = bytes.strip_suffix(b".").unwrap_or(bytes);
        for label in body.split(|b| *b == b'.') {
            nb.append_label(label)?;
        }
        Ok(nb)
    }

    pub(crate) fn append_label(&mut self, label: &[u8]) -> Result<()> {
        super::check_label_bytes(label)?;

        let end = self.len + 1 + label.len();
        if end + 1 > DOMAIN_NAME_MAX_LENGTH {
            return Err(Error::DomainNameTooLong(end + 1));
        }

        self.buf[self.len] = label.len() as u8;
        self.buf[self.len + 1..end].copy_from_slice(label);
        self.len = end;
        Ok(())
    }

    pub(crate) fn wire(&mut self) -> &[u8] {
        self.buf[self.len] = 0;
        &self.buf[..self.len + 1]
    }

    pub(crate) fn finish(mut self) -> Name {
        Name::from_wire(self.wire())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    #[test]
    fn test_size() {
        // a name takes as much space as a String
        assert_eq!(std::mem::size_of::<Name>(), 24);
    }

    #[test]
    fn test_default_is_root() {
        // the default name is the root, a valid name rather than an empty one
        let dn = Name::default();
        assert!(dn.is_root());
        assert_eq!(dn.as_wire(), b"\x00");
        assert_eq!(dn, Name::root());
    }

    #[test]
    fn test_from() {
        let label_63 = "a".repeat(63);
        let label_61 = "b".repeat(61);

        // 253 characters without the trailing dot: 255 bytes in wire format
        let dn_253 = [
            label_63.as_str(),
            label_63.as_str(),
            label_63.as_str(),
            label_61.as_str(),
        ]
        .join(".");

        let dn_254 = dn_253.clone() + ".";

        // 255 characters: 257 bytes in wire format
        let dn_255 = [
            label_63.as_str(),
            label_63.as_str(),
            label_63.as_str(),
            label_63.as_str(),
        ]
        .join(".");

        let success_cases = &[
            "3om",
            "com",
            "example.com",
            "sub.example.com",
            "3ub.example.com",
            ".",
            "example.com.",
            "3xample.com.",
            "EXAMPLE.com",
            "EXAMPLE.COM",
            "EXAMPLE.COM.",
            dn_253.as_str(),
            dn_254.as_str(),
        ];

        for sc in success_cases {
            // the text form keeps the case and always ends with the root zone
            let dn = Name::from_str(sc).unwrap();
            let expected = if sc.ends_with('.') {
                sc.to_string()
            } else {
                format!("{sc}.")
            };
            assert_eq!(dn.to_string(), expected);
            assert_eq!(dn.text_len(), expected.len());
        }

        // the longest name takes exactly 255 bytes in wire format
        assert_eq!(name(&dn_253).as_wire().len(), 255);

        let failure_cases = &[
            "",
            "..",
            "3c-",
            "co-",
            "example..com",
            "sub..example.com",
            "example-.com",
            "-xample.com",
            "examp|e.com",
            "exa\u{203C}ple.com",
            dn_255.as_str(),
        ];

        for fc in failure_cases {
            assert!(Name::from_str(fc).is_err(), "{fc}");
        }
    }

    #[test]
    fn test_wire() {
        // every label is prefixed by its length, and the root ends the name
        assert_eq!(name(".").as_wire(), b"\x00");
        assert_eq!(name("com").as_wire(), b"\x03com\x00");
        assert_eq!(
            name("Sub.Example.com.").as_wire(),
            b"\x03Sub\x07Example\x03com\x00"
        );
    }

    #[test]
    fn test_inline_and_heap() {
        // 22 bytes in wire format fit inline, 23 bytes go to the heap
        let inline = name("abcdefghijklmnopqrst");
        assert_eq!(inline.as_wire().len(), 22);
        assert!(matches!(inline.0, Repr::Inline { .. }));

        let heap = name("abcdefghijklmnopqrstu");
        assert_eq!(heap.as_wire().len(), 23);
        assert!(matches!(heap.0, Repr::Heap(_)));

        // both forms behave the same
        assert_eq!(inline.to_string(), "abcdefghijklmnopqrst.");
        assert_eq!(heap.to_string(), "abcdefghijklmnopqrstu.");
        assert_eq!(heap.clone(), heap);
    }

    #[test]
    fn test_labels() {
        // labels are returned left to right, without the root
        let dn = name("sub.example.com");
        let labels: Vec<&[u8]> = dn.labels().collect();
        assert_eq!(labels, [&b"sub"[..], &b"example"[..], &b"com"[..]]);

        assert_eq!(Name::root().labels().count(), 0);
    }

    #[test]
    fn test_too_long() {
        let l_63 = "a".repeat(63);
        let l_62 = "b".repeat(62);
        let l_61 = "c".repeat(61);

        // a fourth label of 62 bytes would need 256 bytes with the root
        let res = NameBuf::from_text(&[l_63.as_str(), &l_63, &l_63, &l_62].join("."));
        assert!(matches!(res, Err(Error::DomainNameTooLong(256))));

        // a fourth label of 61 bytes fills exactly 255 bytes
        let mut nb = NameBuf::new();
        nb.append_label(l_63.as_bytes()).unwrap();
        nb.append_label(l_63.as_bytes()).unwrap();
        nb.append_label(l_63.as_bytes()).unwrap();
        nb.append_label(l_61.as_bytes()).unwrap();
        assert_eq!(nb.finish().as_wire().len(), 255);
    }

    #[test]
    fn test_eq() {
        let dn1 = name("example.com");
        let dn2 = name("EXAMPLE.COM");
        let dn3 = name("eXaMpLe.cOm");

        assert_eq!(dn1, dn2);
        assert_eq!(dn1, dn3);
        assert_eq!(dn2, dn3);
    }

    #[test]
    fn test_neq() {
        let dn1 = name("example.com");
        let dn2 = name("sub.example.com");
        let dn3 = name("Sub.examp1e.com");

        assert_ne!(dn1, dn2);
        assert_ne!(dn1, dn3);
        assert_ne!(dn2, dn3);
    }

    #[test]
    fn test_eq_str() {
        let dn1 = name("example.com");
        let dn2 = name("EXAMPLE.COM");

        assert_eq!(dn1, "EXAMPLE.COM.");
        assert_eq!(dn1, "EXAMPLE.COM");

        assert_eq!(dn1, "eXaMpLe.cOm.");
        assert_eq!(dn2, "eXaMpLe.cOm");

        assert_eq!(dn2, "eXaMpLe.cOm");
        assert_eq!(dn2, "eXaMpLe.cOm.");

        assert_eq!(name("sub.example.com"), "sub.example.com.");
        assert_eq!(name("sub.example.com."), "sub.example.com");

        assert_eq!(Name::root(), ".");
    }

    #[test]
    fn test_neq_str() {
        let dn1 = name("example.com");
        let dn2 = name("sub.example.com");

        assert_ne!(dn1, "sub.example.com");
        assert_ne!(dn1, "sub.example.com.");

        assert_ne!(dn1, "Sub.examp1e.com");
        assert_ne!(dn1, "Sub.examp1e.com.");

        assert_ne!(dn2, "Sub.examp1e.com");
        assert_ne!(dn2, "Sub.examp1e.com.");

        // text that is not a valid name never matches
        assert_ne!(Name::root(), "");
        assert_ne!(dn1, "example..com");
    }

    #[test]
    fn test_hash() {
        let dn = name("example.com");

        let mut s = HashSet::new();
        s.insert(dn);

        assert!(s.contains(&name("example.com.")));
        assert!(s.contains(&name("eXaMpLe.COM")));
        assert!(s.contains(&name("EXAMPLE.COM")));

        assert!(!s.contains(&name("suB.Example.com.")));
    }

    #[test]
    fn test_ord() {
        let dn1 = name("example.com");
        let dn2 = name("ExaMplE.com");
        let dn3 = name("Sub.example.com");

        assert_eq!(Ordering::Equal, dn1.cmp(&dn2));
        assert_eq!(Ordering::Less, dn1.cmp(&dn3));
        assert_eq!(Ordering::Greater, dn3.cmp(&dn1));
        assert_eq!(Ordering::Equal, Name::root().cmp(&Name::root()));
        assert_eq!(Ordering::Less, Name::root().cmp(&dn1));
    }

    #[test]
    fn test_canonical_order() {
        // names sorted in canonical order, the RFC 4034 section 6.1 example
        let sorted = [
            "example",
            "a.example",
            "yljkjljk.a.example",
            "Z.a.example",
            "zABC.a.EXAMPLE",
            "z.example",
        ];

        // sort the names given in reverse order
        let mut names: Vec<Name> = sorted.iter().rev().map(|s| name(s)).collect();
        names.sort();

        // the result matches the RFC order, with the case of every name kept
        let texts: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let expected: Vec<String> = sorted.iter().map(|s| format!("{s}.")).collect();
        assert_eq!(texts, expected);

        // names of different zones are ordered by the zone, not by the first label
        assert!(name("zzz.example.com") < name("aaa.example.org"));
    }

    #[test]
    fn test_partial_ord() {
        let dn1 = name("example.com");
        let dn2 = name("ExaMplE.com");
        let dn3 = name("Sub.example.com");

        assert_eq!(Some(Ordering::Equal), dn1.partial_cmp(&dn2));
        assert_eq!(Some(Ordering::Less), dn1.partial_cmp(&dn3));
        assert_eq!(Some(Ordering::Greater), dn3.partial_cmp(&dn1));
        assert_eq!(
            Some(Ordering::Equal),
            Name::root().partial_cmp(&Name::root())
        );
    }

    #[test]
    fn test_display() {
        let dn = name("example.com");

        // padding, alignment, fill and precision apply to the whole text
        assert_eq!(format!("{dn}"), "example.com.");
        assert_eq!(format!("{dn:>16}"), "    example.com.");
        assert_eq!(format!("{dn:<16}|"), "example.com.    |");
        assert_eq!(format!("{dn:*^16}"), "**example.com.**");
        assert_eq!(format!("{dn:.7}"), "example");

        // the text of the longest name fits the buffer used for padding
        let l_63 = "a".repeat(63);
        let l_61 = "a".repeat(61);
        let dn = name(&[l_63.as_str(), &l_63, &l_63, &l_61].join("."));
        assert_eq!(format!("{dn:>1}").len(), MAX_TEXT_LENGTH);

        // the debug form shows the text
        assert_eq!(
            format!("{:?}", name("Example.com")),
            "Name(\"Example.com.\")"
        );
    }
}
