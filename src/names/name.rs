use crate::{
    constants::{DOMAIN_NAME_LABEL_MAX_LENGTH, DOMAIN_NAME_MAX_LENGTH},
    errors::NameError,
};
use std::{
    cmp::Ordering,
    fmt::{self, Debug, Display, Formatter},
    hash::{Hash, Hasher},
    mem::MaybeUninit,
    str::FromStr,
};

const INLINE_CAPACITY: usize = 22;

const MAX_LABELS: usize = DOMAIN_NAME_MAX_LENGTH / 2;

const MAX_TEXT_LENGTH: usize = 1004;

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
/// A label may hold any byte. The text form of a name, written by [Display], is `example.com.`.
/// The trailing period denotes the root zone. A byte that is not printable ASCII is written as
/// `\DDD`, its value in three decimal digits, and the characters `.`, `\`, `"`, `(`, `)`, `;`, `@`
/// and `$` are preceded by `\`. Parsing a name from text accepts the same escapes.
///
/// Domain name max length, as defined in [RFC 1035], is 255 bytes in wire format.
///
/// Names are compared case-insensitively: an ASCII letter matches its other case, while any
/// other byte matches only itself. Names are ordered in the canonical DNS name order: by labels,
/// starting from the rightmost one.
///
/// Specifications:
///
/// - [RFC 1035 section 2.3.4](https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.4)
/// - [RFC 1035 section 3.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.1)
/// - [RFC 1035 section 5.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-5.1)
/// - [RFC 2181 section 11](https://www.rfc-editor.org/rfc/rfc2181#section-11)
/// - [RFC 4034 section 6.1](https://www.rfc-editor.org/rfc/rfc4034.html#section-6.1)
/// - [RFC 4343](https://www.rfc-editor.org/rfc/rfc4343.html)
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
        if self.is_root() {
            return 1;
        }
        self.labels()
            .map(|label| 1 + label.iter().map(|&b| escape_len(b)).sum::<usize>())
            .sum()
    }

    fn render(&self, text: &mut TextBuf) {
        if self.is_root() {
            text.push(b'.');
            return;
        }
        for label in self.labels() {
            for &b in label {
                match escape_len(b) {
                    1 => text.push(b),
                    2 => {
                        text.push(b'\\');
                        text.push(b);
                    }
                    _ => {
                        text.push(b'\\');
                        text.push(b'0' + b / 100);
                        text.push(b'0' + b / 10 % 10);
                        text.push(b'0' + b % 10);
                    }
                }
            }
            text.push(b'.');
        }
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
    type Error = NameError;

    fn try_from(value: &str) -> Result<Self, NameError> {
        value.parse()
    }
}

impl FromStr for Name {
    type Err = NameError;

    fn from_str(s: &str) -> Result<Self, NameError> {
        let mut nb = NameBuf::new();
        nb.parse(s)?;
        Ok(nb.finish())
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
        let mut nb = NameBuf::new();
        nb.parse(other).is_ok() && nb.wire().eq_ignore_ascii_case(self.as_wire())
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
        let mut lower = [0u8; 32];
        for chunk in self.as_wire().chunks(lower.len()) {
            for (dst, src) in lower.iter_mut().zip(chunk) {
                *dst = src.to_ascii_lowercase();
            }
            state.write(&lower[..chunk.len()]);
        }
    }
}

impl Display for Name {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut text = TextBuf::new();
        self.render(&mut text);
        f.pad(text.as_str())
    }
}

impl Debug for Name {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut text = TextBuf::new();
        self.render(&mut text);
        f.write_str("Name(\"")?;
        f.write_str(text.as_str())?;
        f.write_str("\")")
    }
}

impl From<Name> for String {
    fn from(name: Name) -> Self {
        name.to_string()
    }
}

#[inline]
fn escape_len(b: u8) -> usize {
    match b {
        b'"' | b'$' | b'(' | b')' | b'.' | b';' | b'@' | b'\\' => 2,
        0x21..=0x7E => 1,
        _ => 4,
    }
}

struct TextBuf {
    buf: [MaybeUninit<u8>; MAX_TEXT_LENGTH],
    len: usize,
}

impl TextBuf {
    fn new() -> Self {
        Self {
            buf: [MaybeUninit::uninit(); MAX_TEXT_LENGTH],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, b: u8) {
        debug_assert!(b.is_ascii());
        self.buf[self.len].write(b);
        self.len += 1;
    }

    fn as_str(&self) -> &str {
        let text = &self.buf[..self.len];
        // SAFETY: push() wrote the first self.len bytes, and render() pushes only ASCII, which is
        // valid UTF-8.
        unsafe {
            std::str::from_utf8_unchecked(&*(text as *const [MaybeUninit<u8>] as *const [u8]))
        }
    }
}

pub(crate) struct NameBuf {
    buf: [MaybeUninit<u8>; DOMAIN_NAME_MAX_LENGTH],
    len: usize,
}

impl NameBuf {
    pub(crate) fn new() -> Self {
        let mut buf = [MaybeUninit::uninit(); DOMAIN_NAME_MAX_LENGTH];
        buf[..INLINE_CAPACITY].fill(MaybeUninit::new(0));
        Self { buf, len: 0 }
    }

    pub(crate) fn parse(&mut self, s: &str) -> Result<(), NameError> {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(NameError::LabelIsEmpty);
        }
        if bytes == b"." {
            return Ok(());
        }

        let mut label_len = 0;
        let mut i = 0;

        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            let value = match b {
                b'.' => {
                    self.close_text_label(label_len)?;
                    label_len = 0;
                    continue;
                }
                b'\\' => {
                    let (value, size) = Self::unescape(&bytes[i..])?;
                    i += size;
                    value
                }
                0x21..=0x7E => b,
                _ => {
                    return Err(NameError::LabelInvalidChar { byte: b });
                }
            };
            if let Some(byte) = self.buf.get_mut(self.len + 1 + label_len) {
                byte.write(value);
            }
            label_len += 1;
        }

        if label_len > 0 {
            self.close_text_label(label_len)?;
        }
        Ok(())
    }

    fn unescape(bytes: &[u8]) -> Result<(u8, usize), NameError> {
        let bad_escape = |byte| NameError::LabelBadEscape { byte };
        match bytes.first() {
            Some(d) if d.is_ascii_digit() => {
                let digits = bytes
                    .get(..3)
                    .filter(|ds| ds.iter().all(u8::is_ascii_digit))
                    .ok_or(bad_escape(*d))?;
                let value = digits
                    .iter()
                    .fold(0u16, |v, d| v * 10 + u16::from(d - b'0'));
                let value = u8::try_from(value).map_err(|_| bad_escape(*d))?;
                Ok((value, 3))
            }
            Some(&c) if (0x20..=0x7E).contains(&c) => Ok((c, 1)),
            Some(&byte) => Err(NameError::LabelInvalidChar { byte }),
            None => Err(bad_escape(b'\\')),
        }
    }

    fn close_text_label(&mut self, len: usize) -> Result<(), NameError> {
        let end = self.check_label(len)?;
        self.buf[self.len].write(len as u8);
        self.len = end;
        Ok(())
    }

    fn check_label(&self, len: usize) -> Result<usize, NameError> {
        if len == 0 {
            return Err(NameError::LabelIsEmpty);
        }
        if len > DOMAIN_NAME_LABEL_MAX_LENGTH {
            return Err(NameError::LabelTooLong { len });
        }
        let end = self.len + 1 + len;
        if end + 1 > DOMAIN_NAME_MAX_LENGTH {
            return Err(NameError::NameTooLong { len: end + 1 });
        }
        Ok(end)
    }

    pub(crate) fn append_label(&mut self, label: &[u8]) -> Result<(), NameError> {
        let end = self.check_label(label.len())?;
        self.buf[self.len].write(label.len() as u8);
        for (dst, src) in self.buf[self.len + 1..end].iter_mut().zip(label) {
            dst.write(*src);
        }
        self.len = end;
        Ok(())
    }

    pub(crate) fn wire(&mut self) -> &[u8] {
        self.buf[self.len].write(0);
        let wire = &self.buf[..=self.len];
        // SAFETY: a label is written before self.len moves past it, and the line above writes the
        // byte at self.len.
        unsafe { &*(wire as *const [MaybeUninit<u8>] as *const [u8]) }
    }

    pub(crate) fn finish(&mut self) -> Name {
        self.buf[self.len].write(0);
        let len = self.len + 1;
        if len <= INLINE_CAPACITY {
            // SAFETY: new() writes the first INLINE_CAPACITY bytes, and MaybeUninit<u8> has the
            // layout of u8.
            let head = unsafe { &*self.buf.as_ptr().cast::<[u8; INLINE_CAPACITY]>() };
            Name(Repr::Inline {
                len: len as u8,
                buf: *head,
            })
        } else {
            Name::from_wire(self.wire())
        }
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
            "3c-",
            "co-",
            "example-.com",
            "-xample.com",
            "examp|e.com",
            "*.example.com",
            "0/26.2.0.192.in-addr.arpa",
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

        let label_64 = "a".repeat(64);

        let failure_cases = &[
            "",
            "..",
            ".com",
            "example..com",
            "sub..example.com",
            "exa\u{203C}ple.com",
            "exa mple.com",
            "exa\tmple.com",
            "example\\",
            "exa\\1mple.com",
            "exa\\12.com",
            "exa\\256mple.com",
            label_64.as_str(),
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
        let res = NameBuf::new().parse(&[l_63.as_str(), &l_63, &l_63, &l_62].join("."));
        assert!(matches!(res, Err(NameError::NameTooLong { len: 256 })));

        // a fourth label of 61 bytes fills exactly 255 bytes
        let mut nb = NameBuf::new();
        nb.append_label(l_63.as_bytes()).unwrap();
        nb.append_label(l_63.as_bytes()).unwrap();
        nb.append_label(l_63.as_bytes()).unwrap();
        nb.append_label(l_61.as_bytes()).unwrap();
        assert_eq!(nb.finish().as_wire().len(), 255);
    }

    // Checks that a parse error shows the byte or the length that it keeps.
    #[test]
    fn test_parse_error_text() {
        // a space is not allowed in a label
        let e = Name::from_str("exa mple.com").unwrap_err();
        assert_eq!(e.to_string(), "domain name label invalid character: 0x20");

        // an escaped value above 255
        let e = Name::from_str("a\\256.com").unwrap_err();
        assert_eq!(e.to_string(), "domain name label bad escape: 0x32");

        // a label of 64 bytes
        let e = Name::from_str(&"a".repeat(64)).unwrap_err();
        assert_eq!(
            e.to_string(),
            "domain name label length exceeds allowed limit 63: 64"
        );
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
    fn test_hash_chunks() {
        // names of 31 to 66 bytes in wire format, around the 32-byte chunks the hash reads
        let cases: &[(usize, &[usize])] = &[
            (31, &[29]),
            (32, &[30]),
            (33, &[31]),
            (64, &[62]),
            (65, &[63]),
            (66, &[31, 32]),
        ];
        for (wire_len, labels) in cases {
            // a lowercase name and the same name in uppercase
            let lower = labels
                .iter()
                .map(|l| "x".repeat(*l))
                .collect::<Vec<_>>()
                .join(".");
            let upper = lower.to_uppercase();
            assert_eq!(name(&lower).as_wire().len(), *wire_len);

            // the uppercase name is found among lowercase ones
            let s: HashSet<Name> = [name(&lower)].into_iter().collect();
            assert!(s.contains(&name(&upper)), "{wire_len}");

            // a name that differs in its last byte is not
            let other = format!("{}y", &lower[..lower.len() - 1]);
            assert!(!s.contains(&name(&other)), "{wire_len}");
        }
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
            "\\001.z.example",
            "*.z.example",
            "\\200.z.example",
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

        // the longest text: four labels filling 255 bytes, every byte escaped as \DDD
        let mut nb = NameBuf::new();
        for len in [63, 63, 63, 61] {
            nb.append_label(&vec![0u8; len]).unwrap();
        }
        let dn = nb.finish();
        assert_eq!(dn.text_len(), MAX_TEXT_LENGTH);

        // it fits the buffer used for padding
        assert_eq!(format!("{dn:>1}").len(), MAX_TEXT_LENGTH);

        // the debug form shows the text
        assert_eq!(
            format!("{:?}", name("Example.com")),
            "Name(\"Example.com.\")"
        );
    }

    #[test]
    fn test_any_byte_in_label() {
        // a label holds bytes that text cannot show plainly: a dot, a backslash,
        // zone file special characters, a space, and bytes outside printable ASCII
        let mut nb = NameBuf::new();
        nb.append_label(b"\x00.\\\"();@$ \x7F\xFF*/-_aZ").unwrap();
        nb.append_label(b"example").unwrap();
        let dn = nb.finish();

        // the text escapes them as dig does
        let text = r#"\000\.\\\"\(\)\;\@\$\032\127\255*/-_aZ.example."#;
        assert_eq!(dn.to_string(), text);
        assert_eq!(dn.text_len(), text.len());

        // the text parses back to the same bytes
        assert_eq!(name(text).as_wire(), dn.as_wire());
    }

    #[test]
    fn test_text_round_trip() {
        // every byte value survives the trip to text and back
        for b in 0..=255u8 {
            let mut nb = NameBuf::new();
            nb.append_label(&[b, b]).unwrap();
            let dn = nb.finish();

            let parsed = name(&dn.to_string());
            assert_eq!(parsed.as_wire(), dn.as_wire(), "{b:#04X}");
        }
    }

    #[test]
    fn test_unescape() {
        // \X stands for X, \DDD for the byte of that decimal value
        assert_eq!(name("a\\.b.com").as_wire(), b"\x03a.b\x03com\x00");
        assert_eq!(name("a\\bc.com").as_wire(), b"\x03abc\x03com\x00");
        assert_eq!(
            name("\\065\\000\\255.com").as_wire(),
            b"\x03A\x00\xFF\x03com\x00"
        );
        assert_eq!(name("a\\ b.com").as_wire(), b"\x03a b\x03com\x00");

        // an escaped dot at the end belongs to the label rather than ending the name
        assert_eq!(name("com\\.").as_wire(), b"\x04com.\x00");

        // an escaped byte counts once towards the label length
        let label_63 = "\\000".repeat(63);
        assert_eq!(name(&label_63).as_wire().len(), 65);
        let label_64 = "\\000".repeat(64);
        assert!(matches!(
            Name::from_str(&label_64),
            Err(NameError::LabelTooLong { len: 64 })
        ));
    }

    #[test]
    fn test_any_byte_compares() {
        // only ASCII letters match their other case, other bytes match exactly
        assert_eq!(name("A\\200.com"), name("a\\200.com"));
        assert_ne!(name("\\200.com"), name("\\224.com"));
        assert_ne!(name("a\\..com"), name("a.\\..com"));
        assert_ne!(name("a\\.b.com"), name("a.b.com"));

        // comparing with text parses its escapes
        assert_eq!(name("a\\.b.com"), "A\\.b.com");
        assert_eq!(name("a\\.b.com"), "a\\046b.com.");
        assert_ne!(name("a\\.b.com"), "a.b.com");
        assert_ne!(name("a\\.b.com"), "a\\.b.com\\");
    }
}
