use crate::{Result, bytes::RrDataReader, errors::kind};

#[derive(Clone, Debug)]
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'s, 'a: 's> Cursor<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Cursor<'a> {
        Cursor { buf, pos: 0 }
    }

    #[inline]
    pub fn with_pos(buf: &'a [u8], pos: usize) -> Cursor<'a> {
        Cursor {
            buf,
            pos: pos.min(buf.len()),
        }
    }

    #[inline]
    pub fn clone_with_pos(&'s self, pos: usize) -> Cursor<'a> {
        Cursor::with_pos(self.buf, pos)
    }

    #[inline]
    pub fn window<T>(
        &mut self,
        size: usize,
        read: impl FnOnce(&mut Cursor<'a>) -> Result<T>,
    ) -> Result<T> {
        if self.len() < size {
            return kind::END_OF_BUFFER.into();
        }
        let end = self.pos + size;
        let mut window = Cursor {
            // SAFETY: the check above makes end at most self.buf.len().
            buf: unsafe { self.buf.get_unchecked(..end) },
            pos: self.pos,
        };
        let value = read(&mut window).map_err(|e| {
            if e.kind() == kind::END_OF_BUFFER {
                kind::END_OF_WINDOW.into()
            } else {
                e
            }
        })?;
        if window.pos != end {
            return kind::CURSOR_WINDOW.into();
        }
        self.pos = end;
        Ok(value)
    }

    #[inline]
    pub fn read_rdata<T>(&mut self, rd_len: usize) -> Result<T>
    where
        Cursor<'a>: RrDataReader<T>,
    {
        self.window(rd_len, |w| w.read_rr_data(rd_len))
    }

    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn set_pos(&mut self, pos: usize) {
        self.pos = pos.min(self.buf.len())
    }

    pub fn skip(&mut self, distance: usize) -> Result<()> {
        if self.len() >= distance {
            self.pos += distance;
            Ok(())
        } else {
            kind::END_OF_BUFFER.into()
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        debug_assert!(self.pos <= self.buf.len());
        self.buf.len() - self.pos
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn u16_be(&mut self) -> Result<u16> {
        r_be!(self, u16)
    }

    /// # Safety
    ///
    /// At least two bytes must be left after the position of the cursor.
    pub unsafe fn u16_be_unchecked(&mut self) -> u16 {
        ru_be!(self, u16)
    }

    pub fn u32_be(&mut self) -> Result<u32> {
        r_be!(self, u32)
    }

    pub fn u64_be(&mut self) -> Result<u64> {
        r_be!(self, u64)
    }

    pub fn u128_be(&mut self) -> Result<u128> {
        r_be!(self, u128)
    }

    pub fn u8(&mut self) -> Result<u8> {
        if !self.is_empty() {
            // SAFETY: the cursor is not empty, so self.pos is within the buffer.
            let v = unsafe { *self.buf.get_unchecked(self.pos) };
            self.pos += 1;
            Ok(v)
        } else {
            kind::END_OF_BUFFER.into()
        }
    }

    pub fn slice(&'s mut self, size: usize) -> Result<&'a [u8]> {
        if self.len() >= size {
            let pos = self.pos;
            self.pos += size;
            // SAFETY: the check above makes pos + size at most self.buf.len().
            Ok(unsafe { self.buf.get_unchecked(pos..pos + size) })
        } else {
            kind::END_OF_BUFFER.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A window that is read to its end moves the cursor past it.
    #[test]
    fn test_window_read_to_end() {
        let buf = [1, 2, 3, 4, 5];
        let mut c = Cursor::with_pos(&buf, 1);

        // read two bytes in a window of two
        let v = c.window(2, |w| w.u16_be()).unwrap();
        assert_eq!(v, 0x0203);

        // the cursor continues after the window
        assert_eq!(c.pos(), 3);
        assert_eq!(c.u8().unwrap(), 4);
    }

    // Reading past the end of a window fails with EndOfWindow and leaves the
    // cursor where it was.
    #[test]
    fn test_window_end() {
        let buf = [1, 2, 3, 4, 5];
        let mut c = Cursor::new(&buf);

        // a four-byte read in a window of three bytes
        assert!(matches!(
            c.window(3, |w| w.u32_be()),
            Err(e) if e.kind() == kind::END_OF_WINDOW
        ));
        assert_eq!(c.pos(), 0);
    }

    // A window larger than the rest of the buffer fails with EndOfBuffer.
    #[test]
    fn test_window_past_buffer() {
        let buf = [1, 2, 3];
        let mut c = Cursor::with_pos(&buf, 1);

        // a window of three bytes where two are left
        assert!(matches!(c.window(3, |w| w.u8()), Err(e) if e.kind() == kind::END_OF_BUFFER));
        assert_eq!(c.pos(), 1);
    }

    // A window that is not read to its end fails with CursorWindowError and
    // leaves the cursor where it was.
    #[test]
    fn test_window_not_read_to_end() {
        let buf = [1, 2, 3, 4, 5];
        let mut c = Cursor::with_pos(&buf, 1);

        // read one byte of a window of three
        assert!(matches!(
            c.window(3, |w| w.u8()),
            Err(e) if e.kind() == kind::CURSOR_WINDOW
        ));
        assert_eq!(c.pos(), 1);
    }

    // Windows nest: an inner window ends within the outer one.
    #[test]
    fn test_window_nested() {
        let buf = [1, 2, 3, 4];
        let mut c = Cursor::new(&buf);

        // an outer window of four bytes reads an inner window of two, then two more bytes
        let v = c
            .window(4, |outer| {
                let inner = outer.window(2, |inner| inner.u16_be())?;
                Ok((inner, outer.u16_be()?))
            })
            .unwrap();
        assert_eq!(v, (0x0102, 0x0304));
        assert_eq!(c.pos(), 4);
    }

    // A position past the end of the buffer is clamped to its end.
    #[test]
    fn test_pos_clamped() {
        let buf = [1, 2, 3];

        // positions given at creation and later are both clamped
        let mut c = Cursor::with_pos(&buf, 10);
        assert_eq!(c.pos(), 3);
        c.set_pos(1);
        assert_eq!(c.pos(), 1);
        c.set_pos(10);
        assert_eq!(c.pos(), 3);

        // nothing is left to read at the end
        assert!(c.is_empty());
        assert!(matches!(c.u8(), Err(e) if e.kind() == kind::END_OF_BUFFER));
        assert_eq!(c.slice(0).unwrap(), b"");
    }
}
