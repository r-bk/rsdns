macro_rules! r_be {
    ($self:ident, $t:ty) => {{
        if $self.len() >= std::mem::size_of::<$t>() {
            // SAFETY: the check above leaves at least size_of::<$t>() bytes after $self.pos.
            let buf = unsafe { $self.buf.get_unchecked($self.pos..) };
            let ptr = buf.as_ptr() as *const $t;
            // SAFETY: ptr points to at least size_of::<$t>() bytes of buf, read_unaligned() needs
            // no alignment, and every bit pattern is a valid integer.
            let v = unsafe { ptr.read_unaligned() };
            $self.pos += std::mem::size_of::<$t>();
            Ok(v.to_be())
        } else {
            crate::errors::kind::END_OF_BUFFER.into()
        }
    }};
}

macro_rules! ru_be {
    ($self:ident, $t:ty) => {{
        debug_assert!($self.len() >= std::mem::size_of::<$t>());
        // SAFETY: the caller guarantees at least size_of::<$t>() bytes after $self.pos.
        let buf = unsafe { $self.buf.get_unchecked($self.pos..) };
        let ptr = buf.as_ptr() as *const $t;
        // SAFETY: ptr points to at least size_of::<$t>() bytes of buf, read_unaligned() needs no
        // alignment, and every bit pattern is a valid integer.
        let v = unsafe { ptr.read_unaligned() };
        $self.pos += std::mem::size_of::<$t>();
        v.to_be()
    }};
}

#[cfg(any(client, test))]
macro_rules! wu_be {
    ($self:ident, $t:ty, $val:ident) => {{
        debug_assert!($self.len() >= std::mem::size_of::<$t>());
        // SAFETY: the caller guarantees at least size_of::<$t>() bytes after $self.pos.
        let buf = unsafe { $self.buf.get_unchecked_mut($self.pos..) };
        let ptr = buf.as_mut_ptr() as *mut $t;
        // SAFETY: ptr points to at least size_of::<$t>() bytes of buf, which is borrowed mutably,
        // and write_unaligned() needs no alignment.
        unsafe {
            ptr.write_unaligned($val.to_be());
        }
        $self.pos += std::mem::size_of::<$t>();
    }};
}

#[cfg(any(client, test))]
macro_rules! w_be {
    ($self:ident, $t:ty, $val:ident) => {{
        if $self.len() >= std::mem::size_of::<$t>() {
            // SAFETY: the check above leaves at least size_of::<$t>() bytes after $self.pos.
            let buf = unsafe { $self.buf.get_unchecked_mut($self.pos..) };
            let ptr = buf.as_mut_ptr() as *mut $t;
            // SAFETY: ptr points to at least size_of::<$t>() bytes of buf, which is borrowed
            // mutably, and write_unaligned() needs no alignment.
            unsafe {
                ptr.write_unaligned($val.to_be());
            }
            $self.pos += std::mem::size_of::<$t>();
            Ok(())
        } else {
            crate::errors::kind::BUFFER_TOO_SHORT.into()
        }
    }};
}
