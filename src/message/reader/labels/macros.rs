macro_rules! labels_loop {
    ($cursor:expr, $max_pos:expr, $n_pointers:expr, $done:expr, $dn:expr, $f:ident, $l:ident) => {
        loop {
            let pos = $cursor.pos();
            let label = $cursor.u8()?;
            if label == 0 {
                if $max_pos == 0 {
                    $max_pos = $cursor.pos();
                }
                $done = true;
                $f!();
            } else if is_length(label) {
                let bytes = $cursor.slice(label as usize)?;
                $l!(bytes, pos, $dn);
            } else if is_pointer(label) {
                let o2 = $cursor.u8()?;
                let offset = pointer_to_offset(label, o2);

                if $max_pos == 0 {
                    $max_pos = $cursor.pos();
                }
                if offset as usize >= $max_pos - 2 {
                    return crate::errors::kind::BAD_POINTER.into();
                }
                $n_pointers += 1;
                if $n_pointers > DOMAIN_NAME_MAX_POINTERS {
                    return crate::errors::kind::TOO_MANY_POINTERS.into();
                }
                $cursor.set_pos(offset as usize);
            } else {
                return crate::errors::kind::BAD_LABEL_TYPE.into();
            }
        }
    };
}

macro_rules! return_none {
    () => {
        return Ok(None);
    };
}

macro_rules! return_false {
    () => {
        return Ok(false);
    };
}

macro_rules! return_label {
    ($bytes:ident, $pos:ident, $dn:expr) => {
        let _ = $dn;
        return Ok(Some(LabelRef { $bytes, $pos }));
    };
}

macro_rules! return_true {
    ($bytes:ident, $pos:ident, $dn:expr) => {
        let _ = $bytes;
        let _ = $pos;
        let _ = $dn;
        return Ok(true);
    };
}

macro_rules! append_label {
    ($bytes:ident, $pos:ident, $dn:expr) => {
        let _ = $pos;
        $dn.append_label($bytes)?;
    };
}

macro_rules! skip_label {
    ($bytes:ident, $pos:ident, $dn:expr) => {
        let _ = $bytes;
        let _ = $pos;
        let _ = $dn;
    };
}

macro_rules! break_loop {
    () => {
        break;
    };
}
