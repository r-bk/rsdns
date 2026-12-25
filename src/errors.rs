//! Error types.

tighterror::include_errors!(errors);

/// Result returned by [rsdns](crate).
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    // Checks that an error is as small as the u16 of its kind.
    #[test]
    fn test_size() {
        assert_eq!(std::mem::size_of::<Error>(), 2);
    }
}
