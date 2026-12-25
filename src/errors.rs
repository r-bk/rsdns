//! Error types.

tighterror::include_errors!(errors);

/// Class couldn't be created from a string.
#[derive(thiserror::Error, Debug)]
#[error("ClassFromStrError")]
pub struct ClassFromStrError;

/// Unknown class name.
#[derive(thiserror::Error, Debug)]
#[error("UnknownClassName")]
pub struct UnknownClassName;

/// RCode couldn't be created from a string.
#[derive(thiserror::Error, Debug)]
#[error("ClassFromStrError")]
pub struct RCodeFromStrError;

/// Unknown return code name.
///
/// This error is returned when creation of an [`RCode`] from a string fails.
///
/// [`RCode`]: crate::message::RCode
#[derive(thiserror::Error, Debug)]
#[error("UnknownRCodeName")]
pub struct UnknownRCodeName;

/// Type couldn't be created from a string.
#[derive(thiserror::Error, Debug)]
#[error("TypeFromStrError")]
pub struct TypeFromStrError;

/// Unknown type name.
///
/// This error is returned when creation of a [`Type`] from a string fails.
///
/// [`Type`]: crate::records::Type
#[derive(thiserror::Error, Debug)]
#[error("UnknownTypeName")]
pub struct UnknownTypeName;

/// OpCode couldn't be created from a string.
#[derive(thiserror::Error, Debug)]
#[error("OpCodeFromStrError")]
pub struct OpCodeFromStrError;

/// Unknown operation code name.
///
/// This error is returned when creation of a [`OpCode`] from a string fails.
///
/// [`OpCode`]: crate::message::OpCode
#[derive(thiserror::Error, Debug)]
#[error("UnknownOpCodeName")]
pub struct UnknownOpCodeName;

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
