macro_rules! rr_data {
    ($RR:ident, $RT:expr) => {
        impl $RR {
            /// The record type as associated constant.
            pub const RTYPE: Type = $RT;

            /// Returns the record type.
            ///
            /// This is a convenience method to obtain the instance record type.
            #[inline]
            pub const fn rtype(&self) -> Type {
                Self::RTYPE
            }
        }

        impl crate::records::data::private::RDataBase for $RR {
            #[inline]
            fn from_cursor(c: &mut Cursor<'_>, rdlen: usize) -> crate::Result<Self> {
                c.read_rdata(rdlen)
            }
        }

        impl crate::records::data::RData for $RR {
            const RTYPE: Type = Self::RTYPE;
        }
    };
}

macro_rules! rr_dn_data {
    ($(#[$outer:meta])* $RR:ident, $RT:expr, $(#[$dn_outer:meta])* $DN:ident) => {
        $(#[$outer])*
        #[derive(Clone, Eq, PartialEq, Hash, Default, Debug, Ord, PartialOrd)]
        pub struct $RR {
            $(#[$dn_outer])*
            pub $DN: crate::names::Name,
        }

        rr_data!($RR, $RT);

        impl crate::bytes::RrDataReader<$RR> for crate::bytes::Cursor<'_> {
            fn read_rr_data(&mut self, _rd_len: usize) -> crate::Result<$RR> {
                use crate::bytes::Reader;
                Ok($RR{$DN: self.read()?})
            }
        }
    };
}

macro_rules! registry {
    ($T:ident, $U:ty) => {
        impl $T {
            /// Returns the numerical value.
            #[inline]
            pub const fn value(self) -> $U {
                self.0
            }
        }

        impl From<$U> for $T {
            #[inline]
            fn from(v: $U) -> Self {
                Self(v)
            }
        }

        impl From<$T> for $U {
            #[inline]
            fn from(v: $T) -> Self {
                v.0
            }
        }

        impl core::fmt::Display for $T {
            #[inline]
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Display::fmt(&self.0, f)
            }
        }
    };
}

macro_rules! bit_flags {
    ($T:ident, $U:ty) => {
        impl $T {
            /// Returns the numerical value.
            #[inline]
            pub const fn value(self) -> $U {
                self.0
            }

            /// Returns whether every flag set in `flags` is set.
            #[inline]
            pub const fn contains(self, flags: Self) -> bool {
                self.0 & flags.0 == flags.0
            }
        }

        impl From<$U> for $T {
            #[inline]
            fn from(v: $U) -> Self {
                Self(v)
            }
        }

        impl From<$T> for $U {
            #[inline]
            fn from(v: $T) -> Self {
                v.0
            }
        }

        impl core::fmt::Display for $T {
            #[inline]
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Display::fmt(&self.0, f)
            }
        }
    };
}
