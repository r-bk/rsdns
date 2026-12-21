use crate::{
    message::{
        RecordsSection,
        reader::{RecordMarker, RecordOffset},
    },
    names::Name,
    records::{Class, Type},
};

/// A resource record header.
///
/// The difference between [`RecordHeader`] and [`RecordHeaderRef`] is that the former owns the
/// domain name in a [`Name`], while the latter uses [`NameRef`] which instead is a reference to
/// the original message buffer.
///
/// [`RecordsReader`]: super::RecordsReader
/// [`RecordHeaderRef`]: super::RecordHeaderRef
/// [`NameRef`]: crate::message::reader::NameRef
#[allow(dead_code)]
pub struct RecordHeader {
    pub(crate) name: Name,
    pub(crate) marker: RecordMarker,
}

impl RecordHeader {
    /// Returns the name of the record.
    #[inline]
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Returns the record' marker.
    #[inline]
    pub fn marker(&self) -> &RecordMarker {
        &self.marker
    }

    /// Returns the record's offset.
    #[inline]
    pub fn offset(&self) -> RecordOffset {
        self.marker.offset
    }

    /// Returns the record's Type.
    #[inline]
    pub fn rtype(&self) -> Type {
        self.marker.rtype
    }

    /// Returns the record's Class.
    #[inline]
    pub fn rclass(&self) -> Class {
        self.marker.rclass
    }

    /// Returns the record's TTL.
    #[inline]
    pub fn ttl(&self) -> u32 {
        self.marker.ttl
    }

    /// Returns the record's data length.
    #[inline]
    pub fn rdlen(&self) -> u16 {
        self.marker.rdlen
    }

    /// Returns the record's section.
    #[inline]
    pub fn section(&self) -> RecordsSection {
        self.marker.section
    }
}
