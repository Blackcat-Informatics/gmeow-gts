// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::sync::Arc;

use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::v2::{
    Decoder, HeaderError,
    MalformedReason::{OutOfRange, WrongLength},
};

const BOOLEAN: &str = "http://www.w3.org/2001/XMLSchema#boolean";
const UINT: &str = "http://www.w3.org/2001/XMLSchema#nonNegativeInteger";
const INT: &str = "http://www.w3.org/2001/XMLSchema#integer";
const TIME: &str = "http://www.w3.org/2001/XMLSchema#dateTime";
pub(super) const OCTETS: &str = "http://www.w3.org/2001/XMLSchema#hexBinary";

/// The `value_kind` of a typed value (P3 1.5) whose literal has the datatype `datatype`, or `None`
/// for a datatype that no typed value has.
pub(crate) fn value_kind(datatype: &str) -> Option<u8> {
    match datatype {
        BOOLEAN => Some(1),
        UINT => Some(2),
        INT => Some(3),
        TIME => Some(4),
        OCTETS => Some(5),
        _ => None,
    }
}

pub(super) fn append_hex(lexical: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &octet in bytes {
        lexical.push(char::from(HEX[usize::from(octet >> 4)]));
        lexical.push(char::from(HEX[usize::from(octet & 15)]));
    }
}

/// The typed value of a `literal_value` term as the order of P3 11.1 compares it: the kind by its
/// code in `value_kind`, then the value within the kind.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::v2) enum ValueKey {
    /// A `bool`: `false` before `true`.
    Boolean(bool),
    /// A `uint`.
    Uint(u64),
    /// An `int`.
    Int(i128),
    /// A `time`: the seconds, then the nanoseconds.
    Time(i64, u32),
    /// `octets`, bytewise.
    Octets(Vec<u8>),
}

impl ValueKey {
    /// The typed value whose literal has the lexical form `lexical` and the datatype `datatype`:
    /// the inverse of the literal that a typed value generates (P3 1.5), or `None` when the
    /// datatype is that of no typed value or the lexical form is not the one a value of its kind
    /// generates.
    pub(in crate::v2) fn parse(lexical: &str, datatype: &str) -> Option<Self> {
        let key = match value_kind(datatype)? {
            1 => Self::Boolean(match lexical {
                "true" => true,
                "false" => false,
                _ => return None,
            }),
            2 => Self::Uint(lexical.parse().ok()?),
            3 => Self::Int(lexical.parse().ok()?),
            4 => {
                let instant = OffsetDateTime::parse(lexical, &Rfc3339).ok()?;
                Self::Time(instant.unix_timestamp(), instant.nanosecond())
            }
            _ => {
                let (pairs, rest) = lexical.as_bytes().as_chunks::<2>();
                if !rest.is_empty() {
                    return None;
                }
                Self::Octets(
                    pairs
                        .iter()
                        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
                        .collect::<Option<_>>()?,
                )
            }
        };
        Some(key)
    }

    /// The `value_kind` code of the typed value (P3 1.5).
    pub(in crate::v2) fn kind(&self) -> u8 {
        match self {
            Self::Boolean(_) => 1,
            Self::Uint(_) => 2,
            Self::Int(_) => 3,
            Self::Time(..) => 4,
            Self::Octets(_) => 5,
        }
    }
}

/// One typed value as a `literal_value` term holds it (P3 1.5): its generated lexical form, its
/// datatype and its key.
///
/// # Errors
///
/// Returns the first malformed field: `unregistered_value` for a kind outside the registry,
/// `wrong_length` for a record of another length and `out_of_range` for a time outside the bounds
/// of P3.
pub(in crate::v2) fn read_value(
    cursor: &mut Decoder<'_>,
) -> Result<(Arc<str>, &'static str, ValueKey), HeaderError> {
    let error = cursor.error(OutOfRange);
    InlineValue::read(cursor)?.literal(error)
}

#[derive(Clone, Copy)]
pub(super) struct InlineValues<'a> {
    bytes: &'a [u8],
    start: usize,
    count: u64,
}

impl<'a> InlineValues<'a> {
    pub(super) fn read(cursor: &mut Decoder<'a>) -> Result<Self, HeaderError> {
        let count = cursor.head(4)?;
        let start = cursor.offset;
        for _ in 0..count {
            InlineValue::read(cursor)?;
        }
        Ok(Self {
            bytes: &cursor.bytes[..cursor.offset],
            start,
            count,
        })
    }

    pub(super) fn count_matches(&self, expected: u64) -> bool {
        self.count == expected
    }

    pub(super) fn project(
        self,
    ) -> impl Iterator<Item = Result<(Arc<str>, &'static str, ValueKey), HeaderError>> + 'a {
        let mut cursor = Decoder::new(self.bytes, self.start);
        (0..self.count).map(move |_| {
            let error = cursor.error(OutOfRange);
            InlineValue::read(&mut cursor)?.literal(error)
        })
    }
}

enum InlineValue<'a> {
    Boolean(bool),
    Uint(u64),
    Int(i128),
    Time(OffsetDateTime),
    Octets(&'a [u8]),
}

impl<'a> InlineValue<'a> {
    fn read(cursor: &mut Decoder<'a>) -> Result<Self, HeaderError> {
        let length_error = cursor.error(WrongLength);
        let length = cursor.head(4)?;
        if length == 0 {
            return Err(length_error);
        }
        let kind = cursor.code(5)?;
        if length != if kind == 4 { 3 } else { 2 } {
            return Err(length_error);
        }
        match kind {
            1 => Ok(Self::Boolean(cursor.boolean()?)),
            2 => Ok(Self::Uint(cursor.uint()?)),
            3 => Ok(Self::Int(cursor.int()?)),
            4 => Self::time(cursor),
            _ => Ok(Self::Octets(cursor.byte_string(None)?)),
        }
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "the conversion error carries no detail, so the typed error replaces it"
    )]
    fn time(cursor: &mut Decoder<'a>) -> Result<Self, HeaderError> {
        let error = cursor.error(OutOfRange);
        let seconds = i64::try_from(cursor.int()?).map_err(|_| error)?;
        if !(-62_135_596_800..=253_402_300_799).contains(&seconds) {
            return Err(error);
        }
        let instant = OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| error)?;
        let error = cursor.error(OutOfRange);
        let nanoseconds = u32::try_from(cursor.uint()?).map_err(|_| error)?;
        instant
            .replace_nanosecond(nanoseconds)
            .map(Self::Time)
            .map_err(|_| error)
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "HeaderError is Copy and carries only a reason and offset; the time format error detail has no field to occupy"
    )]
    fn literal(
        self,
        error: HeaderError,
    ) -> Result<(Arc<str>, &'static str, ValueKey), HeaderError> {
        let (lexical, datatype, key) = match self {
            Self::Boolean(value) => (
                Arc::from(if value { "true" } else { "false" }),
                BOOLEAN,
                ValueKey::Boolean(value),
            ),
            Self::Uint(value) => (Arc::from(value.to_string()), UINT, ValueKey::Uint(value)),
            Self::Int(value) => (Arc::from(value.to_string()), INT, ValueKey::Int(value)),
            Self::Time(value) => (
                Arc::from(value.format(&Rfc3339).map_err(|_| error)?),
                TIME,
                ValueKey::Time(value.unix_timestamp(), value.nanosecond()),
            ),
            Self::Octets(value) => {
                let capacity = value
                    .len()
                    .checked_mul(2)
                    .filter(|&size| isize::try_from(size).is_ok())
                    .ok_or(error)?;
                let mut lexical = String::with_capacity(capacity);
                append_hex(&mut lexical, value);
                (Arc::from(lexical), OCTETS, ValueKey::Octets(value.to_vec()))
            }
        };
        Ok((lexical, datatype, key))
    }
}
