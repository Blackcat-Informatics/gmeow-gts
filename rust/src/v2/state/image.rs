// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 deterministic records and fixed-width state images.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use ciborium::value::Value;

use super::error::{require, Result, StateError};
use crate::v2::{attachments::unit_digest, Decoder};

/// The deepest nesting of a record.
const RECORD_DEPTH: usize = 32;
/// The longest record, in bytes.
const RECORD_LIMIT: u64 = 1 << 20;
/// The most entries of a limited list.
const ENTRY_LIMIT: u64 = 4096;

/// The list of a record that P12 section 1 limits to [`ENTRY_LIMIT`] entries.
#[derive(Clone, Copy)]
pub(super) enum LimitedList {
    /// A schema or layout record, which is a list of fields.
    Fields,
    /// The page sizes of a definition.
    Pages,
}

/// The size and name of an immutable P4 body: its unit digest and its length.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Pin {
    /// The unit digest of the body.
    pub digest: [u8; 32],
    /// The length of the body in bytes.
    pub size: u64,
}

impl Pin {
    /// The pin of `body`.
    #[must_use]
    pub fn of(body: &[u8]) -> Self {
        Self {
            digest: unit_digest(body),
            size: body.len() as u64,
        }
    }

    /// Read a pin from its record `[[1, digest], size]`.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Invalid`] when the record is not a pin of algorithm `1`.
    pub fn parse(value: &Value) -> Result<Self> {
        let [name, size] = fields::<2>(value)?;
        let [algorithm, digest] = fields::<2>(name)?;
        require(number(algorithm, u64::MAX)? == 1)?;
        Ok(Self {
            digest: octets(digest)?,
            size: number(size, u64::MAX)?,
        })
    }

    /// The record `[[1, digest], size]` of the pin.
    #[must_use]
    pub fn record(&self) -> Value {
        Value::Array(vec![
            Value::Array(vec![Value::from(1_u64), Value::Bytes(self.digest.to_vec())]),
            Value::from(self.size),
        ])
    }
}

/// A uint of at most `maximum`.
pub(super) fn number(value: &Value, maximum: u64) -> Result<u64> {
    match value {
        Value::Integer(integer) => u64::try_from(*integer)
            .ok()
            .filter(|&number| number <= maximum)
            .ok_or(StateError::Invalid("invalid state record")),
        _ => Err(StateError::Invalid("invalid state record")),
    }
}

/// A byte string of exactly 32 bytes.
pub(super) fn octets(value: &Value) -> Result<[u8; 32]> {
    match value {
        Value::Bytes(bytes) => bytes
            .as_slice()
            .try_into()
            .map_err(|_cause| StateError::Invalid("invalid state record")),
        _ => Err(StateError::Invalid("invalid state record")),
    }
}

/// A byte string of exactly `size` bytes.
fn octets_of(value: &Value, size: usize) -> Result<&[u8]> {
    match value {
        Value::Bytes(bytes) if bytes.len() == size => Ok(bytes),
        _ => Err(StateError::Invalid("invalid state record")),
    }
}

/// A text of 1 to 255 bytes.
pub(super) fn label(value: &Value) -> Result<&str> {
    match value {
        Value::Text(text) if (1..=255).contains(&text.len()) => Ok(text),
        _ => Err(StateError::Invalid("invalid state record")),
    }
}

/// The elements of an array of exactly `N` elements.
pub(super) fn fields<const N: usize>(value: &Value) -> Result<&[Value; N]> {
    match value {
        Value::Array(items) => items
            .as_slice()
            .try_into()
            .map_err(|_cause| StateError::Invalid("invalid state record")),
        _ => Err(StateError::Invalid("invalid state record")),
    }
}

/// The elements of an array.
pub(super) fn list(value: &Value) -> Result<&[Value]> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(StateError::Invalid("invalid state record")),
    }
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Admit a complete P1 record that has a limited list, as [`record`] does.
///
/// The count of the list is judged from its head, before any of its entries.
///
/// # Errors
///
/// Returns the errors of [`record`], and [`StateError::Capacity`] when the list has more than
/// [`ENTRY_LIMIT`] entries.
pub(super) fn limited_record(raw: &[u8], limited: LimitedList) -> Result<Value> {
    within("record_bytes", raw.len() as u64, RECORD_LIMIT)?;
    let encoding = |_cause| StateError::Invalid("invalid P1 encoding");
    let mut decoder = Decoder::new(raw, 0);
    let count = decoder.head(4).map_err(encoding)?;
    match limited {
        LimitedList::Fields => within("fields", count, ENTRY_LIMIT)?,
        LimitedList::Pages => {
            require(count > 7)?;
            for _member in 0..7 {
                decoder.closed_item().map_err(encoding)?;
            }
            let pages = decoder.head(4).map_err(encoding)?;
            within("pages", pages, ENTRY_LIMIT)?;
        }
    }
    record(raw)
}

/// Admit a complete P1 record without accepting CBOR tags or trailing data.
///
/// # Errors
///
/// Returns [`StateError::Invalid`] when the bytes are not one deterministic array, and
/// [`StateError::Capacity`] when they exceed the ceiling of a record.
pub(super) fn record(raw: &[u8]) -> Result<Value> {
    require(!raw.is_empty())?;
    within("record_bytes", raw.len() as u64, RECORD_LIMIT)?;
    let mut decoder = Decoder::new(raw, 0);
    decoder
        .closed_item()
        .map_err(|_cause| StateError::Invalid("invalid P1 encoding"))?;
    require(decoder.offset == raw.len())?;
    let value: Value = ciborium::de::from_reader(raw)
        .map_err(|_cause| StateError::Invalid("invalid P1 encoding"))?;
    require(matches!(value, Value::Array(_)) && depth(&value) <= RECORD_DEPTH)?;
    Ok(value)
}

/// `[1]` is an absent optional value, and `[2, value]` a present one.
fn optional(value: &Value) -> Result<Option<&Value>> {
    if let Value::Array(items) = value {
        if let [Value::Integer(tag)] = items.as_slice() {
            if u64::try_from(*tag) == Ok(1) {
                return Ok(None);
            }
        }
    }
    let [tag, body] = fields::<2>(value)?;
    require(number(tag, u64::MAX)? == 2)?;
    Ok(Some(body))
}

/// The kind of a state field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldKind {
    /// A byte string of at most 65536 bytes.
    Bytes,
    /// A 256-bit name of an immutable object.
    Object,
    /// A signed integer.
    Int,
    /// An unsigned integer.
    Uint,
    /// A code of a dictionary.
    Enum,
}

/// A decoded field element.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FieldValue {
    /// The value of an integer or enum field.
    Int(i128),
    /// The octets of a bytes or object field.
    Bytes(Vec<u8>),
}

/// One field of a state image, with its place and its permitted values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Field {
    /// The kind of the field.
    pub kind: FieldKind,
    /// The number of elements.
    pub count: u64,
    /// The bit offset of the first element.
    pub start: u64,
    /// The width of an element in bits.
    pub width: u64,
    /// The distance between elements in bits.
    pub stride: u64,
    /// The bit offset of the presence bit of the first element, if elements carry presence.
    pub presence: Option<u64>,
    low: i128,
    high: i128,
    codes: BTreeSet<u64>,
}

impl Field {
    /// The last value bit and the last presence bit, or [`StateError::Overflow`] when either
    /// leaves the unsigned 64-bit range.
    fn last_bits(&self) -> Result<(u64, Option<u64>)> {
        let overflow = StateError::Overflow("state layout arithmetic");
        // The count and the width of an admitted field are positive.
        let steps = self.count - 1;
        let last = steps
            .checked_mul(self.stride)
            .and_then(|offset| offset.checked_add(self.start))
            .and_then(|first| first.checked_add(self.width - 1))
            .ok_or(overflow)?;
        let presence = self
            .presence
            .map(|base| base.checked_add(steps).ok_or(overflow))
            .transpose()?;
        Ok((last, presence))
    }

    fn address(&self, index: u64) -> Result<u64> {
        require(index < self.count)?;
        index
            .checked_mul(self.stride)
            .and_then(|offset| offset.checked_add(self.start))
            .ok_or(StateError::Invalid("invalid state record"))
    }

    /// Decode the element at `index` of `image`: `None` for an absent element.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Invalid`] when the element lies outside the image, an absent
    /// element is not zero, or a present value is outside the permitted range.
    pub fn decode(&self, image: &[u8], index: u64) -> Result<Option<FieldValue>> {
        let start = self.address(index)?;
        let shift = start % 8;
        let first = usize::try_from(start / 8).map_err(|_cause| StateError::Invalid("address"))?;
        let end = usize::try_from((start + self.width).div_ceil(8))
            .map_err(|_cause| StateError::Invalid("address"))?;
        let raw = image
            .get(first..end)
            .ok_or(StateError::Invalid("field outside the image"))?;
        let value = if matches!(self.kind, FieldKind::Bytes | FieldKind::Object) {
            FieldValue::Bytes(raw.to_vec())
        } else {
            let mut word = 0_u128;
            for (place, byte) in raw.iter().enumerate() {
                word |= u128::from(*byte) << (8 * place);
            }
            let mut number = i128::try_from((word >> shift) & ((1_u128 << self.width) - 1))
                .map_err(|_cause| StateError::Invalid("width"))?;
            if self.kind == FieldKind::Int && number >> (self.width - 1) != 0 {
                number -= 1_i128 << self.width;
            }
            FieldValue::Int(number)
        };
        if let Some(presence) = self.presence {
            let bit = presence
                .checked_add(index)
                .ok_or(StateError::Invalid("presence"))?;
            let byte =
                usize::try_from(bit / 8).map_err(|_cause| StateError::Invalid("presence"))?;
            let held = image
                .get(byte)
                .ok_or(StateError::Invalid("presence outside the image"))?;
            if held & (1 << (bit % 8)) == 0 {
                let zero = match &value {
                    FieldValue::Bytes(bytes) => bytes.iter().all(|byte| *byte == 0),
                    FieldValue::Int(number) => *number == 0,
                };
                require(zero)?;
                return Ok(None);
            }
        }
        if let FieldValue::Int(number) = &value {
            require(self.low <= *number && *number <= self.high)?;
            if self.kind == FieldKind::Enum {
                let code = u64::try_from(*number).map_err(|_cause| StateError::Invalid("code"))?;
                require(self.codes.contains(&code))?;
            }
        }
        Ok(Some(value))
    }
}

fn little_endian(value: Option<&Value>, signed: bool) -> Result<i128> {
    let bytes = octets_of(value.ok_or(StateError::Invalid("invalid state record"))?, 8)?;
    let mut word = [0_u8; 8];
    word.copy_from_slice(bytes);
    Ok(if signed {
        i128::from(i64::from_le_bytes(word))
    } else {
        i128::from(u64::from_le_bytes(word))
    })
}

fn field(
    schema: &Value,
    layout: &Value,
    asset: &dyn Fn(Pin) -> Result<Vec<u8>>,
) -> Result<(u64, Field)> {
    let [key, name, unit, kind, count, low, high, dictionary] = fields::<8>(schema)?;
    let [ident, start, width, stride, presence] = fields::<5>(layout)?;
    let key = number(key, u64::MAX)?;
    require(key == number(ident, u64::MAX)? && key > 0 && number(count, u64::MAX)? > 0)?;
    let count = number(count, u64::MAX)?;
    label(name)?;
    label(unit)?;
    let (width, stride) = (number(width, u64::MAX)?, number(stride, u64::MAX)?);
    require(stride >= width && width > 0)?;
    let start = number(start, u64::MAX)?;
    let presence = optional(presence)?
        .map(|bit| number(bit, u64::MAX))
        .transpose()?;
    let (low, high, dictionary) = (optional(low)?, optional(high)?, optional(dictionary)?);
    let kind = match kind {
        Value::Text(text) => text.as_str(),
        _ => return Err(StateError::Invalid("invalid state record")),
    };
    if kind == "object" || kind == "bytes" {
        require(low.is_none() && high.is_none() && dictionary.is_none())?;
        require(start % 8 == 0 && width % 8 == 0 && (count == 1 || stride % 8 == 0))?;
        let object = kind == "object";
        require(if object {
            width == 256
        } else {
            width <= 65536 * 8
        })?;
        return Ok((
            key,
            Field {
                kind: if object {
                    FieldKind::Object
                } else {
                    FieldKind::Bytes
                },
                count,
                start,
                width,
                stride,
                presence,
                low: 0,
                high: 0,
                codes: BTreeSet::new(),
            },
        ));
    }
    let kind = match kind {
        "int" => FieldKind::Int,
        "uint" => FieldKind::Uint,
        "enum" => FieldKind::Enum,
        _ => return Err(StateError::Invalid("invalid state record")),
    };
    require(width <= 64)?;
    let signed = kind == FieldKind::Int;
    let lower = little_endian(low, signed)?;
    let upper = little_endian(high, signed)?;
    let bound = 1_i128 << (width - u64::from(signed));
    require((if signed { -bound } else { 0 }) <= lower && lower <= upper && upper < bound)?;
    let mut codes = BTreeSet::new();
    if kind == FieldKind::Enum {
        let pin = Pin::parse(dictionary.ok_or(StateError::Invalid("invalid state record"))?)?;
        let pairs = record(&asset(pin)?)?;
        let mut names = HashSet::new();
        let mut last = -1_i128;
        for pair in list(&pairs)? {
            let [code, text] = fields::<2>(pair)?;
            let code = number(code, u64::MAX)?;
            require(
                last < i128::from(code) && lower <= i128::from(code) && i128::from(code) <= upper,
            )?;
            require(names.insert(label(text)?))?;
            last = i128::from(code);
            codes.insert(code);
        }
        require(!codes.is_empty())?;
    } else {
        require(dictionary.is_none())?;
    }
    Ok((
        key,
        Field {
            kind,
            count,
            start,
            width,
            stride,
            presence,
            low: lower,
            high: upper,
            codes,
        },
    ))
}

/// Refuse a count above a ceiling of P12 section 1 as a capacity.
fn within(resource: &'static str, count: u64, ceiling: u64) -> Result<()> {
    if count > ceiling {
        return Err(StateError::Capacity {
            resource,
            requested: count,
        });
    }
    Ok(())
}

/// Mark the bits `first..end` as occupied, and fail when one was occupied before.
pub(super) fn occupy(used: &mut [u8], first: u64, end: u64) -> Result<()> {
    require(first < end && end <= used.len() as u64 * 8)?;
    for byte in first / 8..end.div_ceil(8) {
        let low = first.saturating_sub(byte * 8);
        let high = (end - byte * 8).min(8);
        let mask = u16::try_from((1_u32 << high) - (1_u32 << low))
            .ok()
            .and_then(|mask| u8::try_from(mask).ok())
            .ok_or(StateError::Invalid("mask"))?;
        let slot = used
            .get_mut(usize::try_from(byte).map_err(|_cause| StateError::Invalid("mask"))?)
            .ok_or(StateError::Invalid("mask"))?;
        require(*slot & mask == 0)?;
        *slot |= mask;
    }
    Ok(())
}

/// A callback that receives each charge of a validation: the resource and the count.
pub(super) type Debit<'a> = &'a mut dyn FnMut(&str, u64) -> Result<()>;

/// Validate page boundaries, field values, presence and all unused bits.
///
/// `debit` receives `fields` for the schema's field count and `field_elements` for the element
/// count of each field. A total of `max_elements` field elements is the capacity.
///
/// # Errors
///
/// Returns [`StateError::Invalid`] for any contradiction of the image, the schema or the
/// placement, [`StateError::Overflow`] when layout arithmetic leaves the unsigned 64-bit range,
/// and the error of `debit` or [`StateError::Capacity`] when a ceiling or the element capacity
/// is exceeded.
#[expect(
    clippy::too_many_arguments,
    reason = "the image, its three records, the asset resolver, the objects and the two charges are distinct inputs of one validation"
)]
pub(super) fn validate_image(
    image: &[u8],
    pages: &Value,
    schema: &[u8],
    layout: &[u8],
    asset: &dyn Fn(Pin) -> Result<Vec<u8>>,
    objects: &HashSet<[u8; 32]>,
    max_elements: u64,
    debit: Debit<'_>,
) -> Result<BTreeMap<u64, Field>> {
    let sizes = list(pages)?;
    require(!sizes.is_empty())?;
    within("pages", sizes.len() as u64, ENTRY_LIMIT)?;
    let mut limits = Vec::with_capacity(sizes.len());
    let mut total = 0_u64;
    for size in sizes {
        let size = number(size, u64::MAX)?;
        require(size > 0)?;
        within("page_bytes", size, 65536)?;
        total += size;
        limits.push(8 * total);
    }
    require(image.len() as u64 == total)?;
    let schema = limited_record(schema, LimitedList::Fields)?;
    let layout = limited_record(layout, LimitedList::Fields)?;
    let (definitions, locations) = (list(&schema)?, list(&layout)?);
    require(!definitions.is_empty() && definitions.len() == locations.len())?;
    debit("fields", definitions.len() as u64)?;
    let mut used = vec![0_u8; image.len()];
    let mut result = BTreeMap::new();
    let mut last = 0_u64;
    let mut remaining = max_elements;
    let end = *limits.last().ok_or(StateError::Invalid("pages"))?;
    for (spec, location) in definitions.iter().zip(locations) {
        let (key, column) = field(spec, location, asset)?;
        require(key > last)?;
        last = key;
        let (last_value, last_presence) = column.last_bits()?;
        require(last_value < end)?;
        debit("field_elements", column.count)?;
        remaining = remaining
            .checked_sub(column.count)
            .ok_or(StateError::Capacity {
                resource: "field_elements",
                requested: max_elements - remaining + column.count,
            })?;
        if let (Some(first), Some(last)) = (column.presence, last_presence) {
            require(last < end)?;
            occupy(&mut used, first, last + 1)?;
        }
        for index in 0..column.count {
            let start = column.address(index)?;
            let finish = start + column.width;
            let page = limits.partition_point(|limit| *limit <= start);
            require(finish <= *limits.get(page).ok_or(StateError::Invalid("page"))?)?;
            occupy(&mut used, start, finish)?;
            if let Some(FieldValue::Bytes(value)) = column.decode(image, index)? {
                if column.kind == FieldKind::Object {
                    let name: [u8; 32] = value
                        .as_slice()
                        .try_into()
                        .map_err(|_cause| StateError::Invalid("object"))?;
                    require(objects.contains(&name))?;
                }
            }
        }
        result.insert(key, column);
    }
    require(
        image
            .iter()
            .zip(&used)
            .all(|(byte, mask)| byte & !mask == 0),
    )?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::encode;

    fn uints(items: &[u64]) -> Vec<Value> {
        items.iter().map(|&item| Value::from(item)).collect()
    }

    fn some(value: Value) -> Value {
        Value::Array(vec![Value::from(2_u64), value])
    }

    fn definition(key: u64) -> Value {
        let bound = |value: u64| some(Value::Bytes(value.to_le_bytes().to_vec()));
        let mut row = uints(&[key]);
        row.extend(["exposure", "min", "uint"].map(Value::from));
        row.extend([Value::from(32_u64), bound(0), bound(65535)]);
        row.push(Value::Array(uints(&[1])));
        Value::Array(row)
    }

    fn location(key: u64, start: u64, stride: u64, presence: Option<u64>) -> Value {
        let mut row = uints(&[key, start, 16, stride]);
        row.push(presence.map_or_else(|| Value::Array(uints(&[1])), |bit| some(Value::from(bit))));
        Value::Array(row)
    }

    /// The crate geometry of the P12 vectors with the given place of its second field.
    fn validate(second: Value) -> Result<usize> {
        validate_with(
            &[64, 68],
            vec![definition(1), definition(2)],
            vec![location(1, 0, 32, Some(1024)), second],
        )
    }

    fn validate_with(pages: &[u64], schema: Vec<Value>, layout: Vec<Value>) -> Result<usize> {
        let size = usize::try_from(pages.iter().sum::<u64>())
            .map_err(|_cause| StateError::Invalid("image size"))?;
        validate_image(
            &vec![0; size],
            &Value::Array(uints(pages)),
            &encode(&Value::Array(schema)),
            &encode(&Value::Array(layout)),
            &|_pin| Err(StateError::Invalid("no asset")),
            &HashSet::new(),
            64,
            &mut |_resource, _count| Ok(()),
        )
        .map(|fields| fields.len())
    }

    #[test]
    fn layout_arithmetic_beyond_64_bits_is_an_overflow() {
        assert_eq!(validate(location(2, 16, 32, None)), Ok(2));
        let overflow = Err(StateError::Overflow("state layout arithmetic"));
        assert_eq!(validate(location(2, 16, u64::MAX, None)), overflow);
        assert_eq!(validate(location(2, u64::MAX, 32, None)), overflow);
        assert_eq!(validate(location(2, 16, 32, Some(u64::MAX))), overflow);
        assert_eq!(validate(location(2, u64::MAX - 510, 16, None)), overflow);
    }

    #[test]
    fn a_last_bit_at_the_top_of_the_range_is_outside_the_extent() {
        assert_eq!(
            validate(location(2, 16, 32, Some(u64::MAX - 31))),
            Err(StateError::Invalid("invalid state record"))
        );
        assert_eq!(
            validate(location(2, u64::MAX - 511, 16, None)),
            Err(StateError::Invalid("invalid state record"))
        );
    }

    #[test]
    fn a_count_above_a_ceiling_is_a_capacity() {
        let refusal = |resource, requested| {
            Err(StateError::Capacity {
                resource,
                requested,
            })
        };
        let one = |pages: &[u64], count: usize| {
            let layout = vec![location(1, 0, 32, None)];
            validate_with(pages, vec![definition(1); count], layout)
        };
        assert_eq!(one(&vec![1; 4097], 1), refusal("pages", 4097));
        assert_eq!(one(&[65537], 1), refusal("page_bytes", 65537));
        assert_eq!(one(&[132], 4097), refusal("fields", 4097));
    }

    /// A record whose limited list has `count` entries, the first of them invalid.
    fn listed(count: u16, list: LimitedList) -> Vec<u8> {
        let mut raw = match list {
            LimitedList::Fields => vec![],
            LimitedList::Pages => vec![0x8a, 0, 0, 0, 0, 0, 0, 0],
        };
        raw.push(0x99);
        raw.extend(count.to_be_bytes());
        raw.resize(raw.len() + usize::from(count), 0xff);
        raw
    }

    #[test]
    fn a_list_above_its_ceiling_is_refused_before_its_entries() {
        for (list, resource) in [
            (LimitedList::Fields, "fields"),
            (LimitedList::Pages, "pages"),
        ] {
            let above = limited_record(&listed(4097, list), list);
            let requested = 4097;
            assert_eq!(
                above,
                Err(StateError::Capacity {
                    resource,
                    requested
                })
            );
            let exact = limited_record(&listed(4096, list), list);
            assert_eq!(exact, Err(StateError::Invalid("invalid P1 encoding")));
        }
    }

    #[test]
    fn a_record_above_one_mebibyte_is_a_capacity() {
        let mut raw = vec![0x81, 0x5a, 0x00, 0x0f, 0xff, 0xfa];
        raw.resize(1 << 20, 0);
        assert!(record(&raw).is_ok());
        raw.push(0);
        let refusal = StateError::Capacity {
            resource: "record_bytes",
            requested: (1 << 20) + 1,
        };
        assert_eq!(record(&raw), Err(refusal));
    }
}
