// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The generic CBOR value of the conversion reading (P9 3.3): every item of a first-generation
//! file as a value that keeps tags, simple values, text that is not valid UTF-8 and floats widened
//! by bits, with no depth cap (case 9) and no coercion of numeric keys.

use std::collections::BTreeMap;

/// A CBOR data item as the conversion reading presents it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    /// `null` (simple value 22).
    Null,
    /// `false` or `true`.
    Bool(bool),
    /// An unsigned or negative integer: a major type 0 or 1 argument up to `2^64 - 1`.
    Int(i128),
    /// A byte string, its chunks joined.
    Bytes(Vec<u8>),
    /// A text string that is valid UTF-8.
    Text(String),
    /// A text string that is not valid UTF-8, as its bytes.
    InvalidText(Vec<u8>),
    /// A floating-point number of any width as its 64-bit form widened by bits (3.3 case 5).
    Float(u64),
    /// A simple value other than `false`, `true` and `null`; `23` is `undefined`.
    Simple(u8),
    /// A value under a tag.
    Tagged(u64, Box<Value>),
    /// An array.
    Array(Vec<Value>),
    /// A map, its entries in source order.
    Map(Vec<(Value, Value)>),
}

impl Drop for Value {
    fn drop(&mut self) {
        // A value nests to the depth of its bytes (P9 3.3 case 9): drop it without recursion.
        let mut pending: Vec<Value> = match self {
            Self::Tagged(_, child) => vec![std::mem::replace(&mut **child, Self::Null)],
            Self::Array(items) => std::mem::take(items),
            Self::Map(entries) => std::mem::take(entries)
                .into_iter()
                .flat_map(|(key, value)| [key, value])
                .collect(),
            _ => return,
        };
        while let Some(mut value) = pending.pop() {
            match &mut value {
                Self::Tagged(_, child) => pending.push(std::mem::replace(&mut **child, Self::Null)),
                Self::Array(items) => pending.append(items),
                Self::Map(entries) => pending.extend(
                    std::mem::take(entries)
                        .into_iter()
                        .flat_map(|(key, value)| [key, value]),
                ),
                _ => {}
            }
        }
    }
}

impl Value {
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn is_text_key(&self, name: &str) -> bool {
        self.text() == Some(name)
    }

    /// The entries of a map value.
    pub(crate) fn entries(&self) -> Option<&[(Value, Value)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// The text-keyed entries of a map by key, the last of two equal keys winning.
    pub(crate) fn fields(&self) -> BTreeMap<&str, &Value> {
        let mut fields = BTreeMap::new();
        if let Self::Map(entries) = self {
            for (key, value) in entries {
                if let Self::Text(text) = key {
                    fields.insert(text.as_str(), value);
                }
            }
        }
        fields
    }

    /// Whether the value holds a text that is not valid UTF-8 at any depth.
    pub(crate) fn contains_invalid_text(&self) -> bool {
        let mut open = vec![self];
        while let Some(value) = open.pop() {
            match value {
                Self::InvalidText(_) => return true,
                Self::Tagged(_, child) => open.push(child),
                Self::Array(items) => open.extend(items),
                Self::Map(entries) => {
                    for (key, child) in entries {
                        open.push(key);
                        open.push(child);
                    }
                }
                _ => {}
            }
        }
        false
    }
}

/// Why the bytes at an offset are not one well-formed item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Framing {
    /// The input ends inside the item.
    TornTail,
    /// The bytes cannot be delimited as an item.
    Undelimitable,
}

struct Head {
    major: u8,
    argument: Option<u64>,
    additional: u8,
    end: usize,
}

fn head(data: &[u8], offset: usize) -> Result<Head, Framing> {
    let Some(&first) = data.get(offset) else {
        return Err(Framing::TornTail);
    };
    let (major, additional) = (first >> 5, first & 31);
    let start = offset + 1;
    if additional < 24 {
        return Ok(Head {
            major,
            argument: Some(u64::from(additional)),
            additional,
            end: start,
        });
    }
    if additional <= 27 {
        let width = 1_usize << (additional - 24);
        let end = start + width;
        let Some(bytes) = data.get(start..end) else {
            return Err(Framing::TornTail);
        };
        let argument = bytes
            .iter()
            .fold(0_u64, |sum, byte| (sum << 8) | u64::from(*byte));
        if major == 7 && additional == 24 && argument < 32 {
            return Err(Framing::Undelimitable);
        }
        return Ok(Head {
            major,
            argument: Some(argument),
            additional,
            end,
        });
    }
    if additional == 31 && matches!(major, 2..=5 | 7) {
        return Ok(Head {
            major,
            argument: None,
            additional,
            end: start,
        });
    }
    Err(Framing::Undelimitable)
}

const MAP_VALUE: i128 = -1;
const MAP_KEY: i128 = -2;
const ARRAY: i128 = -3;
const BYTES: i128 = -4;
const TEXT: i128 = -5;

/// The exclusive end of the one well-formed item that starts at `offset`.
///
/// # Errors
///
/// Returns the [`Framing`] failure of the item: the input ends inside it, or its bytes cannot be
/// delimited.
pub(crate) fn item_end(data: &[u8], offset: usize) -> Result<usize, Framing> {
    let mut offset = offset;
    let mut parents: Vec<i128> = vec![1];
    while let Some(&parent) = parents.last() {
        if (parent == BYTES || parent == TEXT) && offset < data.len() {
            let (major, additional) = (data[offset] >> 5, data[offset] & 31);
            let chunk = if parent == BYTES { 2 } else { 3 };
            if data[offset] != 0xFF && (major != chunk || additional == 31) {
                return Err(Framing::Undelimitable);
            }
        }
        let Head {
            major,
            argument,
            end,
            ..
        } = head(data, offset)?;
        offset = end;
        if major == 7 && argument.is_none() {
            if parent >= 0 || parent == MAP_VALUE {
                return Err(Framing::Undelimitable);
            }
            parents.pop();
        } else {
            if parent > 0 {
                if let Some(last) = parents.last_mut() {
                    *last -= 1;
                }
            } else if parent == MAP_KEY || parent == MAP_VALUE {
                if let Some(last) = parents.last_mut() {
                    *last = if parent == MAP_KEY {
                        MAP_VALUE
                    } else {
                        MAP_KEY
                    };
                }
            }
            match argument {
                None => parents.push([BYTES, TEXT, ARRAY, MAP_KEY][usize::from(major - 2)]),
                Some(length) if major == 2 || major == 3 => {
                    let length = usize::try_from(length).ok().ok_or(Framing::TornTail)?;
                    let stop = offset.checked_add(length).ok_or(Framing::TornTail)?;
                    if stop > data.len() {
                        return Err(Framing::TornTail);
                    }
                    offset = stop;
                }
                Some(count) if (major == 4 || major == 5) && count != 0 => {
                    let count = i128::from(count);
                    parents.push(if major == 4 { count } else { 2 * count });
                }
                _ => {
                    if major == 6 {
                        parents.push(1);
                    }
                }
            }
        }
        while parents.last() == Some(&0) {
            parents.pop();
        }
    }
    Ok(offset)
}

/// Widen the bits of a half or single float to the 64-bit form (3.3 case 5).
fn widen(additional: u8, bits: u64) -> u64 {
    if additional == 27 {
        return bits;
    }
    let (fraction_width, exponent_width) = if additional == 25 { (10, 5) } else { (23, 8) };
    let exponent_mask = (1_u64 << exponent_width) - 1;
    let sign = bits >> (fraction_width + exponent_width);
    if (bits >> fraction_width) & exponent_mask == exponent_mask {
        let fraction = bits & ((1 << fraction_width) - 1);
        return (sign << 63) | (0x7FF << 52) | (fraction << (52 - fraction_width));
    }
    let magnitude = bits & ((1 << (fraction_width + exponent_width)) - 1);
    let value = if additional == 25 {
        let exponent = (magnitude >> 10) & 31;
        let fraction = f64::from(u32::try_from(magnitude & 1023).unwrap_or(0));
        if exponent == 0 {
            fraction * 2_f64.powi(-24)
        } else {
            (1024.0 + fraction) * 2_f64.powi(i32::try_from(exponent).unwrap_or(0) - 25)
        }
    } else {
        f64::from(f32::from_bits(u32::try_from(magnitude).unwrap_or(0)))
    };
    value.to_bits() | (sign << 63)
}

fn simple(argument: u64, additional: u8) -> Value {
    if additional >= 25 {
        return Value::Float(widen(additional, argument));
    }
    match argument {
        20 => Value::Bool(false),
        21 => Value::Bool(true),
        22 => Value::Null,
        number => Value::Simple(u8::try_from(number).unwrap_or(u8::MAX)),
    }
}

fn string(
    data: &[u8],
    mut position: usize,
    length: Option<u64>,
    text: bool,
) -> Result<(Value, usize), Framing> {
    let mut chunks: Vec<&[u8]> = Vec::new();
    if let Some(length) = length {
        let length = usize::try_from(length).ok().ok_or(Framing::TornTail)?;
        chunks.push(&data[position..position + length]);
        position += length;
    } else {
        while data.get(position) != Some(&0xFF) {
            let chunk = head(data, position)?;
            let length = usize::try_from(chunk.argument.unwrap_or(0))
                .ok()
                .ok_or(Framing::TornTail)?;
            position = chunk.end;
            chunks.push(&data[position..position + length]);
            position += length;
        }
        position += 1;
    }
    let joined: Vec<u8> = chunks.concat();
    if !text {
        return Ok((Value::Bytes(joined), position));
    }
    if chunks
        .iter()
        .all(|chunk| std::str::from_utf8(chunk).is_ok())
    {
        let text = String::from_utf8(joined).unwrap_or_default();
        Ok((Value::Text(text), position))
    } else {
        Ok((Value::InvalidText(joined), position))
    }
}

struct Group {
    major: u8,
    argument: Option<u64>,
    left: Option<u128>,
    children: Vec<Value>,
}

impl Group {
    fn finish(mut self) -> Value {
        match self.major {
            4 => Value::Array(self.children),
            5 => {
                let mut entries = Vec::with_capacity(self.children.len() / 2);
                let mut children = self.children.drain(..);
                while let (Some(key), Some(value)) = (children.next(), children.next()) {
                    entries.push((key, value));
                }
                Value::Map(entries)
            }
            _ => Value::Tagged(
                self.argument.unwrap_or(0),
                Box::new(self.children.pop().unwrap_or(Value::Null)),
            ),
        }
    }
}

/// Read the one item at `offset` that `item_end` delimited as `[offset, end)`.
///
/// The item has no tag coercion, no numeric key collision and no depth cap (3.3 cases 5 and 9).
///
/// # Errors
///
/// Returns the [`Framing`] failure when the bytes are not one well-formed item.
pub(crate) fn decode_item(data: &[u8], offset: usize, end: usize) -> Result<Value, Framing> {
    let mut position = offset;
    let mut groups: Vec<Group> = Vec::new();
    while position < end {
        let Head {
            major,
            argument,
            additional,
            end: next,
        } = head(data, position)?;
        position = next;
        let mut value = if major == 2 || major == 3 {
            let (value, next) = string(data, position, argument, major == 3)?;
            position = next;
            value
        } else if (4..=6).contains(&major) {
            let left = if major == 6 {
                Some(1)
            } else {
                argument.map(|count| u128::from(count) * u128::from(major - 3))
            };
            let group = Group {
                major,
                argument,
                left,
                children: Vec::new(),
            };
            if left != Some(0) {
                groups.push(group);
                continue;
            }
            group.finish()
        } else if let Some(argument) = argument {
            if major == 7 {
                simple(argument, additional)
            } else if major == 0 {
                Value::Int(i128::from(argument))
            } else {
                Value::Int(-1 - i128::from(argument))
            }
        } else {
            groups.pop().map_or(Value::Null, Group::finish)
        };
        loop {
            let Some(parent) = groups.last_mut() else {
                return Ok(value);
            };
            parent.children.push(value);
            let Some(left) = parent.left.as_mut() else {
                break;
            };
            *left -= 1;
            if *left != 0 {
                break;
            }
            let Some(done) = groups.pop() else { break };
            value = done.finish();
        }
    }
    Err(Framing::TornTail)
}

/// Which form of floats an identity preimage writes (3.3 case 5(a)).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FloatForm {
    /// Every float in 64 bits, for the comparison of keys.
    Key,
    /// A finite value in 64 bits.
    Wide,
    /// A finite value in the narrowest of half, single and double that holds it exactly.
    Shortest,
}

fn encode_head(out: &mut Vec<u8>, major: u8, number: u64) {
    let major = major << 5;
    if number < 24 {
        out.push(major | u8::try_from(number).unwrap_or(0));
    } else if let Ok(small) = u8::try_from(number) {
        out.extend([major | 0x18, small]);
    } else if let Ok(short) = u16::try_from(number) {
        out.push(major | 0x19);
        out.extend(short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(number) {
        out.push(major | 0x1A);
        out.extend(word.to_be_bytes());
    } else {
        out.push(major | 0x1B);
        out.extend(number.to_be_bytes());
    }
}

/// The half-precision bits of the value of `bits` when a half holds it exactly.
fn exact_half(bits: u64) -> Option<u16> {
    let sign = u16::try_from(bits >> 63).unwrap_or(0) << 15;
    let value = f64::from_bits(bits & !(1 << 63));
    if value == 0.0 {
        return Some(sign);
    }
    // A subnormal half is `m * 2^-24` with `m` below 1024: an exact integer count of `2^-24`.
    let biased = i32::try_from((bits >> 52) & 0x7FF).ok()?;
    if (999..1009).contains(&biased) {
        let shift = u32::try_from(52 - (biased - 999)).ok()?;
        let significand = (1_u64 << 52) | (bits & ((1 << 52) - 1));
        if significand & ((1 << shift) - 1) == 0 {
            return Some(sign | u16::try_from(significand >> shift).ok()?);
        }
    }
    let exponent = i32::try_from((bits >> 52) & 0x7FF).ok()? - 1023;
    if (-14..=15).contains(&exponent) && bits & ((1 << 42) - 1) == 0 {
        let fraction = u16::try_from((bits >> 42) & 0x3FF).ok()?;
        return Some(sign | (u16::try_from(exponent + 15).ok()? << 10) | fraction);
    }
    None
}

fn encode_float(out: &mut Vec<u8>, bits: u64, form: FloatForm) {
    if form != FloatForm::Key {
        if (bits >> 52) & 0x7FF == 0x7FF {
            let special: [u8; 3] = if bits & ((1 << 52) - 1) != 0 {
                [0xF9, 0x7E, 0x00]
            } else if bits >> 63 == 1 {
                [0xF9, 0xFC, 0x00]
            } else {
                [0xF9, 0x7C, 0x00]
            };
            out.extend(special);
            return;
        }
        if form == FloatForm::Shortest {
            if let Some(half) = exact_half(bits) {
                out.push(0xF9);
                out.extend(half.to_be_bytes());
                return;
            }
            let value = f64::from_bits(bits);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the narrowed value is compared with the original bit for bit"
            )]
            let single = value as f32;
            if f64::from(single).to_bits() == bits {
                out.push(0xFA);
                out.extend(single.to_bits().to_be_bytes());
                return;
            }
        }
    }
    out.push(0xFB);
    out.extend(bits.to_be_bytes());
}

enum Task<'v> {
    Value(&'v Value),
    Raw(Vec<u8>),
    SortedMap(Vec<(Vec<u8>, &'v Value)>),
}

/// The deterministic encoding of a value for key comparison or one identity preimage: map entries
/// in bytewise order of their encoded keys, every length in its shortest form.
pub(crate) fn encode_value(value: &Value, form: FloatForm) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pending = vec![Task::Value(value)];
    while let Some(task) = pending.pop() {
        match task {
            Task::Raw(bytes) => out.extend(bytes),
            Task::SortedMap(mut keyed) => {
                keyed.sort_by(|a, b| a.0.cmp(&b.0));
                for (key, child) in keyed.into_iter().rev() {
                    pending.push(Task::Value(child));
                    pending.push(Task::Raw(key));
                }
            }
            Task::Value(value) => match value {
                Value::Array(items) => {
                    encode_head(&mut out, 4, items.len() as u64);
                    pending.extend(items.iter().rev().map(Task::Value));
                }
                Value::Map(entries) => {
                    encode_head(&mut out, 5, entries.len() as u64);
                    // Keys are encoded whole before the entries are ordered; a key is itself a value.
                    let keyed = entries
                        .iter()
                        .map(|(key, child)| (encode_value(key, form), child))
                        .collect();
                    pending.push(Task::SortedMap(keyed));
                }
                Value::Tagged(number, child) => {
                    encode_head(&mut out, 6, *number);
                    pending.push(Task::Value(child));
                }
                Value::Float(bits) => encode_float(&mut out, *bits, form),
                Value::Simple(number) => {
                    if *number < 24 {
                        out.push(0xE0 | number);
                    } else {
                        out.extend([0xF8, *number]);
                    }
                }
                Value::InvalidText(bytes) => {
                    encode_head(&mut out, 3, bytes.len() as u64);
                    out.extend(bytes);
                }
                Value::Text(text) => {
                    encode_head(&mut out, 3, text.len() as u64);
                    out.extend(text.as_bytes());
                }
                Value::Bytes(bytes) => {
                    encode_head(&mut out, 2, bytes.len() as u64);
                    out.extend(bytes);
                }
                Value::Null => out.push(0xF6),
                Value::Bool(flag) => out.push(if *flag { 0xF5 } else { 0xF4 }),
                Value::Int(number) => {
                    if let Ok(unsigned) = u64::try_from(*number) {
                        encode_head(&mut out, 0, unsigned);
                    } else {
                        encode_head(&mut out, 1, u64::try_from(-1 - *number).unwrap_or(u64::MAX));
                    }
                }
            },
        }
    }
    out
}

/// Whether the `"id"` of an item holds: it equals the BLAKE3-256 of the content in the wide form
/// or, failing that, the shortest form (3.3 case 5(a)). A header's content excludes `"id"` and a
/// frame's excludes `"id"` and `"sig"`.
pub(crate) fn id_matches(item: &Value, header: bool) -> bool {
    let Some(entries) = item.entries() else {
        return false;
    };
    let mut stored = entries.iter().filter(|(key, _)| key.is_text_key("id"));
    let (Some((_, Value::Bytes(stored))), None) = (stored.next(), stored.next()) else {
        return false;
    };
    let content = Value::Map(
        entries
            .iter()
            .filter(|(key, _)| !(key.is_text_key("id") || (!header && key.is_text_key("sig"))))
            .cloned()
            .collect(),
    );
    [FloatForm::Wide, FloatForm::Shortest]
        .into_iter()
        .any(|form| {
            blake3::hash(&encode_value(&content, form))
                .as_bytes()
                .as_slice()
                == stored.as_slice()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_widen_by_bits_and_keep_the_payload_of_a_nan() {
        // INVARIANT: P9 3.3 case 5: a half NaN keeps its sign and payload; -0.0 keeps its sign.
        let nan = [0xF9, 0xFE, 0x01];
        let end = item_end(&nan, 0).expect("a half float is one item");
        assert_eq!(
            decode_item(&nan, 0, end),
            Ok(Value::Float(0xFFF8_0400_0000_0000))
        );
        let zero = [0xF9, 0x80, 0x00];
        assert_eq!(
            decode_item(&zero, 0, 3),
            Ok(Value::Float(0x8000_0000_0000_0000))
        );
        let one_and_a_half = [0xF9, 0x3E, 0x00];
        assert_eq!(
            decode_item(&one_and_a_half, 0, 3),
            Ok(Value::Float(1.5_f64.to_bits()))
        );
    }

    #[test]
    fn the_shortest_form_narrows_a_float_that_a_narrower_width_holds() {
        // INVARIANT: P9 3.3 case 5(a): 1.5 is f9 3e 00, 100000.0 is fa 47 c3 50 00, 0.1 stays wide.
        let encode = |value: f64| encode_value(&Value::Float(value.to_bits()), FloatForm::Shortest);
        assert_eq!(encode(1.5), [0xF9, 0x3E, 0x00]);
        assert_eq!(encode(100_000.0), [0xFA, 0x47, 0xC3, 0x50, 0x00]);
        assert_eq!(encode(0.1)[0], 0xFB);
        assert_eq!(
            encode_value(&Value::Float(f64::NAN.to_bits()), FloatForm::Wide),
            [0xF9, 0x7E, 0x00]
        );
    }

    #[test]
    fn a_torn_item_is_distinguished_from_bytes_that_cannot_be_delimited() {
        // INVARIANT: P9 8.2 rules 2 and 4 depend on this split.
        assert_eq!(item_end(&[0x82, 0x01], 0), Err(Framing::TornTail));
        assert_eq!(item_end(&[0x1C], 0), Err(Framing::Undelimitable));
    }
}
