// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The item view of the first-generation reader under the conversion reading (P9 3.1 and 3.3):
//! the bounded observation of each item of a source and the rules of 8.2 that one item decides
//! alone (rules 1 to 4, 7, 8 and 12) and the capacity test of 8.3 item 2(a).

use std::{collections::BTreeMap, io::Read};

use super::{
    legacy::{decode_item, id_matches, item_end, Framing, Value},
    ConvertError,
};
use crate::{
    codec::{self, Codec},
    mmr,
};

const MAGIC: &str = "GTS1";
const SELF_DESCRIBE_TAG: u64 = 55_799;
const KINDS: [&str; 9] = [
    "terms", "quads", "reifies", "annot", "blob", "suppress", "snapshot", "meta", "index",
];

/// The source capacity of the converter (P9 8.3 item 2(a)).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SourceCapacity {
    pub(crate) stored_bytes_per_frame: u64,
    pub(crate) decoded_bytes_per_frame: u64,
    pub(crate) decoded_bytes_per_read: u64,
    pub(crate) items_per_read: u64,
}

/// The exact range of one item, and the framing rule that a terminal damaged item breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Boundary {
    pub(crate) offset: usize,
    pub(crate) end: usize,
    /// Rule 2 (bytes no item contains) or rule 4 (a torn item) of the terminal item.
    pub(crate) rule: Option<u8>,
}

/// The ranges of the items of `data`, a terminal damaged or torn item included.
pub(crate) fn boundaries(data: &[u8]) -> Vec<Boundary> {
    let mut found = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        match item_end(data, offset) {
            Ok(end) => {
                found.push(Boundary {
                    offset,
                    end,
                    rule: None,
                });
                offset = end;
            }
            Err(framing) => {
                found.push(Boundary {
                    offset,
                    end: data.len(),
                    rule: Some(if framing == Framing::TornTail { 4 } else { 2 }),
                });
                break;
            }
        }
    }
    found
}

/// One observed item of the source.
#[derive(Debug)]
pub(crate) struct SourceItem {
    pub(crate) boundary: Boundary,
    pub(crate) envelope: Value,
    pub(crate) header: bool,
    pub(crate) kind: Option<String>,
    pub(crate) payload: Value,
    pub(crate) rule: Option<u8>,
    pub(crate) exceeds_capacity: bool,
    pub(crate) id_holds: bool,
}

impl SourceItem {
    fn plain(boundary: Boundary) -> Self {
        Self {
            boundary,
            envelope: Value::Map(Vec::new()),
            header: false,
            kind: None,
            payload: Value::Null,
            rule: None,
            exceeds_capacity: false,
            id_holds: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SourceCodec {
    name: String,
    cls: String,
    dictionary: Option<Vec<u8>>,
}

fn valid_catalog(catalog: Option<&Value>, dictionaries: &Value) -> bool {
    let (Some(Value::Map(catalog)), Value::Map(dictionaries)) = (catalog, dictionaries) else {
        return false;
    };
    let mut names = Vec::new();
    for (name, data) in dictionaries {
        let (Value::Text(name), Value::Bytes(_)) = (name, data) else {
            return false;
        };
        names.push(name.as_str());
    }
    for (key, entry) in catalog {
        let fields = entry.fields();
        let has_name = matches!(fields.get("name"), Some(Value::Text(_)));
        let class = matches!(
            fields.get("cls"),
            Some(Value::Text(cls)) if ["encode", "compress", "encrypt"].contains(&cls.as_str())
        );
        let key_ok = matches!(key, Value::Int(number) if (0..1_i128 << 64).contains(number));
        if !(key_ok && has_name && class) {
            return false;
        }
        if let Some(reference) = fields.get("dct") {
            let Value::Text(reference) = reference else {
                return false;
            };
            if !names.contains(&reference.as_str()) {
                return false;
            }
        }
    }
    true
}

fn catalog_codecs(header: &BTreeMap<&str, &Value>) -> BTreeMap<u64, SourceCodec> {
    let mut codecs = BTreeMap::new();
    let Some(Value::Map(catalog)) = header.get("cat") else {
        return codecs;
    };
    let dictionaries: BTreeMap<&str, &Value> =
        header.get("dct").map_or_default(|value| value.fields());
    for (key, entry) in catalog {
        let fields = entry.fields();
        let (Value::Int(key), Some(Value::Text(name)), Some(Value::Text(cls))) =
            (key, fields.get("name").copied(), fields.get("cls").copied())
        else {
            continue;
        };
        let Ok(key) = u64::try_from(*key) else {
            continue;
        };
        if !["encode", "compress", "encrypt"].contains(&cls.as_str()) {
            continue;
        }
        let mut dictionary = None;
        if name == "zstd" {
            if let Some(tag) = fields.get("dct") {
                let selected = tag.text().and_then(|tag| dictionaries.get(tag).copied());
                let Some(Value::Bytes(selected)) = selected else {
                    continue;
                };
                dictionary = Some(selected.clone());
            }
        }
        if ["identity", "gzip", "zstd"].contains(&name.as_str()) || cls == "encrypt" {
            codecs.insert(
                key,
                SourceCodec {
                    name: name.clone(),
                    cls: cls.clone(),
                    dictionary,
                },
            );
        }
    }
    codecs
}

fn index_holds(payload: &Value, identifiers: &[Vec<u8>]) -> bool {
    let fields = payload.fields();
    let Some(count) = fields.get("count") else {
        return !fields.contains_key("head") && !fields.contains_key("mmr");
    };
    let Value::Int(count) = count else {
        return false;
    };
    let Ok(count) = usize::try_from(*count) else {
        return false;
    };
    if count > identifiers.len() {
        return false;
    }
    if count != 0 {
        if let Some(head) = fields.get("head") {
            if **head != Value::Bytes(identifiers[count - 1].clone()) {
                return false;
            }
        }
    }
    fields
        .get("mmr")
        .is_none_or(|root| **root == Value::Bytes(mmr::root(&identifiers[..count])))
}

/// The original bytes of a directly carried payload (`"d"`) of a frame map at `offset`.
fn wire_payload_size(data: &[u8], offset: usize, entries: &[(Value, Value)]) -> usize {
    let Some(first) = data.get(offset) else {
        return 0;
    };
    let mut position = offset + 1;
    let additional = first & 31;
    if (24..=27).contains(&additional) {
        position += 1 << (additional - 24);
    }
    let mut size = 0;
    for (key, _) in entries {
        let Ok(start) = item_end(data, position) else {
            return size;
        };
        let Ok(stop) = item_end(data, start) else {
            return size;
        };
        position = stop;
        if key.is_text_key("d") {
            size = stop - start;
        }
    }
    size
}

fn plain_shape(kind: &str, value: &Value, present: bool) -> bool {
    match kind {
        "terms" | "quads" | "reifies" | "annot" => matches!(value, Value::Array(_)),
        "snapshot" if matches!(value, Value::Map(_)) => {
            let fields = value.fields();
            ["terms", "quads", "reifies", "annot"]
                .iter()
                .all(|key| fields.get(key).is_none_or(|v| matches!(v, Value::Array(_))))
                && fields
                    .get("blobs")
                    .is_none_or(|v| matches!(v, Value::Map(_)))
        }
        "snapshot" | "index" => matches!(value, Value::Map(_)),
        "blob" => !present || matches!(value, Value::Bytes(_)),
        _ => true,
    }
}

enum Stage {
    Limit,
    Unavailable,
    Failed,
}

fn decode_stage(codec: &SourceCodec, data: &[u8], limit: u64) -> Result<Vec<u8>, Stage> {
    if codec.cls == "encrypt" {
        return Err(Stage::Unavailable);
    }
    let out = match codec.name.as_str() {
        "identity" => data.to_vec(),
        "gzip" => {
            let mut out = Vec::new();
            flate2::read::MultiGzDecoder::new(data)
                .take(limit.saturating_add(1))
                .read_to_end(&mut out)
                .ok()
                .ok_or(Stage::Failed)?;
            out
        }
        "zstd" => codec::decode_chain(
            &[Codec {
                name: "zstd".into(),
                cls: "compress".into(),
            }],
            data,
        )
        .ok()
        .ok_or(Stage::Failed)?,
        _ => return Err(Stage::Unavailable),
    };
    if out.len() as u64 > limit {
        return Err(Stage::Limit);
    }
    Ok(out)
}

/// The decoded payload of a frame, its decoded size and the rule that its form breaks (7 or 8).
type Payload = (Value, u64, Option<u8>);

enum PayloadStop {
    Limit,
    Hard(ConvertError),
}

fn payload(
    data: &[u8],
    start: usize,
    envelope: &Value,
    fields: &BTreeMap<&str, &Value>,
    kind: &str,
    codecs: &BTreeMap<u64, SourceCodec>,
    limit: u64,
) -> Result<Payload, PayloadStop> {
    let value = fields.get("d").copied();
    let Some(transforms) = fields.get("x").map_or(Some(&[][..]), |x| match x {
        Value::Array(items) => Some(items.as_slice()),
        _ => None,
    }) else {
        return Ok((Value::Null, 0, Some(7)));
    };
    if transforms.is_empty() {
        let size = match value {
            Some(Value::Bytes(bytes)) => bytes.len() as u64,
            _ => wire_payload_size(data, start, envelope.entries().unwrap_or_default()) as u64,
        };
        if size > limit {
            return Err(PayloadStop::Limit);
        }
        let shape = plain_shape(kind, value.unwrap_or(&Value::Null), value.is_some());
        return Ok((
            value.cloned().unwrap_or(Value::Null),
            size,
            if shape { None } else { Some(8) },
        ));
    }
    let chain: Vec<Option<&SourceCodec>> = transforms
        .iter()
        .map(|ident| match ident {
            Value::Int(number) => u64::try_from(*number).ok().and_then(|n| codecs.get(&n)),
            _ => None,
        })
        .collect();
    let known = chain
        .iter()
        .all(|codec| codec.is_some_and(|codec| codec.cls != "encrypt"));
    let fail = if known { 8 } else { 7 };
    let Some(Value::Bytes(stored)) = value else {
        return Ok((Value::Null, 0, Some(fail)));
    };
    let mut decoded = stored.clone();
    for codec in chain.iter().rev() {
        let Some(codec) = codec else {
            return Ok((Value::Null, 0, Some(7)));
        };
        if codec.dictionary.is_some() {
            return Err(PayloadStop::Hard(ConvertError::UnsupportedZstdDictionary));
        }
        decoded = match decode_stage(codec, &decoded, limit) {
            Ok(bytes) => bytes,
            Err(Stage::Limit) => return Err(PayloadStop::Limit),
            Err(Stage::Unavailable) => return Ok((Value::Null, 0, Some(7))),
            Err(Stage::Failed) => return Ok((Value::Null, 0, Some(fail))),
        };
    }
    let size = decoded.len() as u64;
    if kind == "blob" {
        return Ok((Value::Bytes(decoded), size, None));
    }
    let Ok(end) = item_end(&decoded, 0) else {
        return Ok((Value::Null, size, Some(8)));
    };
    let Ok(item) = decode_item(&decoded, 0, end) else {
        return Ok((Value::Null, size, Some(8)));
    };
    let rule = if end == decoded.len() && plain_shape(kind, &item, true) {
        None
    } else {
        Some(8)
    };
    Ok((item, size, rule))
}

/// The lazy observation of the items of one source, in order, one item at a time.
pub(crate) struct ItemReader<'d> {
    data: &'d [u8],
    capacity: SourceCapacity,
    boundaries: std::vec::IntoIter<Boundary>,
    index: u64,
    codecs: BTreeMap<u64, SourceCodec>,
    previous: Option<Vec<u8>>,
    identifiers: Vec<Vec<u8>>,
    decoded_total: u64,
    empty_pending: bool,
    done: bool,
}

impl<'d> ItemReader<'d> {
    pub(crate) fn new(data: &'d [u8], capacity: SourceCapacity) -> Self {
        Self {
            data,
            capacity,
            boundaries: boundaries(data).into_iter(),
            index: 0,
            codecs: BTreeMap::new(),
            previous: None,
            identifiers: Vec::new(),
            decoded_total: 0,
            empty_pending: data.is_empty(),
            done: false,
        }
    }

    fn header(&mut self, boundary: Boundary, raw: &Value, item: &Value) -> SourceItem {
        let fields = item.fields();
        let valid = fields
            .get("gts")
            .is_some_and(|v| **v == Value::Text(MAGIC.into()))
            && matches!(fields.get("v"), Some(Value::Int(1)))
            && valid_catalog(
                fields.get("cat").copied(),
                fields
                    .get("dct")
                    .copied()
                    .unwrap_or(&Value::Map(Vec::new())),
            )
            && match raw {
                Value::Tagged(number, _) => *number == SELF_DESCRIBE_TAG,
                _ => true,
            };
        let rule = if !valid {
            Some(1)
        } else if id_matches(item, true) {
            None
        } else {
            Some(3)
        };
        self.codecs = catalog_codecs(&fields);
        self.previous = match fields.get("id") {
            Some(Value::Bytes(identifier)) => Some(identifier.clone()),
            _ => None,
        };
        self.identifiers.clear();
        SourceItem {
            boundary,
            envelope: item.clone(),
            header: true,
            kind: None,
            payload: Value::Null,
            rule,
            exceeds_capacity: false,
            id_holds: false,
        }
    }

    fn frame(
        &mut self,
        boundary: Boundary,
        raw: Value,
        kind: String,
    ) -> Result<SourceItem, ConvertError> {
        let start = boundary.offset;
        let (payload, size, mut rule) = {
            let fields = raw.fields();
            match payload(
                self.data,
                start,
                &raw,
                &fields,
                &kind,
                &self.codecs,
                self.capacity.decoded_bytes_per_frame,
            ) {
                Ok(found) => found,
                Err(PayloadStop::Limit) => {
                    return Ok(SourceItem {
                        exceeds_capacity: true,
                        ..SourceItem::plain(boundary)
                    });
                }
                Err(PayloadStop::Hard(error)) => return Err(error),
            }
        };
        self.decoded_total = self.decoded_total.saturating_add(size);
        if self.decoded_total > self.capacity.decoded_bytes_per_read {
            return Ok(SourceItem {
                exceeds_capacity: true,
                ..SourceItem::plain(boundary)
            });
        }
        let id_holds = id_matches(&raw, false);
        let fields = raw.fields();
        let prev_ok = match (fields.get("prev"), &self.previous) {
            (Some(Value::Bytes(prev)), Some(previous)) => prev == previous,
            _ => false,
        };
        let index_ok = kind != "index"
            || !matches!(payload, Value::Map(_))
            || index_holds(&payload, &self.identifiers);
        if !id_holds || !prev_ok || !index_ok {
            rule = Some(3);
        } else if rule.is_none() && !KINDS.contains(&kind.as_str()) {
            rule = Some(12);
        }
        self.previous = match fields.get("id") {
            Some(Value::Bytes(identifier)) => Some(identifier.clone()),
            _ => None,
        };
        self.identifiers
            .push(self.previous.clone().unwrap_or_default());
        drop(fields);
        Ok(SourceItem {
            boundary,
            envelope: raw,
            header: false,
            kind: Some(kind),
            payload,
            rule,
            exceeds_capacity: false,
            id_holds,
        })
    }

    fn observe(&mut self, boundary: Boundary) -> Result<SourceItem, ConvertError> {
        let index = self.index;
        self.index += 1;
        if index >= self.capacity.items_per_read
            || (boundary.end - boundary.offset) as u64 > self.capacity.stored_bytes_per_frame
        {
            return Ok(SourceItem {
                exceeds_capacity: true,
                ..SourceItem::plain(boundary)
            });
        }
        if let Some(rule) = boundary.rule {
            return Ok(SourceItem {
                rule: Some(rule),
                ..SourceItem::plain(boundary)
            });
        }
        let raw = decode_item(self.data, boundary.offset, boundary.end)
            .ok()
            .ok_or(ConvertError::Invariant("a delimited item decodes"))?;
        let item = match &raw {
            Value::Tagged(_, inner) => (**inner).clone(),
            other => other.clone(),
        };
        let fields = item.fields();
        if fields.contains_key("gts") && !fields.contains_key("t") && matches!(item, Value::Map(_))
        {
            drop(fields);
            return Ok(self.header(boundary, &raw, &item));
        }
        let kind = fields
            .get("t")
            .and_then(|kind| kind.text())
            .map(str::to_owned);
        drop(fields);
        let (Value::Map(_), Some(kind)) = (&raw, kind) else {
            return Ok(SourceItem {
                rule: Some(if index == 0 { 1 } else { 2 }),
                ..SourceItem::plain(boundary)
            });
        };
        if index == 0 {
            return Ok(SourceItem {
                envelope: raw,
                kind: Some(kind),
                rule: Some(1),
                ..SourceItem::plain(boundary)
            });
        }
        self.frame(boundary, raw, kind)
    }
}

impl Iterator for ItemReader<'_> {
    type Item = Result<SourceItem, ConvertError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if self.empty_pending {
            self.empty_pending = false;
            self.done = true;
            return Some(Ok(SourceItem {
                rule: Some(1),
                ..SourceItem::plain(Boundary {
                    offset: 0,
                    end: 0,
                    rule: None,
                })
            }));
        }
        let boundary = self.boundaries.next()?;
        let item = self.observe(boundary);
        if item.as_ref().map_or(true, |item| {
            item.exceeds_capacity || boundary.rule.is_some()
        }) {
            self.done = true;
        }
        Some(item)
    }
}

/// The text of a digest of 32 bytes: `blake3:` and 64 lower-case hexadecimal digits.
pub(crate) fn digest_text(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::from("blake3:");
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}
