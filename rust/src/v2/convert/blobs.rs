// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The collection of first-generation blob declarations and the rules that judge their fields
//! (P9 5.7 and 8.2 rules 6, 8, 9 and 14).

use std::collections::{BTreeMap, HashMap};

use super::{
    legacy::{encode_value, FloatForm, Value},
    rdf::frame_values,
    source::digest_text,
};

/// A blob digest as the source writes it in a digest position (5.7).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum Digest {
    Bytes(Vec<u8>),
    Text(String),
}

/// A rule of 8.2 that a blob field breaks, with the item that holds it.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct BlobError {
    pub(crate) segment: usize,
    pub(crate) position: usize,
    pub(crate) rule: u8,
}

/// The merged `"pub"` of one digest (P9 5.7): the last `"mt"` and `"rep"` that its declarations
/// give in file order, and the last value of every key other than `"mt"`, `"rep"` and `"digest"`.
#[derive(Default)]
pub(crate) struct Merged {
    pub(crate) media_type: Option<String>,
    pub(crate) representation: Option<String>,
    /// The other keys, by their deterministic key encoding.
    pub(crate) rest: BTreeMap<Vec<u8>, (Value, Value)>,
}

/// An external blob of the fold: a digest of which no frame holds bytes, with its merged `"pub"`
/// (P9 5.7 item 4).
pub(crate) struct ExternalBlob {
    pub(crate) digest: Digest,
    pub(crate) merged: Merged,
}

/// A held blob of the fold: its plain digest, its bytes and its merged `"pub"` (P9 5.7 item 1).
pub(crate) struct HeldBlob {
    pub(crate) digest: Vec<u8>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) merged: Merged,
}

struct Declaration {
    digest: Digest,
    pub_entries: Vec<(Value, Value)>,
    segment: usize,
    position: usize,
}

/// The blob declarations of a file, resolved only after every digest is held.
#[derive(Default)]
pub(crate) struct ConversionBlobs {
    declarations: Vec<Declaration>,
    held: HashMap<String, Vec<u8>>,
    /// The bytes of each blob that some frame holds, by plain digest.
    bodies: BTreeMap<Vec<u8>, Vec<u8>>,
    stop: Option<BlobError>,
}

fn invalid_pub_text(key: &Value, value: &Value) -> bool {
    if key.is_text_key("digest") {
        return false;
    }
    if key.is_text_key("mt") || key.is_text_key("rep") {
        return matches!(value, Value::InvalidText(_));
    }
    key.contains_invalid_text() || value.contains_invalid_text()
}

fn matches_digest(value: Option<&Value>, digest: &[u8]) -> bool {
    match value {
        Some(Value::Bytes(bytes)) => bytes == digest,
        Some(Value::Text(text)) => *text == digest_text(digest),
        _ => false,
    }
}

impl ConversionBlobs {
    fn note(&mut self, rule: u8, segment: usize, position: usize) {
        let error = BlobError {
            segment,
            position,
            rule,
        };
        if self.stop.is_none_or(|stop| error < stop) {
            self.stop = Some(error);
        }
    }

    /// A failure established without the merged metadata.
    pub(crate) fn item_failure(&self) -> Option<BlobError> {
        self.stop
    }

    /// Remember a stored frame identifier or a digest in a digest position.
    pub(crate) fn hold_digest(&mut self, value: Option<&Value>) {
        if let Some(Value::Bytes(bytes)) = value {
            if bytes.len() == 32 {
                self.held.insert(digest_text(bytes), bytes.clone());
            }
        }
    }

    /// The merged `"pub"` of every digest that a declaration names, in one pass over the
    /// declarations in file order (P9 5.7).
    fn merged(&self) -> BTreeMap<Digest, Merged> {
        let mut groups: BTreeMap<Digest, Merged> = BTreeMap::new();
        for declaration in &self.declarations {
            let merged = groups.entry(self.resolve(&declaration.digest)).or_default();
            for (key, value) in &declaration.pub_entries {
                match (key.is_text_key("mt"), key.is_text_key("rep"), value) {
                    (true, _, Value::Text(text)) => merged.media_type = Some(text.clone()),
                    (_, true, Value::Text(text)) => merged.representation = Some(text.clone()),
                    (false, false, _) if !key.is_text_key("digest") => {
                        merged.rest.insert(
                            encode_value(key, FloatForm::Key),
                            (key.clone(), value.clone()),
                        );
                    }
                    _ => {}
                }
            }
        }
        groups
    }

    /// The held blobs of the file, one for each plain digest of which some frame holds the bytes,
    /// in digest order (P9 5.7 item 1).
    pub(crate) fn held_blobs(&self) -> Vec<HeldBlob> {
        let mut merged = self.merged();
        self.bodies
            .iter()
            .map(|(digest, bytes)| HeldBlob {
                digest: digest.clone(),
                bytes: bytes.clone(),
                merged: merged
                    .remove(&Digest::Bytes(digest.clone()))
                    .unwrap_or_default(),
            })
            .collect()
    }

    /// Whether some frame holds the bytes of `digest` (5.7).
    fn is_held(&self, digest: &Digest) -> bool {
        matches!(self.resolve(digest), Digest::Bytes(bytes) if self.bodies.contains_key(&bytes))
    }

    /// The external blobs of the file, one for each digest that no frame holds bytes of, in digest
    /// order (P9 5.7 item 4).
    pub(crate) fn external_blobs(&self) -> Vec<ExternalBlob> {
        self.merged()
            .into_iter()
            .filter(|(digest, _)| !self.is_held(digest))
            .map(|(digest, merged)| ExternalBlob { digest, merged })
            .collect()
    }

    /// The digest that a `blob` frame declares and whether the frame holds its bytes: the plain
    /// digest of its bytes, or the digest it writes (P9 5.7).
    pub(crate) fn frame_digest(frame: &Value, payload: &Value) -> Option<(Digest, bool)> {
        if let Value::Bytes(body) = payload {
            return Some((Digest::Bytes(blake3::hash(body).as_bytes().to_vec()), true));
        }
        let fields = frame.fields();
        let pub_fields = fields.get("pub").map_or_default(|value| value.fields());
        match pub_fields.get("digest").copied() {
            Some(Value::Text(text)) => Some((Digest::Text(text.clone()), false)),
            Some(Value::Bytes(bytes)) if bytes.len() == 32 => {
                Some((Digest::Bytes(bytes.clone()), false))
            }
            _ => None,
        }
    }

    /// The plain digests of the inline blobs of a `snapshot` payload (P9 5.8, frame targets).
    pub(crate) fn snapshot_digests(payload: &Value) -> Vec<Digest> {
        let Some(Value::Map(entries)) = payload.fields().get("blobs").copied() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter_map(|(_, body)| match body {
                Value::Bytes(body) => Some(Digest::Bytes(blake3::hash(body).as_bytes().to_vec())),
                _ => None,
            })
            .collect()
    }

    /// Resolve a digest position against all digests held by the source.
    pub(crate) fn resolve(&self, digest: &Digest) -> Digest {
        match digest {
            Digest::Text(text) => self
                .held
                .get(text)
                .map_or_else(|| digest.clone(), |bytes| Digest::Bytes(bytes.clone())),
            Digest::Bytes(_) => digest.clone(),
        }
    }

    /// Judge one blob frame and collect its declaration before the pubs are merged.
    pub(crate) fn add_frame(
        &mut self,
        frame: &Value,
        payload: &Value,
        segment: usize,
        position: usize,
    ) {
        let fields = frame.fields();
        let pub_field = fields.get("pub").copied();
        let empty = Value::Map(Vec::new());
        let pub_value = match pub_field {
            Some(map @ Value::Map(_)) => map,
            _ => &empty,
        };
        let pub_entries = pub_value.entries().unwrap_or_default();
        let metadata: BTreeMap<&str, &Value> = pub_value
            .fields()
            .into_iter()
            .filter(|(key, _)| ["digest", "mt", "rep"].contains(key))
            .collect();
        let stored = metadata.get("digest").copied();
        self.hold_digest(stored);
        let body = match payload {
            Value::Bytes(bytes) => Some(bytes.as_slice()),
            _ => None,
        };
        let transformed = fields
            .get("x")
            .is_some_and(|x| !matches!(x, Value::Array(items) if items.is_empty()));
        if body.is_none() && (fields.contains_key("d") || transformed) {
            self.note(8, segment, position);
            return;
        }
        let mut digest = None;
        if let Some(body) = body {
            let plain = blake3::hash(body).as_bytes().to_vec();
            if metadata.contains_key("digest") && !matches_digest(stored, &plain) {
                self.note(6, segment, position);
            }
            self.bodies.insert(plain.clone(), body.to_vec());
            digest = Some(Digest::Bytes(plain));
        } else {
            match stored {
                Some(Value::Text(text)) => digest = Some(Digest::Text(text.clone())),
                Some(Value::Bytes(bytes)) if bytes.len() == 32 => {
                    digest = Some(Digest::Bytes(bytes.clone()));
                }
                _ => {
                    if matches!(stored, Some(Value::InvalidText(_)))
                        || pub_entries
                            .iter()
                            .any(|(key, value)| invalid_pub_text(key, value))
                    {
                        self.note(9, segment, position);
                    }
                    self.note(14, segment, position);
                }
            }
        }
        if frame_values("blob", frame, payload)
            .iter()
            .any(|(_, value)| value.contains_invalid_text())
        {
            self.note(9, segment, position);
        }
        if pub_field.is_some_and(|value| !matches!(value, Value::Map(_))) {
            self.note(14, segment, position);
        }
        for key in ["mt", "rep"] {
            if metadata
                .get(key)
                .is_some_and(|value| !matches!(value, Value::Text(_) | Value::InvalidText(_)))
            {
                self.note(14, segment, position);
            }
        }
        if let Some(digest) = digest {
            self.add(digest, pub_entries.to_vec(), segment, position);
        }
    }

    /// Collect the blobs of a snapshot and judge all of its entries at the same item.
    pub(crate) fn add_snapshot(&mut self, payload: &Value, segment: usize, position: usize) {
        if !matches!(payload, Value::Map(_)) {
            self.note(8, segment, position);
            return;
        }
        let fields = payload.fields();
        let empty = Value::Map(Vec::new());
        let blobs = fields.get("blobs").copied().unwrap_or(&empty);
        let Value::Map(entries) = blobs else {
            self.note(8, segment, position);
            return;
        };
        for (key, body) in entries {
            self.hold_digest(Some(key));
            if let Value::Bytes(body) = body {
                let plain = blake3::hash(body).as_bytes().to_vec();
                if !matches_digest(Some(key), &plain) {
                    self.note(6, segment, position);
                }
                self.bodies.insert(plain.clone(), body.clone());
                self.add(Digest::Bytes(plain), Vec::new(), segment, position);
            } else {
                self.note(14, segment, position);
            }
        }
    }

    fn add(
        &mut self,
        digest: Digest,
        pub_entries: Vec<(Value, Value)>,
        segment: usize,
        position: usize,
    ) {
        if let Digest::Bytes(bytes) = &digest {
            self.hold_digest(Some(&Value::Bytes(bytes.clone())));
        }
        self.declarations.push(Declaration {
            digest,
            pub_entries,
            segment,
            position,
        });
    }

    /// Merge the declarations of each digest and judge the text of their merged `"pub"` (5.7).
    ///
    /// # Errors
    ///
    /// Returns the earliest blob rule that any item or merged entry breaks.
    pub(crate) fn project(&self) -> Result<(), BlobError> {
        let mut groups: BTreeMap<Digest, Vec<&Declaration>> = BTreeMap::new();
        for declaration in &self.declarations {
            groups
                .entry(self.resolve(&declaration.digest))
                .or_default()
                .push(declaration);
        }
        let mut stop = self.stop;
        for group in groups.values() {
            let mut by_key: BTreeMap<Vec<u8>, (&Value, &Value, BlobError)> = BTreeMap::new();
            for declaration in group {
                for (key, value) in &declaration.pub_entries {
                    by_key.insert(
                        encode_value(key, FloatForm::Key),
                        (
                            key,
                            value,
                            BlobError {
                                segment: declaration.segment,
                                position: declaration.position,
                                rule: 9,
                            },
                        ),
                    );
                }
            }
            for (key, value, error) in by_key.into_values() {
                if invalid_pub_text(key, value) && stop.is_none_or(|stop| error < stop) {
                    stop = Some(error);
                }
            }
        }
        stop.map_or(Ok(()), Err)
    }
}
