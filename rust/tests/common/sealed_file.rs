// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A test-side writer of sealed GTS v2 segments (P8 4 to 6, P1 A-1 framing).
//!
//! The crate's segment writer encodes plain frames only, so the `keys` and `sealed` envelopes are
//! assembled here from the public sealing primitives and the same framing rules the crate uses for
//! plain frames. Every file it writes is read back by the reader under test; a framing error shows
//! up as a reader finding, not as a silent difference.

use ciborium::value::Value;
use gmeow_gts::v2::sealing::{associated_data, hpke, pad, xwing, SealKeys};

/// The encapsulation seed of every recipient wrap this writer makes (P8 9.1). Fixed, so the bytes
/// are reproducible; the seed is synthetic and is not a secret.
const ENCAPSULATION_SEED: [u8; 64] = [0x55; 64];

/// The registry version that the sealed frames of this writer require in the header (P8 3.1).
const SEALED_REGISTRY_VERSION: u64 = 2;
/// The registry code of the hash algorithm `blake3-256` (P1).
const BLAKE3_256: u64 = 1;

/// The frame type `external` (P1, 12): the inner type of each record this writer seals.
const EXTERNAL: u64 = 8;
/// The frame type `keys` (P8 4.2).
const KEYS: u64 = 17;
/// The frame type `sealed` (P8 6.1).
const SEALED: u64 = 18;
/// The `sealing_cipher` `aes256_gcm_siv` (P8 3.2).
const AES256_GCM_SIV: u64 = 1;

/// A segment key with its key identifier and the key context that separates its files (P8 4.1,
/// 6.2 and 6.4 step 4).
#[derive(Clone, Debug)]
pub(crate) struct SegmentKey {
    /// The 32-byte key identifier (P8 4.1).
    pub key_id: [u8; 32],
    /// The 32-byte segment key `SK` (P8 4.1).
    pub segment_key: [u8; 32],
    /// The key context of the key entry (P8 4.2, `P8-29`).
    pub context: Vec<u8>,
}

/// The records of one sealed segment: each is an `external` record whose name is the digest given.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Record {
    /// The 32-byte digest that names the record (P1 `qualified_name` with the `blake3` algorithm).
    pub name: [u8; 32],
}

/// Encode a value as deterministic CBOR (definite lengths, shortest argument forms).
fn cbor(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("CBOR writes into a vector");
    out
}

/// The `payload_digest` of a decoded payload (P1 hash context `payload`).
fn payload_digest(decoded: &[u8]) -> [u8; 32] {
    blake3::derive_key("gts2 payload", decoded)
}

/// The identifier of a frame whose fields are `fields` after `predecessor` (P1 hash context
/// `frame`, as the crate computes it).
fn frame_identifier(predecessor: &[u8; 32], fields: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("gts2 frame");
    hash.update(&[0x87, 0x58, 0x20]);
    hash.update(predecessor);
    hash.update(fields);
    *hash.finalize().as_bytes()
}

/// Encode one frame with plain storage and return its bytes and identifier (P1 A-1).
///
/// The envelope is the frame type, the two flags, the content record, the decoded length, the
/// payload digest, the storage `[stored_plain]`, the payload, the identifier and an empty
/// signature list.
fn frame(
    predecessor: &[u8; 32],
    frame_type: u64,
    critical: bool,
    content: &[u8],
    payload: &[u8],
) -> (Vec<u8>, [u8; 32]) {
    let mut encoded = vec![0x8b, 0x02];
    encoded.extend(cbor(&Value::from(frame_type)));
    encoded.push(if critical { 0xf5 } else { 0xf4 });
    encoded.push(0xf4);
    encoded.extend_from_slice(content);
    let length = cbor(&Value::from(payload.len() as u64));
    encoded.extend_from_slice(&length);
    encoded.extend_from_slice(&[0x58, 0x20]);
    encoded.extend_from_slice(&payload_digest(payload));
    let identifier = frame_identifier(predecessor, &encoded[2..]);
    encoded.extend_from_slice(&[0x81, 0x01]);
    let mut payload_head = length;
    payload_head[0] |= 0x40;
    encoded.extend(payload_head);
    encoded.extend_from_slice(payload);
    encoded.extend_from_slice(&[0x58, 0x20]);
    encoded.extend_from_slice(&identifier);
    encoded.push(0x80);
    (encoded, identifier)
}

/// The `keys_payload` of one key entry and its recipient entries (P8 4.2).
fn keys_payload(key: &SegmentKey, recipients: Vec<Value>) -> Vec<u8> {
    cbor(&Value::Array(vec![
        Value::Array(vec![Value::Array(vec![
            Value::Bytes(key.key_id.to_vec()),
            Value::from(AES256_GCM_SIV),
            Value::Bytes(key.context.clone()),
        ])]),
        Value::Array(recipients),
    ]))
}

/// The `recipient_entry` that wraps the segment key of `key` to the X-Wing recipient of `seed`,
/// bound to the header `h0` and the target key entry (P8 9.1 and 9.2).
fn recipient_entry(h0: &[u8; 32], key: &SegmentKey, seed: &[u8; 32]) -> Value {
    let public = xwing::public_key(seed);
    let recipient_id = hpke::recipient_key_id(hpke::HPKE_BASE_XWING, &public);
    let info = hpke::wrap_info(h0, hpke::HPKE_BASE_XWING, &recipient_id, &key.key_id);
    let wrapped = hpke::wrap(&public, &ENCAPSULATION_SEED, &info, &key.segment_key)
        .expect("a valid public key");
    Value::Array(vec![
        Value::from(hpke::HPKE_BASE_XWING),
        Value::Bytes(recipient_id.to_vec()),
        Value::Bytes(key.key_id.to_vec()),
        Value::Bytes(wrapped.encapsulation.to_vec()),
        Value::Bytes(wrapped.wrapped.to_vec()),
    ])
}

/// The sealed inner record of one `external` record (P8 6.6): the content of the frame type
/// `external` (P1), an empty decoded payload and the plain storage.
fn inner_record(record: &Record) -> Vec<u8> {
    let content = Value::Array(vec![
        Value::Array(vec![Value::from(1_u64), Value::Bytes(record.name.to_vec())]),
        Value::from(0_u64),
        Value::Array(vec![Value::from(1_u64)]),
    ]);
    cbor(&Value::Array(vec![
        Value::from(EXTERNAL),
        content,
        Value::from(0_u64),
        Value::Bytes(payload_digest(&[]).to_vec()),
        Value::Array(vec![Value::from(1_u64)]),
        Value::Bytes(Vec::new()),
    ]))
}

/// Write a sealed segment of registry version 2 that holds one `keys` frame for `key` and one
/// `sealed` frame per record, in order (P8 4.3, 6.4 and P8-58).
///
/// Returns the file bytes. Nothing is random: the same inputs give the same bytes.
pub(crate) fn sealed_segment(key: &SegmentKey, records: &[Record]) -> Vec<u8> {
    sealed_segment_with_recipients(key, &[], records)
}

/// Write the sealed segment of [`sealed_segment`] whose `keys` frame also wraps the segment key to
/// each recipient of `recipient_seeds`, in the order given (P8 9.1). The recipient entries must be
/// in the order of P8-57; a single recipient needs no ordering.
pub(crate) fn sealed_segment_with_recipients(
    key: &SegmentKey,
    recipient_seeds: &[[u8; 32]],
    records: &[Record],
) -> Vec<u8> {
    let header_bytes = cbor(&Value::Array(vec![
        Value::from(1_u64),
        Value::from(2_u64),
        Value::from(SEALED_REGISTRY_VERSION),
        Value::from(BLAKE3_256),
        Value::Array(vec![Value::from(1_u64)]),
        Value::Array(vec![Value::from(1_u64)]),
        Value::Array(vec![Value::from(1_u64)]),
    ]));
    let h0 = blake3::derive_key("gts2 header", &header_bytes);
    let mut file = header_bytes;

    let recipients: Vec<Value> = recipient_seeds
        .iter()
        .map(|seed| recipient_entry(&h0, key, seed))
        .collect();
    let keys_content = cbor(&Value::Array(vec![
        Value::from(1_u64),
        Value::from(u64::try_from(recipients.len()).expect("a few recipients")),
    ]));
    let (keys, mut predecessor) = frame(
        &h0,
        KEYS,
        false,
        &keys_content,
        &keys_payload(key, recipients),
    );
    file.extend(keys);

    let keys_material = SealKeys::derive(&key.segment_key);
    for (index, record) in records.iter().enumerate() {
        let ordinal = u64::try_from(index + 1).expect("a small ordinal");
        let ad = associated_data(&h0, &key.key_id, &key.context, 0, ordinal);
        let (sv, ciphertext) = keys_material
            .seal(&ad, &pad(inner_record(record)))
            .expect("a short plaintext");
        let content = cbor(&Value::Array(vec![
            Value::from(0_u64),
            Value::from(ordinal),
            Value::Bytes(sv.to_vec()),
        ]));
        let (bytes, identifier) = frame(&predecessor, SEALED, true, &content, &ciphertext);
        file.extend(bytes);
        predecessor = identifier;
    }
    file
}
