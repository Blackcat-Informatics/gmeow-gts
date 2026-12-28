// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Attachments in the v2 writer: blob members, shared units, pack boundaries and refusals that leave the committed prefix unchanged,
//! and the read result of a blob frame whose bytes disagree with its digest.

use std::{fs, path::Path};

use ciborium::value::Value;
use gmeow_gts::v2::{
    decode_header,
    file_result::{encode_read_result, Claim, ResultCapacity},
    reader::{read_wire, read_wire_with_inputs, LinkState, PayloadState, ReadCapacity},
    sealing::SealingInput,
    signature::KeyInputs,
    writer::{AttachmentWriteError, Blob, SegmentWriter},
    Header,
};

fn vector(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2/P4")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn xof(seed: &[u8], length: usize) -> Vec<u8> {
    let mut octets = vec![0; length];
    blake3::Hasher::new()
        .update(seed)
        .finalize_xof()
        .fill(&mut octets);
    octets
}

fn present<'a>(bytes: &'a [u8], media_types: &'a [&'a str]) -> Blob<'a> {
    Blob {
        digest: blake3::derive_key("gts2 unit", bytes),
        length: bytes.len() as u64,
        bytes: Some(bytes),
        media_types,
    }
}

fn match_attachment_prefix<'a>(
    vector_name: &str,
    values: impl IntoIterator<Item = &'a [u8]>,
    blobs: impl IntoIterator<Item = Blob<'a>>,
    count: usize,
) {
    let published = vector(vector_name);
    // The fixture is a registry 1 segment, read as reader input. The writer declares registry 3
    // (P2-15), so its identifiers differ from the fixture's; content and payloads still match.
    let published_header = decode_header(&published, 0)
        .expect("published header")
        .header;
    let header = Header {
        profile: published_header.profile,
        canonical: published_header.canonical,
        lineage: published_header.lineage,
        ..Header::default()
    };
    let mut writer = SegmentWriter::new(header).expect("write header");
    writer
        .append_attachment_regions(values, blobs)
        .expect("write attachment regions");

    let expected = read_wire(&published, ReadCapacity::default());
    let actual = read_wire(writer.as_bytes(), ReadCapacity::default());
    let frames = &actual.segments[0].frames;
    assert_eq!(frames.len(), count, "{vector_name}");
    assert!(actual.stop.is_none(), "{vector_name}");
    for (written, reference) in frames.iter().zip(&expected.segments[0].frames[..count]) {
        let frame = written.envelope.as_ref().expect("written envelope");
        let want = reference.envelope.as_ref().expect("published envelope");
        assert!(matches!(want.frame_type, 12 | 13));
        assert_eq!(frame.frame_type, want.frame_type);
        assert_eq!(frame.content, want.content, "{vector_name}");
        assert_eq!(written.link.state, LinkState::Linked, "{vector_name}");
        let (PayloadState::Verified(decoded), PayloadState::Verified(expected)) =
            (&written.payload.state, &reference.payload.state)
        else {
            panic!("unverified payload in {vector_name}");
        };
        assert!(decoded == expected, "payload differs in {vector_name}");
    }
    assert_eq!(
        writer.head(),
        frames.last().unwrap().envelope.as_ref().unwrap().identifier
    );
}

#[test]
fn blob_members_promote_shared_units_and_preserve_empty_blobs() {
    let data = xof(b"P4 first emitted", 150_000);
    match_attachment_prefix(
        "canon-one-unit-blob-first-emitted.bin",
        [],
        [present(&data[..105_745], &["m/t"]), present(&data, &[])],
        1,
    );
    match_attachment_prefix("canon-empty-blob.bin", [], [present(b"", &[])], 1);
}

#[test]
fn value_and_blob_regions_store_shared_units_separately() {
    let data = xof(b"P4 canon shared", 400_000);
    let first = 48_824;
    let second = first + 73_555;
    let third = second + 80_312;
    let mut octets = data[first..second].to_vec();
    octets.extend(xof(b"P4 canon shared value", 524_288));
    let external = Blob {
        digest: [0x7e; 32],
        length: 9,
        bytes: None,
        media_types: &[],
    };
    match_attachment_prefix(
        "canon-regions-shared.bin",
        [octets.as_slice(), octets.as_slice()],
        [
            present(&data[..second], &["x/1"]),
            present(&data[second..third], &["b/b", "a/a", "a/a"]),
            external,
            present(&data[first..third], &[]),
        ],
        4,
    );
    match_attachment_prefix(
        "canon-media-types.bin",
        [],
        [present(
            b"three media types",
            &["zz/top-level", "text/plain", "a/b"],
        )],
        3,
    );
}

#[test]
fn packs_cut_on_body_length_at_the_published_boundary() {
    let table = vector("chunker-table.bin");
    let blocks: Vec<_> = table
        .as_chunks::<8>()
        .0
        .iter()
        .zip(0_u8..=255)
        .filter(|(word, _)| u64::from_be_bytes(**word).wrapping_neg() >= 1 << 50)
        .take(64)
        .map(|(_, octet)| vec![octet; 262_144])
        .collect();
    let blobs: Vec<_> = blocks.iter().map(|bytes| present(bytes, &[])).collect();
    match_attachment_prefix("canon-pack-cut.64-blobs.bin", [], blobs.iter().copied(), 1);
    match_attachment_prefix(
        "canon-pack-cut.65-blobs.bin",
        [],
        blobs.into_iter().chain([present(&[1], &[])]),
        2,
    );
}

#[test]
fn invalid_attachment_inputs_leave_the_committed_prefix_unchanged() {
    let header = Header::default();
    let mut writer = SegmentWriter::new(header).expect("header");
    let mut expected = SegmentWriter::new(header).expect("header");
    let mut blob = present(b"one unit", &[]);
    blob.digest[0] ^= 1;
    assert_eq!(
        writer.append_attachment_regions([b"nonempty".as_slice()], [blob]),
        Err(AttachmentWriteError::BlobDigest),
    );
    assert_eq!(writer.commit().unwrap(), expected.commit().unwrap());
    assert_eq!(writer.as_bytes(), expected.as_bytes());
}

/// Every `damaged_frame` finding (code 13) in a decoded read result, as its seven fields.
fn damaged_frames(value: &Value, found: &mut Vec<Vec<Value>>) {
    if let Value::Array(fields) = value {
        if fields.len() == 7 && fields[0] == Value::from(13) {
            found.push(fields.clone());
        }
        for field in fields {
            damaged_frames(field, found);
        }
    }
}

/// P7 R14: a plain `blob` frame whose stored bytes disagree with its declared unit digest is
/// `damaged_frame` with `payload_digest` (12) at that frame. Only a failed rebuild is `blob_digest`.
#[test]
fn blob_unit_digest_mismatch_is_payload_digest_damage() {
    let published = vector("blob-ok.bin");
    let published_header = decode_header(&published, 0)
        .expect("published header")
        .header;
    let header = Header {
        profile: published_header.profile,
        canonical: published_header.canonical,
        lineage: published_header.lineage,
        ..Header::default()
    };
    let mut writer = SegmentWriter::new(header).expect("write header");
    // The content declares the digest of "one unit"; the payload stores "one unis". The frame
    // digest covers the stored payload, so the frame is intact and only the unit disagrees.
    let mut content = Vec::new();
    ciborium::into_writer(
        &Value::Array(vec![
            Value::Bytes(blake3::derive_key("gts2 unit", b"one unit").to_vec()),
            Value::Array(vec![Value::from(1)]),
        ]),
        &mut content,
    )
    .expect("encode blob content");
    writer
        .append(9, &content, b"one unis")
        .expect("append blob");
    writer.commit().expect("append commit");
    let bytes = writer.into_bytes();

    let capacity = ReadCapacity {
        registry_version: header.registry_version,
        ..ReadCapacity::default()
    };
    let keys = KeyInputs {
        trusted_keys: &[],
        held_keys: &[],
        sealing: SealingInput {
            segment_keys: &[],
            recipient_keys: &[],
        },
    };
    let read = read_wire_with_inputs(&bytes, capacity, &keys, u64::MAX, None).expect("read");
    let blob = &read.segments[0].frames[0];
    assert_eq!(blob.position, 1);
    assert!(matches!(blob.payload.state, PayloadState::Verified(_)));

    let result = encode_read_result(
        &read,
        &Claim {
            readers: 2,
            registry_version: header.registry_version,
            profiles: Vec::new(),
            holds_reference_encoder: false,
        },
        &ResultCapacity {
            read: capacity,
            cryptographic_units: u64::MAX,
            rebuilt_bytes_per_read: u64::MAX,
            formed_bytes_per_read: u64::MAX,
        },
        &keys,
    )
    .expect("read result");
    let mut found = Vec::new();
    damaged_frames(
        &ciborium::from_reader(result.as_slice()).expect("result is CBOR"),
        &mut found,
    );
    let some = |number: u64| Value::Array(vec![Value::from(2), Value::from(number)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0][1],
        some(12),
        "reason payload_digest, not blob_digest"
    );
    assert_eq!(found[0][3], some(1), "at the blob frame");
}
