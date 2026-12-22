// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The registry version by which a version 3 reader judges a value (P2-57 to P2-64).

#[path = "common/digits.rs"]
mod digits;
#[path = "common/hex_text.rs"]
mod hex_text;

use ciborium::Value;
use digits::bytes;
use gmeow_gts::v2::{
    file_result::{encode_read_result, Claim, ReadAccess, ResultCapacity},
    reader::{read_wire_with_inputs, ReadCapacity},
    signature::KeyInputs,
};
use hex_text::hex;

/// The code and the reason of a finding.
type Pair = (u64, Option<u64>);

const UNREGISTERED: Option<Pair> = Some((7, Some(7)));
const FORBIDDEN: Option<Pair> = Some((7, Some(10)));
const UNKNOWN_CODEC: Option<Pair> = Some((5, Some(1)));
const UNKNOWN_TYPE: Option<Pair> = Some((5, Some(2)));
const UNKNOWN_KIND: Option<Pair> = Some((5, Some(84)));
const CRITICAL: Option<Pair> = Some((6, None));
const DAMAGED: Option<Pair> = Some((30, None));

fn digest(context: &str, input: &[u8]) -> String {
    hex(&blake3::derive_key(context, input))
}

fn header(version: u64, algorithm: &str, canonical: &str) -> String {
    format!("8701020{version}{algorithm}8101{canonical}8101")
}

/// The variable fields of the one frame of a file, in hexadecimal. `kind` is the frame type with
/// its two flags.
struct Frame<'a> {
    kind: &'a str,
    content: &'a str,
    storage: &'a str,
    payload: &'a str,
}

impl Frame<'_> {
    /// A header and the frame, linked to it.
    fn file(&self, version: u64) -> String {
        let body = bytes(self.payload);
        let identity = format!(
            "{}{}{:02x}5820{}",
            self.kind,
            self.content,
            body.len(),
            digest("gts2 payload", &body)
        );
        let header = header(version, "01", "8101");
        let opener = digest("gts2 header", &bytes(&header));
        let identifier = digest("gts2 frame", &bytes(&format!("875820{opener}{identity}")));
        format!(
            "{header}8b02{identity}{}{:02x}{}5820{identifier}80",
            self.storage,
            0x40 + body.len(),
            self.payload
        )
    }
}

fn items(value: &Value) -> &[Value] {
    value.as_array().expect("an array")
}

fn number(value: &Value) -> u64 {
    let integer = value.as_integer().expect("an integer");
    u64::try_from(integer).expect("a uint")
}

/// Each finding of the first segment, those of the version and the tail aside.
fn findings(file: &str, access: ReadAccess) -> Vec<Pair> {
    let data = bytes(file);
    let capacity = ReadCapacity {
        access,
        registry_version: 3,
        ..ReadCapacity::default()
    };
    let inputs = KeyInputs::default();
    let read =
        read_wire_with_inputs(&data, capacity, &inputs, u64::MAX, None).expect("a completed read");
    let claim = Claim {
        readers: 2,
        registry_version: 3,
        profiles: Vec::new(),
        holds_reference_encoder: false,
    };
    let record = ResultCapacity {
        read: capacity,
        cryptographic_units: u64::MAX,
        rebuilt_bytes_per_read: 1 << 37,
        formed_bytes_per_read: 1 << 37,
    };
    let encoded = encode_read_result(&read, &claim, &record, &inputs).expect("a read result");
    let result: Value = ciborium::from_reader(encoded.as_slice()).expect("deterministic CBOR");
    let segment = items(&items(&items(&items(&result)[6])[1])[0]);
    let frames = items(&segment[16])
        .iter()
        .flat_map(|frame| items(&items(frame)[10]));
    items(&segment[17])
        .iter()
        .chain(frames)
        .map(|finding| {
            let fields = items(finding);
            (number(&fields[0]), items(&fields[1]).get(1).map(number))
        })
        .filter(|(code, _)| ![4, 17, 44].contains(code))
        .collect()
}

/// Require each expected finding at the segment versions 2, 3 and 4, in whole and forward reads.
fn assert_finds(name: &str, build: impl Fn(u64) -> String, expected: [Option<Pair>; 3]) {
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        for (version, finding) in (2..).zip(expected) {
            let found = findings(&build(version), access);
            assert_eq!(found, Vec::from_iter(finding), "{name}, version {version}");
        }
    }
}

#[test]
fn a_frame_value_is_unknown_only_above_the_version_of_the_reader() {
    let blob = format!("815820{}", digest("gts2 unit", b"a"));
    let check = blake3::derive_key("gts2 stored", &[0x81, 2, b'a']);
    let codec = format!("83020250{}", hex(&check[..16]));
    let geometry = format!("850200015820{0}5820{0}", "00".repeat(32));
    let frame = |kind, content, storage, payload| Frame {
        kind,
        content,
        storage,
        payload,
    };
    let above = |last| [UNREGISTERED, UNREGISTERED, last];
    for (name, frame, expected) in [
        (
            "tag",
            frame("08f5f4", &*blob, "820400", "61"),
            above(UNKNOWN_CODEC),
        ),
        (
            "codec",
            frame("08f5f4", &blob, &codec, "61"),
            above(UNKNOWN_CODEC),
        ),
        (
            "type",
            frame("1863f4f4", &blob, "8101", "61"),
            above(UNKNOWN_TYPE),
        ),
        (
            "critical type",
            frame("1863f5f4", &blob, "8101", "61"),
            above(CRITICAL),
        ),
        (
            "term order",
            frame("01f5f4", "8400818201010901", "8101", ""),
            above(CRITICAL),
        ),
        (
            "snapshot frame with a tag",
            frame("13f4f4", "80", "820400", "820283030180"),
            [FORBIDDEN, UNREGISTERED, UNKNOWN_CODEC],
        ),
        (
            "critical source index frame",
            frame("181af5f4", "850101010001", "8101", "61"),
            [FORBIDDEN; 3],
        ),
        (
            "parity geometry",
            frame("10f4f5", &geometry, "8101", "61"),
            [DAMAGED, DAMAGED, UNKNOWN_TYPE],
        ),
    ] {
        assert_finds(name, |version| frame.file(version), expected);
    }
    let item = frame("08f5f4", &blob, "8101", "61");
    let build = |version| item.file(version) + "820900";
    assert_finds("item kind", build, above(UNKNOWN_KIND));
}

#[test]
fn a_header_value_is_unknown_only_above_the_version_of_the_reader() {
    let expected = [UNREGISTERED, UNREGISTERED, None];
    assert_finds("hash", |version| header(version, "07", "8101"), expected);
    assert_finds(
        "canonical",
        |version| header(version, "01", "820207"),
        expected,
    );
}
