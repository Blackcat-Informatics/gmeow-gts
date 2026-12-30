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
    reader::{read_wire_with_inputs, Opener, ReadCapacity},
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

/// The shortest head of `major` with an argument below 256.
fn head(major: usize, argument: usize) -> String {
    if argument < 24 {
        format!("{:02x}", (major << 5) + argument)
    } else {
        format!("{:02x}{argument:02x}", (major << 5) + 24)
    }
}

/// A bare resync item that states `offset` as its place.
fn resync(version: u64, offset: usize) -> String {
    let marker = "fcf3eb32a2f0267dd16a53f09bff8792";
    let fields = format!(
        "050250{marker}0{version}0181018101{}810180",
        head(0, offset)
    );
    let identifier = digest("gts2 header", &bytes(&format!("8a{fields}")));
    format!("8b{fields}5820{identifier}")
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
        self.after(&header(version, "01", "8101"))
    }

    /// `header` and the frame, linked to it.
    fn after(&self, header: &str) -> String {
        let body = bytes(self.payload);
        let identity = format!(
            "{}{}{}5820{}",
            self.kind,
            self.content,
            head(0, body.len()),
            digest("gts2 payload", &body)
        );
        let opener = digest("gts2 header", &bytes(header));
        let identifier = digest("gts2 frame", &bytes(&format!("875820{opener}{identity}")));
        format!(
            "{header}8b02{identity}{}{}{}5820{identifier}80",
            self.storage,
            head(2, body.len()),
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

/// The decoded read result of `data` for a reader of registry version 3.
fn read_result(data: &[u8], access: ReadAccess) -> Value {
    let capacity = ReadCapacity {
        access,
        registry_version: 3,
        ..ReadCapacity::default()
    };
    let inputs = KeyInputs::default();
    let read =
        read_wire_with_inputs(data, capacity, &inputs, u64::MAX, None).expect("a completed read");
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
    ciborium::from_reader(encoded.as_slice()).expect("deterministic CBOR")
}

/// The bytes before the first accepted resync item count once in `left_out`, as a damaged region
/// or as a torn tail (P1-102, P7-79).
#[test]
fn the_bytes_before_a_first_resync_item_are_left_out_once() {
    for name in ["resync-first-byte-foreign", "resync-first-item-torn"] {
        for (suffix, access) in [
            ("whole", ReadAccess::Whole),
            ("forward", ReadAccess::Forward),
        ] {
            let path = format!(
                "{}/../vectors/v2/P1/{name}.{suffix}.bin",
                env!("CARGO_MANIFEST_DIR")
            );
            let data = std::fs::read(&path).expect("a corpus input");
            let result = read_result(&data, access);
            let left_out = items(&items(&result)[6]).last().map(number);
            assert_eq!(left_out, Some(1), "{name}.{suffix}");
        }
    }
}

/// Each finding of the first segment, those of the version and the tail aside.
fn findings(file: &str, access: ReadAccess) -> Vec<Pair> {
    let result = read_result(&bytes(file), access);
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

/// The offset, the end and the readability of each segment of a version 3 read.
fn segments(data: &[u8], access: ReadAccess) -> Vec<(usize, usize, bool)> {
    let capacity = ReadCapacity {
        access,
        registry_version: 3,
        ..ReadCapacity::default()
    };
    read_wire_with_inputs(data, capacity, &KeyInputs::default(), u64::MAX, None)
        .expect("a completed read")
        .segments
        .iter()
        .map(|segment| {
            let readable = matches!(
                segment.opener,
                Opener::Header(Ok(_)) | Opener::Resync(Ok(_))
            );
            (segment.items[0].offset, segment.end_offset, readable)
        })
        .collect()
}

/// The framing test is that of a reader of registry version 1 (P1-100): an opener that only a
/// later reader finds unreadable starts no scan, and the links of its segment still can. The hash
/// code 0, which every reader refuses, shows that each scan would accept the resync item. The
/// content of a frame type that version 1 does not hold loses the framing only when no item can
/// hold it, as a float.
#[test]
fn an_opener_that_only_a_later_reader_refuses_keeps_the_framing() {
    let content = format!("815820{}", digest("gts2 unit", b"a"));
    for version in [2, 3] {
        let first = |algorithm| {
            let item = resync(version, 14);
            bytes(&format!(
                "8701020{version}{algorithm}810181018202825840{item}01"
            ))
        };
        let carrier = |header: &str, kind, content, place| {
            let payload = resync(version, place);
            let frame = Frame {
                kind,
                content,
                storage: "8101",
                payload: &payload,
            };
            frame.after(header)
        };
        let later = |algorithm| {
            let file = carrier(&header(version, "01", "8101"), "08f5f4", &content, 91);
            bytes(&(file + &header(version, algorithm, "8101")))
        };
        let keys = |content, place| {
            let header = header(version, "01", "8101");
            bytes(&carrier(&header, "11f4f4", content, place))
        };
        let refused = header(version, "01", "820207");
        let mut broken = bytes(&carrier(&refused, "08f5f4", &content, 92));
        let identifier_end = broken.len() - 2;
        broken[identifier_end] ^= 1;
        for (name, data, expected) in [
            ("first", first("07"), vec![(0, 79, false)]),
            ("first, scanned", first("00"), vec![(14, 79, true)]),
            (
                "later",
                later("07"),
                vec![(0, 191, true), (191, 202, false)],
            ),
            (
                "later, scanned",
                later("00"),
                vec![(0, 91, true), (91, 191, true), (191, 202, false)],
            ),
            // The bytes before the accepted item are a torn tail, which no segment holds.
            ("broken link", broken, vec![(0, 12, false), (92, 192, true)]),
            ("content", keys("80", 57), vec![(0, 157, true)]),
            (
                "content, scanned",
                keys("f90000", 59),
                vec![(0, 11, true), (59, 159, true)],
            ),
        ] {
            for access in [ReadAccess::Whole, ReadAccess::Forward] {
                let found = segments(&data, access);
                assert_eq!(found, expected, "{name}, version {version}, {access:?}");
            }
        }
    }
}
