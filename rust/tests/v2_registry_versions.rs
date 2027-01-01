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
    reader::{
        read_wire_with_inputs, FramingFailure, FramingReason, Opener, ReadCapacity, ReadStop,
    },
    sealing::{associated_data, pad, SealKeys, SealingInput, SegmentKey},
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

/// The shortest head of `major` with an argument below 65536.
fn head(major: usize, argument: usize) -> String {
    if argument < 24 {
        format!("{:02x}", (major << 5) + argument)
    } else if argument < 256 {
        format!("{:02x}{argument:02x}", (major << 5) + 24)
    } else {
        format!("{:02x}{argument:04x}", (major << 5) + 25)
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
        let opener = digest("gts2 header", &bytes(header));
        let (item, identifier) = self.item(&opener);
        format!("{header}{item}5820{identifier}80")
    }

    /// The frame after `predecessor` up to its stored identifier, and the identifier.
    fn item(&self, predecessor: &str) -> (String, String) {
        let body = bytes(self.payload);
        let identity = format!(
            "{}{}{}5820{}",
            self.kind,
            self.content,
            head(0, body.len()),
            digest("gts2 payload", &body)
        );
        let identifier = digest(
            "gts2 frame",
            &bytes(&format!("875820{predecessor}{identity}")),
        );
        let stored = head(2, body.len());
        let item = format!("8b02{identity}{}{stored}{}", self.storage, self.payload);
        (item, identifier)
    }
}

fn items(value: &Value) -> &[Value] {
    value.as_array().expect("an array")
}

fn number(value: &Value) -> u64 {
    let integer = value.as_integer().expect("an integer");
    u64::try_from(integer).expect("a uint")
}

/// The file result of a version 3 read of `file` (P7 1.1).
fn file_result(file: &str, access: ReadAccess) -> Value {
    let stored = ReadCapacity::default().stored_bytes_per_frame;
    limited_result(file, access, stored)
}

/// The segment key that every read holds, for the key entry of [`sealing`].
const HELD_KEY: SegmentKey = SegmentKey {
    key_id: [8; 32],
    segment_key: [1; 32],
};

/// The file result of a version 3 read of `file` that takes `stored_bytes_per_frame` bytes of a frame.
fn limited_result(file: &str, access: ReadAccess, stored_bytes_per_frame: u64) -> Value {
    result_of(file, access, stored_bytes_per_frame, 3)
}

/// The file result of a read of `file` by a reader of version `registry_version`.
fn result_of(
    file: &str,
    access: ReadAccess,
    stored_bytes_per_frame: u64,
    registry_version: u64,
) -> Value {
    let data = bytes(file);
    let result = decoded_result(&data, access, stored_bytes_per_frame, registry_version);
    items(&result)[6].clone()
}

/// The decoded read result of `data` for a reader of version `registry_version`.
fn decoded_result(
    data: &[u8],
    access: ReadAccess,
    stored_bytes_per_frame: u64,
    registry_version: u64,
) -> Value {
    let capacity = ReadCapacity {
        access,
        registry_version,
        stored_bytes_per_frame,
        ..ReadCapacity::default()
    };
    let inputs = KeyInputs {
        sealing: SealingInput {
            segment_keys: &[HELD_KEY],
            ..SealingInput::default()
        },
        ..KeyInputs::default()
    };
    let read =
        read_wire_with_inputs(data, capacity, &inputs, u64::MAX, None).expect("a completed read");
    let claim = Claim {
        readers: 2,
        registry_version,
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

/// The decoded read result of `data` for a reader of registry version 3.
fn read_result(data: &[u8], access: ReadAccess) -> Value {
    let stored = ReadCapacity::default().stored_bytes_per_frame;
    decoded_result(data, access, stored, 3)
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

/// Each finding of the first segment, those of the version and the tail aside, and the link state and
/// the payload state of each frame.
fn judged(file: &str, access: ReadAccess) -> (Vec<Pair>, Vec<[u64; 2]>) {
    let (mut found, states) = observed(&file_result(file, access));
    found.retain(|(code, _)| ![4, 17, 44].contains(code));
    (found, states)
}

/// Each finding of the first segment of a file result, and the link state and the payload state of
/// each frame.
fn observed(result: &Value) -> (Vec<Pair>, Vec<[u64; 2]>) {
    let segment = items(&items(&items(result)[1])[0]);
    let frames = items(&segment[16]);
    let states = frames
        .iter()
        .map(|frame| {
            let fields = items(frame);
            [number(&fields[4]), number(&items(&fields[5])[0])]
        })
        .collect();
    let found = items(&segment[17])
        .iter()
        .chain(frames.iter().flat_map(|frame| items(&items(frame)[10])))
        .map(|finding| {
            let fields = items(finding);
            (number(&fields[0]), items(&fields[1]).get(1).map(number))
        })
        .collect();
    (found, states)
}

/// Require each expected finding at the segment versions 2, 3 and 4, in whole and forward reads.
fn assert_finds(name: &str, build: impl Fn(u64) -> String, expected: [Option<Pair>; 3]) {
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        for (version, finding) in (2..).zip(expected) {
            let (found, _) = judged(&build(version), access);
            assert_eq!(found, Vec::from_iter(finding), "{name}, version {version}");
        }
    }
}

/// The frames after a header of registry version `version`, each linked to the one before it.
fn chained(version: u64, frames: &[Frame<'_>]) -> String {
    let mut file = header(version, "01", "8101");
    let mut link = digest("gts2 header", &bytes(&file));
    for frame in frames {
        let (item, identifier) = frame.item(&link);
        file = format!("{file}{item}5820{identifier}80");
        link = identifier;
    }
    file
}

/// The frames `before`, a `keys` frame of one key with the cipher `cipher` and the recipient entries
/// `recipients`, and a sealed frame under that key.
fn keyed(version: u64, before: Vec<Frame<'_>>, cipher: &str, recipients: &str) -> String {
    let ordinal = before.len() + 1;
    let counts = format!("82010{}", recipients.chars().nth(1).unwrap());
    let payload = format!("8281835820{}{cipher}40{recipients}", "07".repeat(32));
    let content = format!("83000{ordinal}5820{}", "00".repeat(32));
    let ciphertext = "62".repeat(20);
    let frame = |kind, content, payload| Frame {
        kind,
        content,
        storage: "8101",
        payload,
    };
    let mut frames = before;
    frames.push(frame("11f4f4", counts.as_str(), payload.as_str()));
    frames.push(frame("12f5f4", content.as_str(), ciphertext.as_str()));
    chained(version, &frames)
}

/// A chunk, a frame of the unknown type `unknown` and a blob frame that names the unit of the chunk,
/// in a segment of version 4.
fn named_after(unknown: &str) -> String {
    let unit = digest("gts2 unit", b"a");
    let (chunk, blob) = (format!("815820{unit}"), format!("825820{unit}8101"));
    let frames = [("08f5f4", &chunk), (unknown, &chunk), ("09f5f4", &blob)];
    let frames = frames.map(|(kind, content)| Frame {
        kind,
        content,
        storage: "8101",
        payload: "61",
    });
    chained(4, &frames)
}

/// A critical frame of unknown type stops the fold, so a blob frame after it names no unit (P4-41).
#[test]
fn a_frame_value_is_unknown_only_above_the_version_of_the_reader() {
    let blob = format!("815820{}", digest("gts2 unit", b"a"));
    let check = blake3::derive_key("gts2 stored", &[0x81, 2, b'a']);
    let codec = format!("83020250{}", hex(&check[..16]));
    let zero = "00".repeat(32);
    let external = format!("8382095820{zero}008101");
    let recipe = format!("845820{zero}01810101");
    let page = format!("86015820{zero}828209410007050009");
    let geometry = format!("850200015820{0}5820{0}", "00".repeat(32));
    let above = |last| [UNREGISTERED, UNREGISTERED, last];
    for (name, frame, expected) in [
        (
            "tag",
            stored("08f5f4", &blob, "820400", "61"),
            above(UNKNOWN_CODEC),
        ),
        (
            "codec",
            stored("08f5f4", &blob, &codec, "61"),
            above(UNKNOWN_CODEC),
        ),
        (
            "type",
            stored("1863f4f4", &blob, "8101", "61"),
            above(UNKNOWN_TYPE),
        ),
        (
            "critical type",
            stored("1863f5f4", &blob, "8101", "61"),
            above(CRITICAL),
        ),
        (
            "term order",
            stored("01f5f4", "8400818201010901", "8101", ""),
            above(CRITICAL),
        ),
        (
            "term order zero",
            stored("01f5f4", "8400818201010001", "8101", ""),
            [UNREGISTERED; 3],
        ),
        (
            "name of an external frame",
            stored("0cf5f4", &external, "8101", ""),
            above(CRITICAL),
        ),
        (
            "member of an empty pack",
            stored("0df5f4", "820000", "8101", "8281830c000040"),
            [Some((7, Some(6))); 3],
        ),
        (
            "graph tag before a wrong length",
            stored("02f5f4", "820101", "8101", "84818281030080"),
            above(CRITICAL),
        ),
        (
            "payload of a recipe of one entry",
            stored("0af5f4", &recipe, "8101", "01"),
            [Some((7, Some(6))); 3],
        ),
        (
            "definition pin of a page before its bank",
            stored("17f4f5", &page, "8101", "61"),
            [FORBIDDEN, UNREGISTERED, UNKNOWN_TYPE],
        ),
        (
            "role of a snapshot",
            stored("13f4f4", "80", "8101", "820480"),
            [FORBIDDEN, UNREGISTERED, UNREGISTERED],
        ),
        (
            "snapshot frame with a tag",
            stored("13f4f4", "80", "820400", "820283030180"),
            [FORBIDDEN, UNREGISTERED, UNKNOWN_CODEC],
        ),
        (
            "critical source index frame",
            stored("181af5f4", "850101010001", "8101", "61"),
            [FORBIDDEN; 3],
        ),
        (
            "parity geometry",
            stored("10f4f5", &geometry, "8101", "61"),
            [DAMAGED, DAMAGED, UNKNOWN_TYPE],
        ),
    ] {
        assert_finds(name, |version| frame.file(version), expected);
    }
    let item = stored("08f5f4", &blob, "8101", "61");
    let build = |version| item.file(version) + "820900";
    assert_finds("item kind", build, above(UNKNOWN_KIND));
    for (unknown, unreferenced) in [("1863f4f4", false), ("1863f5f4", true)] {
        let (found, _) = observed(&file_result(&named_after(unknown), ReadAccess::Whole));
        assert_eq!(found.contains(&(44, None)), unreferenced, "{unknown}");
    }
}

/// An unknown cipher or suite refuses the `keys` frame up to the version of the reader. Above it the
/// key entry is added without a key for its sealed frame, and no rule is judged on the recipient
/// entry (P8-59).
#[test]
fn a_key_entry_of_a_later_version_is_added_without_a_key() {
    let recipient = format!("8185025820{0}5820{0}4040", "03".repeat(32));
    for (cipher, recipients) in [("02", "80"), ("01", &*recipient)] {
        for (version, expected) in [(3, vec![(7, Some(7)), (7, Some(6))]), (4, vec![(49, None)])] {
            let file = keyed(version, Vec::new(), cipher, recipients);
            let (found, _) = judged(&file, ReadAccess::Whole);
            assert_eq!(found, expected, "{cipher}, version {version}");
        }
    }
}

/// The frame after a `keys` frame is under its key entry whenever its `key_index` can be read, whatever
/// its other fields hold, so only that frame is refused (P8-49 and P8-61).
#[test]
fn a_sealed_frame_is_under_its_key_whenever_its_key_index_can_be_read() {
    let key = format!("8281835820{}014080", hex(&HELD_KEY.key_id));
    let nonce = format!("5820{}", "00".repeat(32));
    let ciphertext = "62".repeat(20);
    let follow = |content: &str| {
        let frames = [
            plain("11f4f4", "820100", &key),
            plain("12f5f4", content, &ciphertext),
        ];
        chained(3, &frames)
    };
    let content = format!("830001{nonce}");
    let length = follow(&content).replace(&format!("{content}14"), &format!("{content}6178"));
    let misplaced = (7, Some(8));
    let wrong = (7, Some(4));
    for (name, file, expected) in [
        ("a wrong length", length, vec![wrong]),
        (
            "a wrong ordinal",
            follow(&format!("83006178{nonce}")),
            vec![wrong],
        ),
        (
            "no key index",
            follow(&format!("83617801{nonce}")),
            vec![misplaced, wrong],
        ),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(judged(&file, access).0, expected, "{name}, {access:?}");
        }
    }
}

/// A chunk of `payload` after `opener`, and a second one with wrong flags that states the same
/// payload by the reference `storage`.
fn referring(opener: &str, storage: &str, payload: &str) -> String {
    let content = format!("815820{}", digest("gts2 unit", b"a"));
    let chunk = |kind, storage| Frame {
        kind,
        content: &content,
        storage,
        payload,
    };
    let (target, link) = chunk("08f5f4", "8101").item(&digest("gts2 header", &bytes(opener)));
    let (item, identifier) = chunk("08f4f4", storage).item(&link);
    let stored = format!("{storage}{}{payload}", head(2, payload.len() / 2));
    let item = item.replace(&stored, &format!("{storage}40"));
    format!("{opener}{target}5820{link}80{item}5820{identifier}80")
}

/// The checks of a frame run in one order in both accesses (P1 3.1 to 3.3, 5.1 and 5.4): wrong flags
/// of a known type come first, the shape of the content record of every known type decides the link,
/// and an unknown codec is reported beside a malformed envelope unless the type leaves the payload
/// damaged before it. A stored reference is looked up beside a fault of another field, and takes the
/// state of an unchecked target without a finding for it (P1-40c).
#[test]
fn a_malformed_envelope_keeps_the_link_and_payload_results() {
    const LINKED: u64 = 1;
    const HEALED: u64 = 2;
    const BROKEN: u64 = 3;
    const DAMAGED: u64 = 2;
    const UNCHECKED: u64 = 3;
    let forbidden = (7, Some(10));
    let codec = format!(
        "83020250{}",
        hex(&blake3::derive_key("gts2 stored", &[0x81, 2, b'a'])[..16])
    );
    let zero = "00".repeat(32);
    let opener = header(4, "01", "8101");
    let predecessor = digest("gts2 header", &bytes(&opener));
    let single = |kind, content, storage| {
        let frame = Frame {
            kind,
            content,
            storage,
            payload: "61",
        };
        frame.after(&opener)
    };
    let next = Frame {
        kind: "11f5f4",
        content: "820000",
        storage: "8101",
        payload: "61",
    };
    let (damaged, computed) = next.item(&predecessor);
    let (item, identifier) = next.item(&computed);
    let healed = format!("{opener}{damaged}5820{zero}80{item}5820{identifier}80");
    for (name, file, found, states) in [
        (
            "flags",
            single("12f4f4", &*format!("8300005820{zero}"), "8101"),
            vec![forbidden],
            vec![[LINKED, 1]],
        ),
        (
            "flags before the shape",
            single("16f5f5", "80", "8101"),
            vec![forbidden],
            vec![[BROKEN, 1]],
        ),
        (
            "codec of a certification",
            single("14f4f4", "80", &codec),
            vec![forbidden, (5, Some(1))],
            vec![[LINKED, UNCHECKED]],
        ),
        (
            "codec of a source index",
            single("181af4f4", "850101010001", &codec),
            vec![forbidden],
            vec![[LINKED, DAMAGED]],
        ),
        (
            "healed link",
            healed,
            vec![forbidden, (12, None), forbidden],
            vec![[HEALED, 1], [LINKED, 1]],
        ),
        (
            "reference to an earlier frame",
            referring(&opener, "820300", "61"),
            vec![forbidden],
            vec![[LINKED, 1], [LINKED, 1]],
        ),
        (
            "reference to the frame itself",
            referring(&opener, "820301", "61"),
            vec![forbidden, (13, Some(103))],
            vec![[LINKED, 1], [LINKED, DAMAGED]],
        ),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let result = judged(&file, access);
            assert_eq!(
                result,
                (found.clone(), states.clone()),
                "{name}, {access:?}"
            );
        }
    }
    let refused = referring(&opener, "820300", &"61".repeat(50));
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        let (found, states) = observed(&limited_result(&refused, access, 40));
        let found: Vec<_> = found
            .into_iter()
            .filter(|(code, _)| ![4, 17].contains(code))
            .collect();
        assert_eq!(found, [(20, Some(31)), forbidden], "{access:?}");
        assert_eq!(states, [[LINKED, UNCHECKED]; 2], "{access:?}");
    }
}

/// The payload check of a sealed frame compares the length and the digest of the stored bytes,
/// whatever its storage holds, and its storage gives no `unknown_codec`. When the check fails, the
/// storage is not judged by P8-19 (P8 7.2, step 1). In a segment of version 1 the type itself is
/// forbidden, and the payload check is the same.
#[test]
fn the_storage_of_a_sealed_frame_does_not_decide_its_payload() {
    const VERIFIED: u64 = 1;
    const DAMAGED: u64 = 2;
    let content = format!("8300005820{}", "00".repeat(32));
    let codec = format!("83020250{}", "00".repeat(16));
    let (unregistered, forbidden) = ((7, Some(7)), (7, Some(10)));
    let mismatch = (14, None);
    for (version, storage, found) in [
        (1, "820400", vec![forbidden]),
        (2, "820400", vec![unregistered]),
        (3, "820400", vec![unregistered]),
        (4, "820400", vec![forbidden]),
        (3, &*codec, vec![unregistered]),
        (4, &codec, vec![mismatch, forbidden]),
        (2, "820300", vec![forbidden]),
        (3, "820300", vec![forbidden]),
    ] {
        let frame = Frame {
            kind: "12f5f4",
            content: &content,
            storage,
            payload: "61",
        };
        let file = frame.file(version);
        let stored = format!("{storage}4161");
        let damaged = file.replace(&stored, &format!("{storage}40"));
        assert_ne!(damaged, file);
        let mut short = found.clone();
        short.retain(|finding| version < 3 || *finding != forbidden);
        short.push((13, Some(13)));
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            for (file, found, state) in [(&file, &found, VERIFIED), (&damaged, &short, DAMAGED)] {
                let result = judged(file, access);
                let name = format!("{storage}, version {version}, {access:?}");
                assert_eq!(result, (found.clone(), vec![[1, state]]), "{name}");
            }
        }
    }
    // A tag of a later version is judged before the length of its list (P2-57).
    let long = Frame {
        kind: "12f5f4",
        content: &content,
        storage: "83030000",
        payload: "61",
    };
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        let expected = (vec![forbidden], vec![[1, DAMAGED]]);
        assert_eq!(judged(&long.file(2), access), expected, "{access:?}");
    }
}

/// A sealed frame forbids a canonical claim of its header and each closing index of its segment,
/// which is malformed whatever its payload holds (P8-28). The first difference from the canonical
/// file is the sealed frame, whose list holds it last (P7 1.4), and not the header, whose finding is
/// none of a frame (P7-41). The rule holds in a segment of
/// version 1 too, where the type of the sealed frame is itself `forbidden_combination` (P1 2.6),
/// and an index whose envelope is malformed keeps its one `malformed_value` (P1-9).
#[test]
fn a_sealed_frame_forbids_a_canonical_claim_and_a_closing_index() {
    let content = format!("8300005820{}", "00".repeat(32));
    let sealed = Frame {
        kind: "12f5f4",
        content: &content,
        storage: "8101",
        payload: "61",
    };
    let root = format!("82025820{}", "00".repeat(32));
    let (forbidden, no_key_entry) = ((7, Some(10)), (7, Some(6)));
    for (version, kind, sealed_finding) in [
        (1, "0ff4f4", forbidden),
        (1, "15f4f4", forbidden),
        (3, "0ff4f4", no_key_entry),
    ] {
        let index = Frame {
            kind,
            content: &root,
            storage: "8101",
            payload: "61",
        };
        let header = header(version, "01", "820201");
        let opener = digest("gts2 header", &bytes(&header));
        let (first, link) = sealed.item(&opener);
        let (second, last) = index.item(&link);
        let file = format!("{header}{first}5820{link}80{second}5820{last}80");
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let mut expected = vec![forbidden, sealed_finding, forbidden];
            if access == ReadAccess::Whole {
                expected.insert(2, (27, Some(66)));
            }
            let (found, _) = judged(&file, access);
            assert_eq!(found, expected, "{kind}, version {version}, {access:?}");
        }
    }
}

/// Under an unreadable opener a complete sealed frame is an unopened one, and a damaged region that
/// begins as a sealed frame is none (P7 1.3, VISIBILITY; P1-102). A sealed frame after the one that
/// stops the fold is unopened too, and neither it nor its `keys` frame is judged (P7 3.3).
#[test]
fn a_damaged_region_is_not_an_unopened_sealed_frame() {
    let content = format!("8300005820{}", "00".repeat(32));
    let sealed = Frame {
        kind: "12f5f4",
        content: &content,
        storage: "8101",
        payload: "61",
    };
    let refused = header(3, "01", "820207");
    let region = format!("{refused}8b0212ff");
    let cut = format!("{region}{}", resync(3, region.len() / 2));
    for (name, file, segments, expected) in [
        ("frame", sealed.after(&refused), 1, vec![2, 0, 1, 0]),
        ("region", cut, 2, vec![1, 0]),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let result = file_result(&file, access);
            let fields = items(&result);
            let visible: Vec<_> = items(&fields[4]).iter().map(number).collect();
            assert_eq!(items(&fields[1]).len(), segments, "{name}, {access:?}");
            assert_eq!(visible, expected, "{name}, {access:?}");
        }
    }
    let codes = |stop: &[(&str, &str)], expected: &[Pair]| {
        let frame = |&(kind, content)| Frame {
            kind,
            content,
            storage: "8101",
            payload: "",
        };
        let file = keyed(4, stop.iter().map(frame).collect(), "00", "80");
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(judged(&file, access).0, expected, "{stop:?}, {access:?}");
            let visible = items(&file_result(&file, access))[4].clone();
            assert_eq!(number(&items(&visible)[2]), 1, "{stop:?}, {access:?}");
        }
    };
    let unknown_order = ("01f5f4", "8400818201010901");
    codes(&[("1863f5f4", "80")], &[(6, None)]);
    codes(&[unknown_order], &[(6, None)]);
    // The `id_base` stands before the order, so such a frame is malformed and stops nothing. Its ids
    // count in the expected base of the next `terms` frame (P3 1.4, P3-6).
    let (keys, sealed) = ((7, Some(7)), (7, Some(6)));
    let wrong_base = ("01f5f4", "8401818201010901");
    codes(&[wrong_base], &[(7, Some(9)), keys, sealed]);
    codes(&[wrong_base, wrong_base], &[(7, Some(9)), (6, None)]);
}

/// A snapshot locator is judged by its place, then its record, then the close that it claims (P1
/// 2.6a, P10 QD-3).
#[test]
fn a_snapshot_locator_is_judged_against_its_publication_close() {
    let opener = header(3, "01", "8101");
    let start = digest("gts2 header", &bytes(&opener));
    let zero = "00".repeat(32);
    let root = |encoded| {
        let payload = format!("820183018101845820{zero}01{encoded}01");
        let frame = Frame {
            kind: "13f4f4",
            content: "80",
            storage: "8101",
            payload: &payload,
        };
        let (item, identifier) = frame.item(&start);
        (format!("{item}5820{identifier}80"), identifier)
    };
    let close = |encoded| {
        let (item, identifier) = root(encoded);
        let leaf = |id: &str| digest("gts2 range leaf", &bytes(&format!("815820{id}")));
        let pair = format!("825820{}5820{}", leaf(&start), leaf(&identifier));
        let peak = digest("gts2 range node", &bytes(&pair));
        let covered = digest("gts2 range root", &bytes(&format!("8202815820{peak}")));
        let content = format!("82015820{covered}");
        let commit = Frame {
            kind: "0ef4f4",
            content: &content,
            storage: "8101",
            payload: "",
        };
        let (commit, identifier) = commit.item(&identifier);
        format!("{opener}{item}{commit}5820{identifier}80")
    };
    let located = |file: String, error: usize| {
        let distance = file.len() / 2 + error;
        format!("{file}82061b{distance:016x}")
    };
    let contradicted = vec![(18, Some(99))];
    for (name, file, expected) in [
        ("close", located(close("01"), 0), vec![]),
        ("distance", located(close("01"), 1), contradicted.clone()),
        ("root", located(close("02"), 0), contradicted),
        ("head", close("01") + "820601", vec![(7, Some(3))]),
        (
            "place",
            located(opener.clone() + &root("01").0, 0),
            vec![(7, Some(8))],
        ),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let (found, _) = judged(&file, access);
            assert_eq!(found, expected, "{name}, {access:?}");
        }
    }
}

/// When the limit of the items is reached at bytes that cannot be delimited, no resync item in them
/// is tested: they run to the end of the input as `undelimitable_input` (P1 6.7, THE ORDER).
#[test]
fn an_undelimitable_region_at_the_item_limit_is_not_searched() {
    let content = format!("815820{}", digest("gts2 unit", b"a"));
    let frame = Frame {
        kind: "08f5f4",
        content: &content,
        storage: "8101",
        payload: "61",
    };
    let start = frame.file(3);
    let offset = start.len() / 2;
    let data = bytes(&format!("{start}ff{}", resync(3, offset + 1)));
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        let capacity = |items_per_read| ReadCapacity {
            access,
            registry_version: 3,
            items_per_read,
            ..ReadCapacity::default()
        };
        let read = |limit| {
            read_wire_with_inputs(
                &data,
                capacity(limit),
                &KeyInputs::default(),
                u64::MAX,
                None,
            )
            .expect("a completed read")
        };
        assert_eq!(read(4).segments.len(), 2, "the item is found, {access:?}");
        let limited = read(3);
        assert_eq!(limited.segments.len(), 1, "{access:?}");
        let failure = FramingFailure {
            reason: FramingReason::UndelimitableInput,
            offset,
            length: data.len() - offset,
        };
        assert_eq!(limited.stop, Some(ReadStop::Framing(failure)), "{access:?}");
    }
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
/// hold it, as a float. The length that the part of a type requires of its payload is no term of the
/// test (P1 6.7).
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
        let external = format!("8382015820{}008101", "00".repeat(32));
        let length = carrier(&header(version, "01", "8101"), "0cf5f4", &external, 96);
        for (name, data, expected) in [
            (
                "length of an external frame",
                bytes(&length),
                vec![(0, 196, true)],
            ),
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

/// A `keys` frame of the held key, a sealed frame of the inner record `inner` and the frame `after`.
fn sealing(version: u64, inner: &str, after: &Frame<'_>) -> String {
    let after = plain(after.kind, after.content, after.payload);
    sealed_chain(version, &[inner.to_owned()], vec![after])
}

/// A `keys` frame of the held key, a sealed frame of each inner record of `records` and the frames
/// `after`.
fn sealed_chain(version: u64, records: &[String], after: Vec<Frame<'_>>) -> String {
    let opener = digest("gts2 header", &bytes(&header(version, "01", "8101")));
    let opener = bytes(&opener).try_into().expect("a digest");
    let sealed: Vec<_> = (1..)
        .zip(records)
        .map(|(ordinal, record)| {
            let data = associated_data(&opener, &HELD_KEY.key_id, &[], 0, ordinal);
            let (value, ciphertext) = SealKeys::derive(&HELD_KEY.segment_key)
                .seal(&data, &pad(bytes(record)))
                .expect("a sealed record");
            let content = format!("8300{ordinal:02x}5820{}", hex(&value));
            (content, hex(&ciphertext))
        })
        .collect();
    let key = format!("8281835820{}014080", hex(&HELD_KEY.key_id));
    let mut frames = vec![plain("11f4f4", "820100", &key)];
    frames.extend(
        sealed
            .iter()
            .map(|(content, ciphertext)| plain("12f5f4", content, ciphertext)),
    );
    frames.extend(after);
    chained(version, &frames)
}

/// The inner record of the type `kind` whose stored payload is its decoded payload `payload`.
fn inner(kind: &str, content: &str, storage: &str, payload: &str) -> String {
    let body = bytes(payload);
    let stored = format!("{}{payload}", head(2, body.len()));
    let length = head(0, body.len());
    let digest = digest("gts2 payload", &body);
    format!("86{kind}{content}{length}5820{digest}{storage}{stored}")
}

/// An inner record is judged in the order of its bytes, then its payload, then its values (P8 7.2,
/// steps 8 to 10). A value that the reader does not know stops the fold only at the last step
/// (P8-33), and the inner frame is judged as a clear frame of its type (P8 6.7).
#[test]
fn an_inner_record_is_judged_at_the_step_of_its_field() {
    let iri = "828184018100810343613a6280";
    let terms = |content: &str| inner("01", content, "8101", iri);
    let known = "8400818201010201";
    let next = plain("01f5f4", "8401818201010201", iri);
    let snapshot = |payload: &str| inner("0b", "80", "8101", payload);
    // The ids of an inner `terms` frame that is not opened do not count for the frame after it.
    let base = (7, Some(9));
    let unread = |finding| vec![finding, base];
    for (name, version, record, expected) in [
        ("terms", 3, terms(known), vec![]),
        ("snapshot", 3, snapshot("820180"), vec![base]),
        (
            "snapshot of a map before a too deep item",
            3,
            snapshot(&too_deep("8202a100")),
            unread((7, Some(4))),
        ),
        (
            "terms with a too deep payload, whose ids stay reserved",
            4,
            inner("01", known, "8101", &too_deep("82818209")),
            vec![(20, Some(100))],
        ),
        (
            "snapshot, version 2",
            2,
            snapshot("820180"),
            unread((7, Some(10))),
        ),
        (
            "unknown type",
            4,
            inner("0c", "80", "8101", "61"),
            vec![(6, None)],
        ),
        (
            "unregistered type",
            3,
            inner("0c", "80", "8101", "61"),
            unread((7, Some(7))),
        ),
        (
            "long type",
            3,
            inner("1801", known, "8100", iri),
            unread((7, Some(3))),
        ),
        (
            "stored reference",
            4,
            inner("01", known, "820300", iri),
            unread((7, Some(10))),
        ),
        (
            "unknown storage",
            4,
            inner("01", known, "8104", iri),
            unread((5, Some(1))),
        ),
        (
            "unknown order",
            4,
            terms("8400818201010901"),
            vec![(6, None)],
        ),
        (
            "unknown order after its base",
            4,
            terms("8405818201010901"),
            vec![base],
        ),
        (
            "unknown order, version 3",
            3,
            terms("8400818201010901"),
            vec![(7, Some(7))],
        ),
        (
            "unknown member",
            4,
            inner("09", "820101", "8101", &member("0c")),
            vec![(6, None)],
        ),
        (
            "unknown member of an empty pack",
            4,
            inner("09", "820001", "8101", &member("0c")),
            unread((7, Some(6))),
        ),
        (
            "member zero",
            4,
            inner("09", "820101", "8101", &member("00")),
            unread((7, Some(7))),
        ),
    ] {
        let file = sealing(version, &record, &next);
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(judged(&file, access).0, expected, "{name}, {access:?}");
        }
    }
}

/// Only a reader that holds the inner type 11 refuses its compressed storage at step 8 of the
/// opening (P8-66). Another decodes the inner payload at step 9, which finds it outside the codec
/// constraint.
#[test]
fn the_storage_of_an_inner_snapshot_is_judged_by_a_reader_that_holds_it() {
    let next = ONE_TERM;
    let file = sealing(3, &inner("0b", "80", "820201", "820180"), &next);
    let stored = ReadCapacity::default().stored_bytes_per_frame;
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        for (reader, state) in [(2, 2), (3, 1)] {
            let (found, states) = observed(&result_of(&file, access, stored, reader));
            let reason = if reader == 2 { 11 } else { 10 };
            assert!(found.contains(&(7, Some(reason))), "{reader}, {access:?}");
            assert_eq!(states[1], [1, state], "{reader}, {access:?}");
        }
    }
}

/// A payload of `start` and an item that nests deeper than the bound (P1 6.3a).
fn too_deep(start: &str) -> String {
    format!("{start}{}80", "81".repeat(1100))
}

/// The payload of a pack that declares one chunk under the member kind `kind`.
fn member(kind: &str) -> String {
    let unit = digest("gts2 unit", b"a");
    format!("828183{kind}815820{unit}014161")
}

/// The definition of one IRI and its `terms` frame.
const ONE_TERM: Frame<'static> = Frame {
    kind: "01f5f4",
    content: "8400818201010201",
    storage: "8101",
    payload: "828184018100810343613a6280",
};

/// A frame whose payload has the storage `storage`.
fn stored<'a>(kind: &'a str, content: &'a str, storage: &'a str, payload: &'a str) -> Frame<'a> {
    Frame {
        kind,
        content,
        storage,
        payload,
    }
}

/// A frame of plain storage.
fn plain<'a>(kind: &'a str, content: &'a str, payload: &'a str) -> Frame<'a> {
    stored(kind, content, "8101", payload)
}

/// The reasons of the findings `index_claim_failed` of `file`.
fn failed_claims(file: &str, access: ReadAccess) -> Vec<Option<u64>> {
    let found = observed(&file_result(file, access)).0;
    let failed = found.iter().filter(|(code, _)| *code == 18);
    failed.map(|(_, reason)| *reason).collect()
}

/// A frame of an unknown type leaves no claim of a source index verified, and hides neither a
/// posting that the covered records prove missing (P5-23h) nor a string index whose filter lacks a
/// key of a target that is known (P5-23f).
#[test]
fn an_unknown_frame_does_not_hide_a_contradicted_index() {
    let unknown = || plain("1863f4f4", "80", "");
    let name = digest("gts2 unit", b"kayak");
    let blob = format!("825820{name}8101");
    let binding = |target| format!("860{target}810182015820{name}050102");
    let (known_target, unknown_target) = (binding(0), binding(1));
    let filter = format!("840004015818{}", "00".repeat(24));
    let string = |content| {
        let kayak = plain("09f5f4", &blob, "6b6179616b");
        [kayak, unknown(), plain("1819f4f4", content, &filter)]
    };
    for (name, file, expected) in [
        (
            "dictionary",
            chained(
                4,
                &[ONE_TERM, unknown(), plain("181af4f4", "850501010002", "80")],
            ),
            vec![Some(105)],
        ),
        (
            "binding",
            chained(
                4,
                &[ONE_TERM, unknown(), plain("181af4f4", "850101010002", "80")],
            ),
            vec![],
        ),
        (
            "known target",
            chained(4, &string(&known_target)),
            vec![Some(104)],
        ),
        (
            "unknown target",
            chained(4, &string(&unknown_target)),
            vec![],
        ),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(failed_claims(&file, access), expected, "{name}, {access:?}");
        }
    }
}

/// An object that its definition names by reference contradicts the range of a summary and leaves
/// its membership unverified, and an item lost before the summary leaves both claims unverified
/// (P5-23c).
#[test]
fn a_summary_is_compared_with_the_encoded_objects_before_it() {
    let block = format!("8605815820{}81038101810080", "00".repeat(32));
    let iri = "84018200048205014675726e3a7370";
    let inline = format!("8282{iri}82068182020780");
    let referred = format!("8282{iri}{block}80");
    let range = "83010284017833687474703a2f2f7777772e77332e6f72672f323030312f584d4c536368656d61\
                 236e6f6e4e65676174697665496e7465676572820207820207";
    let range: String = range.split_whitespace().collect();
    let claims = format!(
        "82{range}8302028418800348000102030405060750{}",
        "00".repeat(16)
    );
    let summarized = |types, terms, claims| {
        let content = format!("840082820102820{types}01021840");
        chained(
            3,
            &[
                plain("01f5f4", &content, terms),
                plain("02f5f4", "820201", "8481828101018182010181028100"),
                plain("16f4f4", "820101", claims),
            ],
        )
    };
    let compared = summarized(6, &inline, &claims);
    let at = compared.rfind("8b0216").expect("the summary");
    let lost = format!(
        "{}820909{}",
        compared.get(..at).unwrap(),
        compared.get(at..).unwrap()
    );
    let object = summarized(5, &referred, &claims);
    for (name, file, expected) in [
        ("compared", &compared, vec![Some(102)]),
        ("lost item", &lost, vec![]),
        ("object by reference", &object, vec![Some(101)]),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(failed_claims(file, access), expected, "{name}, {access:?}");
        }
    }
}

/// An entry that names an id not defined at its frame is dropped, and one that names an unreadable
/// term or holds a misplaced leaf is held, in a forward read as in a whole one (P3 6.3 and P3-47,
/// P7 3.7).
#[test]
fn a_record_entry_is_judged_by_the_dictionary_at_its_frame_under_every_access() {
    let suppress = |payload| Frame {
        kind: "07f5f4",
        content: "8101",
        storage: "8101",
        payload,
    };
    let named = "818201820100";
    let blank = format!("8202825820{}4161", "00".repeat(32));
    let misplaced = format!("818201820383820100{blank}820100");
    let good = chained(3, &[ONE_TERM, suppress(named)]);
    let damaged = good.replacen("613a62", "613a63", 1);
    for (name, file, expected) in [
        (
            "undefined",
            chained(3, &[suppress(named)]),
            vec![(22, None)],
        ),
        ("unreadable", damaged, vec![(13, Some(12)), (25, None)]),
        (
            "misplaced",
            chained(3, &[ONE_TERM, suppress(&misplaced)]),
            vec![(25, None)],
        ),
        ("readable", good, vec![]),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let mut found = judged(&file, access).0;
            // Only a whole read matches the entries (P7 3.7, `R17`).
            found.retain(|(code, _)| *code != 28);
            assert_eq!(found, expected, "{name}, {access:?}");
        }
    }
}

/// A `terms` frame that breaks its declared order is found in both accesses (P3-20), also after a
/// frame that is not decoded and reserves its ids (P3 2.1): a malformed one, or an inner one whose
/// payload is refused for its depth (P8 6.7). Such an inner frame is resolved, so a member index
/// directly after it breaks the layout unless it is a pack (P8-62).
#[test]
fn a_frame_that_is_not_decoded_keeps_its_place_for_the_frames_after_it() {
    let descending = "8281840182000082030346613a62613a6180";
    let known = "8400818201010201";
    let first = plain("01f5f4", "8400818201020101", descending);
    let second = plain("01f5f4", "8401818201020101", descending);
    let broken = (21, None);
    let index_from = |first: &str| inner("0a", &format!("82{first}00"), "8101", "80");
    let index = || index_from("00");
    let pack = || inner("09", "820101", "8101", &member("01"));
    let lost = || inner("01", known, "820202", "80");
    for (name, file, expected) in [
        ("first", chained(3, &[first]), vec![broken]),
        (
            "after a malformed frame",
            chained(
                3,
                &[
                    plain("01f5f4", known, "80"),
                    plain("01f5f4", "8401818201020101", descending),
                ],
            ),
            vec![(7, Some(5)), broken],
        ),
        (
            "after a sealed frame",
            sealing(
                4,
                &inner("01", known, "8101", &too_deep("82818209")),
                &second,
            ),
            vec![(20, Some(100)), broken],
        ),
        (
            "a member index after a sealed terms frame",
            sealed_chain(
                4,
                &[inner("01", known, "8101", &too_deep("82818209")), index()],
                vec![],
            ),
            vec![(20, Some(100)), (7, Some(8))],
        ),
        (
            "a member index after a sealed pack",
            sealed_chain(
                4,
                &[
                    inner("09", "820101", "8101", &too_deep("82818209")),
                    index(),
                ],
                vec![],
            ),
            vec![(20, Some(100))],
        ),
        (
            "a member index after a sealed pack whose members are not counted",
            sealed_chain(
                4,
                &[inner("09", "820101", "8101", &member("00")), index()],
                vec![],
            ),
            vec![(7, Some(7))],
        ),
        (
            "a member index that names an unresolved frame before a pack",
            sealed_chain(4, &[lost(), pack(), index_from("01")], vec![]),
            vec![(5, Some(1))],
        ),
        (
            "a member index that names its unresolved neighbour",
            sealed_chain(4, &[lost(), index_from("01")], vec![]),
            vec![(5, Some(1)), (7, Some(8))],
        ),
        (
            "a member index after an unresolved frame",
            sealed_chain(4, &[lost(), index()], vec![]),
            vec![(5, Some(1))],
        ),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(judged(&file, access).0, expected, "{name}, {access:?}");
        }
    }
}

/// A triple is skipped by the check of the declared order when a component is a triple that is itself
/// skipped or stands in a frame that is not decoded, and is compared when that component is an iri
/// (P3 2.9).
#[test]
fn a_triple_on_a_triple_without_a_key_is_not_compared() {
    let broken = (21, None);
    // An iri and triples whose objects are `objects`; the subjects and predicates name `base`.
    let triples = |base: &str, objects: &str| {
        let count = objects.len() / 2;
        let (ids, list) = (base.repeat(count), 0x80 + count);
        let content = format!("84{base}8282010182040{count}0101");
        let payload =
            format!("828284018100810343613a618404{list:x}{ids}{list:x}{ids}{list:x}{objects}80");
        (content, payload)
    };
    let skipped = triples("00", "090100");
    let lost_terms = triples("00", "00").0;
    let (on_triple, on_iri) = (triples("02", "0100"), triples("02", "0200"));
    let after_lost = |(content, payload): &(String, String)| {
        chained(
            3,
            &[
                plain("01f5f4", &lost_terms, "80"),
                plain("01f5f4", content, payload),
            ],
        )
    };
    for (name, file, expected) in [
        (
            "a triple on a skipped triple",
            chained(3, &[plain("01f5f4", &skipped.0, &skipped.1)]),
            vec![(22, None)],
        ),
        (
            "a triple on a triple that is not decoded",
            after_lost(&on_triple),
            vec![(7, Some(5))],
        ),
        (
            "a triple on an iri that is not decoded",
            after_lost(&on_iri),
            vec![(7, Some(5)), broken],
        ),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(judged(&file, access).0, expected, "{name}, {access:?}");
        }
    }
}

/// The payload check of an index is made whatever the fold (P5 4.3): after a frame that stops it, an
/// index that names a later frame type before an item that is too deep is refused for its depth, and
/// the segment is only unchecked. A later code is read past there, so a failure between it and the
/// item that is too deep stands in place of the refusal (P1 6.3a, SHALLOW FINDINGS).
#[test]
fn an_index_after_a_stop_is_refused_for_its_depth() {
    let covered = format!("82005820{}", "00".repeat(32));
    let deep = "81".repeat(1100);
    let stopping = || plain("1863f5f4", "80", "");
    // The directory is an unsigned integer, a failure before the item that is too deep.
    let failing = format!("868182181b0100{deep}00");
    let file = chained(4, &[stopping(), plain("0ff4f4", &covered, &failing)]);
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        let (found, states) = observed(&file_result(&file, access));
        assert!(found.contains(&(7, Some(4))), "{access:?}: {found:?}");
        assert!(!found.contains(&(20, Some(100))), "{access:?}: {found:?}");
        assert_eq!(states[1][1], 1, "{access:?}: the payload is verified");
    }
    // The directory names a graph of a later kind, whose fields hold the item that is too deep.
    let payload = format!("868182181b0181828209{deep}00");
    let file = chained(4, &[stopping(), plain("0ff4f4", &covered, &payload)]);
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        let result = file_result(&file, access);
        let (found, states) = observed(&result);
        assert!(found.contains(&(20, Some(100))), "{access:?}: {found:?}");
        assert_eq!(states[1][1], 3, "{access:?}: the payload is unchecked");
        let segment = items(&items(&items(&result)[1])[0]);
        assert_eq!(number(&segment[8]), 2, "{access:?}: intact_unchecked");
    }
}
