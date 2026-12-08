// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Helpers that the tests of the v2 vectors share.

use std::{
    fmt::Write as _,
    fs,
    io::Read as _,
    path::{Path, PathBuf},
};

use serde_json::Value;
use structured_zstd::decoding::StreamingDecoder;

/// The bytes of an input of a vector: the file, or the file expanded from its packed form
/// (`vectors/v2/PACKED.md`), or `None` when the input is one that `vectors/v2/ABSENT.md` lists and
/// is not present.
pub(crate) fn input_bytes(path: &Path) -> Option<Vec<u8>> {
    if let Ok(data) = fs::read(path) {
        return Some(data);
    }
    let mut packed = path.as_os_str().to_owned();
    packed.push(".zst");
    let file = fs::File::open(packed).ok()?;
    let mut data = Vec::new();
    StreamingDecoder::new(file)
        .read_to_end(&mut data)
        .expect("a packed input expands");
    Some(data)
}

/// The path of `relative` below the vectors of generation 2.
pub(crate) fn vector_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2")
        .join(relative)
}

/// The vector document `name`, given as `<directory>/<file>` without its `.json` suffix.
pub(crate) fn corpus(name: &str) -> Value {
    let path = vector_path(&format!("{name}.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text).expect("the vector is JSON")
}

/// Whether `file` names a JSON document.
pub(crate) fn has_json_extension(file: &str) -> bool {
    Path::new(file)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

/// The bytes that a string of hex digit pairs gives.
pub(crate) fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("hex digits are ASCII");
            u8::from_str_radix(digits, 16).expect("a hex byte")
        })
        .collect()
}

/// The lower-case hex digits of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").expect("a String accepts text");
        text
    })
}

/// A credit or limit that a case declares in its `capacity` object.
pub(crate) fn declared(case: &Value, key: &str) -> u64 {
    case["capacity"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("the case declares {key}"))
}
