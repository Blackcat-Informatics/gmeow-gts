// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Helpers that the tests of the v2 vectors share.

use std::{fs, io::Read as _, path::Path};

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
