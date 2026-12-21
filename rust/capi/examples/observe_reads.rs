// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Runs the shared v2 read vectors of a work list through the C ABI reader.
//!
//! usage: `cargo run --locked --example observe_reads -- WORK_TSV OBSERVATIONS_JSONL
//! [COMPACT_TSV COMPACTIONS_JSONL]`
//!
//! The work list is the one `scripts/v2_read_work.py` writes. Each line is read by
//! `gts_v2_read_result` under its declaration. A row whose sixth field is `profile` also carries
//! `result`: each failed profile check of the read, with the sum of the counts of its
//! `profile_violation` findings, in ascending check order. The observations are written as JSON
//! lines in the format `scripts/count_ts_reads.py` compares.
//!
//! The optional compaction list is the `compact.tsv` of the same script. Each line is compacted by
//! `gts_v2_compact` under its declaration, and the observation carries the canonical file as
//! `output` (hex), or the error code as `error`.

#![expect(
    unsafe_code,
    reason = "examples call the C ABI reader over raw buffers; each unsafe block carries a SAFETY proof"
)]

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{c_char, c_int, CStr, CString};
use std::ptr;

use ciborium::Value;
use gts::{
    gts_buffer_free, gts_error_code, gts_error_free, gts_v2_compact, gts_v2_read_result, GtsBuffer,
    GtsError,
};
use serde_json::{json, Value as Json};

/// The code of the finding `profile_violation` (P2 section 6.1).
const PROFILE_VIOLATION: i128 = 46;
/// The subject kind of a profile (P2 section 6.1).
const PROFILE_SUBJECT: i128 = 4;
/// The item that marks an absent option, and the item that marks a present one.
const ABSENT: i128 = 1;
const PRESENT: i128 = 2;

/// Reads one work-list line and returns its observation.
fn observation(
    id: &str,
    revision: &str,
    digest: &str,
    path: &str,
    declaration: &str,
    profile: bool,
) -> Result<Json, Box<dyn Error>> {
    let mut row = json!({ "id": id, "suite_sha256": revision, "input_sha256": digest });
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            row["error"] = json!(format!("io: {error}"));
            return Ok(row);
        }
    };
    let declaration = CString::new(declaration)?;
    match read(&data, &declaration) {
        Ok(read_result) => {
            if profile {
                row["result"] = profile_report(&read_result)?;
            }
            row["read_result"] = json!(hex(&read_result));
        }
        Err(code) => row["error"] = json!(code),
    }
    Ok(row)
}

/// The signature of the C ABI entries that map an input and a declaration to a buffer.
type Entry = unsafe extern "C" fn(
    *const u8,
    usize,
    *const c_char,
    *mut GtsBuffer,
    *mut *mut GtsError,
) -> c_int;

/// The `read_result` of `data` under `declaration`, or the error code the C ABI reports.
fn read(data: &[u8], declaration: &CString) -> Result<Vec<u8>, String> {
    call(gts_v2_read_result, data, declaration)
}

/// The buffer `entry` returns for `data` under `declaration`, or the error code it reports.
fn call(entry: Entry, data: &[u8], declaration: &CString) -> Result<Vec<u8>, String> {
    let mut buffer = GtsBuffer {
        data: ptr::null_mut(),
        len: 0,
        capacity: 0,
    };
    let mut error: *mut GtsError = ptr::null_mut();
    // SAFETY: `data` and `declaration` are live for the whole call, and `buffer` and `error` are
    // live, writable locals that the export fills.
    let status = unsafe {
        entry(
            data.as_ptr(),
            data.len(),
            declaration.as_ptr(),
            &raw mut buffer,
            &raw mut error,
        )
    };
    if status != 0 {
        // SAFETY: a failed status stores a live error handle in `error`; its code is a
        // NUL-terminated string owned by that handle, copied before the handle is freed.
        let code = unsafe {
            CStr::from_ptr(gts_error_code(error))
                .to_string_lossy()
                .into_owned()
        };
        // SAFETY: `error` is the handle stored above and is released exactly once.
        unsafe { gts_error_free(error) };
        return Err(code);
    }
    let bytes = if buffer.len == 0 {
        Vec::new()
    } else {
        // SAFETY: a successful status leaves `buffer.len` initialized bytes at `buffer.data`,
        // and they are copied before the buffer is freed.
        unsafe { std::slice::from_raw_parts(buffer.data, buffer.len).to_vec() }
    };
    // SAFETY: `buffer` was initialized by the export and is released exactly once.
    unsafe { gts_buffer_free(&raw mut buffer) };
    Ok(bytes)
}

/// The profile report of a `read_result`: each failed check and its summed count.
fn profile_report(read_result: &[u8]) -> Result<Json, Box<dyn Error>> {
    let value: Value = ciborium::from_reader(read_result)?;
    let mut failed: BTreeMap<u64, u64> = BTreeMap::new();
    collect(&value, &mut failed)?;
    let profile: Vec<Json> = failed
        .iter()
        .map(|(check, count)| json!([check, count]))
        .collect();
    Ok(json!({ "profile": profile, "core": [] }))
}

/// Adds the count of every `profile_violation` finding under `value` to its check.
///
/// A finding is the seven-item array `[46, option, option, subject, option, option, option]`, whose
/// subject is `[4, profile, option(check)]` and whose last item is the option of its count, which
/// is absent when the count is zero.
fn collect(value: &Value, failed: &mut BTreeMap<u64, u64>) -> Result<(), Box<dyn Error>> {
    match value {
        Value::Array(items) => {
            if let Some((check, count)) = violation(items)? {
                *failed.entry(check).or_insert(0) += count;
            }
            for item in items {
                collect(item, failed)?;
            }
        }
        Value::Map(entries) => {
            for (key, item) in entries {
                collect(key, failed)?;
                collect(item, failed)?;
            }
        }
        Value::Tag(_, inner) => collect(inner, failed)?,
        _ => {}
    }
    Ok(())
}

/// The check and count of a `profile_violation` finding, or `None` for any other value.
fn violation(items: &[Value]) -> Result<Option<(u64, u64)>, Box<dyn Error>> {
    let [code, _, subject, _, _, _, found] = items else {
        return Ok(None);
    };
    if integer(code) != Some(PROFILE_VIOLATION) {
        return Ok(None);
    }
    let Some(Value::Array(subject)) = present(subject) else {
        return Ok(None);
    };
    let [kind, _, check] = subject.as_slice() else {
        return Ok(None);
    };
    if integer(kind) != Some(PROFILE_SUBJECT) {
        return Ok(None);
    }
    let Some(check) = present(check).and_then(integer) else {
        return Err("profile_violation without a check".into());
    };
    let count = present(found).and_then(integer).unwrap_or(0);
    Ok(Some((u64::try_from(check)?, u64::try_from(count)?)))
}

/// The value of a present option `[2, value]`, or `None` for an absent one `[1]`.
fn present(option: &Value) -> Option<&Value> {
    match option {
        Value::Array(items) => match items.as_slice() {
            [Value::Integer(marker), value] if i128::from(*marker) == PRESENT => Some(value),
            [Value::Integer(marker)] if i128::from(*marker) == ABSENT => None,
            _ => None,
        },
        _ => None,
    }
}

/// The integer of an integer value.
fn integer(value: &Value) -> Option<i128> {
    match value {
        Value::Integer(value) => Some(i128::from(*value)),
        _ => None,
    }
}

/// The lowercase hexadecimal form of `bytes`.
fn hex(bytes: &[u8]) -> String {
    let digits: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    digits.concat()
}

/// Compacts each line of the compaction list `work` and writes the observations to `out`.
fn compactions(work: &str, out: &str) -> Result<(), Box<dyn Error>> {
    let text = std::fs::read_to_string(work)?;
    let mut lines = Vec::new();
    for (number, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [id, _, _, path, declaration] = fields.as_slice() else {
            return Err(format!("compaction line {}: bad field count", number + 1).into());
        };
        let mut row = json!({ "id": id });
        match call(
            gts_v2_compact,
            &std::fs::read(path)?,
            &CString::new(*declaration)?,
        ) {
            Ok(file) => row["output"] = json!(hex(&file)),
            Err(code) => row["error"] = json!(code),
        }
        lines.push(serde_json::to_string(&row)?);
    }
    let mut body = lines.join("\n");
    body.push('\n');
    std::fs::write(out, body)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (work, out) =
        match args.as_slice() {
            [work, out] => (work, out),
            [work, out, compact, compacted] => {
                compactions(compact, compacted)?;
                (work, out)
            }
            _ => return Err(
                "usage: observe_reads WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]"
                    .into(),
            ),
        };
    let text = std::fs::read_to_string(work)?;
    let mut lines = Vec::new();
    for (number, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [id, revision, digest, path, declaration, flag] = fields.as_slice() else {
            return Err(format!("work line {}: bad field count", number + 1).into());
        };
        let row = observation(id, revision, digest, path, declaration, *flag == "profile")?;
        lines.push(serde_json::to_string(&row)?);
    }
    let mut body = lines.join("\n");
    body.push('\n');
    std::fs::write(out, body)?;
    Ok(())
}
