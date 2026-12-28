// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Stable C ABI wrapper for the Rust GTS core.
//!
//! The ABI deliberately returns bytes or JSON reports instead of exposing Rust
//! graph structs. Every exported operation catches panics, reports structured
//! errors through an opaque handle, and returns only caller-freeable buffers.

#![expect(
    unsafe_code,
    reason = "C ABI wrapper: every export is an unsafe extern function over raw pointers, and each unsafe block carries a SAFETY proof"
)]

use std::ffi::{CStr, CString};
use std::mem::ManuallyDrop;
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;

use gmeow_gts::files::{diff, pack, unpack_with_options, UnpackOptions};
use gmeow_gts::from_nquads::from_nquads;
use gmeow_gts::from_yamlld::from_json_ld;
use gmeow_gts::model::{BlobEntry, Diagnostic, Graph};
use gmeow_gts::nquads::to_nquads;
use gmeow_gts::rdf_codecs::{
    from_ntriples, from_rdf_xml, from_trig, from_turtle, to_ntriples, to_rdf_xml, to_trig,
    to_turtle,
};
use gmeow_gts::reader::read;
use gmeow_gts::v2::compaction::{compact, CompactionResult};
use gmeow_gts::v2::file_result::{
    encode_read_result_with_nested, Claim, ResultCapacity, ResultError,
};
use gmeow_gts::v2::reader::{
    read_wire, read_wire_with_inputs, Opener, ReadAccess, ReadInputError, ReadStop, WireRead,
};
use gmeow_gts::v2::sealing::{RecipientKey, SealingInput, SegmentKey};
use gmeow_gts::v2::signature::{HeldKey, KeyInputs};
use gmeow_gts::v2::ReadCapacity;
use gmeow_gts::verify::{verify_file, VerificationResult};
use gmeow_gts::wire::hex;
use gmeow_gts::yamlld::to_json_ld_string;
use serde_json::json;

const ABI_VERSION: u32 = 1;

const STATUS_OK: c_int = 0;
const STATUS_INVALID_ARGUMENT: c_int = 1;
const STATUS_IO: c_int = 2;
const STATUS_PARSE: c_int = 3;
const STATUS_DIAGNOSTIC: c_int = 4;
const STATUS_INTERNAL: c_int = 5;
const STATUS_PANIC: c_int = 6;

const UNPACK_INCLUDE_SUPPRESSED: u32 = 1 << 0;
const UNPACK_ALLOW_SYMLINKS: u32 = 1 << 1;
const UNPACK_ALLOW_SPECIAL: u32 = 1 << 2;
const UNPACK_SAME_OWNER: u32 = 1 << 3;
const UNPACK_PRESERVE_SETID: u32 = 1 << 4;

const VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Caller-freeable byte buffer returned by the C ABI.
///
/// `data` is null when the buffer is empty. A non-null `data` points to `len`
/// initialized bytes inside an allocation of `capacity` bytes. Release the
/// buffer with `gts_buffer_free`.
#[repr(C)]
#[derive(Debug)]
pub struct GtsBuffer {
    /// Pointer to the first byte, or null when the buffer is empty.
    pub data: *mut u8,
    /// Number of initialized bytes at `data`.
    pub len: usize,
    /// Allocation size in bytes that backs `data`.
    pub capacity: usize,
}

/// Opaque error handle returned through a `GtsError **` output parameter.
///
/// Read it with `gts_error_code` and `gts_error_message`, and release it with
/// `gts_error_free`.
#[derive(Debug)]
pub struct GtsError {
    code: CString,
    message: CString,
}

#[derive(Debug)]
struct ApiError {
    status: c_int,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn invalid_argument(message: impl Into<String>) -> Self {
        Self {
            status: STATUS_INVALID_ARGUMENT,
            code: "invalid-argument",
            message: message.into(),
        }
    }

    fn io(message: impl Into<String>) -> Self {
        Self {
            status: STATUS_IO,
            code: "io-error",
            message: message.into(),
        }
    }

    fn parse(message: impl Into<String>) -> Self {
        Self {
            status: STATUS_PARSE,
            code: "parse-error",
            message: message.into(),
        }
    }

    /// An input that the reader does not decide, such as a read that stopped before its end.
    fn refused(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: STATUS_DIAGNOSTIC,
            code,
            message: message.into(),
        }
    }

    fn diagnostic(message: impl Into<String>) -> Self {
        Self {
            status: STATUS_DIAGNOSTIC,
            code: "diagnostic",
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: STATUS_INTERNAL,
            code: "internal-error",
            message: message.into(),
        }
    }

    fn panic() -> Self {
        Self {
            status: STATUS_PANIC,
            code: "panic",
            message: "Rust panic was caught at the C ABI boundary".to_string(),
        }
    }
}

type FormatParser = fn(&str) -> Result<Vec<u8>, ApiError>;
type FormatSerializer = fn(&Graph) -> Result<String, ApiError>;

struct FormatCodec {
    id: &'static str,
    label: &'static str,
    media_types: &'static [&'static str],
    aliases: &'static [&'static str],
    extensions: &'static [&'static str],
    parse: FormatParser,
    serialize: FormatSerializer,
}

impl FormatCodec {
    fn matches(&self, normalized: &str) -> bool {
        self.id == normalized
            || self.aliases.contains(&normalized)
            || self.media_types.contains(&normalized)
            || self.extensions.contains(&normalized)
    }
}

const FORMAT_CODECS: &[FormatCodec] = &[
    FormatCodec {
        id: "nquads",
        label: "N-Quads",
        media_types: &["application/n-quads", "application/nquads"],
        aliases: &["n-quads", "nq"],
        extensions: &["nq"],
        parse: parse_nquads_format,
        serialize: |graph| Ok(to_nquads(graph)),
    },
    FormatCodec {
        id: "ntriples",
        label: "N-Triples",
        media_types: &["application/n-triples", "application/ntriples"],
        aliases: &["n-triples", "nt"],
        extensions: &["nt"],
        parse: parse_ntriples_format,
        serialize: serialize_ntriples_format,
    },
    FormatCodec {
        id: "turtle",
        label: "Turtle",
        media_types: &["text/turtle", "application/turtle"],
        aliases: &["ttl"],
        extensions: &["ttl"],
        parse: parse_turtle_format,
        serialize: serialize_turtle_format,
    },
    FormatCodec {
        id: "trig",
        label: "TriG",
        media_types: &["application/trig", "application/x-trig"],
        aliases: &[],
        extensions: &["trig"],
        parse: parse_trig_format,
        serialize: serialize_trig_format,
    },
    FormatCodec {
        id: "rdfxml",
        label: "RDF/XML",
        media_types: &["application/rdf+xml"],
        aliases: &["rdf-xml"],
        extensions: &["rdf", "owl", "xml"],
        parse: parse_rdf_xml_format,
        serialize: serialize_rdf_xml_format,
    },
    FormatCodec {
        id: "jsonld",
        label: "JSON-LD-star profile",
        media_types: &["application/ld+json"],
        aliases: &["json-ld", "json"],
        extensions: &["jsonld", "json"],
        parse: parse_json_ld_format,
        serialize: serialize_json_ld_format,
    },
];

fn parse_nquads_format(text: &str) -> Result<Vec<u8>, ApiError> {
    from_nquads(text).map_err(|err| ApiError::parse(err.to_string()))
}

fn parse_ntriples_format(text: &str) -> Result<Vec<u8>, ApiError> {
    from_ntriples(text).map_err(|err| ApiError::parse(err.to_string()))
}

fn serialize_ntriples_format(graph: &Graph) -> Result<String, ApiError> {
    to_ntriples(graph).map_err(|err| ApiError::diagnostic(err.to_string()))
}

fn parse_turtle_format(text: &str) -> Result<Vec<u8>, ApiError> {
    from_turtle(text).map_err(|err| ApiError::parse(err.to_string()))
}

fn serialize_turtle_format(graph: &Graph) -> Result<String, ApiError> {
    to_turtle(graph).map_err(|err| ApiError::diagnostic(err.to_string()))
}

fn parse_trig_format(text: &str) -> Result<Vec<u8>, ApiError> {
    from_trig(text).map_err(|err| ApiError::parse(err.to_string()))
}

fn serialize_trig_format(graph: &Graph) -> Result<String, ApiError> {
    to_trig(graph).map_err(|err| ApiError::diagnostic(err.to_string()))
}

fn parse_rdf_xml_format(text: &str) -> Result<Vec<u8>, ApiError> {
    from_rdf_xml(text).map_err(|err| ApiError::parse(err.to_string()))
}

fn serialize_rdf_xml_format(graph: &Graph) -> Result<String, ApiError> {
    to_rdf_xml(graph).map_err(|err| ApiError::diagnostic(err.to_string()))
}

fn parse_json_ld_format(text: &str) -> Result<Vec<u8>, ApiError> {
    from_json_ld(text).map_err(|err| ApiError::parse(err.to_string()))
}

fn serialize_json_ld_format(graph: &Graph) -> Result<String, ApiError> {
    to_json_ld_string(graph)
        .map_err(|err| ApiError::internal(format!("JSON-LD serialization failed: {err}")))
}

fn normalize_format(value: &str) -> String {
    let without_parameters = value.split_once(';').map_or(value, |(base, _)| base).trim();
    without_parameters
        .strip_prefix('.')
        .unwrap_or(without_parameters)
        .to_ascii_lowercase()
}

fn resolve_format(format: &str) -> Result<&'static FormatCodec, ApiError> {
    let normalized = normalize_format(format);
    if normalized.is_empty() {
        return Err(ApiError::invalid_argument("format is empty"));
    }
    FORMAT_CODECS
        .iter()
        .find(|codec| codec.matches(&normalized))
        .ok_or_else(|| {
            ApiError::invalid_argument(format!("unsupported RDF format or media type: {format}"))
        })
}

fn format_entries_json() -> Vec<serde_json::Value> {
    FORMAT_CODECS
        .iter()
        .map(|codec| {
            json!({
                "id": codec.id,
                "label": codec.label,
                "media_types": codec.media_types,
                "aliases": codec.aliases,
                "extensions": codec.extensions,
                "can_parse": true,
                "can_serialize": true,
            })
        })
        .collect()
}

fn format_registry_json() -> serde_json::Value {
    json!({
        "schema": "gts-capi-format-registry-v1",
        "formats": format_entries_json(),
    })
}

fn serialize_gts_as_format(data: &[u8], format: &str) -> Result<Vec<u8>, ApiError> {
    let codec = resolve_format(format)?;
    let graph = clean_graph(data)?;
    (codec.serialize)(&graph).map(String::into_bytes)
}

fn parse_format_to_gts(format: &str, text: &str) -> Result<Vec<u8>, ApiError> {
    let codec = resolve_format(format)?;
    (codec.parse)(text)
}

fn ffi_entry<F>(error_out: *mut *mut GtsError, f: F) -> c_int
where
    F: FnOnce() -> Result<(), ApiError>,
{
    clear_error_slot(error_out);
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => STATUS_OK,
        Ok(Err(err)) => {
            write_error(error_out, &err);
            err.status
        }
        Err(_) => {
            let err = ApiError::panic();
            write_error(error_out, &err);
            err.status
        }
    }
}

fn clear_error_slot(error_out: *mut *mut GtsError) {
    if !error_out.is_null() {
        // SAFETY: `error_out` is non-null, checked above. The export's caller owns the
        // slot, and the store replaces the pointer value only; it neither reads nor
        // frees the previous one.
        unsafe {
            *error_out = ptr::null_mut();
        }
    }
}

fn write_error(error_out: *mut *mut GtsError, err: &ApiError) {
    if error_out.is_null() {
        return;
    }
    let error = GtsError {
        code: cstring_lossy(err.code),
        message: cstring_lossy(&err.message),
    };
    // SAFETY: `error_out` is non-null, checked above, and it is a writable slot the
    // caller owns. The stored pointer comes from `Box::into_raw`, so the caller owns
    // the handle and releases it once with `gts_error_free`.
    unsafe {
        *error_out = Box::into_raw(Box::new(error));
    }
}

#[expect(
    clippy::expect_used,
    reason = "INVARIANT: NUL bytes are replaced before CString::new, so it cannot fail"
)]
fn cstring_lossy(value: &str) -> CString {
    let sanitized = value.replace('\0', "\\0");
    CString::new(sanitized).expect("INVARIANT: NUL bytes were escaped")
}

fn require_out(out: *mut GtsBuffer) -> Result<(), ApiError> {
    if out.is_null() {
        Err(ApiError::invalid_argument("output buffer pointer is null"))
    } else {
        Ok(())
    }
}

fn write_buffer(out: *mut GtsBuffer, mut data: Vec<u8>) -> Result<(), ApiError> {
    require_out(out)?;
    if data.is_empty() {
        // SAFETY: `require_out` rejected a null `out`, so `out` is the caller's writable
        // `GtsBuffer`. The empty value owns no allocation, and the previous contents are
        // overwritten, not read or freed.
        unsafe {
            *out = GtsBuffer {
                data: ptr::null_mut(),
                len: 0,
                capacity: 0,
            };
        }
        return Ok(());
    }
    data.shrink_to_fit();
    let mut data = ManuallyDrop::new(data);
    let buffer = GtsBuffer {
        data: data.as_mut_ptr(),
        len: data.len(),
        capacity: data.capacity(),
    };
    // SAFETY: `out` is the non-null writable slot that `require_out` checked. `data`,
    // `len` and `capacity` describe the allocation that `ManuallyDrop` just leaked.
    // The caller takes ownership of it and releases it with `gts_buffer_free`.
    unsafe {
        *out = buffer;
    }
    Ok(())
}

fn input_slice<'a>(data: *const u8, len: usize) -> Result<&'a [u8], ApiError> {
    if data.is_null() {
        if len == 0 {
            Ok(&[])
        } else {
            Err(ApiError::invalid_argument("input data pointer is null"))
        }
    } else {
        // SAFETY: `data` is non-null in this branch. The export's Safety contract makes it
        // point to `len` readable bytes, and `u8` needs no alignment beyond 1. The slice
        // is used only during the call and is not stored.
        Ok(unsafe { slice::from_raw_parts(data, len) })
    }
}

fn input_str<'a>(data: *const c_char, len: usize) -> Result<&'a str, ApiError> {
    let bytes = input_slice(data.cast::<u8>(), len)?;
    std::str::from_utf8(bytes)
        .map_err(|err| ApiError::invalid_argument(format!("input is not UTF-8: {err}")))
}

fn input_cstr<'a>(value: *const c_char, name: &str) -> Result<&'a str, ApiError> {
    if value.is_null() {
        return Err(ApiError::invalid_argument(format!(
            "{name} pointer is null"
        )));
    }
    // SAFETY: `value` is non-null, checked above. The export's Safety contract makes it
    // a NUL-terminated string readable until the call returns. The `&str` derived
    // from it is used only within that call.
    let raw = unsafe { CStr::from_ptr(value) };
    raw.to_str()
        .map_err(|err| ApiError::invalid_argument(format!("{name} is not UTF-8: {err}")))
}

fn c_path<'a>(path: *const c_char, name: &str) -> Result<&'a Path, ApiError> {
    if path.is_null() {
        return Err(ApiError::invalid_argument(format!(
            "{name} path pointer is null"
        )));
    }
    // SAFETY: `path` is non-null, checked above. The export's Safety contract makes it
    // a NUL-terminated string readable until the call returns. The returned `&Path`
    // is used only within that call.
    let raw = unsafe { CStr::from_ptr(path) };
    let text = raw
        .to_str()
        .map_err(|err| ApiError::invalid_argument(format!("{name} path is not UTF-8: {err}")))?;
    Ok(Path::new(text))
}

fn c_paths(paths: *const *const c_char, count: usize) -> Result<Vec<PathBuf>, ApiError> {
    if count == 0 {
        return Err(ApiError::invalid_argument("path list is empty"));
    }
    if paths.is_null() {
        return Err(ApiError::invalid_argument("path list pointer is null"));
    }
    // SAFETY: `paths` is non-null and `count` is nonzero, both checked above. The
    // export's Safety contract makes `count` pointer entries readable at `paths`. The
    // slice is read once, and each path is copied into an owned `PathBuf`, so no
    // borrow outlives the call.
    let raw = unsafe { slice::from_raw_parts(paths, count) };
    raw.iter()
        .enumerate()
        .map(|(idx, path)| c_path(*path, &format!("source[{idx}]")).map(Path::to_path_buf))
        .collect()
}

fn clean_graph(data: &[u8]) -> Result<Graph, ApiError> {
    let graph = read(data, true, None);
    if graph.segment_heads.is_empty() {
        return Err(ApiError::diagnostic(
            "input did not contain a valid GTS segment",
        ));
    }
    if !graph.diagnostics.is_empty() {
        let codes = graph
            .diagnostics
            .iter()
            .map(|d| d.code.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ApiError::diagnostic(format!(
            "input folded with diagnostics: {codes}"
        )));
    }
    Ok(graph)
}

fn diagnostic_json(diagnostic: &Diagnostic) -> serde_json::Value {
    json!({
        "code": diagnostic.code,
        "detail": diagnostic.detail,
        "frame_index": diagnostic.frame_index,
    })
}

fn graph_json(graph: &Graph) -> serde_json::Value {
    json!({
        "schema": "gts-capi-read-v1",
        "clean": graph.diagnostics.is_empty() && !graph.segment_heads.is_empty(),
        "counts": {
            "terms": graph.terms.len(),
            "quads": graph.quads.len(),
            "reifiers": graph.reifiers.len(),
            "annotations": graph.annotations.len(),
            "blobs": graph.blobs.len(),
            "opaque": graph.opaque.len(),
            "signatures": graph.signatures.len(),
            "segments": graph.segment_heads.len(),
            "diagnostics": graph.diagnostics.len(),
        },
        "segment_heads": graph.segment_heads.iter().map(|head| hex(head)).collect::<Vec<_>>(),
        "profiles": graph.segment_profiles,
        "streamable": graph.segment_streamable.iter().map(|item| json!({
            "claimed": item.claimed,
            "covered": item.covered,
            "tail": item.tail,
            "head": item.head.as_ref().map(|head| hex(head)),
        })).collect::<Vec<_>>(),
        "diagnostics": graph.diagnostics.iter().map(diagnostic_json).collect::<Vec<_>>(),
        "signatures": graph.signatures.iter().map(|sig| json!({
            "frame_id": hex(&sig.frame_id),
            "kid": sig.kid,
            "status": sig.status,
        })).collect::<Vec<_>>(),
        "blobs": graph.blobs.iter().map(|(digest, entry)| json!({
            "digest": digest,
            "size": blob_size(entry),
        })).collect::<Vec<_>>(),
    })
}

fn blob_size(entry: &BlobEntry) -> serde_json::Value {
    match entry.decoded_len() {
        Ok(size) => json!(size),
        Err(err) => json!({"error": err.to_string()}),
    }
}

fn verify_json(result: &VerificationResult) -> serde_json::Value {
    json!({
        "schema": "gts-capi-verify-v1",
        "ok": result.ok,
        "kid": result.kid,
        "fingerprint": result.fingerprint,
        "emojihash": result.emojihash,
        "emojihash_labels": result.emojihash_labels,
        "randomart": result.randomart,
        "frames": result.frames,
        "signed": result.signed,
        "valid": result.valid,
        "trusted": result.trusted,
        "invalid": result.invalid,
        "unverified": result.unverified,
        "errors": result.errors,
        "diagnostics": result.diagnostics.iter().map(diagnostic_json).collect::<Vec<_>>(),
        "profile_findings": result.profile_findings.iter().map(|finding| json!({
            "code": finding.code,
            "severity": finding.severity.as_str(),
            "detail": finding.detail,
            "profile": finding.profile,
            "segment_index": finding.segment_index,
        })).collect::<Vec<_>>(),
    })
}

fn json_bytes(value: &serde_json::Value) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value)
        .map_err(|err| ApiError::internal(format!("JSON serialization failed: {err}")))
}

fn unpack_options(flags: u32) -> UnpackOptions {
    UnpackOptions {
        include_suppressed: flags & UNPACK_INCLUDE_SUPPRESSED != 0,
        allow_symlinks: flags & UNPACK_ALLOW_SYMLINKS != 0,
        allow_special: flags & UNPACK_ALLOW_SPECIAL != 0,
        same_owner: flags & UNPACK_SAME_OWNER != 0,
        preserve_setid: flags & UNPACK_PRESERVE_SETID != 0,
    }
}

fn build_metadata_json() -> serde_json::Value {
    json!({
        "schema": "gts-capi-build-v1",
        "abi_version": ABI_VERSION,
        "version": env!("CARGO_PKG_VERSION"),
        "package": env!("CARGO_PKG_NAME"),
        "core_package": "gmeow-gts",
        "library": "libgts",
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "target": {
            "arch": std::env::consts::ARCH,
            "family": std::env::consts::FAMILY,
            "os": std::env::consts::OS,
            "pointer_width": std::mem::size_of::<usize>() * 8,
        }
    })
}

#[no_mangle]
/// Return the C ABI version number. It changes only when the ABI changes.
pub extern "C" fn gts_abi_version() -> u32 {
    ABI_VERSION
}

#[no_mangle]
/// Return the NUL-terminated package version. The pointer is static and must
/// not be freed.
pub extern "C" fn gts_version() -> *const c_char {
    VERSION.as_ptr().cast()
}

#[no_mangle]
/// Release a buffer returned by this library.
///
/// # Safety
///
/// `buffer` must be null or a valid pointer to a `GtsBuffer` initialized by
/// this library. After return the buffer is reset to empty.
pub unsafe extern "C" fn gts_buffer_free(buffer: *mut GtsBuffer) {
    if buffer.is_null() {
        return;
    }
    // SAFETY: `buffer` is non-null, checked above, and the export's Safety contract
    // makes it a valid `GtsBuffer` initialized by this library. A non-empty buffer's
    // `data`, `len` and `capacity` came from `write_buffer`'s `Vec`, so rebuilding that
    // `Vec` drops the allocation exactly once. The fields are then reset, so a
    // repeated free is a no-op.
    unsafe {
        let buf = &mut *buffer;
        if !buf.data.is_null() && buf.capacity > 0 {
            drop(Vec::from_raw_parts(buf.data, buf.len, buf.capacity));
        }
        buf.data = ptr::null_mut();
        buf.len = 0;
        buf.capacity = 0;
    }
}

#[no_mangle]
/// Release an error handle returned by this library.
///
/// # Safety
///
/// `error` must be null or a pointer returned through a `GtsError **` output
/// parameter by this library.
pub unsafe extern "C" fn gts_error_free(error: *mut GtsError) {
    if !error.is_null() {
        // SAFETY: `error` is non-null, checked above, and the export's Safety contract
        // makes it a handle from `write_error`'s `Box::into_raw`. `Box::from_raw` reclaims
        // it, and it is dropped here once; the caller must not use it afterwards.
        unsafe {
            drop(Box::from_raw(error));
        }
    }
}

#[no_mangle]
/// Return the stable error code for an error handle.
///
/// # Safety
///
/// `error` must be null or a live error handle returned by this library. The
/// returned pointer is owned by the error handle and becomes invalid after
/// `gts_error_free`.
pub unsafe extern "C" fn gts_error_code(error: *const GtsError) -> *const c_char {
    if error.is_null() {
        ptr::null()
    } else {
        // SAFETY: `error` is non-null in this branch, and the export's Safety contract
        // makes it a live handle. The reference to its `CString` lasts only for `as_ptr`,
        // and the returned pointer is valid until `gts_error_free`.
        unsafe { (*error).code.as_ptr() }
    }
}

#[no_mangle]
/// Return the human-readable message for an error handle.
///
/// # Safety
///
/// `error` must be null or a live error handle returned by this library. The
/// returned pointer is owned by the error handle and becomes invalid after
/// `gts_error_free`.
pub unsafe extern "C" fn gts_error_message(error: *const GtsError) -> *const c_char {
    if error.is_null() {
        ptr::null()
    } else {
        // SAFETY: `error` is non-null in this branch, and the export's Safety contract
        // makes it a live handle. The reference to its `CString` lasts only for `as_ptr`,
        // and the returned pointer is valid until `gts_error_free`.
        unsafe { (*error).message.as_ptr() }
    }
}

#[no_mangle]
/// Return build metadata as UTF-8 JSON.
///
/// # Safety
///
/// `out` must be a valid writable buffer pointer. `error` may be null or a
/// valid writable error-handle slot.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_build_metadata_json(
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        write_buffer(out, json_bytes(&build_metadata_json())?)
    })
}

#[no_mangle]
/// Return ABI capabilities as UTF-8 JSON.
///
/// # Safety
///
/// `out` must be a valid writable buffer pointer. `error` may be null or a
/// valid writable error-handle slot.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_capabilities_json(
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        write_buffer(
            out,
            json_bytes(&json!({
                "schema": "gts-capi-capabilities-v1",
                "abi_version": ABI_VERSION,
                "version": env!("CARGO_PKG_VERSION"),
                "library": "libgts",
                "core": "gmeow-gts",
                "threading": "operations are reentrant; buffers and errors are caller-owned",
                "operations": [
                    "build_metadata_json",
                    "formats_json",
                    "read_json",
                    "verify_json",
                    "to_format",
                    "from_format",
                    "to_nquads",
                    "from_nquads",
                    "files_pack",
                    "files_unpack",
                    "files_diff_json"
                ],
                "features": {
                    "format_registry": true,
                    "files_profile": true,
                    "rdf_formats": true,
                    "json_ld_star_profile": true,
                    "nquads": true,
                    "verification": true,
                    "opaque_graph_handles": false
                },
                "formats": format_entries_json()
            }))?,
        )
    })
}

#[no_mangle]
/// Return the registered RDF text codecs as UTF-8 JSON.
///
/// # Safety
///
/// `out` must be a valid writable buffer pointer. `error` may be null or a
/// valid writable error-handle slot.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_formats_json(out: *mut GtsBuffer, error: *mut *mut GtsError) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        write_buffer(out, json_bytes(&format_registry_json())?)
    })
}

#[no_mangle]
/// Fold GTS bytes and return a stable JSON report.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `out` must
/// be writable. `error` may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_read_json(
    data: *const u8,
    len: usize,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let graph = read(input_slice(data, len)?, true, None);
        write_buffer(out, json_bytes(&graph_json(&graph))?)
    })
}

#[no_mangle]
/// Read GTS v2 bytes and return the `gts-capi-read-v2` observation report.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `out` must
/// be writable. `error` may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_v2_read_json(
    data: *const u8,
    len: usize,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let wire = read_wire(input_slice(data, len)?, ReadCapacity::default());
        write_buffer(out, json_bytes(&v2_read_json(&wire))?)
    })
}

#[no_mangle]
/// Read GTS v2 bytes under a read declaration and return the P7 `read_result` as deterministic CBOR.
///
/// `declaration` is a UTF-8 JSON object with the integer fields `readers`, `registry_version`,
/// `cryptographic_units`, `rebuilt_bytes_per_read` and `formed_bytes_per_read`, the array
/// `profiles` of `[profile, checks]` pairs, and the object `capacity`. The `capacity` object
/// holds `access` (`whole` or `forward`) and the integer limits `stored_bytes_per_frame`,
/// `decoded_bytes_per_frame`, `decoded_bytes_per_read`, `items_per_read`, `labelling_units`,
/// `labelled_lines` and `labelled_bytes_per_read`. The optional boolean `holds_reference_encoder`
/// states that the reader holds the reference encoder of the storage level.
///
/// The read takes the key inputs of the vector `read` object, all optional and all hex-encoded; an
/// absent field is no keys. `trusted_keys` is an array of 32-byte key identifiers. `held_keys` is an
/// array of `[key_id, algorithm, public_key]` triples. `sealing_input` is an object with the arrays
/// `segment_keys` of `{key_id, segment_key}` and `recipient_keys` of `{suite, recipient_key_id,
/// seed}`; an empty array stands for an empty `sealing_input`.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `declaration` must be a
/// NUL-terminated string. `out` must be writable. `error` may be null or a writable error-handle
/// slot. Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_v2_read_result(
    data: *const u8,
    len: usize,
    declaration: *const c_char,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let input = input_slice(data, len)?;
        let declaration = input_cstr(declaration, "declaration")?;
        write_buffer(out, v2_read_result(input, declaration)?)
    })
}

/// The `read_result` and the list `nested_results` of `input` under the declaration `text`, with
/// the key inputs the declaration states.
fn v2_read_results(input: &[u8], text: &str) -> Result<(Vec<u8>, Vec<u8>), ApiError> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|err| ApiError::invalid_argument(format!("declaration is not JSON: {err}")))?;
    let declared = ReadDeclaration::parse(&value)?;
    let keys = KeyInputs {
        trusted_keys: &declared.trusted_keys,
        held_keys: &declared.held_keys,
        sealing: SealingInput {
            segment_keys: &declared.segment_keys,
            recipient_keys: &declared.recipient_keys,
        },
    };
    let read = read_wire_with_inputs(
        input,
        declared.capacity,
        &keys,
        declared.cryptographic_units,
        None,
    )
    .map_err(|err| match err {
        ReadInputError::Stopped(_) => {
            ApiError::refused("read-stopped", "the read stopped before its end")
        }
        other => ApiError::invalid_argument(other.to_string()),
    })?;
    let capacity = ResultCapacity {
        read: declared.capacity,
        cryptographic_units: declared.cryptographic_units,
        rebuilt_bytes_per_read: declared.rebuilt_bytes_per_read,
        formed_bytes_per_read: declared.formed_bytes_per_read,
    };
    encode_read_result_with_nested(&read, &declared.claim, &capacity, &keys).map_err(
        |err| match err {
            ResultError::Nested {
                failure: ReadInputError::Stopped(_),
                ..
            } => ApiError::refused("read-stopped", err.to_string()),
            ResultError::Nested { .. } => ApiError::internal(err.to_string()),
            _ => ApiError::refused("unsupported-read", err.to_string()),
        },
    )
}

/// Read GTS v2 bytes under a read declaration and return the list `nested_results` that PF-bundle
/// delivers beside the `read_result`, as deterministic CBOR: an array of `[name, depth,
/// read_result]` records, empty when no nested file is read.
///
/// The declaration, the safety contract and the ownership of `out` are those of
/// `gts_v2_read_result`.
///
/// # Safety
///
/// As `gts_v2_read_result`.
#[no_mangle]
pub unsafe extern "C" fn gts_v2_read_nested_results(
    data: *const u8,
    len: usize,
    declaration: *const c_char,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let input = input_slice(data, len)?;
        let declaration = input_cstr(declaration, "declaration")?;
        write_buffer(out, v2_nested_results(input, declaration)?)
    })
}

/// The `read_result` of `input` under the declaration `text`.
fn v2_read_result(input: &[u8], text: &str) -> Result<Vec<u8>, ApiError> {
    Ok(v2_read_results(input, text)?.0)
}

/// The list `nested_results` of `input` under the declaration `text`.
fn v2_nested_results(input: &[u8], text: &str) -> Result<Vec<u8>, ApiError> {
    Ok(v2_read_results(input, text)?.1)
}

/// Compacts the v2 file `data` to its canonical form (P7, "Compaction") under the declaration
/// `declaration`, which is the declaration of `gts_v2_read_result` with an optional `profile`
/// (a uint, or `null` for none). The read must be whole: a `forward` declaration is refused. A
/// fold for which P7 4.5 gives a stop writes no file and is an error that names the finding code.
///
/// # Safety
/// `data` must point to `len` readable bytes unless `len` is zero. `declaration` must be a
/// NUL-terminated string. `out` must be writable. `error` may be null or a writable error-handle
/// slot. Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
#[no_mangle]
pub unsafe extern "C" fn gts_v2_compact(
    data: *const u8,
    len: usize,
    declaration: *const c_char,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let input = input_slice(data, len)?;
        let declaration = input_cstr(declaration, "declaration")?;
        write_buffer(out, v2_compact(input, declaration)?)
    })
}

/// The canonical form of `input` under the declaration `text` (see `gts_v2_compact`).
fn v2_compact(input: &[u8], text: &str) -> Result<Vec<u8>, ApiError> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|err| ApiError::invalid_argument(format!("declaration is not JSON: {err}")))?;
    let profile = match &value["profile"] {
        serde_json::Value::Null => None,
        other => Some(
            other
                .as_u64()
                .ok_or_else(|| ApiError::invalid_argument("profile must be a uint or null"))?,
        ),
    };
    let declared = ReadDeclaration::parse(&value)?;
    let keys = KeyInputs {
        trusted_keys: &declared.trusted_keys,
        held_keys: &declared.held_keys,
        sealing: SealingInput {
            segment_keys: &declared.segment_keys,
            recipient_keys: &declared.recipient_keys,
        },
    };
    let read = read_wire_with_inputs(
        input,
        declared.capacity,
        &keys,
        declared.cryptographic_units,
        None,
    )
    .map_err(|err| match err {
        ReadInputError::Stopped(_) => {
            ApiError::refused("read-stopped", "the read stopped before its end")
        }
        other => ApiError::invalid_argument(other.to_string()),
    })?;
    match compact(&read, profile).map_err(|err| ApiError::invalid_argument(err.to_string()))? {
        CompactionResult::Written(file) => Ok(file),
        CompactionResult::Stopped { code, reason } => Err(ApiError::invalid_argument(format!(
            "compaction stopped with finding {code} and reason {reason:?}"
        ))),
    }
}

/// The read declaration of `gts_v2_read_result`: the claim the reader states and the limits of
/// the read.
struct ReadDeclaration {
    claim: Claim,
    capacity: ReadCapacity,
    cryptographic_units: u64,
    rebuilt_bytes_per_read: u64,
    formed_bytes_per_read: u64,
    trusted_keys: Vec<[u8; 32]>,
    held_keys: Vec<HeldKey>,
    segment_keys: Vec<SegmentKey>,
    recipient_keys: Vec<RecipientKey>,
}

impl ReadDeclaration {
    fn parse(value: &serde_json::Value) -> Result<Self, ApiError> {
        let profiles = value
            .get("profiles")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| ApiError::invalid_argument("profiles must be an array"))?
            .iter()
            .map(|pair| match pair.as_array().map(Vec::as_slice) {
                Some([profile, checks]) => {
                    Ok((json_u64(profile, "profile")?, json_u64(checks, "checks")?))
                }
                _ => Err(ApiError::invalid_argument(
                    "each profile is a [profile, checks] pair",
                )),
            })
            .collect::<Result<Vec<(u64, u64)>, ApiError>>()?;
        let capacity = value
            .get("capacity")
            .ok_or_else(|| ApiError::invalid_argument("capacity is required"))?;
        let access = match capacity.get("access").and_then(serde_json::Value::as_str) {
            Some("whole") => ReadAccess::Whole,
            Some("forward") => ReadAccess::Forward,
            _ => {
                return Err(ApiError::invalid_argument(
                    "capacity.access must be whole or forward",
                ))
            }
        };
        let registry_version = declared_u64(value, "registry_version")?;
        let (segment_keys, recipient_keys) = declared_sealing(value.get("sealing_input"))?;
        Ok(Self {
            claim: Claim {
                readers: declared_u64(value, "readers")?,
                registry_version,
                profiles,
                holds_reference_encoder: match value.get("holds_reference_encoder") {
                    None => false,
                    Some(held) => held.as_bool().ok_or_else(|| {
                        ApiError::invalid_argument("holds_reference_encoder must be a boolean")
                    })?,
                },
            },
            capacity: ReadCapacity {
                stored_bytes_per_frame: declared_u64(capacity, "stored_bytes_per_frame")?,
                decoded_bytes_per_frame: declared_u64(capacity, "decoded_bytes_per_frame")?,
                decoded_bytes_per_read: declared_u64(capacity, "decoded_bytes_per_read")?,
                items_per_read: declared_u64(capacity, "items_per_read")?,
                registry_version,
                access,
                labelling_units: declared_u64(capacity, "labelling_units")?,
                labelled_lines: declared_u64(capacity, "labelled_lines")?,
                labelled_bytes_per_read: declared_u64(capacity, "labelled_bytes_per_read")?,
                formed_bytes_per_read: declared_u64(value, "formed_bytes_per_read")?,
                rebuilt_bytes_per_read: declared_u64(value, "rebuilt_bytes_per_read")?,
            },
            cryptographic_units: declared_u64(value, "cryptographic_units")?,
            rebuilt_bytes_per_read: declared_u64(value, "rebuilt_bytes_per_read")?,
            formed_bytes_per_read: declared_u64(value, "formed_bytes_per_read")?,
            trusted_keys: declared_list(value, "trusted_keys")?
                .iter()
                .map(|key| hex_array(key, "trusted_keys entry"))
                .collect::<Result<_, _>>()?,
            held_keys: declared_list(value, "held_keys")?
                .iter()
                .map(declared_held_key)
                .collect::<Result<_, _>>()?,
            segment_keys,
            recipient_keys,
        })
    }
}

/// The array field `field` of a declaration object, empty when the field is absent.
fn declared_list<'v>(
    object: &'v serde_json::Value,
    field: &str,
) -> Result<&'v [serde_json::Value], ApiError> {
    match object.get(field) {
        None => Ok(&[]),
        Some(value) => value
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| ApiError::invalid_argument(format!("{field} must be an array"))),
    }
}

/// The bytes of a hex string value, named by `what` in the error.
fn hex_bytes(value: &serde_json::Value, what: &str) -> Result<Vec<u8>, ApiError> {
    let text = value
        .as_str()
        .ok_or_else(|| ApiError::invalid_argument(format!("{what} must be a hex string")))?;
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err(ApiError::invalid_argument(format!(
            "{what} must be an even number of hex digits"
        )));
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .map_err(|err| err.to_string())
                .and_then(|digits| u8::from_str_radix(digits, 16).map_err(|err| err.to_string()))
                .map_err(|err| ApiError::invalid_argument(format!("{what} is not hex: {err}")))
        })
        .collect()
}

/// A 32-byte value given as hex, named by `what` in the error.
fn hex_array(value: &serde_json::Value, what: &str) -> Result<[u8; 32], ApiError> {
    hex_bytes(value, what)?
        .try_into()
        .map_err(|bytes: Vec<u8>| {
            ApiError::invalid_argument(format!("{what} must be 32 bytes, not {}", bytes.len()))
        })
}

/// One `[key_id, algorithm, public_key]` entry of `held_keys`.
fn declared_held_key(entry: &serde_json::Value) -> Result<HeldKey, ApiError> {
    match entry.as_array().map(Vec::as_slice) {
        Some([key_id, algorithm, public_key]) => Ok(HeldKey {
            key_id: hex_array(key_id, "held key id")?,
            algorithm: json_u64(algorithm, "held key algorithm")?,
            public_key: hex_bytes(public_key, "held public key")?,
        }),
        _ => Err(ApiError::invalid_argument(
            "each held key is a [key_id, algorithm, public_key] triple",
        )),
    }
}

/// The segment keys and recipient keys of a `sealing_input` field. An absent field or an empty
/// array is an empty input.
fn declared_sealing(
    value: Option<&serde_json::Value>,
) -> Result<(Vec<SegmentKey>, Vec<RecipientKey>), ApiError> {
    let object = match value {
        None => return Ok((Vec::new(), Vec::new())),
        Some(serde_json::Value::Array(empty)) if empty.is_empty() => {
            return Ok((Vec::new(), Vec::new()))
        }
        Some(object @ serde_json::Value::Object(_)) => object,
        Some(_) => {
            return Err(ApiError::invalid_argument(
                "sealing_input must be an object or an empty array",
            ))
        }
    };
    let segment_keys = declared_list(object, "segment_keys")?
        .iter()
        .map(|key| {
            Ok(SegmentKey {
                key_id: hex_array(declared_field(key, "key_id")?, "segment key id")?,
                segment_key: hex_array(declared_field(key, "segment_key")?, "segment key")?,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    let recipient_keys = declared_list(object, "recipient_keys")?
        .iter()
        .map(|key| {
            Ok(RecipientKey {
                suite: declared_u64(key, "suite")?,
                recipient_key_id: hex_array(
                    declared_field(key, "recipient_key_id")?,
                    "recipient key id",
                )?,
                seed: hex_array(declared_field(key, "seed")?, "recipient seed")?,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok((segment_keys, recipient_keys))
}

/// A required field of a declaration object.
fn declared_field<'v>(
    object: &'v serde_json::Value,
    field: &str,
) -> Result<&'v serde_json::Value, ApiError> {
    object
        .get(field)
        .ok_or_else(|| ApiError::invalid_argument(format!("{field} is required")))
}

/// A non-negative integer field of a declaration object.
fn declared_u64(object: &serde_json::Value, field: &str) -> Result<u64, ApiError> {
    object.get(field).map_or_else(
        || Err(ApiError::invalid_argument(format!("{field} is required"))),
        |value| json_u64(value, field),
    )
}

/// A non-negative integer value, named by `field` in the error.
fn json_u64(value: &serde_json::Value, field: &str) -> Result<u64, ApiError> {
    value.as_u64().ok_or_else(|| {
        ApiError::invalid_argument(format!("{field} must be a non-negative integer"))
    })
}

/// The `gts-capi-read-v2` report: the input length, one entry per segment and the stop.
fn v2_read_json(wire: &WireRead<'_>) -> serde_json::Value {
    let segments: Vec<serde_json::Value> = wire
        .segments
        .iter()
        .map(|segment| {
            let opener = match &segment.opener {
                Opener::Header(Ok(_)) => "header",
                Opener::Header(Err(_)) => "header-unreadable",
                Opener::Resync(Ok(_)) => "resync",
                Opener::Resync(Err(_)) => "resync-unreadable",
            };
            json!({
                "opener": opener,
                "scanned": segment.scanned,
                "frames": segment.frames.len(),
                "head": segment.head.map(|head| hex(&head)),
                "framing_failure": segment.framing_failure.is_some(),
            })
        })
        .collect();
    let stop = wire.stop.as_ref().map(|stop| match stop {
        ReadStop::Work(_) => "work",
        ReadStop::Framing(_) => "framing",
        ReadStop::ItemLimit { .. } => "item-limit",
        ReadStop::NestingDepth { .. } => "nesting-depth",
    });
    json!({
        "schema": "gts-capi-read-v2",
        "input_length": wire.input_length,
        "segments": segments,
        "stop": stop,
    })
}

#[no_mangle]
/// Verify GTS bytes and return a stable JSON report.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `out` must
/// be writable. `error` may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_verify_json(
    data: *const u8,
    len: usize,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let result = verify_file(input_slice(data, len)?);
        write_buffer(out, json_bytes(&verify_json(&result))?)
    })
}

#[no_mangle]
/// Convert clean GTS bytes to N-Quads text.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `out` must
/// be writable. `error` may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_to_nquads(
    data: *const u8,
    len: usize,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let output = serialize_gts_as_format(input_slice(data, len)?, "nquads")?;
        write_buffer(out, output)
    })
}

#[no_mangle]
/// Convert N-Quads text to GTS bytes.
///
/// # Safety
///
/// `text` must point to `len` readable UTF-8 bytes unless `len` is zero. `out`
/// must be writable. `error` may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_from_nquads(
    text: *const c_char,
    len: usize,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let nq = input_str(text, len)?;
        let data = parse_format_to_gts("nquads", nq)?;
        write_buffer(out, data)
    })
}

#[no_mangle]
/// Convert clean GTS bytes to a registered RDF text format.
///
/// `format` may be a registry id, alias, extension, or media type. Media type
/// parameters such as `charset=utf-8` are ignored during dispatch.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `format`
/// must be a NUL-terminated UTF-8 C string. `out` must be writable. `error`
/// may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_to_format(
    data: *const u8,
    len: usize,
    format: *const c_char,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let format = input_cstr(format, "format")?;
        let output = serialize_gts_as_format(input_slice(data, len)?, format)?;
        write_buffer(out, output)
    })
}

#[no_mangle]
/// Convert registered RDF text format input to GTS bytes.
///
/// `format` may be a registry id, alias, extension, or media type. Media type
/// parameters such as `charset=utf-8` are ignored during dispatch.
///
/// # Safety
///
/// `format` must be a NUL-terminated UTF-8 C string. `text` must point to
/// `len` readable UTF-8 bytes unless `len` is zero. `out` must be writable.
/// `error` may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_from_format(
    format: *const c_char,
    text: *const c_char,
    len: usize,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let format = input_cstr(format, "format")?;
        let text = input_str(text, len)?;
        let data = parse_format_to_gts(format, text)?;
        write_buffer(out, data)
    })
}

#[no_mangle]
/// Pack paths into files-profile GTS bytes.
///
/// # Safety
///
/// `paths` must point to `path_count` NUL-terminated UTF-8 C string pointers.
/// `out` must be writable. `error` may be null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_files_pack(
    paths: *const *const c_char,
    path_count: usize,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let owned = c_paths(paths, path_count)?;
        let refs = owned.iter().map(PathBuf::as_path).collect::<Vec<_>>();
        let data = pack(&refs).map_err(ApiError::io)?;
        write_buffer(out, data)
    })
}

#[no_mangle]
/// Unpack a clean files-profile GTS archive into a destination directory.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `dest` must
/// be a NUL-terminated UTF-8 path. `out` must be a valid, aligned, writable
/// `GtsBuffer` pointer. A null `out` is rejected with `GTS_STATUS_INVALID_ARGUMENT`
/// before anything is written to the destination. `error` may be null or a
/// writable error-handle slot, which receives a handle on failure.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_files_unpack(
    data: *const u8,
    len: usize,
    dest: *const c_char,
    flags: u32,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let destination = c_path(dest, "destination")?;
        let graph = clean_graph(input_slice(data, len)?)?;
        unpack_with_options(&graph, destination, &unpack_options(flags)).map_err(ApiError::io)?;
        write_buffer(
            out,
            json_bytes(&json!({
                "schema": "gts-capi-files-unpack-v1",
                "ok": true,
                "destination": destination.display().to_string(),
            }))?,
        )
    })
}

#[no_mangle]
/// Compare a clean files-profile GTS archive to a directory and return JSON.
///
/// # Safety
///
/// `data` must point to `len` readable bytes unless `len` is zero. `directory`
/// must be a NUL-terminated UTF-8 path. `out` must be writable. `error` may be
/// null or a writable error-handle slot.
/// Input pointers are read only during the call.
/// On success `out` owns a buffer that the caller releases with `gts_buffer_free`.
/// On failure a non-null `error` receives a handle that `gts_error_free` releases.
pub unsafe extern "C" fn gts_files_diff_json(
    data: *const u8,
    len: usize,
    directory: *const c_char,
    out: *mut GtsBuffer,
    error: *mut *mut GtsError,
) -> c_int {
    ffi_entry(error, || {
        require_out(out)?;
        let directory = c_path(directory, "directory")?;
        let graph = clean_graph(input_slice(data, len)?)?;
        let changes = diff(&graph, directory).map_err(ApiError::io)?;
        write_buffer(
            out,
            json_bytes(&json!({
                "schema": "gts-capi-files-diff-v1",
                "clean": changes.is_empty(),
                "changes": changes,
            }))?,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn vectors() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
    }

    fn sample_default_graph_gts() -> Vec<u8> {
        from_nquads("<https://example.test/s> <https://example.test/p> \"Cat\"@en .\n").unwrap()
    }

    fn call_buffer(
        f: impl FnOnce(*mut GtsBuffer, *mut *mut GtsError) -> c_int,
    ) -> Result<Vec<u8>, String> {
        let mut buffer = GtsBuffer {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        };
        let mut error: *mut GtsError = ptr::null_mut();
        let status = f(&raw mut buffer, &raw mut error);
        if status != STATUS_OK {
            // SAFETY: `status` is not OK, and every export stores a handle in `error` on
            // failure. The message is a NUL-terminated `CString` owned by that handle;
            // `into_owned` copies it before the handle is freed.
            let message = unsafe {
                CStr::from_ptr(gts_error_message(error))
                    .to_string_lossy()
                    .into_owned()
            };
            // SAFETY: `error` is the handle stored above and has not been freed. It is
            // released exactly once here, after the message was copied.
            unsafe {
                gts_error_free(error);
            }
            return Err(message);
        }
        // SAFETY: `data` is either null, which yields an empty copy, or points to `len`
        // initialized bytes that the successful call wrote and that stay allocated until
        // `gts_buffer_free` below. A null pointer is never passed to `from_raw_parts`.
        let out = if buffer.data.is_null() {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(buffer.data, buffer.len).to_vec() }
        };
        // SAFETY: `buffer` is the local that the successful call filled in. The copy above
        // has finished, so this call releases the library's allocation exactly once. A
        // null `data` is a no-op for `gts_buffer_free`.
        unsafe {
            gts_buffer_free(&raw mut buffer);
        }
        Ok(out)
    }

    #[test]
    fn capabilities_and_build_metadata_are_reported() {
        // SAFETY: `call_buffer` passes live, writable `out` and `err` locals, and
        // this export reads no input pointers.
        let capabilities =
            call_buffer(|out, err| unsafe { gts_capabilities_json(out, err) }).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&capabilities).unwrap();
        assert_eq!(value["schema"], "gts-capi-capabilities-v1");
        assert!(value["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == "build_metadata_json"));
        assert!(value["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == "to_format"));
        assert_eq!(value["features"]["format_registry"], true);

        // SAFETY: `call_buffer` passes live, writable `out` and `err` locals, and
        // this export reads no input pointers.
        let metadata =
            call_buffer(|out, err| unsafe { gts_build_metadata_json(out, err) }).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&metadata).unwrap();
        assert_eq!(value["schema"], "gts-capi-build-v1");
        assert_eq!(value["abi_version"], ABI_VERSION);
        assert_eq!(value["library"], "libgts");
        assert_ne!(value["target"]["arch"].as_str().unwrap(), "");
    }

    #[test]
    fn v2_read_reports_each_segment_and_its_stop() {
        let source: &[u8] = include_bytes!("../../../vectors/v2/P11/source.gts");
        // SAFETY: `source` is a live slice for the whole call, and `call_buffer`
        // passes live, writable `out` and `err` locals.
        let report = call_buffer(|out, err| unsafe {
            gts_v2_read_json(source.as_ptr(), source.len(), out, err)
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&report).unwrap();
        assert_eq!(value["schema"], "gts-capi-read-v2");
        assert_eq!(value["input_length"], source.len());
        let segments = value["segments"].as_array().unwrap();
        assert_ne!(segments.len(), 0);
        assert_eq!(segments[0]["opener"], "header");
    }

    #[test]
    fn format_registry_reports_supported_codecs() {
        // SAFETY: `call_buffer` passes live, writable `out` and `err` locals, and
        // this export reads no input pointers.
        let formats = call_buffer(|out, err| unsafe { gts_formats_json(out, err) }).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&formats).unwrap();
        assert_eq!(value["schema"], "gts-capi-format-registry-v1");
        let ids = value["formats"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect::<Vec<_>>();
        for expected in ["nquads", "ntriples", "turtle", "trig", "rdfxml", "jsonld"] {
            assert!(ids.contains(&expected), "missing format {expected}");
        }
    }

    #[test]
    fn read_verify_and_nquads_round_trip() {
        let data = fs::read(vectors().join("01-minimal.gts")).unwrap();
        // SAFETY: `data` is the `Vec` read above. It is alive for the call, and `len`
        // is its exact length. `call_buffer` passes live, writable `out` and `err` locals.
        let read_json =
            call_buffer(|out, err| unsafe { gts_read_json(data.as_ptr(), data.len(), out, err) })
                .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&read_json).unwrap();
        assert_eq!(value["schema"], "gts-capi-read-v1");
        assert_eq!(value["clean"], true);

        // SAFETY: `data` is the `Vec` read above. It is alive for the call, and `len`
        // is its exact length. `call_buffer` passes live, writable `out` and `err` locals.
        let verify_json =
            call_buffer(|out, err| unsafe { gts_verify_json(data.as_ptr(), data.len(), out, err) })
                .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&verify_json).unwrap();
        assert_eq!(value["schema"], "gts-capi-verify-v1");

        // SAFETY: `data` is the `Vec` read above. It is alive for the call, and `len`
        // is its exact length. `call_buffer` passes live, writable `out` and `err` locals.
        let nq =
            call_buffer(|out, err| unsafe { gts_to_nquads(data.as_ptr(), data.len(), out, err) })
                .unwrap();
        assert!(String::from_utf8(nq.clone())
            .unwrap()
            .contains("\"Cat\"@en"));

        // SAFETY: `nq` is the N-Quads output above. A clone of its bytes was checked as
        // UTF-8 by `String::from_utf8` before this call; the pointer and length describe
        // the live `Vec`.
        let round = call_buffer(|out, err| unsafe {
            gts_from_nquads(nq.as_ptr().cast::<c_char>(), nq.len(), out, err)
        })
        .unwrap();
        assert!(!round.is_empty(), "N-Quads round trip produced no bytes");
    }

    #[test]
    fn registered_formats_round_trip_through_c_abi() {
        let data = sample_default_graph_gts();
        for format in ["nquads", "ntriples", "turtle", "trig", "rdfxml", "jsonld"] {
            let format_c = CString::new(format).unwrap();
            // SAFETY: `data` is the GTS bytes built by `sample_default_graph_gts`, alive for
            // the call with its exact length. `format_c` is a NUL-terminated C string that
            // lives through the loop body.
            let text = call_buffer(|out, err| unsafe {
                gts_to_format(data.as_ptr(), data.len(), format_c.as_ptr(), out, err)
            })
            .unwrap_or_else(|err| panic!("{format} serialize failed: {err}"));
            assert!(!text.is_empty(), "{format} serialization was empty");

            // SAFETY: `format_c` is the NUL-terminated format name, alive here. `text` is the
            // serializer output, UTF-8 text from `String::into_bytes`, and the pointer and
            // length describe that `Vec`.
            let round = call_buffer(|out, err| unsafe {
                gts_from_format(
                    format_c.as_ptr(),
                    text.as_ptr().cast::<c_char>(),
                    text.len(),
                    out,
                    err,
                )
            })
            .unwrap_or_else(|err| panic!("{format} parse failed: {err}"));
            assert!(!round.is_empty(), "{format} parse output was empty");

            // SAFETY: `round` is the GTS bytes parsed above, alive for the call with its exact
            // length. `gts_read_json` accepts any bytes, so no UTF-8 check applies.
            let read_json = call_buffer(|out, err| unsafe {
                gts_read_json(round.as_ptr(), round.len(), out, err)
            })
            .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&read_json).unwrap();
            assert_eq!(value["clean"], true, "{format} round trip was not clean");
        }
    }

    #[test]
    fn media_type_and_extension_dispatch_share_the_registry() {
        let data = sample_default_graph_gts();
        let media_type = CString::new("text/turtle; charset=utf-8").unwrap();
        // SAFETY: `data` is alive with its exact length, and `media_type` is a
        // NUL-terminated C string that outlives the call.
        let turtle = call_buffer(|out, err| unsafe {
            gts_to_format(data.as_ptr(), data.len(), media_type.as_ptr(), out, err)
        })
        .unwrap();
        assert!(String::from_utf8(turtle.clone()).unwrap().contains("Cat"));

        let extension = CString::new(".ttl").unwrap();
        // SAFETY: `extension` is a NUL-terminated C string, alive here. `turtle` is the
        // serializer output, which `String::from_utf8` checked as UTF-8 above; the pointer
        // and length describe that `Vec`.
        let round = call_buffer(|out, err| unsafe {
            gts_from_format(
                extension.as_ptr(),
                turtle.as_ptr().cast::<c_char>(),
                turtle.len(),
                out,
                err,
            )
        })
        .unwrap();
        assert!(
            !round.is_empty(),
            "extension dispatch round trip produced no bytes"
        );
    }

    #[test]
    fn unsupported_format_reports_structured_error() {
        let data = sample_default_graph_gts();
        let format = CString::new("application/x-not-rdf").unwrap();
        let mut buffer = GtsBuffer {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        };
        let mut error: *mut GtsError = ptr::null_mut();
        // SAFETY: `data` and `format` are alive with their exact lengths, and `format` is
        // NUL-terminated. `buffer` and `error` are live locals. The format is not
        // registered, so the export writes only the error and leaves `buffer` untouched.
        let status = unsafe {
            gts_to_format(
                data.as_ptr(),
                data.len(),
                format.as_ptr(),
                &raw mut buffer,
                &raw mut error,
            )
        };
        assert_eq!(status, STATUS_INVALID_ARGUMENT);
        assert!(!error.is_null());
        // SAFETY: `error` is non-null, asserted above, so the export returned a handle. The
        // message is a NUL-terminated `CString` owned by the handle, read before it is
        // freed.
        let message = unsafe { CStr::from_ptr(gts_error_message(error)) }
            .to_str()
            .unwrap();
        assert!(message.contains("unsupported RDF format"));
        // SAFETY: `error` is the handle asserted non-null above, freed once here. `buffer`
        // was not written by the failed call, so its null `data` makes `gts_buffer_free` a
        // no-op.
        unsafe {
            gts_error_free(error);
            gts_buffer_free(&raw mut buffer);
        }
    }

    #[test]
    fn invalid_nquads_reports_structured_error() {
        let text = b"<https://example/s> <https://example/p> .\n";
        let mut buffer = GtsBuffer {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        };
        let mut error: *mut GtsError = ptr::null_mut();
        // SAFETY: `text` is a static byte string, and its exact length is passed. It is
        // ASCII, so it is UTF-8. `buffer` and `error` are live locals that the export
        // writes on failure.
        let status = unsafe {
            gts_from_nquads(
                text.as_ptr().cast::<c_char>(),
                text.len(),
                &raw mut buffer,
                &raw mut error,
            )
        };
        assert_eq!(status, STATUS_PARSE);
        assert!(!error.is_null());
        // SAFETY: `error` is non-null, asserted above. The code is a NUL-terminated
        // `CString` owned by the handle, read before `gts_error_free` below.
        let code = unsafe { CStr::from_ptr(gts_error_code(error)) }
            .to_str()
            .unwrap();
        assert_eq!(code, "parse-error");
        // SAFETY: `error` is the handle asserted non-null above. The `code` borrow ended
        // with its assertion, and the handle is freed exactly once here.
        unsafe {
            gts_error_free(error);
        }
    }

    #[test]
    fn unpack_rejects_null_output_before_side_effects() {
        let data = fs::read(vectors().join("01-minimal.gts")).unwrap();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // A unique, nonexistent destination under the checkout's scratch directory.
        let dest = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.stage")
            .join(format!("capi-null-out-{}-{nonce}", std::process::id()));
        let dest_c = CString::new(dest.to_str().unwrap()).unwrap();
        let mut error: *mut GtsError = ptr::null_mut();
        // SAFETY: `data` and `dest_c` are live for the call, `data` holds `data.len()`
        // bytes, and `dest_c` is NUL-terminated. The null `out` is the case the export
        // rejects before it dereferences `out`, so no write to `out` occurs.
        let status = unsafe {
            gts_files_unpack(
                data.as_ptr(),
                data.len(),
                dest_c.as_ptr(),
                0,
                ptr::null_mut(),
                &raw mut error,
            )
        };
        assert_eq!(status, STATUS_INVALID_ARGUMENT);
        assert!(!error.is_null());
        assert!(!dest.exists());
        // SAFETY: `error` is the handle asserted non-null above, and it is freed exactly
        // once.
        unsafe {
            gts_error_free(error);
        }
    }

    #[test]
    fn version_and_abi_version_are_reported() {
        assert_eq!(gts_abi_version(), ABI_VERSION);
        // SAFETY: `gts_version` returns a static NUL-terminated string that is never freed,
        // so it stays valid for the read.
        let version = unsafe { CStr::from_ptr(gts_version()) };
        assert_eq!(version.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn files_pack_and_diff_report_a_clean_tree_and_a_change() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // A unique scratch tree under the checkout's ignored scratch directory.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.stage")
            .join(format!("capi-files-{}-{nonce}", std::process::id()));
        let source = root.join("src");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("a.txt"), "hello\n").unwrap();
        let source_c = CString::new(source.to_str().unwrap()).unwrap();
        let paths = [source_c.as_ptr()];
        // SAFETY: `paths` holds one live NUL-terminated path, and `call_buffer` passes live,
        // writable `out` and `err` locals.
        let packed = call_buffer(|out, err| unsafe {
            gts_files_pack(paths.as_ptr(), paths.len(), out, err)
        })
        .unwrap();
        // SAFETY: `packed` is live for the call and `source_c` is NUL-terminated; both are
        // read only during the call.
        let clean = call_buffer(|out, err| unsafe {
            gts_files_diff_json(packed.as_ptr(), packed.len(), source_c.as_ptr(), out, err)
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&clean).unwrap();
        assert_eq!(value["schema"], "gts-capi-files-diff-v1");
        assert_eq!(value["clean"], true);

        fs::write(source.join("a.txt"), "changed\n").unwrap();
        // SAFETY: as for the diff above; the directory is unchanged apart from the file.
        let changed = call_buffer(|out, err| unsafe {
            gts_files_diff_json(packed.as_ptr(), packed.len(), source_c.as_ptr(), out, err)
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&changed).unwrap();
        assert_eq!(value["clean"], false);
        fs::remove_dir_all(&root).unwrap();
    }
}
