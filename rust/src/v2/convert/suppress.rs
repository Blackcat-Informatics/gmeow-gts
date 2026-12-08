// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The judgement of a first-generation `suppress` frame (P9 5.8 and 8.2 rules 5, 9, 10 and 14).

use std::collections::BTreeSet;

use super::{
    blobs::ConversionBlobs,
    legacy::Value,
    rdf::{extensions, frame_values, RdfSegment, TermPool},
};

fn target_member(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "term" | "reifier" | "frame" => "id",
        "quad" => "q",
        "blob" => "digest",
        _ => return None,
    })
}

fn resolve_term(
    rdf: &RdfSegment,
    raw: &Value,
    errors: &mut BTreeSet<u8>,
    missing: u8,
) -> Option<usize> {
    if let Value::Int(number) = raw {
        match rdf.term(*number) {
            Ok(term) => return Some(term),
            Err(_) => errors.insert(missing),
        };
    } else {
        errors.insert(14);
    }
    None
}

/// Judge one target and report whether it holds a text that must not be converted and whether it
/// holds an extension key.
fn judge_target(
    pool: &TermPool,
    raw: &Value,
    rdf: &RdfSegment,
    errors: &mut BTreeSet<u8>,
) -> (bool, bool) {
    let Value::Map(_) = raw else {
        errors.insert(14);
        return (false, false);
    };
    let fields = raw.fields();
    let Some((kind, member)) = fields
        .get("kind")
        .and_then(|kind| kind.text())
        .and_then(|kind| target_member(kind).map(|member| (kind, member)))
    else {
        errors.insert(14);
        return (false, false);
    };
    let extra = extensions(raw, &["kind", member]);
    if extra.contains_invalid_text() {
        errors.insert(9);
    }
    let has_extension = !extra.entries().unwrap_or_default().is_empty();
    let value = fields.get(member).copied();
    let invalid_digest = match kind {
        "term" | "reifier" => {
            if let Some(value) = value {
                resolve_term(rdf, value, errors, 5);
            } else {
                errors.insert(14);
            }
            false
        }
        "quad" => {
            judge_quad(pool, value, rdf, errors);
            false
        }
        _ => match value {
            Some(Value::Text(_)) => false,
            Some(Value::InvalidText(_)) => true,
            Some(Value::Bytes(bytes)) if bytes.len() == 32 => false,
            _ => {
                errors.insert(14);
                false
            }
        },
    };
    (invalid_digest, has_extension)
}

fn judge_quad(pool: &TermPool, value: Option<&Value>, rdf: &RdfSegment, errors: &mut BTreeSet<u8>) {
    let Some(Value::Array(items)) = value else {
        errors.insert(14);
        return;
    };
    let resolved: Vec<Option<usize>> = items
        .iter()
        .take(4)
        .map(|item| resolve_term(rdf, item, errors, 5))
        .collect();
    if RdfSegment::quad_positions(pool, &resolved).is_err() {
        errors.insert(10);
    }
    if ![3, 4].contains(&items.len()) {
        errors.insert(14);
    }
}

/// The digests that a decoded directive holds in digest positions (5.7).
pub(crate) fn hold_digests(blobs: &mut ConversionBlobs, payload: &Value) {
    let Some(Value::Array(targets)) = payload.fields().get("targets").copied() else {
        return;
    };
    for target in targets {
        let fields = target.fields();
        match fields.get("kind").and_then(|kind| kind.text()) {
            Some("frame") => blobs.hold_digest(fields.get("id").copied()),
            Some("blob") => blobs.hold_digest(fields.get("digest").copied()),
            _ => {}
        }
    }
}

/// Judge every member of a directive and resolve its local term ids.
///
/// # Errors
///
/// Returns the least number of the rules that the directive breaks.
pub(crate) fn judge_directive(
    pool: &TermPool,
    rdf: &RdfSegment,
    payload: &Value,
    envelope: &Value,
) -> Result<(), u8> {
    let mut errors = BTreeSet::new();
    if frame_values("suppress", envelope, payload)
        .iter()
        .any(|(_, value)| value.contains_invalid_text())
    {
        errors.insert(9);
    }
    if !matches!(payload, Value::Map(_)) {
        return Err(if errors.is_empty() { 14 } else { 9 });
    }
    let fields = payload.fields();
    let extra = extensions(payload, &["reason", "by", "targets"]);
    let reason = fields.get("reason").copied();
    if extra.contains_invalid_text() || matches!(reason, Some(Value::InvalidText(_))) {
        errors.insert(9);
    }
    if reason.is_some_and(|reason| !matches!(reason, Value::Text(_) | Value::InvalidText(_))) {
        errors.insert(14);
    }
    if let Some(by) = fields.get("by") {
        resolve_term(rdf, by, &mut errors, 14);
    }
    let mut has_metadata = fields.contains_key("by")
        || fields.contains_key("reason")
        || !extra.entries().unwrap_or_default().is_empty();
    let mut invalid_digest = false;
    if let Some(Value::Array(targets)) = fields.get("targets").copied() {
        for raw in targets {
            let (invalid, extension) = judge_target(pool, raw, rdf, &mut errors);
            has_metadata |= extension;
            invalid_digest |= invalid;
        }
    } else {
        errors.insert(14);
    }
    if has_metadata && invalid_digest {
        errors.insert(9);
    }
    errors.first().map_or(Ok(()), |rule| Err(*rule))
}
