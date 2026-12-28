// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Steps 3 to 5 of P9 section 6: the canonical compaction of `M(SF)`, the read of the result with
//! the converter's capacity, and the comparison of the two content digests.
//!
//! The fold that compaction writes is the fold of the wire form of `M(SF)` (`emit.rs`): one segment
//! whose fold is `M(SF)`, read with the labelling phase and compacted by [`compact`]. That read is
//! the converter's own means of forming `S`, the fold as read of step 3; it is no step of the
//! procedure and debits nothing from the conversion's credit.

use ciborium::Value;

use super::{ConvertCapacity, ConvertError, Reason, Stop};
use crate::v2::{
    budget::{BudgetRefusal, LabellingStage, ReadStopped, Resource, Stage, WorkBudget},
    compaction::{compact, CompactionError, CompactionResult},
    file_result::{encode_read_result, unchecked_for_capacity, Claim, ResultCapacity},
    fold::{relabel_own, FoldFailure},
    labelling::{label_metered, Input, LabellingError},
    reader::{read_wire_with_inputs, ReadAccess, ReadCapacity, ReadInputError},
    signature::KeyInputs,
    signature_work::WireWorkStop,
};

/// The finding codes of the compaction stops (P2 6.1): `damaged_frame`, `missing_dependency`,
/// `exceeds_capacity`, `opaque_term` and `labelling_refused`.
const DAMAGED_FRAME: u64 = 13;
const MISSING_DEPENDENCY: u64 = 19;
const EXCEEDS_CAPACITY: u64 = 20;
const OPAQUE_TERM: u64 = 25;
const LABELLING_REFUSED: u64 = 26;
/// The reason `total_rebuilt` of `exceeds_capacity` (P2).
const TOTAL_REBUILT: u64 = 89;

/// The finding codes of the severity `error` or `fatal` (P2 6.1 and P8 3.4).
const ERROR_OR_FATAL: [u64; 27] = [
    1, 2, 3, 4, 6, 7, 8, 10, 11, 13, 15, 16, 21, 22, 23, 24, 27, 31, 34, 37, 38, 40, 45, 46, 47,
    51, 52,
];

/// The `readers_claim` of a reader of both generations and the registry version of this
/// generation that the reader of step 4 implements (P7 1.1).
const FIRST_AND_SECOND: u64 = 2;
const REGISTRY_VERSION: u64 = 3;

/// `M(SF)` after step 2: its content digest `Ds`, its labelling input, its wire form and the facts
/// of the source that the proof records (P9 7.1).
pub(crate) struct Mapped {
    /// `H_ctx(source_bytes, source)`.
    pub(crate) source_bytes: [u8; 32],
    /// `Ds`, the content digest of `M(SF)`.
    pub(crate) content: [u8; 32],
    /// The number of segments of the source.
    pub(crate) segments: u64,
    /// The number of frames of the source whose map holds `"sig"`.
    pub(crate) signatures: u64,
    /// The labelled set of `M(SF)`, which the `L1` run of compaction labels again (P7 4.3 step 1).
    pub(crate) input: Input,
    /// One segment of this generation whose fold is `M(SF)`.
    pub(crate) wire: Vec<u8>,
}

/// Steps 3 to 5: the canonical file of `M(SF)` when its read gives the content digest `Ds`, or the
/// stop that a step gives.
///
/// # Errors
///
/// Returns [`ConvertError::Stopped`] at a failed debit of the labelling credit, at the stage tag
/// `8` inside compaction and `7` in the read of the result, and [`ConvertError::Invariant`] when the
/// wire form of `M(SF)` has no read or the read of the result has no typed result.
pub(crate) fn finish(
    mapped: &Mapped,
    capacity: &ConvertCapacity,
    budget: &mut WorkBudget<'_>,
) -> Result<Result<Vec<u8>, Stop>, ConvertError> {
    let result = match compact_step(mapped, capacity, budget)? {
        Ok(result) => result,
        Err(stop) => return Ok(Err(stop)),
    };
    let content = match read_step(&result, capacity, budget)? {
        Ok(content) => content,
        Err(stop) => return Ok(Err(stop)),
    };
    if content != mapped.content {
        return Ok(Err(stop(Reason::ContentMismatch)));
    }
    // THE VISIBILITY CHECK of P9 7.3 holds for every source that reaches this point. A source term
    // of the pool is the value that S1 7.1 gives a term entry: the IRI text; the lexical form with
    // the datatype after the defaulting of S1 7.1, or with the language and direction; the scope
    // and label of a blank node, an anonymous one by its entry; the components of a triple term.
    // So two different source terms never have one image, and the conventions C1 to C4 of 5.8 are
    // the hiding rule of P3 applied to the images, which hides exactly the images of what the
    // source hides.
    Ok(Ok(result))
}

/// The `read_stopped` of a run of the read of step 4, which the conversion names by the stage tag
/// `7` (P9-60): a failed debit of the labelling credit when `stopped` is `None` or a `budget`, and
/// `cancelled` otherwise.
fn converter_stop(stopped: Option<ReadStopped>) -> ConvertError {
    ConvertError::Stopped(match stopped {
        Some(ReadStopped::Cancelled) => ReadStopped::Cancelled,
        None | Some(ReadStopped::Budget(_)) => ReadStopped::Budget(BudgetRefusal {
            resource: Resource::Labelling,
            stage: Stage::Labelling(LabellingStage::Converter),
        }),
    })
}

fn stop(reason: Reason) -> Stop {
    Stop { reason, offset: 0 }
}

/// Step 3: compact the fold as read whose fold is `M(SF)` (P7 4.5), with the stops of P9 2.1. The
/// `L1` run of P7 4.3 step 1 debits the credit at the stage tag `8` after the stops that come before
/// it (the total formed length, a held entry, a refused labelling).
fn compact_step(
    mapped: &Mapped,
    capacity: &ConvertCapacity,
    budget: &mut WorkBudget<'_>,
) -> Result<Result<Vec<u8>, Stop>, ConvertError> {
    let own = ReadCapacity {
        labelling_units: u64::MAX,
        labelled_lines: capacity.labelled_lines,
        labelled_bytes_per_read: capacity.labelled_bytes_per_read,
        ..ReadCapacity::default()
    };
    let read = read_wire_with_inputs(&mapped.wire, own, &KeyInputs::default(), u64::MAX, None)
        .map_err(|_cause| {
            ConvertError::Invariant("the wire form of the mapped fold has no read")
        })?;
    let outcome = compact(&read, None);
    let after_labelling = match outcome {
        Ok(CompactionResult::Stopped {
            code: LABELLING_REFUSED,
            ..
        }) => return Ok(Err(stop(Reason::SourceExceedsCapacity))),
        Ok(CompactionResult::Stopped {
            code: OPAQUE_TERM, ..
        }) => return Ok(Err(stop(Reason::ContentMismatch))),
        Ok(CompactionResult::Stopped {
            code: EXCEEDS_CAPACITY,
            reason,
        }) if reason != Some(TOTAL_REBUILT) => return Ok(Err(stop(Reason::ContentMismatch))),
        Ok(CompactionResult::Written(result)) => Ok(result),
        Ok(CompactionResult::Stopped {
            code: DAMAGED_FRAME | MISSING_DEPENDENCY,
            ..
        })
        | Err(CompactionError::DamagedBlob(_) | CompactionError::MissingDependency) => {
            Err(Reason::ContentMismatch)
        }
        Ok(CompactionResult::Stopped { .. }) => Err(Reason::SourceExceedsCapacity),
        Err(_cause) => {
            return Err(ConvertError::Invariant(
                "the canonical file of the mapped fold cannot be written",
            ))
        }
    };
    match label_metered(
        &mapped.input,
        budget,
        LabellingStage::ConverterCompaction,
        u64::MAX,
    ) {
        Ok(_labelling) => {}
        Err(LabellingError::Refused(_refusal)) => {
            return Ok(Err(stop(Reason::SourceExceedsCapacity)))
        }
        Err(LabellingError::Stopped(stopped)) => return Err(ConvertError::Stopped(stopped)),
        Err(LabellingError::Invariant(message)) => return Err(ConvertError::Invariant(message)),
    }
    Ok(after_labelling.map_err(stop))
}

/// Step 4: read the result with the converter's capacity and the credit that remains, and give its
/// content digest `Dr` when the conditions (a) and (b) hold.
fn read_step(
    result: &[u8],
    capacity: &ConvertCapacity,
    budget: &WorkBudget<'_>,
) -> Result<Result<[u8; 32], Stop>, ConvertError> {
    let read_capacity = ReadCapacity {
        stored_bytes_per_frame: capacity.stored_bytes_per_frame,
        decoded_bytes_per_frame: capacity.decoded_bytes_per_frame,
        decoded_bytes_per_read: capacity.decoded_bytes_per_read,
        formed_bytes_per_read: capacity.formed_bytes_per_read,
        rebuilt_bytes_per_read: capacity.rebuilt_bytes_per_read,
        items_per_read: capacity.items_per_read,
        registry_version: REGISTRY_VERSION,
        access: ReadAccess::Whole,
        labelling_units: budget.remaining(Resource::Labelling),
        labelled_lines: capacity.labelled_lines,
        labelled_bytes_per_read: capacity.labelled_bytes_per_read,
    };
    let keys = KeyInputs::default();
    let read = match read_wire_with_inputs(
        result,
        read_capacity,
        &keys,
        capacity.cryptographic_units,
        None,
    ) {
        Ok(read) => read,
        Err(ReadInputError::Stopped(WireWorkStop::Budget(BudgetRefusal {
            resource: Resource::Labelling,
            ..
        }))) => return Err(converter_stop(None)),
        Err(ReadInputError::Stopped(WireWorkStop::Cancelled)) => {
            return Err(converter_stop(Some(ReadStopped::Cancelled)))
        }
        Err(_cause) => {
            return Err(ConvertError::Invariant(
                "the read of the result ended without a typed result",
            ))
        }
    };
    // Condition (a) for a frame of the result: its payload is `unchecked` with `exceeds_capacity`.
    if read
        .segments
        .iter()
        .flat_map(|segment| &segment.frames)
        .any(unchecked_for_capacity)
    {
        return Ok(Err(stop(Reason::SourceExceedsCapacity)));
    }
    // The canonical check of the one segment is the third `L1` run of the read, over the segment's
    // own fold. The result encoder takes the outcome of the read's own run for it, so the converter
    // makes that run's debit here, from the credit that the read leaves, and gives the encoder an
    // unbounded credit, under which it replays no debit.
    if let [_segment] = read.segments.as_slice() {
        let left = read_capacity
            .labelling_units
            .saturating_sub(read.usage.labelling_units);
        let mut rest = WorkBudget::new(left, 0, None);
        match relabel_own(&read, 0, &mut rest, LabellingStage::Converter) {
            Ok(_outcome) => {}
            Err(FoldFailure::Stopped(stopped)) => return Err(converter_stop(Some(stopped))),
            Err(FoldFailure::Invariant(message)) => return Err(ConvertError::Invariant(message)),
        }
    }
    let claim = Claim {
        readers: FIRST_AND_SECOND,
        registry_version: REGISTRY_VERSION,
        profiles: Vec::new(),
        holds_reference_encoder: false,
    };
    let record = ResultCapacity {
        read: ReadCapacity {
            labelling_units: u64::MAX,
            ..read_capacity
        },
        cryptographic_units: capacity.cryptographic_units,
        rebuilt_bytes_per_read: capacity.rebuilt_bytes_per_read,
        formed_bytes_per_read: capacity.formed_bytes_per_read,
    };
    let encoded = encode_read_result(&read, &claim, &record, &keys)
        .map_err(|_cause| ConvertError::Invariant("the read of the result has no typed result"))?;
    let typed: Value = ciborium::de::from_reader(encoded.as_slice()).map_err(|_cause| {
        ConvertError::Invariant("the typed result of the read does not decode")
    })?;
    Ok(judge_result(&typed))
}

/// The conditions (a) and (b) of step 4 over the `read_result` `typed` (P7 1.1): `Dr`, or the stop.
fn judge_result(typed: &Value) -> Result<[u8; 32], Stop> {
    let mismatch = stop(Reason::ContentMismatch);
    let file = field(typed, 6).ok_or(mismatch)?;
    let findings = all_findings(file);
    if findings
        .iter()
        .any(|&code| code == EXCEEDS_CAPACITY || code == LABELLING_REFUSED)
    {
        return Err(stop(Reason::SourceExceedsCapacity));
    }
    if tag(file) != Some(2) || findings.iter().any(|code| ERROR_OR_FATAL.contains(code)) {
        return Err(mismatch);
    }
    let segments = field(file, 1).and_then(Value::as_array).ok_or(mismatch)?;
    let [segment] = segments.as_slice() else {
        return Err(mismatch);
    };
    let canonical = field(segment, 14).ok_or(mismatch)?;
    let claimed = field(canonical, 0).and_then(Value::as_bool) == Some(true);
    let verified = |at| field(canonical, at).and_then(tag) == Some(1);
    let intact = field(segment, 8).and_then(uint) == Some(1);
    let complete = field(file, 4).and_then(tag) == Some(1);
    let file_digest = present_digest(field(file, 3)).ok_or(mismatch)?;
    if !(claimed && verified(1) && verified(2) && intact && complete)
        || present_digest(field(segment, 15)) != Some(file_digest)
    {
        return Err(mismatch);
    }
    Ok(file_digest)
}

/// The codes of every finding of the `file_result` `file`: of the file, of its segments and of
/// their frames.
fn all_findings(file: &Value) -> Vec<u64> {
    let mut lists = vec![field(file, 2)];
    for segment in field(file, 1)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        lists.push(field(segment, 17));
        for frame in field(segment, 16)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            lists.push(field(frame, 10));
        }
    }
    lists
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|finding| field(finding, 0).and_then(uint))
        .collect()
}

fn field(value: &Value, at: usize) -> Option<&Value> {
    value.as_array().and_then(|fields| fields.get(at))
}

fn uint(value: &Value) -> Option<u64> {
    value
        .as_integer()
        .and_then(|number| u64::try_from(number).ok())
}

fn tag(value: &Value) -> Option<u64> {
    field(value, 0).and_then(uint)
}

/// The digest of an `option(digest)` that is present, `[2, digest]`.
fn present_digest(value: Option<&Value>) -> Option<[u8; 32]> {
    let value = value?;
    if tag(value) != Some(2) {
        return None;
    }
    field(value, 1)
        .and_then(Value::as_bytes)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
}
