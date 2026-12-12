// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The claims of an index that the covered frames give (P5 4.1): the type runs, the graph
//! directory, the per-predicate row counts and the pack members. The writer states them and the
//! reader compares them (P5 4.3), so both take them from this one derivation.

mod rows;

use std::collections::BTreeMap;

use ciborium::value::Value;

use super::{
    attachments::{decode_pack, BLOB, PACK},
    Decoder, HeaderError, MalformedReason,
};

type Digest = [u8; 32];

/// The claims of the ordinary frames that were added, in order.
#[derive(Default)]
pub(super) struct CoveredClaims {
    pub(super) count: u64,
    types: Vec<(u64, u64)>,
    graphs: BTreeMap<Option<u64>, Vec<GraphRange>>,
    last_range: [Option<(Option<u64>, usize)>; 4],
    pub(super) predicates: BTreeMap<u64, u64>,
    members: Vec<(Digest, u64, u64)>,
}

struct GraphRange {
    frame_type: u64,
    first_frame: u64,
    first_row: u64,
    rows: u64,
}

pub(super) fn record<const N: usize>(fields: [Value; N]) -> Value {
    Value::Array(Vec::from(fields))
}

pub(super) fn integers<const N: usize>(fields: [u64; N]) -> Value {
    record(fields.map(Value::from))
}

pub(super) fn digest(bytes: Digest) -> Value {
    Value::Bytes(bytes.to_vec())
}

impl CoveredClaims {
    /// Add the next ordinary frame of `frame_type` with its `content` and its decoded `payload`.
    ///
    /// # Errors
    ///
    /// Returns the malformation of the rows or of the pack directory that the claims read.
    pub(super) fn add(
        &mut self,
        frame_type: u64,
        content: &[u8],
        payload: &[u8],
    ) -> Result<(), HeaderError> {
        match frame_type {
            2..=5 => self.add_rows(frame_type, content, payload)?,
            PACK => self.add_pack(content, payload)?,
            _ => {}
        }
        if let Some((_, run)) = self
            .types
            .last_mut()
            .filter(|(code, _)| *code == frame_type)
        {
            *run += 1;
        } else {
            self.types.push((frame_type, 1));
        }
        self.count += 1;
        Ok(())
    }

    /// Count a covered frame whose claims cannot be read.
    pub(super) fn skip(&mut self) {
        self.count += 1;
    }

    pub(super) fn type_runs(&self) -> Value {
        Value::Array(
            self.types
                .iter()
                .map(|&(code, run)| integers([code, run]))
                .collect(),
        )
    }

    /// P5 counts accepted quad rows by predicate before combining duplicate lines.
    pub(super) fn statistics(&self, lines: u64, records: u64, blank_nodes: u64) -> Value {
        let predicates = self
            .predicates
            .iter()
            .map(|(&id, &rows)| integers([id, rows]));
        record([
            Value::from(lines),
            Value::from(records),
            Value::from(blank_nodes),
            Value::Array(predicates.collect()),
        ])
    }

    pub(super) fn graph_directory(&self) -> Value {
        Value::Array(
            self.graphs
                .iter()
                .map(|(graph, ranges)| {
                    let name = graph.map_or_else(|| integers([1]), |id| integers([2, id]));
                    let ranges = ranges.iter().map(|range| {
                        integers([
                            range.frame_type,
                            range.first_frame,
                            range.first_row,
                            range.rows,
                        ])
                    });
                    record([name, Value::Array(ranges.collect())])
                })
                .collect(),
        )
    }

    pub(super) fn pack_members(&self) -> Value {
        let mut members = self.members.clone();
        members.sort_unstable();
        Value::Array(
            members
                .into_iter()
                .map(|(unit, position, index)| {
                    record([digest(unit), Value::from(position), Value::from(index)])
                })
                .collect(),
        )
    }

    fn add_pack(&mut self, content: &[u8], payload: &[u8]) -> Result<(), HeaderError> {
        for (index, member) in decode_pack(content, payload)?.into_iter().enumerate() {
            if member.kind <= BLOB {
                self.members
                    .push((member.reference.digest, self.count, index as u64));
            }
        }
        Ok(())
    }
}

fn checked_sum(cursor: &Decoder<'_>, sum: u64, value: u64) -> Result<u64, HeaderError> {
    sum.checked_add(value)
        .ok_or_else(|| cursor.error(MalformedReason::OutOfRange))
}

fn require_end(cursor: &Decoder<'_>) -> Result<(), HeaderError> {
    if cursor.offset == cursor.bytes.len() {
        Ok(())
    } else {
        Err(cursor.error(MalformedReason::WrongLength))
    }
}
