// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A query for the rows of one graph (P7 section 3.9, steps THE DICTIONARY, THE FRAMES OF THE
//! TARGET, FETCH, SUPPRESSION and ANSWER for the target `graph`).

use std::collections::{BTreeMap, HashSet};

use super::{
    answer::{AnswerItem, ItemValue, ItemVisibility, QueryTarget, RangeReason},
    bytes::{Fault, CAPACITY, HEX_DIGITS},
    dictionary::{Dictionary, Line, Term},
    index::DirectoryEntry,
    records::{decode_suppression, fold, Frame},
    rows::{decode_rows, RowKind, SourceRow},
    Proc,
};
use crate::v2::rdf::{decode_terms, Direction, TermsFault};

/// The frame type `terms`.
const TERMS: u64 = 1;
/// The frame type `suppress`.
const SUPPRESS: u64 = 7;

/// The rows of a part of a range that are assigned to one frame.
struct Assigned {
    first_row: u64,
    remaining: u64,
}

/// A row of the answer with the line that it resolves to.
struct Fetched {
    item: AnswerItem,
    line: Line,
}

/// What the steps that read the target keep.
struct Target {
    dictionary: Dictionary,
    formed: u64,
    /// For each covered `terms` frame, its ordinary position and the ids that the dictionary has
    /// once it is read.
    next_at: Vec<(u64, u64)>,
}

impl Target {
    /// The ids that the covered `terms` frames before the frame at ordinary position `position`
    /// reserve.
    fn ids_before(&self, position: u64) -> u64 {
        let at = self.next_at.partition_point(|&(frame, _)| frame < position);
        at.checked_sub(1).map_or(0, |index| self.next_at[index].1)
    }
}

/// Answer a query for the rows of one graph.
pub(super) fn fetch(proc: &mut Proc<'_, '_>) -> Result<Vec<AnswerItem>, Fault> {
    let mut target = Target {
        dictionary: Dictionary::default(),
        formed: 0,
        next_at: Vec::new(),
    };
    read_dictionary(proc, &mut target)?;
    let kept = kept_entries(proc, &target)?;
    let rows = fetch_rows(proc, &target, &kept)?;
    apply_suppression(proc, &mut target, rows)
}

/// Step THE DICTIONARY: every covered `terms` frame, read whole and verified locally, in item order.
fn read_dictionary(proc: &mut Proc<'_, '_>, target: &mut Target) -> Result<(), Fault> {
    let positions = proc
        .index
        .as_ref()
        .map_or_else(Vec::new, |index| index.frames_of_type(TERMS));
    for k in positions {
        let item = proc.item_of(k)?;
        let frame = proc.read_covered(item, TERMS)?;
        let terms = decode_terms(
            &frame.content,
            &frame.decoded,
            target.dictionary.next(),
            &mut target.formed,
            proc.formed_limit,
        )
        .map_err(|fault| match fault {
            TermsFault::Formed => CAPACITY,
            TermsFault::Malformed(_) => Fault::Stop(RangeReason::Payload),
        })?;
        target.dictionary.add(terms);
        target.next_at.push((k, target.dictionary.next()));
    }
    Ok(())
}

/// The first part of step THE FRAMES OF THE TARGET: the entries of `graph_directory` that name the
/// target graph.
fn kept_entries(proc: &Proc<'_, '_>, target: &Target) -> Result<Vec<DirectoryEntry>, Fault> {
    let QueryTarget::Graph(graph) = &proc.query.target else {
        return Ok(Vec::new());
    };
    let Some(index) = proc.index.as_ref() else {
        return Ok(Vec::new());
    };
    let named = graph
        .as_deref()
        .and_then(|text| target.dictionary.lookup_iri(text));
    let kept: Vec<DirectoryEntry> = index
        .directory
        .iter()
        .filter(|entry| match (graph, entry.named) {
            (None, None) => true,
            (Some(_), Some(id)) => named.is_some() && target.dictionary.resolved_id(id) == named,
            _ => false,
        })
        .cloned()
        .collect();
    for range in kept.iter().flat_map(|entry| &entry.ranges) {
        if range.first_frame >= index.frame_count
            || index.type_of(range.first_frame) != Some(range.frame_type)
        {
            return Err(Fault::Stop(RangeReason::IndexClaims));
        }
    }
    Ok(kept)
}

/// Whether the row is a row of the target graph by its own graph.
fn in_target(proc: &Proc<'_, '_>, target: &Target, row: &SourceRow) -> bool {
    let graph = if row.kind == RowKind::EmptyGraph {
        Some(row.a)
    } else {
        row.graph
    };
    match (&proc.query.target, graph) {
        (QueryTarget::Graph(None), graph) => graph.is_none(),
        (QueryTarget::Graph(Some(text)), Some(id)) => {
            let want = target.dictionary.lookup_iri(text);
            want.is_some() && target.dictionary.resolved_id(id) == want
        }
        _ => false,
    }
}

/// The plain JSON text of a string.
fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                let code = usize::from(control as u8);
                out.push_str("\\u00");
                out.push(char::from(HEX_DIGITS[code >> 4]));
                out.push(char::from(HEX_DIGITS[code & 15]));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// The plain JSON form of the term of the pool with index `index`.
fn plain(dictionary: &Dictionary, index: usize) -> String {
    match dictionary.term(index) {
        Term::Iri(text) => format!("{{\"iri\":{}}}", quote(text)),
        Term::Blank(label) => format!("{{\"blank\":{}}}", quote(label)),
        Term::Typed(lexical, datatype) => format!(
            "{{\"literal\":{},\"datatype\":{}}}",
            quote(lexical),
            quote(datatype)
        ),
        Term::Language(lexical, language, direction) => {
            let direction = match direction {
                None => String::new(),
                Some(Direction::Ltr) => ",\"direction\":\"ltr\"".to_owned(),
                Some(Direction::Rtl) => ",\"direction\":\"rtl\"".to_owned(),
            };
            format!(
                "{{\"literal\":{},\"language\":{}{direction}}}",
                quote(lexical),
                quote(language)
            )
        }
        Term::Triple([subject, predicate, object]) => format!(
            "{{\"triple\":[{},{},{}]}}",
            plain(dictionary, *subject),
            plain(dictionary, *predicate),
            plain(dictionary, *object)
        ),
    }
}

/// The value that the row delivers with its item: its typed line.
fn row_value(dictionary: &Dictionary, line: &Line) -> ItemValue {
    let term = |index: usize| plain(dictionary, index);
    let graph = line
        .graph
        .map_or_else(|| "null".to_owned(), |graph| plain(dictionary, graph));
    let (kind, terms) = match line.kind {
        RowKind::Quad => (
            "quad",
            vec![term(line.a), term(line.b), term(line.c), graph],
        ),
        RowKind::ReifierBinding => ("reifier_binding", vec![term(line.a), term(line.b), graph]),
        RowKind::Annotation => (
            "annotation",
            vec![term(line.a), term(line.b), term(line.c), graph],
        ),
        RowKind::EmptyGraph => ("empty_graph", vec![term(line.a)]),
    };
    ItemValue::Row {
        kind,
        terms,
        count: line.count,
    }
}

/// Steps THE FRAMES OF THE TARGET and FETCH for a graph: the frames that the kept ranges name, read
/// whole in ascending item order, and the rows of each that the rules of P3 make lines.
fn fetch_rows(
    proc: &mut Proc<'_, '_>,
    target: &Target,
    kept: &[DirectoryEntry],
) -> Result<Vec<Fetched>, Fault> {
    let contradiction = Fault::Stop(RangeReason::Contradiction);
    let payload = Fault::Stop(RangeReason::Payload);
    let mut pending: BTreeMap<u64, Vec<Assigned>> = BTreeMap::new();
    for range in kept.iter().flat_map(|entry| &entry.ranges) {
        pending
            .entry(range.first_frame)
            .or_default()
            .push(Assigned {
                first_row: range.first_row,
                remaining: range.row_count,
            });
    }
    let mut rows = Vec::new();
    while let Some((k, segments)) = pending.pop_first() {
        let kind = proc.type_at(k)?;
        let item = proc.item_of(k)?;
        let frame = proc.read_covered(item, kind)?;
        let decoded = decode_rows(kind, &frame.content, &frame.decoded, &|id| {
            target.dictionary.alike(id)
        })
        .map_err(|_| payload)?;
        let count = decoded.len() as u64;
        let mut assigned = HashSet::new();
        for segment in segments {
            if segment.first_row >= count {
                return Err(contradiction);
            }
            let taken = segment.remaining.min(count - segment.first_row);
            for row in segment.first_row..segment.first_row + taken {
                if !assigned.insert(row) {
                    return Err(contradiction);
                }
            }
            if segment.remaining > taken {
                let next = proc
                    .index
                    .as_ref()
                    .and_then(|index| index.next_of_type(k, kind))
                    .ok_or(contradiction)?;
                pending.entry(next).or_default().push(Assigned {
                    first_row: 0,
                    remaining: segment.remaining - taken,
                });
            }
        }
        let actual: HashSet<u64> = decoded
            .iter()
            .enumerate()
            .filter(|(_, row)| in_target(proc, target, row))
            .map(|(index, _)| index as u64)
            .collect();
        if actual != assigned {
            return Err(contradiction);
        }
        let next = target.ids_before(k);
        for (index, source) in decoded.iter().enumerate() {
            if !actual.contains(&(index as u64)) {
                continue;
            }
            let Some(line) = target.dictionary.line(source, next) else {
                continue;
            };
            rows.push(Fetched {
                item: AnswerItem {
                    position: item as u64,
                    member: None,
                    index: index as u64,
                    by_reference: source
                        .ids()
                        .into_iter()
                        .any(|id| target.dictionary.by_reference(id)),
                    visibility: None,
                    value: row_value(&target.dictionary, &line),
                },
                line,
            });
        }
    }
    rows.sort_by_key(|row| (row.item.position, row.item.index));
    Ok(rows)
}

/// Step SUPPRESSION and ANSWER.
fn apply_suppression(
    proc: &mut Proc<'_, '_>,
    target: &mut Target,
    rows: Vec<Fetched>,
) -> Result<Vec<AnswerItem>, Fault> {
    let (lines, mut items): (Vec<Line>, Vec<AnswerItem>) =
        rows.into_iter().map(|row| (row.line, row.item)).unzip();
    if !proc.query.suppression {
        return Ok(items);
    }
    let positions = proc
        .index
        .as_ref()
        .map_or_else(Vec::new, |index| index.frames_of_type(SUPPRESS));
    let mut frames = Vec::new();
    for k in positions {
        let item = proc.item_of(k)?;
        let frame = proc.read_covered(item, SUPPRESS)?;
        let entries = decode_suppression(&frame.content, &frame.decoded)
            .map_err(|_| Fault::Stop(RangeReason::Payload))?;
        frames.push(Frame {
            term_limit: target.ids_before(k + 1),
            entries,
        });
    }
    let folded = if frames.iter().all(|frame| frame.entries.is_empty()) {
        None
    } else {
        Some(fold(&mut target.dictionary, &frames, &lines))
    };
    let Some(folded) = folded.filter(|folded| folded.any) else {
        for item in &mut items {
            item.visibility = Some(ItemVisibility::Visible);
        }
        return Ok(items);
    };
    if folded.by_reference || items.iter().any(|item| item.by_reference) {
        return Err(Fault::Stop(RangeReason::Value));
    }
    for (item, hidden) in items.iter_mut().zip(folded.hidden) {
        item.visibility = Some(if hidden {
            ItemVisibility::Hidden
        } else {
            ItemVisibility::Visible
        });
    }
    Ok(items)
}
