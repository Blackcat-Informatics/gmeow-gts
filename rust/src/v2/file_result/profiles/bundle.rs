// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of PF-bundle (section 6) over the nested-file terms of the fold of the whole file,
//! and the nested reads that checks `4` and `5` judge (section 4): the tree of the nested files,
//! read by ascending depth and, within one depth, in ascending order of the encoded blob name,
//! each distinct blob once, under the allowance that the outer read and all its nested reads
//! share.
//!
//! The results of the nested reads decide the findings of the outer result, which carries none of
//! their findings, and are delivered as the list `nested_results` beside it: each is encoded
//! again over the finished tree, so that its profile checks are those that they give once every
//! nested read has been made (PF-bundle-12).

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

use ciborium::value::Value;

use super::{super::units, file_fold, graph, reporting_segment, Whole, BUNDLE};
use crate::v2::{
    file_result::{encode, Claim, ResultCapacity, ResultError, Writer},
    rdf::BlobName,
    reader::{read_wire_with_inputs, ReadCapacity, WireRead},
    signature::KeyInputs,
};

/// The number of checks that PF-bundle defines.
pub(super) const CHECKS: u64 = 5;

/// The class of a nested-file term (PF-bundle section 2).
const NESTED_FILE: &str = "https://w3id.org/gts/pf/bundle#NestedFile";
/// The depth `Dmax` and the size `Smax` (PF-bundle section 3).
const DEPTH: u64 = 4;
const SIZE: u64 = 1 << 32;
/// The codes of the findings `undelimitable_input`, `torn_tail`, `read_failed` and
/// `exceeds_capacity` (P2, section 6.1).
const UNDELIMITABLE_INPUT: u64 = 8;
const TORN_TAIL: u64 = 9;
const READ_FAILED: u64 = 10;
const EXCEEDS_CAPACITY: u64 = 20;

/// What a nested read takes of the outer read (PF-bundle section 4, THE NESTED READ): the claim,
/// the capacity and the key inputs of the outer read.
pub(in crate::v2::file_result) struct Outer<'o> {
    pub(in crate::v2::file_result) claim: &'o Claim,
    pub(in crate::v2::file_result) capacity: &'o ResultCapacity,
    pub(in crate::v2::file_result) keys: &'o KeyInputs<'o>,
    /// The finished tree, for the second encoding of a nested result; `None` for the outer read,
    /// which builds it.
    pub(in crate::v2::file_result) tree: Option<&'o BTreeMap<Vec<u8>, Node>>,
    /// Where the outer read leaves the encoded records of `nested_results`, in their order.
    pub(in crate::v2::file_result) delivered: &'o RefCell<Vec<Vec<u8>>>,
}

/// What the facts of the fold say of one nested-file term, before any nested read: the first of
/// the checks `1` to `3` that it fails, or the name of its bound blob.
#[derive(Clone, Copy, Debug)]
enum Term {
    /// Check `1` fails.
    Binding,
    /// Check `2` fails for the bound blob.
    Size(BlobName),
    /// Check `3` fails for the bound blob.
    Unavailable(BlobName),
    /// The bound blob has no verified declaration and some refused or not run: the term is judged
    /// by checks `1` and `2` only (PF-bundle-15).
    Unchecked(BlobName),
    /// The bytes of the bound blob are rebuilt: it is read.
    Readable(BlobName),
}

impl Term {
    /// The bound blob of a term that passes check `1`: its nested file.
    fn name(self) -> Option<BlobName> {
        match self {
            Self::Binding => None,
            Self::Size(name)
            | Self::Unavailable(name)
            | Self::Unchecked(name)
            | Self::Readable(name) => Some(name),
        }
    }
}

/// The deterministic encoding `E(name)` of a blob name, by which the reads of one depth are
/// ordered (PF-bundle section 4, THE ORDER OF THE NESTED READS).
fn encoded(name: BlobName) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(2)?;
    writer.uint(name.0);
    writer.bytes(&name.1)?;
    Ok(writer.0)
}

/// The nested-file terms of the fold of `whole`, each judged by the facts of the fold.
fn terms(whole: &Whole<'_>) -> Vec<Term> {
    let graph = &whole.graph;
    graph
        .nodes_of(graph.iri(NESTED_FILE))
        .into_iter()
        .map(|term| {
            let mut bound = graph.bindings().iter().filter(|&&(bound, _)| bound == term);
            let (Some(&(_, Some(name))), None) = (bound.next(), bound.next()) else {
                return Term::Binding;
            };
            let entry = whole.projection.blobs().get(&name);
            if entry.is_some_and(|entry| entry.length > SIZE) {
                return Term::Size(name);
            }
            if !entry.is_some_and(|entry| entry.present) {
                return Term::Unavailable(name);
            }
            let state = whole.blobs.get(&name.1).copied().unwrap_or_default();
            match (state.verified, state.unchecked) {
                (true, _) => Term::Readable(name),
                (false, true) => Term::Unchecked(name),
                (false, false) => Term::Unavailable(name),
            }
        })
        .collect()
}

/// The rebuilt bytes of the blob `name` of the read of `whole`, from the units of its first
/// verified declaration.
fn bytes(whole: &Whole<'_>, name: BlobName) -> Result<Vec<u8>, ResultError> {
    let missing =
        ResultError::Unsupported("the bytes of a verified blob that the read did not keep");
    let Some(parts) = whole.totals.kept.get(&name.1) else {
        return Err(missing);
    };
    let mut bytes = Vec::new();
    for (ordinal, location) in parts {
        let part = whole
            .read
            .segments
            .get(*ordinal)
            .and_then(|segment| units::unit_bytes(segment, location))
            .ok_or(missing.clone())?;
        bytes.extend_from_slice(part);
    }
    Ok(bytes)
}

/// The seven values that the outer read and all its nested reads share (PF-bundle section 4, THE
/// SHARED ALLOWANCE): what remains of each once the reads made so far have used theirs.
#[derive(Clone, Copy, Debug)]
struct Allowance {
    items: u64,
    decoded_bytes: u64,
    rebuilt_bytes: u64,
    formed_bytes: u64,
    labelled_bytes: u64,
    labelling_units: u64,
    cryptographic_units: u64,
}

impl Allowance {
    /// Take off what the read `read`, whose encoding kept `totals`, used.
    fn spend(&mut self, read: &WireRead<'_>, totals: &super::Totals) {
        let usage = read.usage;
        self.items = self.items.saturating_sub(usage.items);
        self.decoded_bytes = self.decoded_bytes.saturating_sub(usage.decoded_bytes);
        self.labelled_bytes = self.labelled_bytes.saturating_sub(usage.labelled_bytes);
        self.labelling_units = self.labelling_units.saturating_sub(usage.labelling_units);
        self.cryptographic_units = self
            .cryptographic_units
            .saturating_sub(usage.cryptographic_units);
        self.rebuilt_bytes = self.rebuilt_bytes.saturating_sub(totals.values.charged());
        self.formed_bytes = self.formed_bytes.saturating_sub(totals.formed());
    }

    /// The capacity of a nested read: the outer capacity with the seven shared values replaced by
    /// what remains of them (PF-bundle-14).
    fn capacity(self, outer: &ResultCapacity) -> ResultCapacity {
        ResultCapacity {
            read: ReadCapacity {
                items_per_read: self.items,
                decoded_bytes_per_read: self.decoded_bytes,
                labelled_bytes_per_read: self.labelled_bytes,
                labelling_units: self.labelling_units,
                formed_bytes_per_read: self.formed_bytes,
                rebuilt_bytes_per_read: self.rebuilt_bytes,
                ..outer.read
            },
            cryptographic_units: self.cryptographic_units,
            rebuilt_bytes_per_read: self.rebuilt_bytes,
            formed_bytes_per_read: self.formed_bytes,
        }
    }
}

/// One nested file of the tree: the depth it has and, when it is read, what its read gives.
#[derive(Debug)]
pub(in crate::v2::file_result) struct Node {
    depth: u64,
    read: Option<Read>,
}

/// What the nested read of one file gives the checks of the outer file.
#[derive(Debug)]
struct Read {
    /// The blob name of the nested file, and its bytes.
    name: BlobName,
    bytes: Vec<u8>,
    /// The capacity that its read was made with: what remained of the shared allowance.
    capacity: ResultCapacity,
    /// The read fails the condition of check `4`.
    not_a_file: bool,
    /// The result holds a finding `exceeds_capacity`.
    limited: bool,
    /// The nested files of the file, by their encoded names: none when it fails the condition of
    /// check `4` or declares no PF-bundle.
    children: Vec<Vec<u8>>,
}

/// The nested files of one depth that are still to be read, by their encoded names in ascending
/// order, each with its name and its bytes once some file of the depth above can rebuild them.
type Level = BTreeMap<Vec<u8>, (BlobName, Option<Vec<u8>>)>;

/// Add the nested files of the terms `terms` of the read of `whole` to the level `next`, except
/// those already in `tree`, taking the bytes of each that is readable and still has none.
fn enqueue(
    whole: &Whole<'_>,
    terms: &[Term],
    tree: &BTreeMap<Vec<u8>, Node>,
    next: &mut Level,
) -> Result<Vec<Vec<u8>>, ResultError> {
    let mut children = Vec::new();
    for term in terms {
        let Some(name) = term.name() else {
            continue;
        };
        let key = encoded(name)?;
        children.push(key.clone());
        if tree.contains_key(&key) {
            continue;
        }
        let (_, held) = next.entry(key).or_insert((name, None));
        if held.is_none() {
            if let Term::Readable(name) = term {
                *held = Some(bytes(whole, *name)?);
            }
        }
    }
    Ok(children)
}

/// The tree of the nested files of the outer read of `whole`: every nested file that a read file
/// binds, at the smallest depth at which it is bound, each read once in the order of PF-bundle-12
/// under the shared allowance.
fn tree(
    whole: &Whole<'_>,
    terms: &[Term],
    outer: &Outer<'_>,
) -> Result<BTreeMap<Vec<u8>, Node>, ResultError> {
    let capacity = outer.capacity;
    let mut allowance = Allowance {
        items: capacity.read.items_per_read,
        decoded_bytes: capacity.read.decoded_bytes_per_read,
        rebuilt_bytes: capacity.rebuilt_bytes_per_read,
        formed_bytes: capacity.formed_bytes_per_read,
        labelled_bytes: capacity.read.labelled_bytes_per_read,
        labelling_units: capacity.read.labelling_units,
        cryptographic_units: capacity.cryptographic_units,
    };
    allowance.spend(whole.read, whole.totals);
    let mut tree: BTreeMap<Vec<u8>, Node> = BTreeMap::new();
    let mut level = Level::new();
    enqueue(whole, terms, &tree, &mut level)?;
    for depth in 1..=DEPTH {
        let mut next = Level::new();
        for (key, (name, held)) in std::mem::take(&mut level) {
            if tree.contains_key(&key) {
                continue;
            }
            let read = match held {
                Some(bytes) => Some(nested(
                    bytes,
                    name,
                    depth,
                    outer,
                    &mut allowance,
                    &tree,
                    &mut next,
                )?),
                None => None,
            };
            tree.insert(key, Node { depth, read });
        }
        level = next;
    }
    for key in level.into_keys() {
        tree.entry(key).or_insert(Node {
            depth: DEPTH + 1,
            read: None,
        });
    }
    Ok(tree)
}

/// The nested read of `bytes`, the nested file `name` of depth `depth` (PF-bundle section 4, THE
/// NESTED READ), made with what remains of the shared allowance, which it then uses. The nested
/// files of a file that passes the condition of check `4` and declares PF-bundle join `next`.
///
/// # Errors
///
/// Returns [`ResultError::Nested`] when the read ends at a stop of the work budget or fails, and
/// the error of its encoding when the encoder does not decide its result.
fn nested(
    bytes: Vec<u8>,
    name: BlobName,
    depth: u64,
    outer: &Outer<'_>,
    allowance: &mut Allowance,
    tree: &BTreeMap<Vec<u8>, Node>,
    next: &mut Level,
) -> Result<Read, ResultError> {
    let capacity = allowance.capacity(outer.capacity);
    let read = read_wire_with_inputs(
        &bytes,
        capacity.read,
        outer.keys,
        capacity.cryptographic_units,
        None,
    )
    .map_err(|failure| ResultError::Nested {
        name,
        depth,
        failure,
    })?;
    let (result, totals) = encode(&read, outer.claim, &capacity, outer.keys, None)?;
    allowance.spend(&read, &totals);
    let (not_a_file, limited) = judge(&result)?;
    let mut children = Vec::new();
    if !not_a_file && reporting_segment(&read, BUNDLE).is_some() {
        let projection = file_fold(&read)?;
        let whole = Whole {
            graph: graph::Graph::new(&projection),
            projection: &projection,
            blobs: &totals.blobs,
            totals: &totals,
            read: &read,
            outer: None,
        };
        children = enqueue(&whole, &terms(&whole), tree, next)?;
    }
    Ok(Read {
        name,
        bytes,
        capacity,
        not_a_file,
        limited,
        children,
    })
}

/// What the `read_result` `result` of a nested read gives checks `4` and `5`: whether it fails the
/// condition of check `4` (a `file_result` not of tag `second_generation`, with no segment, with
/// `torn_tail`, `undelimitable_input` or `read_failed` among its findings, or with a segment whose
/// `header_identifier` is `absent`), and whether it holds a finding `exceeds_capacity` (P7 1.1).
fn judge(result: &[u8]) -> Result<(bool, bool), ResultError> {
    let value: Value = ciborium::de::from_reader(result).map_err(|_error| malformed())?;
    let file = field(&value, 6)?;
    if uint(field(file, 0)?)? != 2 {
        return Ok((true, false));
    }
    let segments = list(field(file, 1)?)?;
    let mut codes = codes_of(field(file, 2)?)?;
    let mut not_a_file = segments.is_empty()
        || codes
            .iter()
            .any(|code| matches!(*code, TORN_TAIL | UNDELIMITABLE_INPUT | READ_FAILED));
    for segment in segments {
        not_a_file |= list(field(segment, 4)?)?.len() == 1;
        for frame in list(field(segment, 16)?)? {
            codes.extend(codes_of(field(frame, 10)?)?);
        }
        codes.extend(codes_of(field(segment, 17)?)?);
    }
    Ok((not_a_file, codes.contains(&EXCEEDS_CAPACITY)))
}

/// A nested result that does not have the form of P7 1.1.
fn malformed() -> ResultError {
    ResultError::Unsupported("a nested read result that does not have its form")
}

/// The elements of the array `value`.
fn list(value: &Value) -> Result<&[Value], ResultError> {
    value.as_array().map(Vec::as_slice).ok_or_else(malformed)
}

/// The element at `index` of the array `value`.
fn field(value: &Value, index: usize) -> Result<&Value, ResultError> {
    list(value)?.get(index).ok_or_else(malformed)
}

/// The unsigned integer `value`.
fn uint(value: &Value) -> Result<u64, ResultError> {
    value
        .as_integer()
        .and_then(|integer| u64::try_from(integer).ok())
        .ok_or_else(malformed)
}

/// The codes of the list of findings `findings`.
fn codes_of(findings: &Value) -> Result<Vec<u64>, ResultError> {
    list(findings)?
        .iter()
        .map(|finding| uint(field(finding, 0)?))
        .collect()
}

/// Whether the tree below the nested file `key`, or the file itself, holds what `holds` finds in
/// a node: a nested read that does, or a nested file that does.
fn below(tree: &BTreeMap<Vec<u8>, Node>, key: &[u8], holds: impl Fn(&Node) -> bool) -> bool {
    let mut seen = BTreeSet::new();
    let mut pending = vec![key.to_vec()];
    while let Some(key) = pending.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(node) = tree.get(&key) else {
            continue;
        };
        if holds(node) {
            return true;
        }
        if let Some(read) = &node.read {
            pending.extend(read.children.iter().cloned());
        }
    }
    false
}

/// Encode the result of every nested read that the finished tree `tree` holds, over the tree, and
/// leave the records `[name, depth, read_result]` in `outer.delivered` by ascending depth and,
/// within a depth, by ascending encoded name. Each file is read again with the capacity that its
/// first read had, so that nothing is charged to the shared allowance a second time.
fn deliver(tree: &BTreeMap<Vec<u8>, Node>, outer: &Outer<'_>) -> Result<(), ResultError> {
    let mut order: Vec<(u64, &Vec<u8>, &Read)> = tree
        .iter()
        .filter_map(|(key, node)| node.read.as_ref().map(|read| (node.depth, key, read)))
        .collect();
    order.sort_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));
    let finished = Outer {
        claim: outer.claim,
        capacity: outer.capacity,
        keys: outer.keys,
        tree: Some(tree),
        delivered: outer.delivered,
    };
    let mut records = Vec::with_capacity(order.len());
    for (depth, key, read) in order {
        let wire = read_wire_with_inputs(
            &read.bytes,
            read.capacity.read,
            outer.keys,
            read.capacity.cryptographic_units,
            None,
        )
        .map_err(|failure| ResultError::Nested {
            name: read.name,
            depth,
            failure,
        })?;
        let (result, _) = encode(
            &wire,
            outer.claim,
            &read.capacity,
            outer.keys,
            Some(&finished),
        )?;
        let mut record = Writer::default();
        record.array(3)?;
        record.raw(key);
        record.uint(depth);
        record.raw(&result);
        records.push(record.0);
    }
    *outer.delivered.borrow_mut() = records;
    Ok(())
}

/// The checks `1` to `checks` of PF-bundle, as each failing check and the number of nested-file
/// terms for which it is the first failing check, in ascending order of check. The nested reads
/// are made only for an outer read: a nested read gives no finding of this profile.
///
/// # Errors
///
/// Returns [`ResultError::Nested`] when a nested read ends at a stop or fails, and the error of
/// the encoding of a nested read whose result the encoder does not decide.
pub(super) fn violations(whole: &Whole<'_>, checks: u64) -> Result<Vec<(u64, u64)>, ResultError> {
    let Some(outer) = whole.outer else {
        return Ok(Vec::new());
    };
    let terms = terms(whole);
    let built;
    let tree = if let Some(finished) = outer.tree {
        finished
    } else {
        built = tree(whole, &terms, outer)?;
        deliver(&built, outer)?;
        &built
    };
    let mut failed: BTreeMap<u64, u64> = BTreeMap::new();
    for term in terms {
        if let Some(check) = first_failure(term, tree)?.filter(|&check| check <= checks) {
            *failed.entry(check).or_default() += 1;
        }
    }
    Ok(failed.into_iter().collect())
}

/// The first of the checks `1` to `5` that the term `term` of the outer file fails, given the
/// tree of its nested reads. A term whose bound blob is not rebuilt is judged by checks `1` to `3`
/// alone, and one whose nested read, or a nested read in the tree below it, is capacity-limited
/// by checks `1` to `3` alone (PF-bundle-15).
fn first_failure(term: Term, tree: &BTreeMap<Vec<u8>, Node>) -> Result<Option<u64>, ResultError> {
    let name = match term {
        Term::Binding => return Ok(Some(1)),
        Term::Size(_) => return Ok(Some(2)),
        Term::Unavailable(_) => return Ok(Some(3)),
        Term::Unchecked(_) => return Ok(None),
        Term::Readable(name) => name,
    };
    let key = encoded(name)?;
    let Some(node) = tree.get(&key) else {
        // A file below the depth bound or one that fails check `4` has no nested files in the
        // tree: its nested result is judged by the nested files that it has there.
        return Ok(None);
    };
    let Some(read) = &node.read else {
        if node.depth > DEPTH {
            return Ok(Some(5));
        }
        return Err(ResultError::Unsupported(
            "a readable nested file of the outer file that was not read",
        ));
    };
    if below(tree, &key, |node| {
        node.read.as_ref().is_some_and(|read| read.limited)
    }) {
        return Ok(None);
    }
    if read.not_a_file {
        return Ok(Some(4));
    }
    Ok(below(tree, &key, |node| node.depth > DEPTH).then_some(5))
}
