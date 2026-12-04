// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Calls, certificates and the fixing of a call (L1 section 6): the entries of a fixing, its
//! order, its logical size and the positions of the nodes it fixes.

use std::{cmp::Ordering, collections::BTreeSet};

use super::{input::Input, partition::Component};

/// The fixed-size part of a certificate's logical size (L1 8.6, CERTIFICATE).
pub(crate) const CERTIFICATE_FIXED_SIZE: u128 = 24;
/// The fixed-size part of an entry's logical size (L1 8.6, ENTRY).
pub(crate) const ENTRY_FIXED_SIZE: u128 = 8;

/// An entry of a certificate (L1 6.3 item 3): the largest path position among its blank
/// occurrences, then the encoding of the fully fixed masked line.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Entry {
    pub(crate) maximum: u64,
    pub(crate) encoded: Vec<u8>,
}

/// A call of the result path or of a search: its fixed nodes in path order, its entries, its
/// nested calls in order (L1 6.3 and 6.4), its smallest source identifier and its logical size.
#[derive(Debug)]
pub(crate) struct Call {
    pub(crate) fixed: Vec<usize>,
    pub(crate) entries: Vec<Entry>,
    pub(crate) nested: Vec<Call>,
    pub(crate) smallest: usize,
    pub(crate) weight: u128,
    /// REFINE of the fresh top or chosen individualization on this result path.
    pub(crate) refinement_units: u128,
    /// FIX of this call, including the split of its remainder.
    pub(crate) fix_units: u128,
    /// The size of the target cell when the call takes rule 3, else zero (L1 7.7, `target_sizes`).
    pub(crate) target_size: u64,
    /// The number of attaining children when the call takes rule 3, else zero (L1 7.7,
    /// `attaining`).
    pub(crate) attaining: u64,
}

// A completed path can nest as deeply as the input has nodes (L1 6.6).
impl Drop for Call {
    fn drop(&mut self) {
        let mut pending = std::mem::take(&mut self.nested);
        while let Some(mut call) = pending.pop() {
            pending.append(&mut call.nested);
        }
    }
}

impl Call {
    /// The prefix that the certificate order compares before its nested calls (L1 6.3 item 5).
    pub(crate) fn prefix(&self) -> (usize, &[Entry]) {
        (self.fixed.len(), self.entries.as_slice())
    }

    /// The nodes in path order: each call's fixed nodes, in preorder (L1 7.7).
    pub(crate) fn ordered_nodes(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut pending = vec![self];
        while let Some(call) = pending.pop() {
            out.extend(call.fixed.iter().copied());
            pending.extend(call.nested.iter().rev());
        }
        out
    }

    /// Feed the certificate encoding (L1 7.8) to `hasher` in preorder, without recursion.
    pub(crate) fn encode_into(&self, hasher: &mut blake3::Hasher) {
        let mut pending = vec![self];
        while let Some(call) = pending.pop() {
            hasher.update(&(call.fixed.len() as u64).to_be_bytes());
            hasher.update(&(call.entries.len() as u64).to_be_bytes());
            for entry in &call.entries {
                hasher.update(&entry.maximum.to_be_bytes());
                hasher.update(&entry.encoded);
            }
            hasher.update(&(call.nested.len() as u64).to_be_bytes());
            pending.extend(call.nested.iter().rev());
        }
    }
}

/// The certificate order of L1 6.3, compared without recursion. Certificates compare by the
/// prefix `(s, E)` first and then by their nested certificates in order, a missing nested
/// certificate comparing smaller.
pub(crate) fn compare(left: &Call, right: &Call) -> Ordering {
    let mut stack: Vec<std::vec::IntoIter<(Option<&Call>, Option<&Call>)>> =
        vec![vec![(Some(left), Some(right))].into_iter()];
    while let Some(frame) = stack.last_mut() {
        let Some(pair) = frame.next() else {
            stack.pop();
            continue;
        };
        match pair {
            (Some(lhs), Some(rhs)) => {
                match lhs.prefix().cmp(&rhs.prefix()) {
                    Ordering::Equal => {}
                    other => return other,
                }
                if !lhs.nested.is_empty() || !rhs.nested.is_empty() {
                    let length = lhs.nested.len().max(rhs.nested.len());
                    let children: Vec<_> = (0..length)
                        .map(|index| (lhs.nested.get(index), rhs.nested.get(index)))
                        .collect();
                    stack.push(children.into_iter());
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => {}
        }
    }
    Ordering::Equal
}

/// The order of nested calls: by certificate, then by smallest source identifier (L1 6.4, M2).
pub(crate) fn compare_nested(left: &Call, right: &Call) -> Ordering {
    compare(left, right).then(left.smallest.cmp(&right.smallest))
}

/// The positions of the nodes fixed by the calls on the current path (L1 6.2).
#[derive(Debug)]
pub(crate) struct Positions {
    slots: Vec<Option<u64>>,
    count: u64,
}

impl Positions {
    pub(crate) fn new(nodes: usize) -> Self {
        Self {
            slots: vec![None; nodes],
            count: 0,
        }
    }

    /// The path position of a fixed node.
    pub(crate) fn get(&self, node: usize) -> Option<u64> {
        self.slots.get(node).copied().flatten()
    }

    /// The number of nodes fixed on the current path.
    pub(crate) fn count(&self) -> u64 {
        self.count
    }

    /// Give the nodes `fixed` the next path positions, in order.
    pub(crate) fn push(&mut self, fixed: &[usize]) {
        let start = self.count;
        for (index, &node) in fixed.iter().enumerate() {
            if let Some(slot) = self.slots.get_mut(node) {
                *slot = Some(start + index as u64);
            }
        }
        self.count += fixed.len() as u64;
    }

    /// Release the positions that [`Self::push`] gave to `fixed`.
    pub(crate) fn pop(&mut self, fixed: &[usize]) {
        for &node in fixed {
            if let Some(slot) = self.slots.get_mut(node) {
                *slot = None;
            }
        }
        self.count -= fixed.len() as u64;
    }
}

/// The sizes of one fixing (L1 8.1 (c), 8.6 items 5 and 6), formed before its entries.
#[derive(Debug)]
pub(crate) struct Plan {
    /// The FIX units: removed vertices and removed incidences, plus one per entry formed.
    pub(crate) fix_units: u128,
    /// The encoded length of each entry, in the order of the lines.
    pub(crate) entry_lengths: Vec<u128>,
    /// The free remainder: its nodes and lines, or zero when no node is free.
    pub(crate) remainder: u128,
}

impl Plan {
    /// The units of the entries (L1 8.1 (d)): one unit and one unit per 8 bytes of each entry.
    pub(crate) fn entry_units(&self) -> u128 {
        self.entry_lengths
            .iter()
            .map(|length| 1 + length.div_ceil(8))
            .sum()
    }
}

/// Size a fixing of `component` whose nodes `fixed` have just been given positions (L1 8.6 item
/// 5). The positions of the ancestors are those of `positions`.
pub(crate) fn plan(
    input: &Input,
    component: &Component,
    positions: &Positions,
    fixed: &[usize],
) -> Plan {
    let removed: BTreeSet<usize> = fixed.iter().copied().collect();
    let mut units = fixed.len() as u128;
    let mut entry_lengths = Vec::new();
    for cell in &component.lines {
        for &line in cell {
            let nodes = input.line_nodes(line);
            units += nodes.iter().filter(|node| removed.contains(node)).count() as u128;
            if nodes.iter().all(|&node| positions.get(node).is_some()) {
                let (length, occurrences) = input.free_size(line);
                entry_lengths.push(length + 8 * occurrences);
                units += 1;
            }
        }
    }
    // INVARIANT: the fixed nodes are singleton cells of this component, so the cells hold at
    // least as many nodes and lines as are removed or placed in entries.
    let free = (component.nodes.iter().map(BTreeSet::len).sum::<usize>())
        .saturating_sub(fixed.len()) as u128;
    let lines = (component.lines.iter().map(BTreeSet::len).sum::<usize>())
        .saturating_sub(entry_lengths.len()) as u128;
    Plan {
        fix_units: units,
        entry_lengths,
        remainder: if free > 0 { free + lines } else { 0 },
    }
}

/// Form the entries of a fixing (L1 6.3 items 2 and 3), sorted, with the FIX units of the entries
/// and removed incidences. The positions of the fixed nodes must already be pushed.
pub(crate) fn entries(
    input: &Input,
    component: &Component,
    positions: &Positions,
    fixed: &[usize],
) -> (Vec<Entry>, u128) {
    let removed: BTreeSet<usize> = fixed.iter().copied().collect();
    let mut found = Vec::new();
    let mut units = fixed.len() as u128;
    for cell in &component.lines {
        for &line in cell {
            let nodes = input.line_nodes(line);
            units += nodes.iter().filter(|node| removed.contains(node)).count() as u128;
            let maximum = nodes
                .iter()
                .map(|&node| positions.get(node))
                .try_fold(0_u64, |best, position| {
                    position.map(|position| best.max(position))
                });
            if let Some(maximum) = maximum {
                found.push(Entry {
                    maximum,
                    encoded: input.mask(line, &|node| positions.get(node)),
                });
                units += 1;
            }
        }
    }
    found.sort();
    (found, units)
}

/// The logical size of a certificate (L1 8.6, CERTIFICATE): its fixed part, its entries and the
/// logical sizes of its nested certificates.
pub(crate) fn certificate_weight(
    entries: &[Entry],
    nested_weights: impl IntoIterator<Item = u128>,
) -> u128 {
    CERTIFICATE_FIXED_SIZE
        + entries
            .iter()
            .map(|entry| ENTRY_FIXED_SIZE + entry.encoded.len() as u128)
            .sum::<u128>()
        + nested_weights.into_iter().sum::<u128>()
}
