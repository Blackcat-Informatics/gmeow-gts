// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Exact transposition tests of blank nodes (L1 7.10, TWINS) and the union of passed tests.

use std::collections::{BTreeMap, BTreeSet};

use super::input::Input;
/// A permutation of nodes that names only the nodes it moves (L1 8.3, step 5).
pub(crate) type Permutation = BTreeMap<usize, usize>;

/// The union of the transpositions that have passed. Each class is named by its least member
/// (L1 8.3, step 4), and a class is never undone.
#[derive(Debug, Default)]
pub(crate) struct TwinClasses {
    parent: BTreeMap<usize, usize>,
}

impl TwinClasses {
    pub(crate) fn representative(&self, node: usize) -> usize {
        let mut current = node;
        while let Some(&parent) = self.parent.get(&current) {
            current = parent;
        }
        current
    }

    pub(crate) fn join(&mut self, left: usize, right: usize) {
        let left_root = self.representative(left);
        let right_root = self.representative(right);
        if left_root != right_root {
            self.parent
                .insert(left_root.max(right_root), left_root.min(right_root));
        }
    }
}

/// The exact line-set index of one top component (L1 7.10, Lemma TW (a)).
pub(crate) struct TwinIndex<'a> {
    input: &'a Input,
    incident: BTreeMap<usize, BTreeSet<usize>>,
    charges: BTreeMap<usize, u128>,
    encoded: BTreeSet<Vec<u8>>,
}

impl<'a> TwinIndex<'a> {
    /// Index the given lines of a top component. Every node of those lines is fixed to its own
    /// identifier in the encodings, so that two encodings agree exactly when the lines agree.
    pub(crate) fn new(input: &'a Input, lines: impl IntoIterator<Item = usize>) -> Self {
        let mut incident: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        let mut charges = BTreeMap::new();
        let mut encoded = BTreeSet::new();
        for line in lines {
            for &node in input.line_nodes(line) {
                incident.entry(node).or_default().insert(line);
            }
            let (length, _) = input.free_size(line);
            charges.insert(line, 1 + length.div_ceil(8));
            encoded.insert(input.mask(line, &|node| Some(super::id64(node))));
        }
        Self {
            input,
            incident,
            charges,
            encoded,
        }
    }

    fn affected(&self, nodes: impl IntoIterator<Item = usize>) -> BTreeSet<usize> {
        nodes
            .into_iter()
            .filter_map(|node| self.incident.get(&node))
            .flatten()
            .copied()
            .collect()
    }

    /// The start charges of every line that holds `left` or `right` (L1 8.1 (f)).
    pub(crate) fn charge(&self, left: usize, right: usize) -> u128 {
        self.affected([left, right])
            .iter()
            .map(|line| self.charges.get(line).copied().unwrap_or(0))
            .sum()
    }

    /// Test the transposition of `left` and `right`, returning whether it maps the lines onto
    /// themselves and the twin units of the test.
    pub(crate) fn test(&self, left: usize, right: usize) -> (bool, u128) {
        let affected = self.affected([left, right]);
        let units = affected
            .iter()
            .map(|line| self.charges.get(line).copied().unwrap_or(0))
            .sum();
        let moved = Permutation::from([(left, right), (right, left)]);
        (self.matches(&affected, &moved), units)
    }

    /// Whether `moved` is a permutation of this component's nodes that maps its lines onto
    /// themselves (L1 8.3, step 5, CHECKED before use).
    pub(crate) fn preserves(&self, moved: &Permutation) -> bool {
        let keys: BTreeSet<usize> = moved.keys().copied().collect();
        let values: BTreeSet<usize> = moved.values().copied().collect();
        if keys != values || !keys.iter().all(|node| self.incident.contains_key(node)) {
            return false;
        }
        let affected = self.affected(keys);
        self.matches(&affected, moved)
    }

    fn matches(&self, affected: &BTreeSet<usize>, moved: &Permutation) -> bool {
        affected.iter().all(|&line| {
            let encoded = self.input.mask(line, &|node| {
                Some(super::id64(moved.get(&node).copied().unwrap_or(node)))
            });
            self.encoded.contains(&encoded)
        })
    }
}
