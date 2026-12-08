// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The statistics of the result path that L1 7.7 defines from the certificate alone: the calls by
//! rule, the chosen children, the target sizes and the numbers of attaining children, the nestings,
//! the depths and the factorisation of the order of the automorphism group.
//!
//! The fields that depend on the partition, the units or the allowance (the dimensions of a
//! component, `units`, `allowance` and `broken_by`) are not part of this record.

use std::collections::BTreeMap;

use super::{
    call::{compare, Call},
    canonical::Certified,
};

/// The kind of a factor of the order of an automorphism group (L1 7.7, FACTOR RECORD).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FactorKind {
    /// A factor `value^exponent`, from a rule 3 call with `value` attaining children (code `0`).
    Attain,
    /// A factor `(value!)^exponent`, from `value` nested calls with equal certificates (code `1`).
    Sym,
}

/// One factor record `(kind, value, exponent)` of the factorisation of a group order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Factor {
    /// The kind of the factor.
    pub kind: FactorKind,
    /// The base of the factor.
    pub value: u64,
    /// The exponent of the factor.
    pub exponent: u64,
}

/// The structural statistics of the result path of one top component (L1 7.7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentStatistics {
    /// The numbers of result-path calls that take rule 1, rule 2 and rule 3.
    pub calls: [u64; 3],
    /// The numbers of chosen children that take rule 1 and rule 2.
    pub chosen_children: [u64; 2],
    /// The size of the target cell of each rule 3 call, in path order.
    pub target_sizes: Vec<u64>,
    /// The number of attaining children of each rule 3 call, in the order of `target_sizes`.
    pub attaining: Vec<u64>,
    /// For each call or chosen child with nested calls, in path order, the multiplicities of the
    /// classes of equal certificate among its nested calls.
    pub nestings: Vec<Vec<u64>>,
    /// The largest nesting depth of a result-path call.
    pub nesting_depth: u64,
    /// The largest number of rule 3 calls on a chain of result-path calls from the top call.
    pub branching_depth: u64,
    /// The factorisation of the order of the automorphism group of the top call.
    pub group_order: Vec<Factor>,
}

/// The statistics of the whole input that the certificates define: one record for each top
/// component in canonical order, the multiplicities of equal identities and the factorisation of
/// the order of the automorphism group of the input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Statistics {
    /// The record of each top component, in the order of L1 7.3.
    pub components: Vec<ComponentStatistics>,
    /// The multiplicities of the classes of equal identity among the top components.
    pub top_multiplicities: Vec<u64>,
    /// The factorisation of the order of the automorphism group of the input.
    pub group_order: Vec<Factor>,
}

/// The multiplicities of the classes of equal certificate among consecutive nested calls.
fn nesting(nested: &[Call]) -> Vec<u64> {
    let mut sizes = vec![1_u64];
    for pair in nested.windows(2) {
        if compare(&pair[0], &pair[1]).is_eq() {
            if let Some(last) = sizes.last_mut() {
                *last += 1;
            }
        } else {
            sizes.push(1);
        }
    }
    sizes
}

/// The sorted factor records of a tally.
fn records(factors: &BTreeMap<(FactorKind, u64), u64>) -> Vec<Factor> {
    factors
        .iter()
        .map(|(&(kind, value), &exponent)| Factor {
            kind,
            value,
            exponent,
        })
        .collect()
}

/// The statistics of the result path of `root`, visited in path order.
fn component(root: &Call) -> ComponentStatistics {
    let mut calls = [0_u64; 3];
    let mut chosen = [0_u64; 2];
    let mut target_sizes = Vec::new();
    let mut attaining = Vec::new();
    let mut nestings = Vec::new();
    let mut factors: BTreeMap<(FactorKind, u64), u64> = BTreeMap::new();
    let (mut nesting_depth, mut branching_depth) = (0_u64, 0_u64);
    let mut pending = vec![(root, 0_u64, 0_u64)];
    while let Some((call, depth, branches)) = pending.pop() {
        let rule = usize::from(!call.nested.is_empty());
        let mut branches = branches;
        if call.target_size > 0 {
            calls[2] += 1;
            chosen[rule] += 1;
            target_sizes.push(call.target_size);
            attaining.push(call.attaining);
            branches += 1;
            if call.attaining > 1 {
                *factors
                    .entry((FactorKind::Attain, call.attaining))
                    .or_default() += 1;
            }
        } else {
            calls[rule] += 1;
        }
        nesting_depth = nesting_depth.max(depth);
        branching_depth = branching_depth.max(branches);
        if !call.nested.is_empty() {
            let multiplicities = nesting(&call.nested);
            for &count in multiplicities.iter().filter(|&&count| count > 1) {
                *factors.entry((FactorKind::Sym, count)).or_default() += 1;
            }
            nestings.push(multiplicities);
            pending.extend(
                call.nested
                    .iter()
                    .rev()
                    .map(|child| (child, depth + 1, branches)),
            );
        }
    }
    ComponentStatistics {
        calls,
        chosen_children: chosen,
        target_sizes,
        attaining,
        nestings,
        nesting_depth,
        branching_depth,
        group_order: records(&factors),
    }
}

/// The statistics of the ordered top components (L1 7.3 and 7.7).
pub(crate) fn statistics(ordered: &[Certified]) -> Statistics {
    let components: Vec<ComponentStatistics> = ordered
        .iter()
        .map(|certified| component(&certified.call))
        .collect();
    let mut multiplicities = Vec::new();
    let mut factors: BTreeMap<(FactorKind, u64), u64> = BTreeMap::new();
    let mut index = 0;
    while index < ordered.len() {
        let identity = ordered[index].identity;
        let length = ordered[index..]
            .iter()
            .take_while(|certified| certified.identity == identity)
            .count();
        let count = length as u64;
        multiplicities.push(count);
        if count > 1 {
            *factors.entry((FactorKind::Sym, count)).or_default() += 1;
        }
        for factor in &components[index].group_order {
            *factors.entry((factor.kind, factor.value)).or_default() += factor.exponent * count;
        }
        index += length;
    }
    Statistics {
        components,
        top_multiplicities: multiplicities,
        group_order: records(&factors),
    }
}
