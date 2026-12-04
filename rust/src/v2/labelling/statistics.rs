// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Structural statistics of the fresh components, result path and whole input (L1 7.7).

use std::collections::BTreeMap;

use super::{
    call::{compare, Call},
    canonical::Certified,
    charges::ceil8,
    Diagnostic, Failure, LabellingError, LabellingRefusal, WidthQuantity,
};

/// A top component after its fresh refinement (L1 7.7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ComponentDimensions {
    /// Distinct blank nodes in the component.
    pub blank_nodes: u64,
    /// Blank-bearing lines.
    pub lines: u64,
    /// Blank occurrences including repeats within lines.
    pub label_elements: u64,
    /// Distinct pairs of a blank node and a line containing it.
    pub incidences: u64,
    /// Bytes in the all-free encodings of the component lines.
    pub line_bytes: u64,
    /// Blank nodes in singleton cells.
    pub singled_out: u64,
    /// Largest non-singleton node cell, when one exists.
    pub largest_cell: Option<u64>,
    /// Saturating allowance of the component (L1 7.10).
    pub allowance: u64,
}

impl ComponentDimensions {
    pub(crate) fn vertices(self) -> u128 {
        u128::from(self.blank_nodes) + u128::from(self.lines)
    }

    /// Number of nodes in non-singleton cells.
    #[must_use]
    pub fn unsettled(self) -> u64 {
        self.blank_nodes - self.singled_out
    }

    /// Whether the connected incidence graph is acyclic.
    #[must_use]
    pub fn forest(self) -> bool {
        u128::from(self.incidences) + 1 == self.vertices()
    }
}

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
    /// Fresh component dimensions and allowance.
    pub dimensions: ComponentDimensions,
    /// Result-path units for START, REFINE, FIX and ENTRIES, in order.
    pub units: [u64; 4],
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

/// Structural statistics of the whole input, including the records of its ordered top components.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Statistics {
    /// Number of top components.
    pub top_components: u64,
    /// Counts of components grouped by the floor of the base-two logarithm of their node count.
    pub size_histogram: Vec<(u32, u64)>,
    /// Components containing exactly one blank node.
    pub single_node_components: u64,
    /// Number of distinct blank nodes.
    pub blank_nodes: u64,
    /// Number of blank occurrences.
    pub label_elements: u64,
    /// Number of distinct node-line incidences.
    pub incidences: u64,
    /// Blank nodes in singleton cells of the fresh partitions.
    pub singled_out: u64,
    /// Blank nodes in non-singleton cells of the fresh partitions.
    pub unsettled: u64,
    /// Number of lines with a blank occurrence.
    pub blank_bearing_lines: u64,
    /// Total all-free encoding lengths of the blank-bearing lines.
    pub blank_bearing_bytes: u64,
    /// Result-path calls by rule.
    pub calls: [u64; 3],
    /// Rule 3 chosen children by their fixing rule.
    pub chosen_children: [u64; 2],
    /// Result-path START, REFINE, FIX and ENTRIES, including the input split in FIX.
    pub units: [u64; 4],
    /// Saturating allowance of the input (L1 7.10).
    pub allowance: u64,
    /// Sorted structural records of first twin failures, with multiplicity.
    pub broken_by: Vec<Failure>,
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
fn component(top: &Certified) -> Result<ComponentStatistics, LabellingError> {
    let mut calls = [0_u64; 3];
    let mut chosen = [0_u64; 2];
    let mut target_sizes = Vec::new();
    let mut attaining = Vec::new();
    let mut nestings = Vec::new();
    let mut factors: BTreeMap<(FactorKind, u64), u64> = BTreeMap::new();
    let (mut nesting_depth, mut branching_depth) = (0_u64, 0_u64);
    let mut units = [quantity(top.start_units, WidthQuantity::Units)?, 0, 0, 0];
    let mut pending = vec![(&top.call, 0_u64, 0_u64)];
    while let Some((call, depth, branches)) = pending.pop() {
        let entries = call
            .entries
            .iter()
            .map(|entry| 1 + ceil8(entry.encoded.len() as u128))
            .sum();
        add_units(
            &mut units,
            [0, call.refinement_units, call.fix_units, entries],
        )?;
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
    Ok(ComponentStatistics {
        dimensions: top.dimensions,
        units,
        calls,
        chosen_children: chosen,
        target_sizes,
        attaining,
        nestings,
        nesting_depth,
        branching_depth,
        group_order: records(&factors),
    })
}

pub(crate) fn quantity(value: u128, quantity: WidthQuantity) -> Result<u64, LabellingError> {
    u64::try_from(value)
        .map_err(|_overflow| LabellingError::Refused(LabellingRefusal::Width(quantity)))
}

/// Refuse a result-path part as soon as its sum stops fitting the L1 record.
fn add_units(total: &mut [u64; 4], extra: [u128; 4]) -> Result<(), LabellingError> {
    for (part, add) in total.iter_mut().zip(extra) {
        *part = quantity(u128::from(*part).saturating_add(add), WidthQuantity::Units)?;
    }
    Ok(())
}

/// The statistics of the ordered top components (L1 7.3 and 7.7).
pub(crate) fn statistics(
    ordered: &[Certified],
    diagnostic: &[Diagnostic],
    split: u128,
    allowance: u64,
) -> Result<Statistics, LabellingError> {
    let mut stats = Statistics {
        top_components: ordered.len() as u64,
        allowance,
        broken_by: diagnostic.iter().map(|d| d.failure).collect(),
        units: [0, 0, quantity(split, WidthQuantity::Units)?, 0],
        ..Statistics::default()
    };
    let mut histogram = BTreeMap::new();
    for top in ordered {
        let component = component(top)?;
        let d = component.dimensions;
        *histogram.entry(d.blank_nodes.ilog2()).or_default() += 1;
        stats.blank_nodes += d.blank_nodes;
        stats.label_elements += d.label_elements;
        stats.incidences += d.incidences;
        stats.singled_out += d.singled_out;
        stats.unsettled += d.unsettled();
        stats.blank_bearing_lines += d.lines;
        stats.blank_bearing_bytes += d.line_bytes;
        for (total, n) in stats.calls.iter_mut().zip(component.calls) {
            *total += n;
        }
        for (total, n) in stats
            .chosen_children
            .iter_mut()
            .zip(component.chosen_children)
        {
            *total += n;
        }
        add_units(&mut stats.units, component.units.map(u128::from))?;
        stats.components.push(component);
    }
    stats.single_node_components = histogram.get(&0).copied().unwrap_or(0);
    stats.size_histogram = histogram.into_iter().collect();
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
        for factor in &stats.components[index].group_order {
            *factors.entry((factor.kind, factor.value)).or_default() += factor.exponent * count;
        }
        index += length;
    }
    stats.top_multiplicities = multiplicities;
    stats.group_order = records(&factors);
    Ok(stats)
}
