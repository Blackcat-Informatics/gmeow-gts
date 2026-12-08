// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! One labelling run: the search-free pass of every top component (L1 7.10), the walk (L1 8.3)
//! and the outcome, with the debits of the schedule of L1 8.6.

use std::collections::BTreeSet;

use crate::v2::budget::{rounds, Stage, WorkBudget};

use super::{
    call::Positions,
    canonical::{self, identity, Certified},
    charges::{block_units, ceil8, lines_units, sort_charge},
    frames::{charge_limit, run, Ctx, Limit, Mode, TopState},
    input::Input,
    meter::{replay, BudgetMeter, Meter, NoMeter, Recording},
    partition::{self, Component},
    statistics,
    twins::{TwinClasses, TwinIndex},
    FirstFailure, Labelling, LabellingError,
};

/// The size of an identity and a rank, in the logical sizes of the component order (L1 8.6 item
/// 13): the 32-byte identity followed by the 8-byte rank of the smallest source identifier.
const ORDER_KEY_SIZE: u128 = 40;

/// One top component of an input: its fresh start, its twin index, and the results of the
/// search-free pass that the walk and the limit use.
struct Top<'a> {
    component: Component,
    index: TwinIndex<'a>,
    smallest: usize,
    blank_nodes: u64,
    lines: u64,
    fresh_debits: Vec<u128>,
    vertices: u128,
    allowance: u128,
    failures: Vec<FirstFailure>,
}

impl Top<'_> {
    fn state(&self) -> TopState {
        TopState {
            smallest: self.smallest,
            blank_nodes: self.blank_nodes,
            lines: self.lines,
        }
    }
}

/// The output of the search-free pass over every top component (L1 7.10): the top components in
/// source order, the SPLIT of the input and its allowance `A`.
struct Analysis<'a> {
    tops: Vec<Top<'a>>,
    split: u128,
    allowance: u128,
}

/// Label a valid input whose walk stays within `limit` (L1 8.3). The search-free pass and the walk
/// make no debits.
///
/// # Errors
///
/// Returns [`LabellingError::Refused`] with a `limit` refusal when the walk passes `limit`, or
/// with the allowance of the input when that is larger. Returns [`LabellingError::Invariant`]
/// when an internal state that the algorithm rules out is reached.
pub fn label(input: &Input, limit: u64) -> Result<Labelling, LabellingError> {
    run_labelling(input, limit, &mut NoMeter)
}

/// Label a valid input under the labelling credit of a read (L1 8.6). Every debit of the schedule
/// is made against `budget` under `stage`, before the operation that it measures. The walk has no
/// limit of its own, so its only refusal is the credit.
///
/// # Errors
///
/// Returns [`LabellingError::Stopped`] when the credit cannot cover a debit or the caller's signal
/// is observed at one. Returns [`LabellingError::Invariant`] when an internal state that the
/// algorithm rules out is reached.
pub fn label_metered(
    input: &Input,
    budget: &mut WorkBudget<'_>,
    stage: Stage,
) -> Result<Labelling, LabellingError> {
    let mut meter = BudgetMeter::new(budget, stage);
    run_labelling(input, u64::MAX, &mut meter)
}

fn run_labelling(
    input: &Input,
    limit: u64,
    meter: &mut dyn Meter,
) -> Result<Labelling, LabellingError> {
    let analysis = analyse(input, meter)?;
    let guaranteed = analysis.tops.iter().all(|top| top.failures.is_empty());
    // The allowance is the sum of at most `2^64 - 1` units, capped where it is computed, so it
    // fits in 64 bits.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the allowance is capped at 2^64 - 1 when analyse computes it"
    )]
    let allowance = analysis.allowance as u64;
    let ceiling = limit.max(allowance);
    let certified = walk(input, analysis, ceiling, meter)?;
    finish(input, certified, guaranteed, meter)
}

/// Debit the input-wide items of the schedule (L1 8.6 items 0 and 1), discover the top components,
/// and for each one debit its START and fresh REFINE and run its search-free pass (L1 8.6 item 12).
fn analyse<'a>(input: &'a Input, meter: &mut dyn Meter) -> Result<Analysis<'a>, LabellingError> {
    let source_lengths: Vec<u128> = input
        .node_ids()
        .map(|node| input.source(node).len() as u128)
        .collect();
    meter.debit(sort_charge(&source_lengths))?;
    let blank_lines: Vec<usize> = input
        .line_ids()
        .filter(|&line| !input.line_nodes(line).is_empty())
        .collect();
    meter.debit((input.nodes() + blank_lines.len()) as u128)?;

    let (by_node, by_line) = partition::incidences(input, blank_lines, &|_| false);
    let mut tops = Vec::new();
    for (nodes, lines) in partition::components(&by_node, &by_line) {
        let Some(&smallest) = nodes.first() else {
            return Err(LabellingError::Invariant("a top component has a node"));
        };
        meter.debit(lines_units(input, lines.iter().copied()))?;
        let mut recording = Recording::new(&mut *meter);
        let component =
            partition::fresh(input, &nodes, &lines, &by_node, &by_line, &mut recording)?;
        let fresh_debits = recording.into_entries();
        let index = TwinIndex::new(input, lines.iter().copied());
        let state = TopState {
            smallest,
            blank_nodes: nodes.len() as u64,
            lines: lines.len() as u64,
        };
        let failures = search_free(input, &index, meter, state, component.clone())?;
        tops.push(Top {
            allowance: measure(input, &component),
            vertices: (nodes.len() + lines.len()) as u128,
            component,
            index,
            smallest,
            blank_nodes: nodes.len() as u64,
            lines: lines.len() as u64,
            fresh_debits,
            failures,
        });
    }
    let total: u128 = tops.iter().map(|top| top.vertices).sum();
    let largest = tops.iter().map(|top| top.vertices).max().unwrap_or(0);
    let split = total - largest;
    let allowance =
        (split + tops.iter().map(|top| top.allowance).sum::<u128>()).min(u128::from(u64::MAX));
    Ok(Analysis {
        tops,
        split,
        allowance,
    })
}

/// The search-free pass of one top component (L1 7.10): its failed twin tests, in order. It
/// reports every debit of its own operations to `meter`, and it charges no limit.
fn search_free(
    input: &Input,
    index: &TwinIndex<'_>,
    meter: &mut dyn Meter,
    top: TopState,
    component: Component,
) -> Result<Vec<FirstFailure>, LabellingError> {
    let mut ctx = Ctx {
        input,
        index,
        meter,
        positions: Positions::new(input.nodes()),
        twins: TwinClasses::default(),
        top,
        limit: Limit {
            ceiling: u64::MAX,
            total: 0,
            broken_by: Vec::new(),
        },
        failures: Vec::new(),
    };
    run(&mut ctx, Mode::SearchFree, component)?;
    Ok(ctx.failures)
}

/// The allowance `A` of one top component (L1 8.1 and Lemma A), from its start units and its
/// lines before any search.
fn measure(input: &Input, component: &Component) -> u128 {
    let nodes: usize = component.nodes.iter().map(BTreeSet::len).sum();
    let lines: usize = component.lines.iter().map(BTreeSet::len).sum();
    let vertices = (nodes + lines) as u128;
    let bits = u128::from(vertices.bit_width());
    let mut occurrences = 0_u128;
    let mut incidences = 0_u128;
    let mut weighted = 0_u128;
    for &line in component.lines.iter().flatten() {
        let (length, count) = input.free_size(line);
        let degree = input.line_nodes(line).len() as u128;
        occurrences += count;
        incidences += degree;
        weighted += degree * (1 + ceil8(length));
    }
    2 * component.start_units
        + occurrences
        + 2 * occurrences * bits
        + incidences
        + vertices * bits
        + 4 * weighted
}

/// The walk of every top component in source order (L1 8.3). It charges the SPLIT of the input,
/// then the START and fresh REFINE of each top component against the limit, and runs the walk of
/// each. Its debits of the schedule are made against `meter` in walk order.
fn walk(
    input: &Input,
    analysis: Analysis<'_>,
    ceiling: u64,
    meter: &mut dyn Meter,
) -> Result<Vec<Certified>, LabellingError> {
    let Analysis { tops, split, .. } = analysis;
    let mut broken_by: Vec<FirstFailure> = tops
        .iter()
        .flat_map(|top| top.failures.iter().cloned())
        .collect();
    broken_by.sort();
    let mut limit = Limit {
        ceiling,
        total: 0,
        broken_by,
    };
    if split > 0 {
        let Some(first) = tops.first() else {
            return Err(LabellingError::Invariant("a split has a top component"));
        };
        charge_limit(&mut limit, input, first.state(), split)?;
    }
    let mut certified = Vec::with_capacity(tops.len());
    for top in tops {
        let state = top.state();
        let start = top.component.start_units;
        let refinement = top.component.refinement_units;
        let Top {
            component,
            index,
            fresh_debits,
            ..
        } = top;
        replay(&fresh_debits, &mut *meter)?;
        let mut ctx = Ctx {
            input,
            index: &index,
            meter: &mut *meter,
            positions: Positions::new(input.nodes()),
            twins: TwinClasses::default(),
            top: state,
            limit,
            failures: Vec::new(),
        };
        ctx.charge(start)?;
        ctx.charge(refinement)?;
        let walked = run(&mut ctx, Mode::Walk, component)?;
        limit = ctx.limit;
        let Some(walked) = walked else {
            return Err(LabellingError::Invariant(
                "a walk of a top component ends with its root call",
            ));
        };
        certified.push(Certified {
            identity: identity(&walked.call),
            call: walked.call,
        });
    }
    Ok(certified)
}

/// The outcome of a successful walk (L1 8.6 items 13 and 14, 7.8 to 7.9 and 7.15): the component
/// order, the canonical map, the canonical line sequence and its digest.
fn finish(
    input: &Input,
    certified: Vec<Certified>,
    guaranteed: bool,
    meter: &mut dyn Meter,
) -> Result<Labelling, LabellingError> {
    meter.debit(sort_charge(&vec![ORDER_KEY_SIZE; certified.len()]))?;
    let ordered = canonical::order(certified);
    let statistics = statistics::statistics(&ordered);
    let map = canonical::canonical_map(&ordered);
    let mut positions: Vec<Option<u64>> = Vec::with_capacity(input.nodes());
    for node in input.node_ids() {
        let position = map
            .get(node)
            .and_then(Option::as_ref)
            .map(|canonical| canonical.position);
        if position.is_none() {
            return Err(LabellingError::Invariant(
                "every blank node has a canonical position",
            ));
        }
        positions.push(position);
    }
    let sizes = input.line_ids().map(|line| {
        let (length, occurrences) = input.free_size(line);
        length + 8 * occurrences
    });
    meter.debit((1 + rounds(input.lines())) * block_units(sizes))?;
    let (encodings, digest) = canonical::positioned_sequence(input, &positions);
    Ok(Labelling {
        nodes: canonical::by_source(input, &map),
        encodings,
        digest,
        guaranteed,
        statistics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::budget::{BudgetRefusal, ReadStopped, Resource};
    use crate::v2::labelling::{Factor, FactorKind, Line, TermPool};

    #[test]
    fn the_empty_input_has_no_positions_and_no_lines() -> Result<(), LabellingError> {
        let input = Input::new(TermPool::new(), &[]).map_err(LabellingError::Refused)?;
        let labelling = label(&input, u64::MAX)?;
        assert!(labelling.nodes.is_empty());
        assert!(labelling.encodings.is_empty());
        assert!(labelling.guaranteed);
        Ok(())
    }

    /// The one-quad input of L1 8.6: one blank subject, two IRIs and no graph. Its debits total 55.
    fn one_quad() -> Result<Input, LabellingError> {
        let mut pool = TermPool::new();
        let subject = pool.blank(b"a");
        let predicate = pool.iri(b"urn:p");
        let object = pool.iri(b"urn:o");
        let line = Line::Quad {
            subject,
            predicate,
            object,
            graph: None,
        };
        Input::new(pool, &[line]).map_err(LabellingError::Refused)
    }

    #[test]
    fn one_quad_completes_with_exactly_its_labelling_debits() -> Result<(), LabellingError> {
        let input = one_quad()?;
        let mut budget = WorkBudget::new(55, 0, None);
        let labelling = label_metered(&input, &mut budget, Stage::OwnFoldLabelling)?;
        assert_eq!(labelling.encodings.len(), 1);
        assert!(labelling.guaranteed);
        Ok(())
    }

    /// L1 10.5 example 2: two directed three-cycles, each a rule 3 call whose three children
    /// attain, so the statistics record `attaining [3]` for each top component and the group order
    /// `3^2 * 2!` for the input.
    #[test]
    fn two_three_cycles_report_three_attaining_children_each() -> Result<(), LabellingError> {
        let mut pool = TermPool::new();
        let predicate = pool.iri(b"p");
        let mut lines = Vec::new();
        for names in [[b"a", b"b", b"c"], [b"x", b"y", b"z"]] {
            let nodes = names.map(|name| pool.blank(name));
            for index in 0..3 {
                lines.push(Line::Quad {
                    subject: nodes[index],
                    predicate,
                    object: nodes[(index + 1) % 3],
                    graph: None,
                });
            }
        }
        let input = Input::new(pool, &lines).map_err(LabellingError::Refused)?;
        let labelling = label(&input, u64::MAX)?;
        assert!(!labelling.guaranteed);
        let statistics = &labelling.statistics;
        assert_eq!(statistics.components.len(), 2);
        for component in &statistics.components {
            assert_eq!(component.calls, [0, 0, 1]);
            assert_eq!(component.chosen_children, [1, 0]);
            assert_eq!(component.target_sizes, [3]);
            assert_eq!(component.attaining, [3]);
            assert!(component.nestings.is_empty());
            assert_eq!(component.nesting_depth, 0);
            assert_eq!(component.branching_depth, 1);
            assert_eq!(
                component.group_order,
                [Factor {
                    kind: FactorKind::Attain,
                    value: 3,
                    exponent: 1
                }]
            );
        }
        assert_eq!(statistics.top_multiplicities, [2]);
        assert_eq!(
            statistics.group_order,
            [
                Factor {
                    kind: FactorKind::Attain,
                    value: 3,
                    exponent: 2
                },
                Factor {
                    kind: FactorKind::Sym,
                    value: 2,
                    exponent: 1
                }
            ]
        );
        Ok(())
    }

    #[test]
    fn one_quad_stops_at_the_final_canonical_line_sequence_debit() -> Result<(), LabellingError> {
        let input = one_quad()?;
        let mut budget = WorkBudget::new(54, 0, None);
        let result = label_metered(&input, &mut budget, Stage::OwnFoldLabelling);
        assert!(matches!(
            result,
            Err(LabellingError::Stopped(ReadStopped::Budget(
                BudgetRefusal {
                    resource: Resource::Labelling,
                    stage: Stage::OwnFoldLabelling,
                }
            )))
        ));
        Ok(())
    }
}
