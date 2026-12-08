// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Ordered partitions, colour refinement and the incidence components of an L1 call (L1 sections
//! 4 and 5), with the REFINE and SPLIT debits of the schedule of L1 8.6.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use super::charges::lines_units;
use super::{input::Input, meter::Meter, LabellingError};
use crate::v2::budget::rounds;

/// A label: the ascending free occurrence numbers of one node in one line (L1 4.1).
pub(crate) type Label = Vec<u64>;
/// A key `KEY(x, W)` (L1 5.2): the sorted labels of the incidences between `x` and `W`.
pub(crate) type Key = Vec<Label>;
/// The incidences of one side: vertex to neighbour to label.
pub(crate) type Incidences = BTreeMap<usize, BTreeMap<usize, Label>>;

/// A component of a call (L1 4.2 and 5.1): its ordered node cells and line cells, with the
/// start and refinement units of the fresh start (L1 8.1 (a) and (b)).
#[derive(Clone, Debug, Default)]
pub(crate) struct Component {
    /// The node cells in colour order.
    pub(crate) nodes: Vec<BTreeSet<usize>>,
    /// The line cells in colour order.
    pub(crate) lines: Vec<BTreeSet<usize>>,
    /// The START units of the fresh start, zero for an inherited component.
    pub(crate) start_units: u128,
    /// The REFINE units of the refinement that produced this partition.
    pub(crate) refinement_units: u128,
}

/// One side of the ordered partitions: its cells by colour, and the colour of each vertex.
#[derive(Clone, Debug, Default)]
struct Partition {
    cells: BTreeMap<u64, BTreeSet<usize>>,
    colours: BTreeMap<usize, u64>,
}

impl Partition {
    /// A partition whose cells, in the given order, take the colours of their offsets (L1 5.1).
    fn from_cells<'c>(cells: impl IntoIterator<Item = &'c BTreeSet<usize>>) -> Self {
        let mut partition = Self::default();
        let mut colour = 0_u64;
        for cell in cells {
            for &vertex in cell {
                partition.colours.insert(vertex, colour);
            }
            colour += cell.len() as u64;
            partition
                .cells
                .insert(colour - cell.len() as u64, cell.clone());
        }
        partition
    }

    fn ordered(&self) -> Vec<BTreeSet<usize>> {
        self.cells.values().cloned().collect()
    }

    fn cell_len(&self, colour: u64) -> usize {
        // INVARIANT: a queued pair names a cell that exists, because a cell only ever splits
        // into fragments at its own colour and the ones after it, so the map holds the colour.
        self.cells.get(&colour).map_or(0, BTreeSet::len)
    }

    fn colour_of(&self, vertex: usize) -> Option<u64> {
        self.colours.get(&vertex).copied()
    }

    /// Replace the cell of `colour` by the fragments of its split under `keys` (L1 5.3) and return
    /// the fragments as `(colour, size)` in colour order. An empty result is no split.
    fn split(&mut self, colour: u64, keys: &BTreeMap<usize, Key>) -> Vec<(u64, usize)> {
        let Some(source) = self.cells.get(&colour).cloned() else {
            return Vec::new();
        };
        let mut groups: BTreeMap<Key, BTreeSet<usize>> = BTreeMap::new();
        for (&vertex, key) in keys {
            groups.entry(key.clone()).or_default().insert(vertex);
        }
        if groups.len() == 1 && keys.len() == source.len() {
            return Vec::new();
        }
        if keys.len() < source.len() {
            let untouched: BTreeSet<usize> = source
                .iter()
                .copied()
                .filter(|vertex| !keys.contains_key(vertex))
                .collect();
            groups.insert(Vec::new(), untouched);
        }
        self.cells.remove(&colour);
        let mut next = colour;
        let mut fragments = Vec::with_capacity(groups.len());
        for group in groups.into_values() {
            let size = group.len();
            for &vertex in &group {
                self.colours.insert(vertex, next);
            }
            fragments.push((next, size));
            self.cells.insert(next, group);
            next += size as u64;
        }
        fragments
    }
}

/// The SPLIT debits of one split (L1 8.6 item 4): the label sort, the allocation of keys and the
/// key sort, each debited before it runs.
fn split_debits(
    keys: &BTreeMap<usize, Key>,
    cell_size: usize,
    meter: &mut dyn Meter,
) -> Result<(), LabellingError> {
    let mut label_sort = 0_u128;
    let mut allocation = 0_u128;
    let mut key_sizes = 0_u128;
    for key in keys.values() {
        let mut label_blocks = 0_u128;
        let mut elements = 0_u128;
        for label in key {
            label_blocks += 2 + label.len() as u128;
            elements += label.len() as u128;
        }
        label_sort += rounds(key.len()) * label_blocks;
        let size = 2 + key.len() as u128 + elements;
        allocation += size;
        key_sizes += size;
    }
    let bucket = keys.len() < cell_size;
    if bucket {
        allocation += 2;
        key_sizes += 2;
    }
    meter.debit(label_sort)?;
    meter.debit(allocation)?;
    meter.debit(rounds(keys.len() + usize::from(bucket)) * key_sizes)
}

/// The REFINE of one popped cell (L1 5.5, steps 2 and 3): split the cells of the other side that
/// its vertices touch, and queue their fragments by the queue rule (L1 5.4).
fn refine_from(
    vertices: &BTreeSet<usize>,
    target: &mut Partition,
    incidences: &Incidences,
    target_side: u8,
    queue: &mut BTreeSet<(u8, u64)>,
    meter: &mut dyn Meter,
) -> Result<u128, LabellingError> {
    let mut units = 0_u128;
    for vertex in vertices {
        if let Some(neighbours) = incidences.get(vertex) {
            for label in neighbours.values() {
                units += label.len() as u128;
            }
        }
    }
    meter.debit(units)?;
    let mut labels: BTreeMap<u64, BTreeMap<usize, Key>> = BTreeMap::new();
    for vertex in vertices {
        let Some(neighbours) = incidences.get(vertex) else {
            continue;
        };
        for (&neighbour, label) in neighbours {
            let Some(colour) = target.colour_of(neighbour) else {
                continue;
            };
            if target.cell_len(colour) > 1 {
                labels
                    .entry(colour)
                    .or_default()
                    .entry(neighbour)
                    .or_default()
                    .push(label.clone());
            }
        }
    }
    for (colour, by_vertex) in labels {
        let keys: BTreeMap<usize, Key> = by_vertex
            .into_iter()
            .map(|(vertex, mut key)| {
                key.sort();
                (vertex, key)
            })
            .collect();
        split_debits(&keys, target.cell_len(colour), meter)?;
        let fragments = target.split(colour, &keys);
        if fragments.is_empty() {
            continue;
        }
        let omit = if queue.contains(&(target_side, colour)) {
            None
        } else {
            fragments
                .iter()
                .max_by_key(|(fragment, size)| (*size, Reverse(*fragment)))
                .map(|(fragment, _)| *fragment)
        };
        for (fragment, _) in fragments {
            let pair = (target_side, fragment);
            if Some(fragment) != omit {
                queue.insert(pair);
            }
        }
    }
    Ok(units)
}

/// REFINE (L1 5.5): pop the next pair until the queue is empty, and return the REFINE units.
fn refine(
    nodes: &mut Partition,
    lines: &mut Partition,
    by_node: &Incidences,
    by_line: &Incidences,
    mut queue: BTreeSet<(u8, u64)>,
    meter: &mut dyn Meter,
) -> Result<u128, LabellingError> {
    let mut units = 0_u128;
    while let Some((side, colour)) = queue.pop_first() {
        if side == 0 {
            let cell = nodes.cells.get(&colour).cloned().unwrap_or_default();
            units += refine_from(&cell, lines, by_node, 1, &mut queue, meter)?;
        } else {
            let cell = lines.cells.get(&colour).cloned().unwrap_or_default();
            units += refine_from(&cell, nodes, by_line, 0, &mut queue, meter)?;
        }
    }
    Ok(units)
}

/// The incidences of the given lines, excluding the nodes that `fixed` names (L1 4.1), by node and
/// by line.
pub(crate) fn incidences(
    input: &Input,
    lines: impl IntoIterator<Item = usize>,
    fixed: &dyn Fn(usize) -> bool,
) -> (Incidences, Incidences) {
    let mut by_node: Incidences = BTreeMap::new();
    let mut by_line: Incidences = BTreeMap::new();
    for line in lines {
        let labels = input.incidences(line, fixed);
        for (node, label) in labels {
            by_node.entry(node).or_default().insert(line, label.clone());
            by_line.entry(line).or_default().insert(node, label);
        }
    }
    (by_node, by_line)
}

/// The free components of a set of incidences, each as its nodes and lines, in the order of
/// their smallest node (L1 4.2).
pub(crate) fn components(
    by_node: &Incidences,
    by_line: &Incidences,
) -> Vec<(BTreeSet<usize>, BTreeSet<usize>)> {
    let mut unseen: BTreeSet<usize> = by_node.keys().copied().collect();
    let mut found = Vec::new();
    for first in by_node.keys().copied() {
        if !unseen.remove(&first) {
            continue;
        }
        let mut pending = vec![first];
        let mut nodes = BTreeSet::from([first]);
        let mut lines = BTreeSet::new();
        while let Some(node) = pending.pop() {
            let Some(held) = by_node.get(&node) else {
                continue;
            };
            for &line in held.keys() {
                if !lines.insert(line) {
                    continue;
                }
                let Some(neighbours) = by_line.get(&line) else {
                    continue;
                };
                for &neighbour in neighbours.keys() {
                    if unseen.remove(&neighbour) {
                        pending.push(neighbour);
                        nodes.insert(neighbour);
                    }
                }
            }
        }
        found.push((nodes, lines));
    }
    found
}

/// The fresh start of a top component (L1 5.6): one node cell, the lines in ascending order of
/// their all-free encodings, and REFINE of every cell.
pub(crate) fn fresh(
    input: &Input,
    nodes: &BTreeSet<usize>,
    lines: &BTreeSet<usize>,
    by_node: &Incidences,
    by_line: &Incidences,
    meter: &mut dyn Meter,
) -> Result<Component, LabellingError> {
    let mut initial: BTreeMap<Vec<u8>, BTreeSet<usize>> = BTreeMap::new();
    for &line in lines {
        let encoded = input.mask(line, &|_| None);
        initial.entry(encoded).or_default().insert(line);
    }
    let start_units = lines_units(input, lines.iter().copied());
    let node_cells = vec![nodes.clone()];
    let line_cells: Vec<BTreeSet<usize>> = initial.into_values().collect();
    let mut node_partition = Partition::from_cells(&node_cells);
    let mut line_partition = Partition::from_cells(&line_cells);
    let mut queue = BTreeSet::from([(0_u8, 0_u64)]);
    let mut colour = 0_u64;
    for cell in &line_cells {
        queue.insert((1, colour));
        colour += cell.len() as u64;
    }
    let refinement_units = refine(
        &mut node_partition,
        &mut line_partition,
        by_node,
        by_line,
        queue,
        meter,
    )?;
    Ok(Component {
        nodes: node_partition.ordered(),
        lines: line_partition.ordered(),
        start_units,
        refinement_units,
    })
}

/// Individualise `vertex` of a node cell of `component` (L1 5.8) and refine the result, with the
/// nodes named by `fixed` removed from the incidences.
pub(crate) fn individualize(
    input: &Input,
    component: &Component,
    fixed: &dyn Fn(usize) -> bool,
    vertex: usize,
    meter: &mut dyn Meter,
) -> Result<Component, LabellingError> {
    let mut nodes = Partition::from_cells(&component.nodes);
    let Some(colour) = nodes.colour_of(vertex) else {
        return Err(LabellingError::Invariant(
            "individualization names a vertex of the node partition",
        ));
    };
    let size = nodes.cell_len(colour);
    if size < 2 {
        return Err(LabellingError::Invariant(
            "individualization requires a non-singleton node cell",
        ));
    }
    let queued_colour = if size == 2 { colour + 1 } else { colour };
    let mut rest = nodes.cells.remove(&colour).unwrap_or_default();
    rest.remove(&vertex);
    for &other in &rest {
        nodes.colours.insert(other, colour + 1);
    }
    nodes.cells.insert(colour, BTreeSet::from([vertex]));
    nodes.cells.insert(colour + 1, rest);
    let mut line_partition = Partition::from_cells(&component.lines);
    let line_vertices: Vec<usize> = component.lines.iter().flatten().copied().collect();
    let (by_node, by_line) = incidences(input, line_vertices, fixed);
    let units = refine(
        &mut nodes,
        &mut line_partition,
        &by_node,
        &by_line,
        BTreeSet::from([(0_u8, queued_colour)]),
        meter,
    )?;
    Ok(Component {
        nodes: nodes.ordered(),
        lines: line_partition.ordered(),
        start_units: 0,
        refinement_units: units,
    })
}

/// The inherited start of a nested call (L1 5.7): the parent's cells restricted to each free
/// component that remains after the nodes named by `fixed` are removed.
pub(crate) fn inherit(
    input: &Input,
    parent: &Component,
    fixed: &dyn Fn(usize) -> bool,
) -> Vec<Component> {
    let line_vertices: Vec<usize> = parent.lines.iter().flatten().copied().collect();
    let (by_node, by_line) = incidences(input, line_vertices, fixed);
    let mut node_order = BTreeMap::new();
    for (index, cell) in parent.nodes.iter().enumerate() {
        for &node in cell {
            node_order.insert(node, index);
        }
    }
    let mut line_order = BTreeMap::new();
    for (index, cell) in parent.lines.iter().enumerate() {
        for &line in cell {
            line_order.insert(line, index);
        }
    }
    components(&by_node, &by_line)
        .into_iter()
        .map(|(nodes, lines)| Component {
            nodes: restrict(&nodes, &node_order),
            lines: restrict(&lines, &line_order),
            start_units: 0,
            refinement_units: 0,
        })
        .collect()
}

/// The cells of `vertices` grouped by their order index in the parent, in that order.
fn restrict(vertices: &BTreeSet<usize>, order: &BTreeMap<usize, usize>) -> Vec<BTreeSet<usize>> {
    let mut groups: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &vertex in vertices {
        if let Some(index) = order.get(&vertex) {
            groups.entry(*index).or_default().insert(vertex);
        }
    }
    groups.into_values().collect()
}
