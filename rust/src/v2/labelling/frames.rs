// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The walk (L1 8.3) and the search-free pass (L1 7.10) as explicit frames.
//!
//! A frame asks for the result of a child call and receives it when the child ends, so the depth
//! of the search never grows the Rust stack (L1 6.6). Both passes share the fixing of a call; the
//! walk adds the stops, the limit charges and the twin tests of its first child.

use std::{cmp::Ordering, collections::BTreeMap, collections::BTreeSet, rc::Rc};

use super::{
    call::{
        certificate_weight, compare, compare_nested, entries, plan, Call, Entry, Positions,
        ENTRY_FIXED_SIZE,
    },
    charges::{ceil8, line_units, sort_charge},
    input::Input,
    meter::Meter,
    partition::{self, Component},
    twins::{Permutation, TwinClasses, TwinIndex},
    FirstFailure, LabellingError, LabellingRefusal, LimitRefusal,
};

/// The walk or the search-free pass that a frame belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    /// The walk of L1 8.3, with its stops, limit charges and first-child twin tests.
    Walk,
    /// The search-free pass of L1 7.10, one child per rule 3 call.
    SearchFree,
}

/// A finished call: its certificate and the maps of L1 8.3 (K2) and (K3) that it carries.
#[derive(Debug)]
pub(crate) struct Walked {
    pub(crate) call: Call,
    pub(crate) maps: Vec<Permutation>,
}

/// What a child call hands back to its parent: its result, or the report that a search-free child
/// is incomplete (L1 7.10).
#[derive(Debug)]
pub(crate) enum Child {
    /// The child completed with this result.
    Walked(Walked),
    /// The child of a search-free pass failed a twin test, so no call results from it.
    Incomplete,
}

impl Child {
    /// The walked call of a completed child.
    fn walked(self) -> Option<Walked> {
        match self {
            Self::Walked(walked) => Some(walked),
            Self::Incomplete => None,
        }
    }
}

impl From<Option<Walked>> for Child {
    fn from(result: Option<Walked>) -> Self {
        result.map_or(Self::Incomplete, Self::Walked)
    }
}

/// The top component that a pass runs on: its smallest source node and its size.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TopState {
    pub(crate) smallest: usize,
    pub(crate) blank_nodes: u64,
    pub(crate) lines: u64,
}

/// The limit charges of the walk (L1 8.3, THE CHARGES): a running total and its ceiling, and the
/// failures that a refusal reports.
#[derive(Debug)]
pub(crate) struct Limit {
    pub(crate) ceiling: u64,
    pub(crate) total: u64,
    pub(crate) broken_by: Vec<FirstFailure>,
}

/// The state that every frame of one pass shares.
pub(crate) struct Ctx<'a> {
    pub(crate) input: &'a Input,
    pub(crate) index: &'a TwinIndex<'a>,
    pub(crate) meter: &'a mut dyn Meter,
    pub(crate) positions: Positions,
    pub(crate) twins: TwinClasses,
    pub(crate) top: TopState,
    pub(crate) limit: Limit,
    pub(crate) failures: Vec<FirstFailure>,
}

/// Add `units` to the running total of the walk and refuse once it passes the ceiling (L1 8.3,
/// step 6). A charge of zero is not made. The refusal names the top component `top` that is walked.
pub(crate) fn charge_limit(
    limit: &mut Limit,
    input: &Input,
    top: TopState,
    units: u128,
) -> Result<(), LabellingError> {
    if units == 0 {
        return Ok(());
    }
    let units = u64::try_from(units).unwrap_or(u64::MAX);
    limit.total = limit.total.saturating_add(units);
    if limit.total > limit.ceiling {
        return Err(LabellingError::Refused(LabellingRefusal::Limit(
            LimitRefusal {
                broken_by: limit.broken_by.clone(),
                source: input.source(top.smallest).to_vec(),
                nodes: top.blank_nodes,
                units: limit.total,
            },
        )));
    }
    Ok(())
}

impl Ctx<'_> {
    /// Charge `units` to the limit of the walk (L1 8.3, step 6); see [`charge_limit`].
    pub(crate) fn charge(&mut self, units: u128) -> Result<(), LabellingError> {
        charge_limit(&mut self.limit, self.input, self.top, units)
    }

    /// The TWIN TESTS of a rule 3 call (L1 8.3, step 4): test the first member of the target
    /// against each other member that is not yet in its class, debiting each test first, then
    /// charge the sum of their units once.
    fn test_twins(&mut self, target: &[usize]) -> Result<(), LabellingError> {
        let Some((&first, rest)) = target.split_first() else {
            return Ok(());
        };
        let mut units = 0_u128;
        for &vertex in rest {
            if self.twins.representative(first) == self.twins.representative(vertex) {
                continue;
            }
            self.meter.debit(self.index.charge(first, vertex))?;
            let (passes, charge) = self.index.test(first, vertex);
            units += charge;
            if passes {
                self.twins.join(first, vertex);
            }
        }
        self.charge(units)
    }

    /// The tests of the search-free pass (L1 7.10): stop at the first test that fails.
    fn search_free_tests(&mut self, target: &[usize]) -> Result<bool, LabellingError> {
        let Some((&first, rest)) = target.split_first() else {
            return Ok(true);
        };
        for &vertex in rest {
            if self.twins.representative(first) == self.twins.representative(vertex) {
                continue;
            }
            self.meter.debit(self.index.charge(first, vertex))?;
            let (passes, _) = self.index.test(first, vertex);
            if !passes {
                return Ok(false);
            }
            self.twins.join(first, vertex);
        }
        Ok(true)
    }
}

/// The nodes of a component that its cells hold alone (L1 6.2 FIX), in colour order.
pub(crate) fn singletons(component: &Component) -> Vec<usize> {
    component
        .nodes
        .iter()
        .filter(|cell| cell.len() == 1)
        .filter_map(|cell| cell.first().copied())
        .collect()
}

/// The smallest node of a component in source order (L1 7.9).
pub(crate) fn smallest_source(component: &Component) -> usize {
    component
        .nodes
        .iter()
        .filter_map(|cell| cell.first().copied())
        .min()
        .unwrap_or(0)
}

/// The maps of a witness exchange: each node of `first` to the node of `second` at the same
/// position, where the two differ (L1 8.3 (K2)).
fn align(first: &Call, second: &Call) -> Permutation {
    first
        .ordered_nodes()
        .into_iter()
        .zip(second.ordered_nodes())
        .filter(|(left, right)| left != right)
        .collect()
}

/// The maps that a call carries from its nested calls (L1 8.3 (K3)): the maps of each nested call,
/// then the exchange of each two consecutive nested calls with equal certificates.
fn carried(nested: &[Walked]) -> Vec<Permutation> {
    let mut maps: Vec<Permutation> = nested
        .iter()
        .flat_map(|item| item.maps.iter().cloned())
        .collect();
    for pair in nested.windows(2) {
        if compare(&pair[0].call, &pair[1].call) == Ordering::Equal {
            let exchange = align(&pair[0].call, &pair[1].call);
            let mut both: Permutation = exchange
                .iter()
                .map(|(&left, &right)| (right, left))
                .collect();
            both.extend(exchange);
            maps.push(both);
        }
    }
    maps
}

/// What a frame asks its driver to do next.
pub(crate) enum Advance {
    /// Run a call on a nested component and hand its result back.
    Call(Component),
    /// Continue with this frame, as the child of the current one.
    Push(Frame),
    /// The frame has finished with this result.
    Done(Option<Walked>),
}

/// The start of a call: a frame, or the result of a call that ends at once.
pub(crate) enum Started {
    Frame(Frame),
    Done(Option<Walked>),
}

/// One suspended call of the walk or the search-free pass.
pub(crate) enum Frame {
    /// A fixing of a call (L1 6.2 and 6.4), with its nested calls.
    Fix(Fix),
    /// A rule 3 call of the walk, with its visits (L1 8.3, step 3 (b)).
    Branch(Branch),
}

/// The start of a call on a component (L1 6.1 THE THREE-WAY RULE).
pub(crate) fn start(
    ctx: &mut Ctx<'_>,
    mode: Mode,
    component: Component,
) -> Result<Started, LabellingError> {
    let fixed = singletons(&component);
    if !fixed.is_empty() {
        return Ok(Started::Frame(Frame::Fix(Fix::new(
            mode,
            component,
            fixed,
            None,
            Vec::new(),
        ))));
    }
    match mode {
        Mode::Walk => Ok(Started::Frame(Frame::Branch(Branch::new(component)))),
        Mode::SearchFree => {
            let Some(target) = component
                .nodes
                .first()
                .map(|cell| cell.iter().copied().collect::<Vec<usize>>())
            else {
                return Err(LabellingError::Invariant("a component has a node cell"));
            };
            if !ctx.search_free_tests(&target)? {
                let failure = FirstFailure {
                    path_position: ctx.positions.count(),
                    tied_cell: target.len() as u64,
                    component_nodes: ctx.top.blank_nodes,
                    component_lines: ctx.top.lines,
                    component_source: ctx.input.source(ctx.top.smallest).to_vec(),
                    cell_source: target
                        .first()
                        .map_or_else(Vec::new, |&node| ctx.input.source(node).to_vec()),
                };
                ctx.failures.push(failure);
                return Ok(Started::Done(None));
            }
            let Some(&first) = target.first() else {
                return Err(LabellingError::Invariant("a rule 3 call has a target cell"));
            };
            let child = partition::individualize(
                ctx.input,
                &component,
                &|node| ctx.positions.get(node).is_some(),
                first,
                ctx.meter,
            )?;
            let fixed = singletons(&child);
            Ok(Started::Frame(Frame::Fix(Fix::new(
                Mode::SearchFree,
                child,
                fixed,
                None,
                Vec::new(),
            ))))
        }
    }
}

/// Run a call and every call it nests, and return the result of the root (L1 8.3, step 3).
pub(crate) fn run(
    ctx: &mut Ctx<'_>,
    mode: Mode,
    root: Component,
) -> Result<Option<Walked>, LabellingError> {
    let mut stack: Vec<Frame> = Vec::new();
    match start(ctx, mode, root)? {
        Started::Frame(frame) => stack.push(frame),
        Started::Done(result) => return Ok(result),
    }
    let mut feed: Option<Child> = None;
    loop {
        let Some(frame) = stack.last_mut() else {
            return Err(LabellingError::Invariant(
                "a pass has a frame while it runs",
            ));
        };
        let advance = match frame {
            Frame::Fix(fix) => fix.advance(ctx, feed.take())?,
            Frame::Branch(branch) => branch.advance(ctx, feed.take())?,
        };
        match advance {
            Advance::Call(component) => match start(ctx, mode, component)? {
                Started::Frame(frame) => stack.push(frame),
                Started::Done(result) => feed = Some(result.into()),
            },
            Advance::Push(frame) => stack.push(frame),
            Advance::Done(result) => {
                stack.pop();
                if stack.is_empty() {
                    return Ok(result);
                }
                feed = Some(result.into());
            }
        }
    }
}

/// The outcome of the first step of a fixing.
enum Begun {
    /// The children are ready to run.
    Nested,
    /// The walk stopped the fixing (L1 8.3, step 3 (b) (iv) and (v)).
    Stopped,
}

/// A fixing of a call: the entries of L1 6.3, then its nested calls, then its certificate.
pub(crate) struct Fix {
    mode: Mode,
    component: Component,
    fixed: Vec<usize>,
    smallest: usize,
    best: Option<Rc<Call>>,
    first_target: Vec<usize>,
    entries: Vec<Entry>,
    children: std::vec::IntoIter<Component>,
    nested: Vec<Walked>,
    started: bool,
    complete: bool,
}

impl Fix {
    fn new(
        mode: Mode,
        component: Component,
        fixed: Vec<usize>,
        best: Option<Rc<Call>>,
        first_target: Vec<usize>,
    ) -> Self {
        let smallest = smallest_source(&component);
        Self {
            mode,
            component,
            fixed,
            smallest,
            best,
            first_target,
            entries: Vec::new(),
            children: Vec::new().into_iter(),
            nested: Vec::new(),
            started: false,
            complete: true,
        }
    }

    fn advance(
        &mut self,
        ctx: &mut Ctx<'_>,
        feed: Option<Child>,
    ) -> Result<Advance, LabellingError> {
        if !self.started {
            self.started = true;
            if let Begun::Stopped = self.begin(ctx)? {
                return Ok(Advance::Done(None));
            }
        } else if let Some(result) = feed {
            match (self.mode, result) {
                (_, Child::Walked(walked)) => self.nested.push(walked),
                (Mode::Walk, Child::Incomplete) => {
                    return Err(LabellingError::Invariant(
                        "a nested call of the walk completes",
                    ));
                }
                (Mode::SearchFree, Child::Incomplete) => self.complete = false,
            }
        }
        if let Some(child) = self.children.next() {
            return Ok(Advance::Call(child));
        }
        let result = self.finish(ctx)?;
        ctx.positions.pop(&self.fixed);
        Ok(Advance::Done(result))
    }

    /// Debit and form the entries of the fixing, apply the walk's stop and charges, and nest the
    /// remainder. The positions of `fixed` are pushed for the whole fixing and popped by the caller.
    fn begin(&mut self, ctx: &mut Ctx<'_>) -> Result<Begun, LabellingError> {
        ctx.positions.push(&self.fixed);
        let fixing = plan(ctx.input, &self.component, &ctx.positions, &self.fixed);
        ctx.meter.debit(fixing.fix_units + fixing.entry_units())?;
        let lengths: Vec<u128> = fixing
            .entry_lengths
            .iter()
            .map(|length| ENTRY_FIXED_SIZE + length)
            .collect();
        ctx.meter.debit(sort_charge(&lengths))?;
        let (entries, fix_units) = entries(ctx.input, &self.component, &ctx.positions, &self.fixed);
        let entry_units = fixing.entry_units();
        self.entries = entries;
        if self.mode == Mode::Walk {
            if let Some(best) = &self.best {
                if (self.fixed.len(), self.entries.as_slice()) > best.prefix() {
                    ctx.charge(fix_units + entry_units)?;
                    ctx.positions.pop(&self.fixed);
                    return Ok(Begun::Stopped);
                }
            }
        }
        if fixing.remainder > 0 {
            ctx.meter.debit(fixing.remainder)?;
        }
        let children = partition::inherit(ctx.input, &self.component, &|node| {
            ctx.positions.get(node).is_some()
        });
        let sizes: Vec<u128> = children
            .iter()
            .map(|child| {
                child.nodes.iter().map(BTreeSet::len).sum::<usize>() as u128
                    + child.lines.iter().map(BTreeSet::len).sum::<usize>() as u128
            })
            .collect();
        let split_units = sizes.iter().sum::<u128>() - sizes.iter().copied().max().unwrap_or(0);
        if self.mode == Mode::Walk {
            ctx.charge(fix_units + entry_units + split_units)?;
            if !self.first_target.is_empty() {
                let target = std::mem::take(&mut self.first_target);
                ctx.test_twins(&target)?;
            }
        }
        self.children = children.into_iter();
        Ok(Begun::Nested)
    }

    /// The completion of a fixing (L1 6.3 items 4 to 6, 8.6 items 8 to 11): its nested calls in
    /// order, its certificate and its carried maps. A search-free fixing that had an incomplete
    /// child yields no call.
    fn finish(&mut self, ctx: &mut Ctx<'_>) -> Result<Option<Walked>, LabellingError> {
        if !self.complete {
            return Ok(None);
        }
        if self.nested.len() >= 2 {
            let sizes: Vec<u128> = self
                .nested
                .iter()
                .map(|item| ENTRY_FIXED_SIZE + item.call.weight)
                .collect();
            ctx.meter.debit(sort_charge(&sizes))?;
        }
        let mut ordered: Vec<&Call> = self.nested.iter().map(|item| &item.call).collect();
        ordered.sort_by(|left, right| compare_nested(left, right));
        let equal = ordered
            .windows(2)
            .filter(|pair| compare(pair[0], pair[1]) == Ordering::Equal)
            .count();
        if equal > 0 {
            ctx.meter
                .debit(equal as u128 * line_units(ctx.input, &self.component))?;
        }
        let weight = certificate_weight(
            &self.entries,
            self.nested.iter().map(|item| item.call.weight),
        );
        ctx.meter.debit(1 + ceil8(weight))?;
        self.nested
            .sort_by(|left, right| compare_nested(&left.call, &right.call));
        let maps = if self.mode == Mode::Walk {
            carried(&self.nested)
        } else {
            Vec::new()
        };
        let nested: Vec<Call> = std::mem::take(&mut self.nested)
            .into_iter()
            .map(|item| item.call)
            .collect();
        let call = Call {
            fixed: self.fixed.clone(),
            entries: std::mem::take(&mut self.entries),
            nested,
            smallest: self.smallest,
            weight,
            target_size: 0,
            attaining: 0,
        };
        Ok(Some(Walked { call, maps }))
    }
}

/// A rule 3 call of the walk: the visits of its target cell in source order (L1 8.3, step 3 (b)).
pub(crate) struct Branch {
    component: Component,
    target: Vec<usize>,
    free: BTreeSet<usize>,
    witness_limit: usize,
    witnesses: Vec<Rc<Call>>,
    known: Vec<Permutation>,
    orbits: TwinClasses,
    best: Option<Rc<Call>>,
    /// The visited children whose certificate equals the best one so far: the explored attaining
    /// children of L1 7.7.
    attaining: Vec<usize>,
    next: usize,
    awaiting: bool,
}

impl Branch {
    fn new(component: Component) -> Self {
        let free: BTreeSet<usize> = component.nodes.iter().flatten().copied().collect();
        let target: Vec<usize> = component
            .nodes
            .first()
            .map_or_else(Vec::new, |cell| cell.iter().copied().collect());
        Self {
            component,
            target,
            witness_limit: ((1_usize << 22) / free.len().max(1)).max(8),
            free,
            witnesses: Vec::new(),
            known: Vec::new(),
            orbits: TwinClasses::default(),
            best: None,
            attaining: Vec::new(),
            next: 0,
            awaiting: false,
        }
    }

    /// The number of attaining children of the target (L1 7.7): the target nodes that lie in the
    /// class of an explored attaining child under the maps and twin classes found.
    fn attaining_count(&self) -> u64 {
        let roots: BTreeSet<usize> = self
            .attaining
            .iter()
            .map(|&vertex| self.orbits.representative(vertex))
            .collect();
        self.target
            .iter()
            .filter(|&&vertex| roots.contains(&self.orbits.representative(vertex)))
            .count() as u64
    }

    fn advance(
        &mut self,
        ctx: &mut Ctx<'_>,
        feed: Option<Child>,
    ) -> Result<Advance, LabellingError> {
        if self.awaiting {
            self.awaiting = false;
            let Some(result) = feed else {
                return Err(LabellingError::Invariant(
                    "a visit of the walk receives its child",
                ));
            };
            let visited = self.target[self.next - 1];
            self.absorb(ctx, visited, result.walked())?;
        }
        while self.next < self.target.len() {
            let first = self.next == 0;
            let vertex = self.target[self.next];
            self.next += 1;
            if self.orbits.representative(vertex) != vertex {
                continue;
            }
            let child = partition::individualize(
                ctx.input,
                &self.component,
                &|node| ctx.positions.get(node).is_some(),
                vertex,
                ctx.meter,
            )?;
            ctx.charge(child.refinement_units)?;
            let fixed = singletons(&child);
            let first_target = if first {
                self.target.clone()
            } else {
                Vec::new()
            };
            self.awaiting = true;
            let fix = Fix::new(Mode::Walk, child, fixed, self.best.clone(), first_target);
            return Ok(Advance::Push(Frame::Fix(fix)));
        }
        let Some(best) = self.best.take() else {
            return Err(LabellingError::Invariant(
                "a rule 3 call has an attaining child",
            ));
        };
        let maps = std::mem::take(&mut self.known);
        let mut call = (*best).clone();
        call.target_size = self.target.len() as u64;
        call.attaining = self.attaining_count();
        Ok(Advance::Done(Some(Walked { call, maps })))
    }

    /// Take one visited child's result (L1 8.3, steps (ii) to (ix)): witnesses, the maps they
    /// carry, the twin classes and the best certificate so far.
    fn absorb(
        &mut self,
        ctx: &mut Ctx<'_>,
        visited: usize,
        result: Option<Walked>,
    ) -> Result<(), LabellingError> {
        let Some(result) = result else {
            return Ok(());
        };
        ctx.meter
            .debit(self.witnesses.len() as u128 * (1 + ceil8(result.call.weight)))?;
        let previous = self
            .witnesses
            .iter()
            .find(|witness| compare(witness, &result.call) == Ordering::Equal)
            .cloned();
        if let Some(previous) = previous {
            ctx.meter.debit(line_units(ctx.input, &self.component))?;
            let map = align(&previous, &result.call);
            self.add_maps(ctx, std::iter::once(map));
        } else if self.witnesses.len() < self.witness_limit {
            self.witnesses.push(Rc::new(result.call.clone()));
        }
        self.add_maps(ctx, result.maps);
        self.merge_twins(ctx);
        let order = self
            .best
            .as_ref()
            .map_or(Ordering::Less, |best| compare(&result.call, best));
        match order {
            Ordering::Less => {
                self.attaining.clear();
                self.attaining.push(visited);
                self.best = Some(Rc::new(result.call));
            }
            Ordering::Equal => self.attaining.push(visited),
            Ordering::Greater => {}
        }
        Ok(())
    }

    /// Record the maps that pass the check (L1 8.3, step 5, CHECKED): each moves only free nodes,
    /// maps the lines onto themselves, and joins the classes of the target.
    fn add_maps(&mut self, ctx: &Ctx<'_>, maps: impl IntoIterator<Item = Permutation>) {
        for moved in maps {
            let free_only = moved.keys().all(|node| self.free.contains(node));
            if !free_only || !ctx.index.preserves(&moved) {
                continue;
            }
            for (&node, &image) in &moved {
                if self.free_target(node) {
                    self.orbits.join(node, image);
                }
            }
            self.known.push(moved);
        }
    }

    fn free_target(&self, node: usize) -> bool {
        self.target.binary_search(&node).is_ok()
    }

    /// Join the classes of the target that the twin tests have joined (L1 8.3, (K1)).
    fn merge_twins(&mut self, ctx: &Ctx<'_>) {
        // The target is in ascending order, so each class is joined to its least member.
        let mut representatives: BTreeMap<usize, usize> = BTreeMap::new();
        for &vertex in &self.target {
            let root = ctx.twins.representative(vertex);
            let first = *representatives.entry(root).or_insert(vertex);
            self.orbits.join(first, vertex);
        }
    }
}
