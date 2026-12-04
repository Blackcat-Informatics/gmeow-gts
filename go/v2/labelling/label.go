// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import "slices"

// Label computes the L1 labelling of the input and debits every charge of the
// schedule of L1 8.6 to the meter, each before the operation it measures.
//
// It returns the first error of the meter unchanged, at once and with no partial
// result, so the debits made before it are exactly those that succeeded. A charge
// above 2^64-1 is reported as an [*OverflowError] after the debits that preceded
// it. An input whose width the statistics cannot hold is refused with a
// [*Refused] of the kind "width" and the reason "units". The run uses the limit
// 2^64-1, so the refusal "limit" is never produced.
//
// The schedule is: SOURCE-ID-RANK and SPLIT-INPUT; for each top component, START,
// then the search-free pass; then, for each top component, the replay of its fresh
// refinement and the walk; COMPONENT-ORDER; and CANONICAL-LINE-SEQUENCE. A debit of
// zero units is made too, so that the meter can observe a signal at every point.
func Label(source *Input, meter Meter) (*Result, error) {
	return LabelWithLimit(source, meter, MaxUnits)
}

// LabelWithLimit applies the P7 work credit and an honoured mark's L1 walk
// limit in one run. A failed debit ends the run before the operation it bounds.
func LabelWithLimit(source *Input, meter Meter, limit uint64) (*Result, error) {
	var d debiter = meterDebiter{meter}
	if source.Len() == 0 {
		// An empty labelled set has no debit or cancellation observation point.
		d = discard{}
	}
	r, err := newRun(source, d)
	if err != nil {
		return nil, err
	}

	// Pass 1: the search-free pass. START is debited here, once for each component.
	type pass struct {
		search   *search
		dims     ComponentDimensions
		failures []Diagnostic
		fresh    []Entry
	}
	var passes []pass
	dimensions := []ComponentDimensions{}
	for _, comp := range r.topComponents() {
		inc, err := r.start(comp, d)
		if err != nil {
			return nil, err
		}
		fresh := &tee{into: d}
		top, err := r.refineComponent(comp.nodes, comp.lines, inc, fresh)
		if err != nil {
			return nil, err
		}
		dims := r.measureComponent(top)
		s := r.newSearch(top)
		failures, err := (&searchFreePass{s: s, dims: dims, d: d}).run()
		if err != nil {
			return nil, err
		}
		passes = append(passes, pass{s, dims, failures, fresh.entries})
		dimensions = append(dimensions, dims)
	}
	prepared := prepare(dimensions)

	// Pass 2: the walk. The fresh refinement of a component is debited again.
	budget := &walkBudget{ceiling: max(limit, prepared.allowance), r: r}
	if budget.ceiling != MaxUnits {
		for _, p := range passes {
			for _, f := range p.failures {
				budget.brokenBy = append(budget.brokenBy, f.Failure)
			}
		}
		slices.SortFunc(budget.brokenBy, compareFailure)
	}
	if err := budget.charge(wv(prepared.splitUnits)); err != nil {
		return nil, err
	}
	certs := make([]*componentCertificate, 0, len(passes))
	for _, p := range passes {
		for _, e := range p.fresh {
			if err := d.debit(e.Item, wv(e.Units)); err != nil {
				return nil, err
			}
		}
		if budget.ceiling != MaxUnits {
			budget.source = smallestSource(p.search.top)
			budget.nodes = p.dims.BlankNodes
		}
		walk := &componentWalk{s: p.search, budget: budget, d: d, twins: newTwinClasses()}
		result, err := walk.run()
		if err != nil {
			return nil, err
		}
		certs = append(certs, certifiedComponent(result.call, p.search.top, p.dims, p.failures))
	}
	if err := d.debit(ItemComponentOrder, wv(rounds(uint64(len(certs)))).mul(wv(6)).mul(wi(len(certs)))); err != nil {
		return nil, err
	}
	res, ordered, err := r.assemble(certs, prepared)
	if err != nil {
		return nil, err
	}
	var lineSum wide
	for i := 0; i < source.Len(); i++ {
		length, occ := r.freeShape(i)
		lineSum = lineSum.add(wv(1).add(wv(length).add(wv(occ).mul(wv(8))).blocksW()))
	}
	lines := uint64(source.Len())
	if err := d.debit(ItemCanonicalLineSequence, wv(1+rounds(lines)).mul(lineSum)); err != nil {
		return nil, err
	}
	r.finish(res, ordered)
	return res, nil
}

// LabelLimited runs the unmetered walk of L1 8.3 against the work limit and
// returns the result and the limited units: the total R of the walk. The walk
// ends at the first charge after which R exceeds max(limit, A), A the allowance of
// the input (L1 7.10), with a [*LimitRefused]; an input whose allowance is
// saturated is never refused. The result is the same at every limit that
// completes.
func LabelLimited(source *Input, limit uint64) (*Result, uint64, error) {
	r, err := newRun(source, discard{})
	if err != nil {
		return nil, 0, err
	}
	type pass struct {
		search   *search
		dims     ComponentDimensions
		failures []Diagnostic
	}
	var passes []pass
	var dimensions []ComponentDimensions
	for _, comp := range r.topComponents() {
		inc, err := r.start(comp, discard{})
		if err != nil {
			return nil, 0, err
		}
		top, err := r.refineComponent(comp.nodes, comp.lines, inc, nil)
		if err != nil {
			return nil, 0, err
		}
		dims := r.measureComponent(top)
		s := r.newSearch(top)
		failures, err := (&searchFreePass{s: s, dims: dims, d: discard{}}).run()
		if err != nil {
			return nil, 0, err
		}
		passes = append(passes, pass{s, dims, failures})
		dimensions = append(dimensions, dims)
	}
	prepared := prepare(dimensions)
	var brokenBy []Failure
	for _, p := range passes {
		for _, f := range p.failures {
			brokenBy = append(brokenBy, f.Failure)
		}
	}
	slices.SortFunc(brokenBy, compareFailure)
	budget := &walkBudget{ceiling: max(limit, prepared.allowance), brokenBy: brokenBy, r: r}
	if err := budget.charge(wv(prepared.splitUnits)); err != nil {
		return nil, 0, err
	}
	certs := make([]*componentCertificate, 0, len(passes))
	for _, p := range passes {
		budget.source = smallestSource(p.search.top)
		budget.nodes = p.dims.BlankNodes
		walk := &componentWalk{s: p.search, budget: budget, twins: newTwinClasses()}
		result, err := walk.run()
		if err != nil {
			return nil, 0, err
		}
		certs = append(certs, certifiedComponent(result.call, p.search.top, p.dims, p.failures))
	}
	res, ordered, err := r.assemble(certs, prepared)
	if err != nil {
		return nil, 0, err
	}
	r.finish(res, ordered)
	return res, budget.units, nil
}
