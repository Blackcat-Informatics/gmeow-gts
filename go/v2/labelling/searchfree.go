// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

// searchFreePass is the search-free pass of one top component (L1 7.10), debited
// event by event. A rule 3 call tests its target cell against the smallest source
// identifier until the first failure, which it records and does not descend into.
// A call whose nested call did not complete does not complete either.
type searchFreePass struct {
	s        *search
	dims     ComponentDimensions
	d        debiter
	failures []Diagnostic
}

type sfStep struct {
	push   *sfFrame
	done   bool
	result *call
	err    error
}

// sfFrame is one call of the pass. The calls nest without recursion: the driver
// keeps their frames on a stack.
type sfFrame struct {
	p               *searchFreePass
	component       *refined
	started         bool
	awaiting        bool
	smallest        int
	refinementUnits wide
	fixed           []int
	entries         []entry
	fixUnits        wide
	remaining       []*refined
	next            int
	nested          []*call
	complete        bool
}

func (p *searchFreePass) run() ([]Diagnostic, error) {
	stack := []*sfFrame{{p: p, component: p.s.top}}
	var sent *call
	for len(stack) > 0 {
		step := stack[len(stack)-1].resume(sent)
		switch {
		case step.err != nil:
			return nil, step.err
		case step.done:
			stack = stack[:len(stack)-1]
			sent = step.result
		default:
			stack = append(stack, step.push)
			sent = nil
		}
	}
	return p.failures, nil
}

func (f *sfFrame) resume(sent *call) sfStep {
	p := f.p
	s := p.s
	if !f.started {
		f.started = true
		f.smallest = smallestSource(f.component)
		f.fixed = singletons(f.component)
		if len(f.fixed) == 0 {
			target := f.component.nodeCells[0]
			ok, err := p.tests(target)
			if err != nil {
				return sfStep{err: err}
			}
			if !ok {
				p.failures = append(p.failures, Diagnostic{
					Failure: Failure{
						PathPosition:   uint64(s.r.nfixed),
						TiedCell:       uint64(len(target)),
						ComponentNodes: p.dims.BlankNodes,
						ComponentLines: p.dims.Lines,
					},
					ComponentSource: s.r.nodes[smallestSource(s.top)],
					CellSource:      s.r.nodes[target[0]],
				})
				return sfStep{done: true}
			}
			child, err := s.r.individualize(f.component, target[0], p.d)
			if err != nil {
				return sfStep{err: err}
			}
			f.component = child
			f.refinementUnits = child.refinementUnits
			f.fixed = singletons(child)
		}
		s.enter(f.fixed)
		remainder, err := s.debitFixing(p.d, f.component, f.fixed)
		if err != nil {
			return sfStep{err: err}
		}
		f.entries, f.fixUnits = s.entries(f.component, f.fixed)
		if !remainder.isZero() {
			if err := p.d.debit(ItemSplitRemainder, remainder); err != nil {
				return sfStep{err: err}
			}
		}
		f.remaining, _ = s.nest(f.component)
		f.complete = true
	} else if f.awaiting {
		f.awaiting = false
		if sent == nil {
			f.complete = false
		} else {
			f.nested = append(f.nested, sent)
		}
	}
	if f.next < len(f.remaining) {
		child := f.remaining[f.next]
		f.next++
		f.awaiting = true
		return sfStep{push: &sfFrame{p: p, component: child}}
	}
	s.leave(f.fixed)
	if !f.complete {
		return sfStep{done: true}
	}
	// The debits of the completion are made inside the fixing in the reference
	// engine; they read no position.
	weight, err := s.debitCompletion(p.d, f.component, f.entries, f.nested)
	if err != nil {
		return sfStep{err: err}
	}
	sortNested(f.nested)
	return sfStep{done: true, result: &call{
		fixed: f.fixed, entries: f.entries, nested: f.nested, smallest: f.smallest,
		refinementUnits: f.refinementUnits, fixUnits: f.fixUnits, weight: weight,
	}}
}

// tests tests the smallest member of the target cell against the others, each
// test debited first, until the first failure.
func (p *searchFreePass) tests(target []int) (bool, error) {
	s := p.s
	index := s.permutationIndex()
	first := target[0]
	for _, vertex := range target[1:] {
		if s.twins.representative(first) == s.twins.representative(vertex) {
			continue
		}
		if err := p.d.debit(ItemTwinTest, index.charge(first, vertex)); err != nil {
			return false, err
		}
		if !index.test(first, vertex) {
			return false, nil
		}
		s.twins.join(first, vertex)
	}
	return true, nil
}
