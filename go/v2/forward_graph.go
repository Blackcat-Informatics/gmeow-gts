// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// TermValue is a P3 dictionary term. References name preceding dictionary
// values. Triple components and a datatype carry their term where available.
type TermValue struct {
	ID, Segment, Kind uint64
	Text, Language    string
	Form              uint64
	DatatypeID        *uint64
	Datatype          *TermValue
	TripleIDs         [3]uint64
	Components        [3]*TermValue
	Reference         *DeclaredUnit
	Scalar            *ScalarValue
}

// ScalarValue is the P3 typed value. For a negative integer the magnitude
// represents -1-magnitude.
type ScalarValue struct {
	Kind              uint64
	Boolean, Negative bool
	Magnitude         uint64
	Seconds           int64
	Nanoseconds       uint64
	Octets            []byte
}

// RowValue carries the source graph and column IDs. Terms lists the typed
// columns for a folded row, and Graph is the typed graph for a named line.
type RowValue struct {
	Kind, Count uint64
	GraphID     *uint64
	Columns     []uint64
	Graph       *TermValue
	Terms       []*TermValue
}

// A frame's term and row work is handed over at its boundary. Only the current
// dictionary, value declarations and reported missing declarations are retained.
type forwardGraph struct {
	projection *forwardJournal
	dictionary *termDictionary
	values     map[valueRef]valueOctets
	missing    map[valueRef]struct{}
}

func (g *forwardGraph) segment(ordinal int) {
	g.dictionary = newTermDictionary(newTermPool(), ordinal)
	g.dictionary.forward = true
	if g.values == nil {
		g.values = make(map[valueRef]valueOctets)
		g.missing = make(map[valueRef]struct{})
	}
}

func (d *termDictionary) streamTerm(id uint64, wire wireTerm, resolved int, problem termProblem, doubt bool, values map[valueRef]valueOctets) (*TermValue, ArrivalStatus) {
	v := &TermValue{Segment: uint64(d.segment), ID: id, Kind: wire.kind, Text: string(wire.text), Language: wire.language, Form: wire.form}
	status := ArrivalUnreadable
	if resolved >= 0 {
		status = ArrivalFolded
	}
	if wire.kind == 2 || wire.kind == 5 {
		if wire.form == 1 {
			v.DatatypeID = uintPointer(wire.datatype)
			if e := d.entry(wire.datatype); e != nil && wire.datatype < id {
				v.Datatype = e.term
			}
		}
	}
	if ref, ok := valueReference(wire); ok {
		v.Reference = &DeclaredUnit{ref.digest, ref.length}
		_, declared := values[ref]
		datatypeOK := wire.kind != 5 || wire.form != 1 || v.Datatype != nil && v.Datatype.Kind == 1 && d.entry(wire.datatype).arrival == ArrivalFolded
		if declared && datatypeOK && problem.finding == 0 {
			status = ArrivalByReference
		}
	}
	if wire.kind == 4 {
		v.TripleIDs = wire.triple
		referenced, readable := false, true
		for i, child := range wire.triple {
			e := d.entry(child)
			if child >= id || e == nil || e.arrival == ArrivalUnreadable {
				readable = false
				continue
			}
			v.Components[i] = e.term
			referenced = referenced || e.arrival == ArrivalByReference
		}
		if readable && referenced && problem.finding == 0 {
			status = ArrivalByReference
		}
	}
	if wire.kind == 6 {
		s := wire.value
		v.Scalar = &ScalarValue{Kind: s.kind, Boolean: s.boolean, Negative: s.negative, Magnitude: s.magnitude, Seconds: s.seconds, Nanoseconds: s.nanoseconds, Octets: slices.Clone(s.octets)}
	}
	if doubt {
		status = ArrivalUnreadable
	}
	return v, status
}

func (g *forwardGraph) observe(content *decidedContent, segment, position int) {
	template := ArrivalItem{Segment: uint64(segment), Position: uint64(position)}
	note := func(code FindingCode, reason FindingReason) {
		content.findings = append(content.findings, contentFinding{segment, Finding{Code: code, Reason: reason, Position: uintPointer(uint64(position))}})
	}
	for _, event := range content.content.graph {
		f := event.frame
		if f.terms == nil && f.hasReservation {
			g.dictionary.reserve(f.reservation, f.sealed)
		}
		if f.terms != nil {
			res := g.dictionary.add(f.terms, g.values, event.inDoubt)
			for _, code := range res.findings.codes() {
				note(code, 0)
			}
			if res.orderHolds != nil && !*res.orderHolds {
				note(FindingDeclaredOrderViolated, 0)
			}
			for _, v := range res.missing {
				if _, known := g.missing[v]; !known {
					if g.projection != nil {
						saveMapEntry(g.projection, g.missing, v)
					}
					g.missing[v] = struct{}{}
					note(FindingMissingDependency, ReasonValue)
				}
			}
			for i := range f.terms.terms {
				e := g.dictionary.entry(f.terms.idBase + uint64(i))
				item := template
				item.Kind, item.Index, item.Status = ArrivalTerm, uint64(i), e.arrival
				item.Value.Term = e.term
				content.arrivals = append(content.arrivals, item)
			}
		}
		if f.rows != nil {
			var findings termFindings
			for i, row := range f.rows.rows {
				item := template
				item.Kind, item.Index = ArrivalRow, uint64(i)
				v, status, problem := g.row(row, event.hiddenBefore, event.inDoubt)
				item.Value.Row, item.Status = v, status
				if status == ArrivalFolded || status == ArrivalByReference {
					item.Open = []OpenKind{OpenHiding}
					switch row.kind {
					case rowAnnotation:
						item.Open = append(item.Open, OpenCount)
					case rowEmptyGraph:
						item.Open = append(item.Open, OpenEmptyGraph)
					}
				}
				findings |= problem
				content.arrivals = append(content.arrivals, item)
			}
			for _, code := range findings.codes() {
				note(code, 0)
			}
		}
	}
	for _, f := range content.content.records {
		items, issues := g.records(f, template)
		content.arrivals = append(content.arrivals, items...)
		for _, code := range issues.codes() {
			note(code, 0)
		}
	}
	remember := func(m foldPackMember) {
		if m.kind == memberValue {
			name := valueRef{m.digest, m.totalLength}
			if g.projection != nil {
				saveMapEntry(g.projection, g.values, name)
			}
			g.values[name] = valueOctets{}
		}
	}
	for _, at := range content.content.blobs {
		if m := at.content.member; m != nil {
			remember(*m)
		}
		for _, m := range at.content.pack {
			remember(m)
		}
	}
}

func (g *forwardGraph) row(row sourceRow, hidden idBound, doubt bool) (*RowValue, ArrivalStatus, termFindings) {
	slots := row.slots()
	v := &RowValue{Kind: uint64(row.kind), Count: row.count}
	if row.hasGraph {
		v.GraphID = uintPointer(row.graph)
	}
	if row.kind == rowEmptyGraph {
		v.GraphID = uintPointer(row.a)
	}
	for i, slot := range slots {
		if row.kind != rowEmptyGraph && (!row.hasGraph || i != len(slots)-1) {
			v.Columns = append(v.Columns, slot.id)
		}
	}
	d := g.dictionary
	for _, slot := range slots {
		if !d.next.above(slot.id) {
			return v, ArrivalDropped, findForwardReference
		}
	}
	status := ArrivalFolded
	for _, slot := range slots {
		e := d.entry(slot.id)
		if doubt || e == nil || e.arrival == ArrivalUnreadable || hidden.above(e.firstSource) {
			return v, ArrivalHeld, findOpaqueTerm
		}
		if e.arrival == ArrivalByReference {
			status = ArrivalByReference
		}
	}
	for _, slot := range slots {
		if len(slot.valid) > 0 && d.invalidPosition(slot.id, slot.valid...) {
			return v, ArrivalDropped, findPositionConstraint
		}
	}
	for _, id := range v.Columns {
		v.Terms = append(v.Terms, d.entry(id).term)
	}
	if v.GraphID != nil {
		v.Graph = d.entry(*v.GraphID).term
	}
	return v, status, 0
}
