// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// This file ports python/src/gts/v2/records.py: the wire records of the bindings and
// suppression frames (P3 sections 6.3, 7.1 and 9.1).

// The kinds of leaf node (P3 section 6.3).
const (
	leafTerm   uint8 = 1
	leafBlank  uint8 = 2
	leafTriple uint8 = 3
)

// leafNode is a node of a leaf in preorder: a term identifier, a blank pair (the
// identifier of the frame that defines the label, and the label), or a triple whose
// three children follow it.
type leafNode struct {
	kind  uint8
	id    uint64
	frame Digest
	label string
}

type leaf []leafNode

// The kinds of referent (P3 section 7.1).
const (
	referentBlob  uint8 = 1
	referentFrame uint8 = 2
	referentState uint8 = 3
)

// referent is a blob reference (algorithm and digest), a frame identifier or a state
// identifier.
type referent struct {
	kind      uint8
	algorithm uint64
	digest    Digest
}

type binding struct {
	term     leaf
	referent referent
}

// suppressionKind is the kind of a suppression entry (P3 section 9.1).
type suppressionKind uint8

// The kinds of suppression entry.
const (
	suppressTerm suppressionKind = iota + 1
	suppressQuad
	suppressReifier
	suppressGraph
	suppressBlob
	suppressReifierBinding
	suppressAnnotation
	suppressBinding
)

var suppressionNames = [...]string{"", "term", "quad", "reifier", "graph", "blob", "reifier_binding", "annotation", "binding"}

// suppressionEntry is a suppression entry. The target is leaves (one leaf for a term,
// reifier or graph entry, the leaves of a line plus an optional graph for the others),
// a blob reference or a binding.
type suppressionEntry struct {
	kind     suppressionKind
	leaves   []leaf
	graph    leaf
	hasGraph bool
	blob     referent
	binding  binding
}

// recordEntry is one entry of a record frame: a binding or a suppression entry.
type recordEntry struct {
	suppression bool
	binding     binding
	entry       suppressionEntry
}

// leaves are the leaves of the entry that name terms, in order, the graph last.
func (e recordEntry) leaves() []leaf {
	if !e.suppression {
		return []leaf{e.binding.term}
	}
	switch e.entry.kind {
	case suppressBlob:
		return nil
	case suppressBinding:
		return []leaf{e.entry.binding.term}
	case suppressTerm, suppressReifier, suppressGraph:
		return e.entry.leaves
	}
	if e.entry.hasGraph {
		return append(append([]leaf{}, e.entry.leaves...), e.entry.graph)
	}
	return e.entry.leaves
}

// recordsDecoder reads the records of a bindings or suppression payload.
type recordsDecoder struct {
	*foldCursor
	registry uint64
	triples  []leaf
}

func (d *recordsDecoder) tag(last uint64) uint64 {
	size := d.list()
	d.check(size > 0, WrongLength)
	kind := d.contentCode(last, d.registry)
	d.check(size == 2, WrongLength)
	return kind
}

func (d *recordsDecoder) leaf() leaf {
	var nodes leaf
	pending := 1
	hasTriple := false
	for pending > 0 && d.reason == "" {
		pending--
		switch d.tag(3) {
		case 1:
			nodes = append(nodes, leafNode{kind: leafTerm, id: d.uint()})
		case 2:
			d.record(2)
			node := leafNode{kind: leafBlank}
			copy(node.frame[:], d.bytesOf(32))
			node.label = string(d.body(2))
			nodes = append(nodes, node)
		default:
			d.record(3)
			nodes = append(nodes, leafNode{kind: leafTriple})
			pending += 3
			hasTriple = true
		}
	}
	if hasTriple && d.reason == "" {
		d.triples = append(d.triples, nodes)
	}
	return nodes
}

func (d *recordsDecoder) blob() referent {
	d.record(2)
	out := referent{kind: referentBlob, algorithm: d.contentCode(1, d.registry)}
	copy(out.digest[:], d.bytesOf(32))
	return out
}

func (d *recordsDecoder) referent() referent {
	switch d.tag(3) {
	case 1:
		return d.blob()
	case 2:
		out := referent{kind: referentFrame}
		copy(out.digest[:], d.bytesOf(32))
		return out
	}
	out := referent{kind: referentState}
	copy(out.digest[:], d.bytesOf(32))
	return out
}

func (d *recordsDecoder) binding() binding {
	d.record(2)
	term := d.leaf()
	return binding{term: term, referent: d.referent()}
}

func (d *recordsDecoder) suppression() suppressionEntry {
	entry := suppressionEntry{kind: suppressionKind(d.tag(8))}
	if d.reason != "" {
		return entry
	}
	switch entry.kind {
	case suppressTerm, suppressReifier, suppressGraph:
		entry.leaves = []leaf{d.leaf()}
	case suppressBlob:
		entry.blob = d.blob()
	case suppressBinding:
		entry.binding = d.binding()
	default:
		width := 3
		if entry.kind == suppressReifierBinding {
			width = 2
		}
		d.record(uint64(width + 1))
		for range width {
			entry.leaves = append(entry.leaves, d.leaf())
		}
		entry.hasGraph = d.option(func() { entry.graph = d.leaf() })
	}
	return entry
}

// forbiddenTriple reports whether a triple of the leaf holds no blank pair at any
// depth (P3 section 6.3).
func forbiddenTriple(nodes leaf) bool {
	var flags []bool
	invalid := false
	for index := len(nodes) - 1; index >= 0; index-- {
		if nodes[index].kind != leafTriple {
			flags = append(flags, nodes[index].kind == leafBlank)
			continue
		}
		n := len(flags)
		hasPair := flags[n-1] || flags[n-2] || flags[n-3]
		flags = append(flags[:n-3], hasPair)
		invalid = invalid || !hasPair
	}
	return invalid
}

// decodeRecords reads the count of entries from content and the entries from payload.
func decodeRecords(content, payload []byte, registry uint64, suppression bool) ([]recordEntry, *contentFailure) {
	header := newFoldCursor(content)
	header.record(1)
	expected := header.uint()
	if failure := header.done(); failure != nil {
		return nil, failure
	}
	d := &recordsDecoder{foldCursor: newFoldCursor(payload), registry: registry}
	count := d.list()
	entries := make([]recordEntry, 0, min(count, rdfDecodeBatch))
	for index := uint64(0); index < count && d.reason == ""; index++ {
		if suppression {
			entries = append(entries, recordEntry{suppression: true, entry: d.suppression()})
		} else {
			entries = append(entries, recordEntry{binding: d.binding()})
		}
	}
	if d.reason == "" {
		d.check(d.pos == len(d.data), WrongLength)
	}
	if d.reason == "" {
		d.check(count == expected, inconsistentCounts)
	}
	if d.reason == "" {
		for _, nodes := range d.triples {
			if forbiddenTriple(nodes) {
				d.reason = ForbiddenCombination
				break
			}
		}
	}
	if failure := d.failure(); failure != nil {
		return nil, failure
	}
	return entries, nil
}
