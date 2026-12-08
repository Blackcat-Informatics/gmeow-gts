// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// This file ports python/src/gts/v2/record_fold.py: the fold of the bindings and of
// the suppression over the resolved graph content (P3 sections 6 to 9).

// recordLocation is the segment ordinal and the position of a frame.
type recordLocation struct {
	segment, position int
}

// recordFrame is a bindings or suppression frame to fold. termLimit is the number
// of identifiers its segment had defined when it stood in item order.
type recordFrame struct {
	location     recordLocation
	entries      []recordEntry
	termLimit    idBound
	hiddenBefore idBound
	inDoubt      bool
}

// blobRef is a blob name: the algorithm and the digest.
type blobRef struct {
	algorithm uint64
	digest    Digest
}

// recordScope is what the records of a frame refer to.
type recordScope struct {
	dictionaries map[int]*termDictionary
	holders      map[Digest][]int
	blobs        map[blobRef]struct{}
	frames       map[Digest]struct{}
	states       map[Digest]struct{}
	commits      map[Digest]struct{}
}

// leafRef is a resolved leaf: a term of the pool, or a ground term that no pool
// term stands for (a blank pair whose frame is no folded segment, or a triple that
// holds one).
type leafRef struct {
	ground bool
	index  int
}

// groundTerm is a blank pair or a triple of leaf references.
type groundTerm struct {
	blank     bool
	frame     Digest
	label     string
	subject   leafRef
	predicate int
	object    leafRef
}

type resolvedBinding struct {
	term     leafRef
	referent referent
}

// resolvedSuppression is a suppression entry after its leaves resolve.
type resolvedSuppression struct {
	kind        suppressionKind
	terms       [3]leafRef
	termCount   int
	graph       leafRef
	hasGraph    bool
	referent    referent
	hasReferent bool
}

// recordFinding is a finding of a record frame: the frame, the code and the reason.
type recordFinding struct {
	location recordLocation
	code     FindingCode
	reason   FindingReason
}

// recordFold is the outcome of the fold of the records of a file or segment.
type recordFold struct {
	bindings       []resolvedBinding
	suppression    []resolvedSuppression
	ground         []groundTerm
	findings       []recordFinding
	hiddenLines    map[lineRow]struct{}
	hiddenBindings map[resolvedBinding]struct{}
	hiddenBlobs    map[blobRef]struct{}
}

// held reports whether a record names a term that a damaged item holds back.
func (r *recordFold) held() bool {
	for _, finding := range r.findings {
		if finding.code == FindingOpaqueTerm {
			return true
		}
	}
	return false
}

type leafResolver struct {
	pool      *termPool
	scope     *recordScope
	groundIDs map[groundTerm]leafRef
	ground    []groundTerm
}

func (r *leafResolver) groundRef(term groundTerm) leafRef {
	if ref, ok := r.groundIDs[term]; ok {
		return ref
	}
	ref := leafRef{ground: true, index: len(r.ground)}
	r.ground = append(r.ground, term)
	r.groundIDs[term] = ref
	return ref
}

func (r *leafResolver) blank(node leafNode, ordinal int) leafRef {
	pair := groundTerm{blank: true, frame: node.frame, label: node.label}
	for _, holder := range r.scope.holders[node.frame] {
		if holder != ordinal {
			if id, ok := r.scope.dictionaries[holder].blankID(node.label); ok {
				return leafRef{index: id}
			}
			return r.groundRef(pair)
		}
	}
	return r.groundRef(pair)
}

func (r *leafResolver) subject(node leafRef) bool {
	if node.ground {
		return r.ground[node.index].blank
	}
	kind := r.pool.term(node.index).kind
	return kind == termIRI || kind == termBlank
}

// resolve resolves a leaf in the dictionary of its frame; false when a term is
// opaque.
func (r *leafResolver) resolve(nodes leaf, frame *recordFrame) (leafRef, bool) {
	dictionary := r.scope.dictionaries[frame.location.segment]
	stack := make([]leafRef, 0, len(nodes))
	for index := len(nodes) - 1; index >= 0; index-- {
		node := nodes[index]
		switch node.kind {
		case leafTerm:
			value, ok := dictionary.valueAt(node.id, frame.hiddenBefore, frame.inDoubt)
			if !ok {
				return leafRef{}, false
			}
			stack = append(stack, leafRef{index: value})
		case leafBlank:
			stack = append(stack, r.blank(node, frame.location.segment))
		default:
			n := len(stack)
			subject, predicate, object := stack[n-1], stack[n-2], stack[n-3]
			stack = stack[:n-3]
			if !r.subject(subject) || predicate.ground || r.pool.term(predicate.index).kind != termIRI {
				return leafRef{}, false
			}
			if !subject.ground && !object.ground {
				id := r.pool.intern(poolTerm{kind: termTriple, parts: [3]int{subject.index, predicate.index, object.index}})
				stack = append(stack, leafRef{index: id})
			} else {
				stack = append(stack, r.groundRef(groundTerm{subject: subject, predicate: predicate.index, object: object}))
			}
		}
	}
	return stack[len(stack)-1], true
}

func suppressionOf(entry recordEntry, leaves []leafRef) resolvedSuppression {
	target := entry.entry
	out := resolvedSuppression{kind: target.kind}
	switch {
	case target.kind == suppressBlob:
		out.referent, out.hasReferent = target.blob, true
	case target.kind == suppressBinding:
		copy(out.terms[:], leaves)
		out.termCount = len(leaves)
		out.referent, out.hasReferent = target.binding.referent, true
	case target.hasGraph:
		copy(out.terms[:], leaves[:len(leaves)-1])
		out.termCount = len(leaves) - 1
		out.graph, out.hasGraph = leaves[len(leaves)-1], true
	default:
		copy(out.terms[:], leaves)
		out.termCount = len(leaves)
	}
	return out
}

// unresolvedReferent is the reason a referent does not resolve, or zero.
func unresolvedReferent(r referent, scope *recordScope, resolveState func(Digest) bool) FindingReason {
	switch r.kind {
	case referentBlob:
		if _, ok := scope.blobs[blobRef{r.algorithm, r.digest}]; ok {
			return 0
		}
		return ReasonBlob
	case referentFrame:
		if _, ok := scope.frames[r.digest]; ok {
			return 0
		}
		return ReasonFrame
	}
	if _, ok := scope.states[r.digest]; ok {
		return 0
	}
	if resolveState != nil && resolveState(r.digest) {
		return 0
	}
	if _, ok := scope.commits[r.digest]; ok {
		return ReasonStateUnavailable
	}
	return ReasonState
}

// occurrences finds the targeted terms in a term DAG, visiting each node once.
type occurrences struct {
	pool    *termPool
	ground  []groundTerm
	targets map[int]struct{}
	matched map[int]struct{}
	cache   map[leafRef]bool
}

func (o *occurrences) components(node leafRef) ([3]leafRef, bool) {
	if node.ground {
		term := o.ground[node.index]
		if term.blank {
			return [3]leafRef{}, false
		}
		return [3]leafRef{term.subject, {index: term.predicate}, term.object}, true
	}
	term := o.pool.term(node.index)
	if term.kind != termTriple {
		return [3]leafRef{}, false
	}
	return [3]leafRef{{index: term.parts[0]}, {index: term.parts[1]}, {index: term.parts[2]}}, true
}

func (o *occurrences) contains(root leafRef) bool {
	if len(o.targets) == 0 {
		return false
	}
	pending := []leafRef{root}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		if _, done := o.cache[current]; done {
			pending = pending[:len(pending)-1]
			continue
		}
		direct := false
		if !current.ground {
			if _, ok := o.targets[current.index]; ok {
				direct = true
				o.matched[current.index] = struct{}{}
			}
		}
		if children, triple := o.components(current); triple {
			unseen := false
			for _, child := range children {
				if _, done := o.cache[child]; !done {
					pending = append(pending, child)
					unseen = true
				}
			}
			if unseen {
				continue
			}
			for _, child := range children {
				direct = direct || o.cache[child]
			}
		}
		o.cache[current] = direct
		pending = pending[:len(pending)-1]
	}
	return o.cache[root]
}

// exactLineTarget is the resolved entry that targets only this kind of line.
func exactLineTarget(row lineRow) (resolvedSuppression, bool) {
	out := resolvedSuppression{graph: leafRef{index: row.graph}, hasGraph: row.hasGraph}
	switch row.kind {
	case rowQuad:
		out.kind, out.termCount = suppressQuad, 3
		out.terms = [3]leafRef{{index: row.a}, {index: row.b}, {index: row.c}}
	case rowReifierBinding:
		out.kind, out.termCount = suppressReifierBinding, 2
		out.terms = [3]leafRef{{index: row.a}, {index: row.b}}
	case rowAnnotation:
		out.kind, out.termCount = suppressAnnotation, 3
		out.terms = [3]leafRef{{index: row.a}, {index: row.b}, {index: row.c}}
	default:
		return resolvedSuppression{}, false
	}
	return out, true
}

// lineTargets are the slots of a line that a term entry matches and the entries that
// target the line or part of it.
func lineTargets(row lineRow) (slots []leafRef, options []resolvedSuppression) {
	graphID, hasGraph := row.graph, row.hasGraph
	if row.kind == rowEmptyGraph {
		graphID, hasGraph = row.a, true
	}
	var graph []leafRef
	if hasGraph {
		graph = []leafRef{{index: graphID}}
		options = append(options, resolvedSuppression{kind: suppressGraph, terms: [3]leafRef{{index: graphID}}, termCount: 1})
	}
	exact, ok := exactLineTarget(row)
	if !ok {
		return graph, options
	}
	if row.kind == rowAnnotation || row.kind == rowReifierBinding {
		options = append(options, resolvedSuppression{kind: suppressReifier, terms: [3]leafRef{{index: row.a}}, termCount: 1})
	}
	options = append(options, exact)
	return append(append([]leafRef{}, exact.terms[:exact.termCount]...), graph...), options
}

type hiddenSets struct {
	lines    map[lineRow]struct{}
	bindings map[resolvedBinding]struct{}
	blobs    map[blobRef]struct{}
	matched  map[resolvedSuppression]struct{}
}

func hiddenBy(suppressions map[resolvedSuppression]struct{}, lines []lineRow, bindings []resolvedBinding, blobs map[blobRef]struct{}, pool *termPool, ground []groundTerm) hiddenSets {
	out := hiddenSets{
		lines: make(map[lineRow]struct{}), bindings: make(map[resolvedBinding]struct{}),
		blobs: make(map[blobRef]struct{}), matched: make(map[resolvedSuppression]struct{}),
	}
	if len(suppressions) == 0 {
		return out
	}
	terms := make(map[int]resolvedSuppression)
	targets := make(map[int]struct{})
	for entry := range suppressions {
		if entry.kind == suppressTerm && !entry.terms[0].ground {
			terms[entry.terms[0].index] = entry
			targets[entry.terms[0].index] = struct{}{}
		}
	}
	found := &occurrences{pool: pool, ground: ground, targets: targets, matched: make(map[int]struct{}), cache: make(map[leafRef]bool)}
	for _, line := range lines {
		slots, options := lineTargets(line)
		hit := false
		for _, option := range options {
			if _, ok := suppressions[option]; ok {
				out.matched[option] = struct{}{}
				hit = true
			}
		}
		// Check every slot so that a hidden line can still witness more than one rule.
		contained := false
		for _, slot := range slots {
			contained = found.contains(slot) || contained
		}
		if contained || hit {
			out.lines[line] = struct{}{}
		}
	}
	for _, b := range bindings {
		if !b.term.ground {
			exact := resolvedSuppression{kind: suppressBinding, terms: [3]leafRef{b.term}, termCount: 1, referent: b.referent, hasReferent: true}
			if _, ok := suppressions[exact]; ok {
				out.matched[exact] = struct{}{}
				out.bindings[b] = struct{}{}
			}
		}
		if found.contains(b.term) {
			out.bindings[b] = struct{}{}
		}
	}
	for entry := range suppressions {
		if entry.kind == suppressBlob && entry.hasReferent {
			name := blobRef{entry.referent.algorithm, entry.referent.digest}
			if _, ok := blobs[name]; ok {
				out.blobs[name] = struct{}{}
				out.matched[entry] = struct{}{}
			}
		}
	}
	for id := range found.matched {
		out.matched[terms[id]] = struct{}{}
	}
	return out
}

// foldRecords resolves the records of the frames, in file order, against the final
// graph and the declared referents. resolveState decides whether a graph state a
// binding names is available; checkReferents turns the check of referents off for
// the own fold of a segment.
func foldRecords(frames []recordFrame, scope *recordScope, pool *termPool, lines []lineRow, resolveState func(Digest) bool, checkReferents bool) *recordFold {
	resolver := &leafResolver{pool: pool, scope: scope, groundIDs: make(map[groundTerm]leafRef)}
	var findings []recordFinding
	seenFinding := make(map[recordFinding]struct{})
	add := func(f recordFinding) {
		if _, ok := seenFinding[f]; !ok {
			seenFinding[f] = struct{}{}
			findings = append(findings, f)
		}
	}
	missing := make(map[referent]struct{})
	var missingFindings []recordFinding
	var bindings []resolvedBinding
	seenBinding := make(map[resolvedBinding]struct{})
	suppressionAt := make(map[resolvedSuppression][]recordLocation)
	var suppressions []resolvedSuppression
	for index := range frames {
		frame := &frames[index]
		where := frame.location
		for _, record := range frame.entries {
			raw := record.leaves()
			forward := false
			for _, nodes := range raw {
				for _, node := range nodes {
					forward = forward || (node.kind == leafTerm && !frame.termLimit.above(node.id))
				}
			}
			if forward {
				add(recordFinding{location: where, code: FindingForwardReference})
				continue
			}
			resolvedLeaves := make([]leafRef, 0, len(raw))
			opaque := false
			for _, nodes := range raw {
				ref, ok := resolver.resolve(nodes, frame)
				if !ok {
					add(recordFinding{location: where, code: FindingOpaqueTerm})
					opaque = true
					break
				}
				resolvedLeaves = append(resolvedLeaves, ref)
			}
			if opaque {
				continue
			}
			if record.suppression {
				entry := suppressionOf(record, resolvedLeaves)
				locations, seen := suppressionAt[entry]
				if !seen {
					suppressions = append(suppressions, entry)
				}
				if !containsLocation(locations, where) {
					suppressionAt[entry] = append(locations, where)
				}
				continue
			}
			bound := resolvedBinding{term: resolvedLeaves[0], referent: record.binding.referent}
			if _, ok := seenBinding[bound]; !ok {
				seenBinding[bound] = struct{}{}
				bindings = append(bindings, bound)
			}
			if bound.term.ground {
				add(recordFinding{location: where, code: FindingBindingUnanchored})
			}
			if checkReferents {
				if reason := unresolvedReferent(record.binding.referent, scope, resolveState); reason != 0 {
					if _, ok := missing[record.binding.referent]; !ok {
						missing[record.binding.referent] = struct{}{}
						missingFindings = append(missingFindings, recordFinding{where, FindingMissingDependency, reason})
					}
				}
			}
		}
	}
	suppressionSet := make(map[resolvedSuppression]struct{}, len(suppressions))
	for _, entry := range suppressions {
		suppressionSet[entry] = struct{}{}
	}
	hidden := hiddenBy(suppressionSet, lines, bindings, scope.blobs, pool, resolver.ground)
	for _, entry := range suppressions {
		if _, matched := hidden.matched[entry]; matched {
			continue
		}
		for _, where := range suppressionAt[entry] {
			add(recordFinding{where, FindingSuppressionUnmatched, suppressionReason(entry.kind)})
		}
	}
	return &recordFold{
		bindings: bindings, suppression: suppressions, ground: resolver.ground,
		findings:    append(findings, missingFindings...),
		hiddenLines: hidden.lines, hiddenBindings: hidden.bindings, hiddenBlobs: hidden.blobs,
	}
}

func containsLocation(list []recordLocation, where recordLocation) bool {
	for _, at := range list {
		if at == where {
			return true
		}
	}
	return false
}

// suppressionReason is the reason that names the kind of a suppression entry.
func suppressionReason(kind suppressionKind) FindingReason {
	return reasonCode(Reason(suppressionNames[kind]))
}
