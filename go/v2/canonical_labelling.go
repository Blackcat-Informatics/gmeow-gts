// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"slices"
)

// This file ports python/src/gts/v2/canonical_labelling.py: the labelling level of the
// canonical check (P7 section 4.6, LABELLING). The stored label of a blank node is
// compared with its final position in the labelling of the own fold, and the content
// digest of the last index of the segment with the digest of the fold.

// blankOrigin is a readable blank dictionary entry and the item position of its terms
// frame.
type blankOrigin struct {
	term     int
	position int
}

// blankOrigins lists the blank terms of the own fold of segment ordinal in dictionary
// order, each with the position of the terms frame that declares it.
func (b *resultBuild) blankOrigins(ordinal int, fold *contentFold) []blankOrigin {
	var out []blankOrigin
	dictionary := fold.graph.dictionaries[ordinal]
	for _, event := range b.content.segments[ordinal].graph {
		batch := event.frame.terms
		if batch == nil {
			continue
		}
		for offset, term := range batch.terms {
			if term.kind != 3 {
				continue
			}
			if ref, resolved := dictionary.resolvedID(batch.idBase + uint64(offset)); resolved {
				out = append(out, blankOrigin{ref, event.position})
			}
		}
	}
	return out
}

// imageMap holds the image of each leaf of the fold under the permutation that the
// stored labels give to the blank nodes.
type imageMap struct {
	pool   *termPool
	ground []groundTerm
	known  map[groundTerm]leafRef
	images map[leafRef]leafRef
}

// errMissingImage reports a term that has no image in the fold under the stored-label
// permutation.
var errMissingImage = fmt.Errorf("a term has no image in the fold")

func newImageMap(pool *termPool, ground []groundTerm, blanks map[int]int) *imageMap {
	m := &imageMap{
		pool: pool, ground: ground, known: make(map[groundTerm]leafRef, len(ground)),
		images: make(map[leafRef]leafRef, len(blanks)),
	}
	for index, term := range ground {
		m.known[term] = leafRef{ground: true, index: index}
	}
	for ref, image := range blanks {
		m.images[leafRef{index: ref}] = leafRef{index: image}
	}
	return m
}

// leaf is the image of a term of the pool or of a ground term.
func (m *imageMap) leaf(root leafRef) (leafRef, error) {
	pending := []leafRef{root}
	for len(pending) > 0 {
		ref := pending[len(pending)-1]
		if _, done := m.images[ref]; done {
			pending = pending[:len(pending)-1]
			continue
		}
		var subject, predicate, object leafRef
		var isTriple, isGround bool
		if ref.ground {
			term := m.ground[ref.index]
			if term.blank {
				return leafRef{}, errMissingImage
			}
			subject, predicate, object, isTriple, isGround = term.subject, leafRef{index: term.predicate}, term.object, true, true
		} else {
			term := m.pool.term(ref.index)
			switch term.kind {
			case termBlank:
				return leafRef{}, errMissingImage
			case termTriple:
				subject, predicate, object, isTriple = leafRef{index: term.parts[0]}, leafRef{index: term.parts[1]}, leafRef{index: term.parts[2]}, true
			}
		}
		if !isTriple {
			m.images[ref] = ref
			pending = pending[:len(pending)-1]
			continue
		}
		var missing []leafRef
		for _, child := range []leafRef{subject, object} {
			if _, done := m.images[child]; !done {
				missing = append(missing, child)
			}
		}
		if len(missing) != 0 {
			pending = append(pending, missing...)
			continue
		}
		subjectImage, objectImage := m.images[subject], m.images[object]
		var image leafRef
		if isGround {
			found, ok := m.known[groundTerm{subject: subjectImage, predicate: predicate.index, object: objectImage}]
			if !ok {
				return leafRef{}, errMissingImage
			}
			image = found
		} else {
			id, ok := m.pool.lookup(poolTerm{kind: termTriple, parts: [3]int{subjectImage.index, predicate.index, objectImage.index}})
			if !ok {
				return leafRef{}, errMissingImage
			}
			image = leafRef{index: id}
		}
		m.images[ref] = image
		pending = pending[:len(pending)-1]
	}
	return m.images[root], nil
}

// term is the image of a term of the pool.
func (m *imageMap) term(ref int) (int, error) {
	image, err := m.leaf(leafRef{index: ref})
	return image.index, err
}

// suppression is the image of a suppression entry.
func (m *imageMap) suppression(entry resolvedSuppression) (resolvedSuppression, error) {
	out := entry
	for index := range entry.termCount {
		image, err := m.leaf(entry.terms[index])
		if err != nil {
			return out, err
		}
		out.terms[index] = image
	}
	if entry.hasGraph {
		image, err := m.leaf(entry.graph)
		if err != nil {
			return out, err
		}
		out.graph = image
	}
	return out, nil
}

// typedEntryKey identifies a typed value for comparison.
func typedEntryKey(entry typedEntry) string { return fmt.Sprintf("%d %+v", entry.ref, entry.value) }

// preservesFold reports whether the permutation maps the rows, bindings, suppression
// entries and typed values of the fold onto themselves.
func (m *imageMap) preservesFold(fold *contentFold) bool {
	rows := fold.graph.lines.set
	for row := range rows {
		image := row
		slots := []*int{&image.a}
		switch row.kind {
		case rowQuad, rowAnnotation:
			slots = append(slots, &image.b, &image.c)
		case rowReifierBinding:
			slots = append(slots, &image.b)
		}
		if row.hasGraph && row.kind != rowEmptyGraph {
			slots = append(slots, &image.graph)
		}
		for _, slot := range slots {
			mapped, err := m.term(*slot)
			if err != nil {
				return false
			}
			*slot = mapped
		}
		if _, held := rows[image]; !held {
			return false
		}
	}
	bindings := make(map[resolvedBinding]struct{}, len(fold.records.bindings))
	for _, binding := range fold.records.bindings {
		bindings[binding] = struct{}{}
	}
	for _, binding := range fold.records.bindings {
		image, err := m.leaf(binding.term)
		if err != nil {
			return false
		}
		if _, held := bindings[resolvedBinding{image, binding.referent}]; !held {
			return false
		}
	}
	suppression := make(map[resolvedSuppression]struct{}, len(fold.records.suppression))
	for _, entry := range fold.records.suppression {
		suppression[entry] = struct{}{}
	}
	for _, entry := range fold.records.suppression {
		image, err := m.suppression(entry)
		if err != nil {
			return false
		}
		if _, held := suppression[image]; !held {
			return false
		}
	}
	values := make(map[string]struct{}, len(fold.graph.values))
	for _, entry := range fold.graph.values {
		values[typedEntryKey(entry)] = struct{}{}
	}
	for _, entry := range fold.graph.values {
		image, err := m.term(entry.ref)
		if err != nil {
			return false
		}
		if _, held := values[typedEntryKey(typedEntry{image, entry.value})]; !held {
			return false
		}
	}
	return true
}

// labellingDifference judges the stored labels of the own fold against the positions
// that its labelling gave (`_label_difference`).
func (b *resultBuild) labellingDifference(ordinal int, fold *contentFold, run *labelRun) (*canonicalDifference, error) {
	pool := fold.graph.pool
	refs := make([]int, 0, len(run.blanks))
	for ref := range run.blanks {
		refs = append(refs, ref)
	}
	slices.Sort(refs)
	stored := make(map[string]int, len(refs))
	duplicated := make(map[string]bool)
	for _, ref := range refs {
		label := pool.term(ref).text
		if _, seen := stored[label]; seen {
			duplicated[label] = true
		}
		stored[label] = ref
	}
	images := make(map[int]int, len(refs))
	moved := make(map[int]bool)
	for _, ref := range refs {
		label := appendHead(nil, 0, run.blanks[ref])
		image, found := stored[string(label)]
		if !found || duplicated[string(label)] {
			image = -1
		}
		images[ref] = image
		if image != ref {
			moved[ref] = true
		}
	}
	if len(moved) == 0 {
		return nil, nil
	}
	defined := make(map[int]int, len(images))
	for ref, image := range images {
		if image >= 0 {
			defined[ref] = image
		}
	}
	if len(defined) == len(images) && newImageMap(pool, fold.records.ground, defined).preservesFold(fold) {
		return nil, nil
	}
	for _, origin := range b.blankOrigins(ordinal, fold) {
		if moved[origin.term] {
			return &canonicalDifference{position: origin.position, check: CheckLabelling}, nil
		}
	}
	return nil, fmt.Errorf("gts v2: missing blank origin for canonical labelling of segment %d", ordinal)
}
