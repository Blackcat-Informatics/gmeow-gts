// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// bundleChecks is the number of checks of the profile bundle (PF-bundle, section 1).
const bundleChecks = 5

// The class of a nested-file term (PF-bundle section 2), the depth Dmax and the size
// Smax (PF-bundle section 3).
const (
	bundleNestedFile        = "https://w3id.org/gts/pf/bundle#NestedFile"
	bundleDepth      uint64 = 4
	bundleSize       uint64 = 1 << 32
)

// bundleTermState is what the facts of the fold say of one nested-file term before any
// nested read.
type bundleTermState uint8

const (
	// bundleBinding: check 1 fails.
	bundleBinding bundleTermState = iota
	// bundleTooLarge: check 2 fails for the bound blob.
	bundleTooLarge
	// bundleUnavailable: check 3 fails for the bound blob.
	bundleUnavailable
	// bundleUnchecked: the bound blob has no verified declaration and some refused or not
	// run, so checks 1 and 2 alone judge the term (PF-bundle-15).
	bundleUnchecked
	// bundleReadable: the bytes of the bound blob are rebuilt and the blob is read.
	bundleReadable
)

// bundleTerm is a nested-file term of a fold and, once it passes check 1, its blob.
type bundleTerm struct {
	state bundleTermState
	name  blobRef
}

// bundleTerms judges each nested-file term of the fold by the facts of the fold.
func bundleTerms(fold *contentFold) []bundleTerm {
	graph := newRollsetGraph(fold)
	typeID, hasType := graph.termOf(rdfNamespace + "type")
	classID, hasClass := graph.termOf(bundleNestedFile)
	if !hasType || !hasClass {
		return nil
	}
	var nodes []int
	for node, predicates := range graph.out {
		if kind := graph.pool.term(node).kind; (kind == termIRI || kind == termBlank) && slices.Contains(predicates[typeID], classID) {
			nodes = append(nodes, node)
		}
	}
	slices.Sort(nodes)
	count := make(map[int]int)
	bound := make(map[int]blobRef)
	for _, binding := range fold.records.bindings {
		if _, hidden := fold.records.hiddenBindings[binding]; hidden || binding.term.ground {
			continue
		}
		count[binding.term.index]++
		if binding.referent.kind == referentBlob {
			bound[binding.term.index] = blobRef{binding.referent.algorithm, binding.referent.digest}
		}
	}
	entries := make(map[blobRef]blobEntry, len(fold.blobs.entries))
	for _, entry := range fold.blobs.entries {
		entries[entry.name] = entry
	}
	terms := make([]bundleTerm, 0, len(nodes))
	for _, node := range nodes {
		name, isBlob := bound[node]
		if count[node] != 1 || !isBlob {
			terms = append(terms, bundleTerm{state: bundleBinding})
			continue
		}
		entry, held := entries[name]
		state := bundleReadable
		switch {
		case held && entry.length > bundleSize:
			state = bundleTooLarge
		case !held || !entry.present():
			state = bundleUnavailable
		case entry.state == blobUnchecked:
			state = bundleUnchecked
		case entry.state != blobComplete:
			state = bundleUnavailable
		}
		terms = append(terms, bundleTerm{state, name})
	}
	return terms
}

// blob returns the name of the blob of a term that passes check 1.
func (t bundleTerm) blob() (blobRef, bool) { return t.name, t.state != bundleBinding }

// bundleBytes returns the rebuilt bytes of the first verified declaration of the blob.
func bundleBytes(fold *contentFold, name blobRef) []byte {
	for _, declaration := range fold.declarations {
		if declaration.name == name && declaration.state == blobComplete {
			if data, ok := declaration.bytes(); ok {
				return data
			}
		}
	}
	return nil
}

// bundleNode is one nested file of the tree: the depth it has and, when it is read, what
// its read gives the checks of the outer file.
type bundleNode struct {
	name  blobRef
	depth uint64
	read  *bundleRead
}

// bundleRead is what the nested read of one file gives the checks of the outer file.
type bundleRead struct {
	// notAFile: the read fails the condition of check 4.
	notAFile bool
	// limited: the result holds a finding exceeds_capacity.
	limited bool
	// children are the nested files of the file, by the encoding of their names: none
	// when it fails the condition of check 4 or declares no bundle.
	children []string
	// terms are the nested-file terms of the fold of the file when it declares bundle.
	terms []bundleTerm
	// result and build are the result of the nested read and the read that made it.
	result ReadResult
	build  *resultBuild
}

// bundleLevel holds the nested files of one depth that remain to be read, by the
// encoding of their names, with their bytes once some file of the depth above can
// rebuild them.
type bundleLevel map[string]*bundleQueued

type bundleQueued struct {
	name blobRef
	data []byte
	held bool
}

// bundleKey is E(name), by which the reads of one depth are ordered.
func bundleKey(name blobRef) string { return string(nameEncoding(name)) }

// bundleEnqueue adds the nested files of the terms of the fold to the level next, except
// those already in the tree, and returns their keys.
func bundleEnqueue(fold *contentFold, terms []bundleTerm, tree map[string]*bundleNode, next bundleLevel) []string {
	var children []string
	for _, term := range terms {
		name, ok := term.blob()
		if !ok {
			continue
		}
		key := bundleKey(name)
		children = append(children, key)
		if tree[key] != nil {
			continue
		}
		queued := next[key]
		if queued == nil {
			queued = &bundleQueued{name: name}
			next[key] = queued
		}
		if !queued.held && term.state == bundleReadable {
			queued.data, queued.held = bundleBytes(fold, name), true
		}
	}
	return children
}

// spend takes off the allowance what the read nested used (PF-bundle section 4, THE
// SHARED ALLOWANCE). The labelling and cryptographic credits are the credits of the
// shared work and are not counted here.
func (b *resultBuild) spend(allowance *ReadCapacity, read *resultBuild) {
	var items uint64
	for _, segment := range read.wire.Segments {
		items += uint64(len(segment.Items))
	}
	reduce := func(value *uint64, used uint64) { *value -= min(*value, used) }
	reduce(&allowance.ItemsPerRead, items)
	if read.payloads != nil {
		reduce(&allowance.DecodedBytesPerRead, read.payloads.total)
	}
	if read.content != nil {
		reduce(&allowance.LabelledBytesPerRead, read.content.weight)
		reduce(&allowance.RebuiltBytesPerRead, read.content.rebuilt)
		reduce(&allowance.FormedBytesPerRead, read.content.formed)
	}
}

// bundleTree reads the nested files of the outer fold: every nested file that a read file
// binds, at the smallest depth at which it is bound, each read once in ascending depth and,
// within a depth, in ascending order of E(name), under the allowance that the outer read
// and all its nested reads share. It returns the tree, or the error that ended a nested read.
func (b *resultBuild) bundleTree(fold *contentFold, terms []bundleTerm) (map[string]*bundleNode, error) {
	allowance := b.capacity
	b.spend(&allowance, b)
	tree := make(map[string]*bundleNode)
	level := make(bundleLevel)
	bundleEnqueue(fold, terms, tree, level)
	for depth := uint64(1); depth <= bundleDepth; depth++ {
		next := make(bundleLevel)
		keys := make([]string, 0, len(level))
		for key := range level {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			if tree[key] != nil {
				continue
			}
			queued := level[key]
			node := &bundleNode{name: queued.name, depth: depth}
			if queued.held {
				read, err := b.nestedRead(queued.data, &allowance, tree, next)
				if err != nil {
					return nil, err
				}
				node.read = read
			}
			tree[key] = node
		}
		level = next
	}
	for key, queued := range level {
		if tree[key] == nil {
			tree[key] = &bundleNode{name: queued.name, depth: bundleDepth + 1}
		}
	}
	return tree, nil
}

// nestedRead reads data as the nested file of the outer read with what remains of the
// shared allowance, which it then uses (PF-bundle section 4, THE NESTED READ). The nested
// files of a file that passes the condition of check 4 and declares bundle join next.
func (b *resultBuild) nestedRead(data []byte, allowance *ReadCapacity, tree map[string]*bundleNode, next bundleLevel) (*bundleRead, error) {
	capacity := *allowance
	capacity.LabellingUnits, capacity.CryptographicUnits = b.work.labellingRemaining, b.work.remaining
	inputs := b.inputs
	inputs.ReadFailure = nil
	inputs.nested = true
	result, read, err := readWhole(context.Background(), data, capacity, inputs, b.work, b.encoder)
	if err != nil {
		return nil, err
	}
	b.spend(allowance, read)
	out := &bundleRead{
		notAFile: bundleNotAFile(result.File), limited: bundleLimited(result.File),
		result: result, build: read,
	}
	if len(read.declaringSegments(ProfileBundle)) > 0 && read.content != nil && read.content.file != nil {
		out.terms = bundleTerms(read.content.file)
		if !out.notAFile {
			out.children = bundleEnqueue(read.content.file, out.terms, tree, next)
		}
	}
	return out, nil
}

// bundleNotAFile is the condition of check 4: a file_result not of tag second_generation,
// with no segment, with torn_tail, undelimitable_input or read_failed among its findings,
// or with a segment whose header_identifier is absent.
func bundleNotAFile(file FileResult) bool {
	if file.Tag != FileTagSecondGeneration || len(file.Segments) == 0 {
		return true
	}
	if slices.ContainsFunc(file.Findings, func(f Finding) bool {
		return f.Code == FindingTornTail || f.Code == FindingUndelimitableInput || f.Code == FindingReadFailed
	}) {
		return true
	}
	return slices.ContainsFunc(file.Segments, func(s SegmentResult) bool { return s.HeaderIdentifier == nil })
}

// bundleLimited reports whether the result holds a finding exceeds_capacity (P7 section 1.1).
func bundleLimited(file FileResult) bool {
	exceeds := func(f Finding) bool { return f.Code == FindingExceedsCapacity }
	if slices.ContainsFunc(file.Findings, exceeds) {
		return true
	}
	for _, segment := range file.Segments {
		if slices.ContainsFunc(segment.Findings, exceeds) {
			return true
		}
		for _, frame := range segment.Frames {
			if slices.ContainsFunc(frame.Findings, exceeds) {
				return true
			}
		}
	}
	return false
}

// below reports whether the nested file key, or a nested read in the tree below it, holds
// what holds finds in a node.
func bundleBelow(tree map[string]*bundleNode, key string, holds func(*bundleNode) bool) bool {
	seen := make(map[string]bool)
	pending := []string{key}
	for len(pending) > 0 {
		key := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[key] {
			continue
		}
		seen[key] = true
		node := tree[key]
		if node == nil {
			continue
		}
		if holds(node) {
			return true
		}
		if node.read != nil {
			pending = append(pending, node.read.children...)
		}
	}
	return false
}

// bundleFailure is the first of the checks 1 to 5 that the term fails, given the tree of the
// nested reads, or 0. A term whose bound blob is not rebuilt is judged by checks 1 to 3
// alone, and one whose nested read, or a nested read below it, is capacity-limited by
// checks 1 to 3 alone (PF-bundle-15).
func bundleFailure(term bundleTerm, tree map[string]*bundleNode) uint64 {
	switch term.state {
	case bundleBinding:
		return 1
	case bundleTooLarge:
		return 2
	case bundleUnavailable:
		return 3
	case bundleUnchecked:
		return 0
	}
	key := bundleKey(term.name)
	node := tree[key]
	if node == nil {
		return 0
	}
	if node.read == nil {
		if node.depth > bundleDepth {
			return 5
		}
		return 0
	}
	if bundleBelow(tree, key, func(n *bundleNode) bool { return n.read != nil && n.read.limited }) {
		return 0
	}
	if node.read.notAFile {
		return 4
	}
	if bundleBelow(tree, key, func(n *bundleNode) bool { return n.depth > bundleDepth }) {
		return 5
	}
	return 0
}

// checkBundleProfile runs the checks 1 to upto of the profile bundle (PF-bundle, section 6)
// over the nested-file terms of the fold of the whole file. Each failing check is one
// finding at the last segment that declares the profile, with the number of terms for which
// it is the first failing check. A nested read makes no nested read of its own and gives no
// finding of this profile.
func (b *resultBuild) checkBundleProfile(upto uint64) []profileFound {
	declaring := b.declaringSegments(ProfileBundle)
	if b.inputs.nested || b.nestedFailure != nil || b.content == nil || b.content.file == nil || len(declaring) == 0 {
		return nil
	}
	terms := bundleTerms(b.content.file)
	tree, err := b.bundleTree(b.content.file, terms)
	if err != nil {
		b.nestedFailure = err
		return nil
	}
	b.nested = bundleNestedResults(tree, upto)
	return bundleFindings(terms, tree, upto, declaring[len(declaring)-1])
}

// bundleFindings is one finding in segment for each of the checks 1 to upto that some term
// fails first, with the number of those terms.
func bundleFindings(terms []bundleTerm, tree map[string]*bundleNode, upto uint64, segment int) []profileFound {
	var failed [bundleChecks + 1]uint64
	for _, term := range terms {
		if check := bundleFailure(term, tree); check != 0 && check <= upto {
			failed[check]++
		}
	}
	var out []profileFound
	for check := uint64(1); check <= bundleChecks; check++ {
		if count := failed[check]; count != 0 {
			out = append(out, profileFound{segment, profileViolation(ProfileBundle, check, nil, &count)})
		}
	}
	return out
}

// bundleNestedResults is the list nested_results of the finished tree (PF-bundle section
// 4): the result of each nested read, by ascending depth and, within a depth, by ascending
// E(name). A nested file that declares the profile holds the findings of the checks of its
// own terms over the finished tree, at its last declaring segment.
func bundleNestedResults(tree map[string]*bundleNode, upto uint64) []NestedResult {
	keys := make([]string, 0, len(tree))
	for key, node := range tree {
		if node.read != nil {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(x, y string) int {
		return cmp.Or(cmp.Compare(tree[x].depth, tree[y].depth), strings.Compare(x, y))
	})
	out := make([]NestedResult, 0, len(keys))
	for _, key := range keys {
		node := tree[key]
		read := node.read
		result := read.result
		if declaring := read.build.declaringSegments(ProfileBundle); len(declaring) > 0 {
			if found := bundleFindings(read.terms, tree, upto, declaring[len(declaring)-1]); len(found) > 0 {
				result.File = read.build.refile(found)
			}
		}
		out = append(out, NestedResult{
			Name:   BlobName{Algorithm: node.name.algorithm, Digest: node.name.digest},
			Depth:  node.depth,
			Result: result,
		})
	}
	return out
}

// refile assembles the file_result of a finished read again with further profile
// findings. The past count starts over, as the first assembly charged it.
func (b *resultBuild) refile(found []profileFound) FileResult {
	profiled := b.profileFindings()
	for _, f := range found {
		key := [2]int{f.segment, -1}
		profiled[key] = append(profiled[key], f.Finding)
	}
	b.past = newPastCount(b.capacity.DecodedBytesPerRead)
	return b.file()
}
