// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// The constants and checks of the profile bundle (PF-bundle, sections 1 and 3).
const (
	// BundleDepth is Dmax: the deepest nested file that a reader reads.
	BundleDepth = 4
	// BundleSize is Smax: the most bytes that a nested read takes of its input.
	BundleSize uint64 = 1 << 32
)

// The checks of the profile bundle (PF-bundle, section 1).
const (
	bundleBinding uint64 = 1 + iota
	bundleSizeCheck
	bundleBytesUnavailable
	bundleNotAFile
	bundleDepthCheck
)

const bundleNamespace = "https://w3id.org/gts/pf/bundle#"

// bundleTerm is a nested-file term of a file and what the checks that need no nested
// read decide about it.
type bundleTerm struct {
	// failed is the first of checks 1 to 3 that the term fails, or 0.
	failed uint64
	// unchecked is set when the bound blob is UNCHECKED: the term is judged by checks 1
	// and 2 only and no nested read is made.
	unchecked bool
	name      blobRef
	data      []byte
}

// reads reports whether a nested read is made for the term.
func (t bundleTerm) reads() bool { return t.failed == 0 && !t.unchecked }

// bundleFile is a file that the reader judges under the profile bundle: its nested-file
// terms, and for a nested file its read.
type bundleFile struct {
	terms []bundleTerm
	// limited is set when the read of the file is capacity limited.
	limited bool
	// notAFile is the condition of check 4.
	notAFile bool
}

// nestedFileTerms judges the nested-file terms of a fold by checks 1 to 3 (PF-bundle,
// section 6): the terms (T, rdf:type, NestedFile) of the visible default graph.
func nestedFileTerms(fold *datasetView) []bundleTerm {
	class, typeID := fold.iri(bundleNamespace+"NestedFile"), fold.iri(rdfNamespace+"type")
	if class < 0 || typeID < 0 {
		return nil
	}
	var terms []bundleTerm
	for _, subject := range fold.subjectsOf(typeID, class) {
		if !fold.isNode(subject) {
			continue
		}
		var term bundleTerm
		bindings := fold.bindingsOf(subject)
		if len(bindings) != 1 || bindings[0].referent.kind != referentBlob {
			term.failed = bundleBinding
			terms = append(terms, term)
			continue
		}
		term.name = blobRef{bindings[0].referent.algorithm, bindings[0].referent.digest}
		at := slices.IndexFunc(fold.fold.blobs.entries, func(e blobEntry) bool { return e.name == term.name })
		switch {
		case at >= 0 && fold.fold.blobs.entries[at].length > BundleSize:
			term.failed = bundleSizeCheck
		case at < 0 || !fold.fold.blobs.entries[at].present() || fold.fold.blobs.entries[at].state == blobIncomplete:
			term.failed = bundleBytesUnavailable
		case fold.fold.blobs.entries[at].state == blobUnchecked:
			term.unchecked = true
		default:
			for _, declaration := range fold.fold.declarations {
				if data, ok := declaration.bytes(); ok && declaration.name == term.name && declaration.state == blobComplete {
					term.data = data
					break
				}
			}
			if term.data == nil {
				term.failed = bundleBytesUnavailable
			}
		}
		terms = append(terms, term)
	}
	return terms
}

// bundleRead is a nested file that the reader read, at the depth it was read.
type bundleRead struct {
	depth int
	file  bundleFile
	// name is the blob name of the nested file; capacity is the capacity that its read
	// ran with and build the read, nil when no read result was made.
	name     blobRef
	capacity ReadCapacity
	build    *resultBuild
	// children are the names of the nested files that its terms bind for which a nested
	// read was made or was due, in the order of the terms.
	children []blobRef
}

// bundleTree is the nested reads of one outer read.
type bundleTree struct {
	reads map[blobRef]*bundleRead
	// unread holds the names that a term of a file of depth Dmax binds and that no file
	// of depth at most Dmax binds: nested files of depth above Dmax, which are not read.
	unread map[blobRef]bool
	// order is the names of the nested files in the order of the nested reads.
	order []blobRef
	// used is what the outer read and the nested reads made so far used of the five
	// totals of the shared allowance (PF-bundle, THE SHARED ALLOWANCE).
	used allowanceUsed
}

// allowanceUsed is the use of the five totals of a read: the items delimited, the sums
// of the total decoded, rebuilt and formed lengths and the total labelled weight.
type allowanceUsed struct {
	items, decoded, rebuilt, formed, weight uint64
}

// usedBy is what the read of b used of each total. The content of the read is made on
// first use, so the call also makes it.
func (b *resultBuild) usedBy() allowanceUsed {
	var used allowanceUsed
	for _, segment := range b.wire.Segments {
		used.items += uint64(len(segment.Items))
	}
	if b.wire.payloads != nil {
		used.decoded = b.wire.payloads.total
	}
	content := b.content()
	used.rebuilt, used.formed, used.weight = content.rebuilt, content.formed, content.weight
	return used
}

func (u *allowanceUsed) add(other allowanceUsed) {
	u.items += other.items
	u.decoded += other.decoded
	u.rebuilt += other.rebuilt
	u.formed += other.formed
	u.weight += other.weight
}

// remaining is the capacity less what the reads before used of its five totals, which
// stand at 0 once the use reaches them.
func (c ReadCapacity) remaining(used allowanceUsed) ReadCapacity {
	left := func(limit, spent uint64) uint64 {
		if spent >= limit {
			return 0
		}
		return limit - spent
	}
	c.ItemsPerRead = left(c.ItemsPerRead, used.items)
	c.DecodedBytesPerRead = left(c.DecodedBytesPerRead, used.decoded)
	c.RebuiltBytesPerRead = left(c.RebuiltBytesPerRead, used.rebuilt)
	c.FormedBytesPerRead = left(c.FormedBytesPerRead, used.formed)
	c.LabelledBytesPerRead = left(c.LabelledBytesPerRead, used.weight)
	return c
}

// capacityLimited reports whether the result of a nested read holds a finding
// exceeds_capacity of any reason.
func capacityLimited(file FileResult) bool {
	holds := func(findings []Finding) bool {
		return slices.ContainsFunc(findings, func(f Finding) bool { return f.Code == FindingExceedsCapacity })
	}
	if holds(file.Findings) {
		return true
	}
	for _, segment := range file.Segments {
		if holds(segment.Findings) {
			return true
		}
		for _, frame := range segment.Frames {
			if holds(frame.Findings) {
				return true
			}
		}
	}
	return false
}

// readNested reads the bytes of a nested file with the capacity that the shared
// allowance leaves and judges its file result for check 4 and for capacity.
func (b *resultBuild) readNested(tree *bundleTree, data []byte) (*bundleRead, *resultBuild) {
	capacity := b.capacity.remaining(tree.used)
	capacity.Access = AccessWhole
	inputs := b.inputs
	inputs.ReadFailure = nil
	wire := ReadWith(data, capacity, inputs)
	read := &bundleRead{capacity: capacity}
	if wire.Stopped != nil || wire.Refused != nil {
		read.file.limited = true
		return read, nil
	}
	nested := &resultBuild{wire: wire, capacity: capacity, inputs: inputs, registry: b.registry, nested: true}
	nested.past = newPastCount(capacity.DecodedBytesPerRead)
	nested.work = wire.budget(capacity, inputs)
	if stop := nested.runLabelling(); stop != nil {
		read.file.limited = true
		return read, nil
	}
	file := nested.file()
	tree.used.add(nested.usedBy())
	read.build = nested
	read.file.limited = capacityLimited(file)
	read.file.notAFile = file.Tag != FileTagSecondGeneration || len(file.Segments) == 0 ||
		slices.ContainsFunc(file.Findings, func(f Finding) bool {
			return f.Code == FindingTornTail || f.Code == FindingUndelimitableInput || f.Code == FindingReadFailed
		}) || slices.ContainsFunc(file.Segments, func(s SegmentResult) bool { return s.HeaderIdentifier == nil })
	return read, nested
}

// judgesBundle reports whether the file judges nested files under the profile: a
// readable segment declares bundle.
func (b *resultBuild) judgesBundle() bool { return len(b.declaringSegments(ProfileBundle)) > 0 }

// checkBundle runs the checks 1 to upto of the profile bundle over the nested-file
// terms of the fold of the file, once, and reports each failing check in the last
// segment that declares the profile (PF-bundle, section 6). The nested files are read
// by depth, each distinct blob once, at the smallest depth at which a file binds it
// (PF-bundle, section 4).
func (b *resultBuild) checkBundle(upto uint64) []profileFound {
	declaring := b.declaringSegments(ProfileBundle)
	view := b.fileView()
	if view == nil || len(declaring) == 0 {
		return nil
	}
	if b.nested {
		// The read of a nested file judges its own terms by the tree, once every nested
		// read of the outer read has been made (finishNested).
		if b.tree == nil {
			return nil
		}
		return b.judgeBundle(b.tree, nestedFileTerms(view), declaring, upto)
	}
	tree := &bundleTree{reads: make(map[blobRef]*bundleRead), unread: make(map[blobRef]bool)}
	tree.used = b.usedBy()
	b.tree = tree
	outer := nestedFileTerms(view)
	type pending struct {
		terms []bundleTerm
		owner *bundleRead
	}
	level := []pending{{outer, nil}}
	for depth := 1; depth <= BundleDepth+1 && len(level) > 0; depth++ {
		var names []blobRef
		for _, files := range level {
			for _, term := range files.terms {
				if term.reads() && tree.reads[term.name] == nil && !slices.Contains(names, term.name) {
					names = append(names, term.name)
				}
			}
		}
		slices.SortFunc(names, func(x, y blobRef) int { return bytes.Compare(nameEncoding(x), nameEncoding(y)) })
		for _, files := range level {
			if files.owner == nil {
				continue
			}
			for _, term := range files.terms {
				if term.reads() {
					files.owner.children = append(files.owner.children, term.name)
				}
			}
		}
		if depth > BundleDepth {
			for _, name := range names {
				tree.unread[name] = true
			}
			break
		}
		var next []pending
		for _, name := range names {
			var data []byte
			for _, files := range level {
				for _, term := range files.terms {
					if term.name == name && term.reads() {
						data = term.data
					}
				}
			}
			read, nested := b.readNested(tree, data)
			read.depth, read.name = depth, name
			tree.reads[name] = read
			tree.order = append(tree.order, name)
			if nested != nil && !read.file.notAFile && !read.file.limited && nested.judgesBundle() {
				if fold := nested.fileView(); fold != nil {
					next = append(next, pending{nestedFileTerms(fold), read})
				}
			}
		}
		level = next
	}
	return b.judgeBundle(tree, outer, declaring, upto)
}

// judgeBundle runs the checks 1 to upto over the nested-file terms of one file of the
// tree and reports each failing check in the last segment of the file that declares the
// profile. Checks 4 and 5 are those that the tree gives.
func (b *resultBuild) judgeBundle(tree *bundleTree, terms []bundleTerm, declaring []int, upto uint64) []profileFound {
	counts := make(map[uint64]uint64)
	for _, term := range terms {
		failed := term.failed
		if failed == 0 && !term.unchecked {
			read := tree.reads[term.name]
			switch {
			case read == nil || tree.limitedTree(read, map[blobRef]bool{}):
			case read.file.notAFile:
				failed = bundleNotAFile
			case tree.tooDeep(read, map[blobRef]bool{}):
				failed = bundleDepthCheck
			}
		}
		if failed != 0 && failed <= upto {
			counts[failed]++
		}
	}
	report := declaring[len(declaring)-1]
	var out []profileFound
	for check := uint64(1); check <= upto; check++ {
		if counts[check] > 0 {
			out = append(out, profileFound{report, profileViolation(ProfileBundle, check, nil, uintPointer(counts[check]))})
		}
	}
	return out
}

// limitedTree reports whether the nested read or a nested read in the tree below it is
// capacity limited.
func (t *bundleTree) limitedTree(read *bundleRead, seen map[blobRef]bool) bool {
	if read.file.limited {
		return true
	}
	if read.file.notAFile {
		return false
	}
	for _, child := range read.children {
		if seen[child] {
			continue
		}
		seen[child] = true
		if next := t.reads[child]; next != nil && t.limitedTree(next, seen) {
			return true
		}
	}
	return false
}

// tooDeep reports whether the tree below the nested read holds a nested file of depth
// above Dmax: a term it binds that no read of depth at most Dmax covers.
func (t *bundleTree) tooDeep(read *bundleRead, seen map[blobRef]bool) bool {
	if read.file.notAFile {
		return false
	}
	for _, child := range read.children {
		if t.unread[child] {
			return true
		}
		if seen[child] {
			continue
		}
		seen[child] = true
		if next := t.reads[child]; next != nil && t.tooDeep(next, seen) {
			return true
		}
	}
	return false
}
