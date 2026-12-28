// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math"
)

// This file ports the structure level of the canonical check (P7 section 4.6,
// STRUCTURE): python/src/gts/v2/canonical_structure.py and the part of
// `_canonical_levels` of content.py that decides the capacity rule and builds the items
// that it compares. The check forms the canonical file of the own fold of a segment
// (section 4.3, with the stored label of each blank node as its name) and compares it,
// item by item, with the stored items, at their content and decoded payload; the stored
// bytes are not compared (section 4.1).

// canonicalDifference is the first difference of a canonical claim at a level: the
// position of the item and the check that fails there.
type canonicalDifference struct {
	position int
	check    CanonicalCheck
}

// The pseudo frame types of the regions of a canonical segment: the value region holds
// packs that hold a value, and is told apart from the blob region, which holds the other
// packs and the external declarations, by the members of the pack.
const (
	valueRegion = 0
	// noFrameKind is the frame type of an item that is no frame or whose type is no uint.
	noFrameKind = -1
	headerKey   = -2
	offsetsKey  = -3
	locatorKey  = -4
	// canonicalSpanLength is the length of a span of stored bytes that one parity frame
	// covers (python `_SPAN_LENGTH`).
	canonicalSpanLength = 1 << 22
)

// structureItem is an item of the segment and what the whole read observed of it
// (python `StructureItem`).
type structureItem struct {
	kind Kind
	size int
	// frameType is the type of the frame, or noFrameKind.
	frameType int
	// envelope is the frame when its envelope passes its grammar.
	envelope *Frame
	// decoded is the decoded payload, set when the payload verified.
	decoded    []byte
	hasDecoded bool
	// members are the members of a folded pack; isPack tells a folded pack from a pack
	// that is not folded.
	members []foldPackMember
	isPack  bool
	// counted is set for an ordinary frame that is opaque or holds a finding that
	// section 4.6 counts.
	counted bool
}

// structureCheckOf gives the check that judges a frame kind (python `_CHECKS`).
func structureCheckOf(kind int) (CanonicalCheck, bool) {
	switch kind {
	case valueRegion, 11:
		return CheckValueRegion, true
	case 1:
		return CheckTerms, true
	case 2, 3, 4, 5:
		return CheckRows, true
	case 6:
		return CheckBindings, true
	case 7:
		return CheckSuppression, true
	case 8, 9, 10, 12, packFrameType:
		return CheckBlobRegion, true
	case commitType:
		return CheckCommit, true
	case indexType:
		return CheckIndex, true
	}
	return 0, false
}

// wrongKind is the check that fails where an item of the kind stands in the place of
// another: a standalone member frame is judged by its own region, any other by the
// sequence.
func wrongKind(kind int) CanonicalCheck {
	if kind >= 8 && kind <= 11 {
		check, _ := structureCheckOf(kind)
		return check
	}
	return CheckFrameSequence
}

// canonicalOrder is the rank of each kind of item in a canonical segment.
func canonicalOrder(key int) (int, bool) {
	switch key {
	case valueRegion:
		return 0, true
	case packFrameType:
		return 1, true
	case externalBlobFrameType:
		return 2, true
	case commitType:
		return 10, true
	case indexType:
		return 11, true
	case offsetsKey:
		return 12, true
	case locatorKey:
		return 13, true
	}
	if key >= 1 && key <= 7 {
		return 2 + key, true
	}
	return 0, false
}

// requiredBefore is the kind that must stand directly before a kind that follows the
// commit (python `_REQUIRED_AFTER`).
func requiredBefore(key int) (int, bool) {
	switch key {
	case indexType:
		return commitType, true
	case offsetsKey:
		return indexType, true
	case locatorKey:
		return offsetsKey, true
	}
	return 0, false
}

// comparison walks the stored items of a segment in step with the canonical frames.
type comparison struct {
	items     []structureItem
	packKinds map[int]int
	position  int
	pending   int
}

func newComparison(items []structureItem) *comparison {
	return &comparison{items: items, packKinds: packRegions(items), position: 1, pending: items[0].size}
}

// packRegions decides the region of each pack: the region of the first member that
// decides it, a value or a blob or a recipe, and for a pack of chunks that of the next
// pack that decides one.
func packRegions(items []structureItem) map[int]int {
	region := packFrameType
	kinds := make(map[int]int)
	for position := len(items) - 1; position > 0; position-- {
		item := items[position]
		if item.frameType != packFrameType {
			continue
		}
		for _, member := range item.members {
			if member.kind == memberValue {
				region = valueRegion
				break
			}
			if member.kind == memberBlob || member.kind == memberRecipe {
				region = packFrameType
				break
			}
		}
		kinds[position] = region
	}
	return kinds
}

// kind is the frame kind of the item at position: its region when it is a pack.
func (c *comparison) kind(position int) int {
	if region, pack := c.packKinds[position]; pack {
		return region
	}
	return c.items[position].frameType
}

// take reads the next item and requires it to be of the kind and of the frame kind.
func (c *comparison) take(kind Kind, frameKind int) (structureItem, *canonicalDifference) {
	position := c.position
	if position == len(c.items) {
		return structureItem{}, &canonicalDifference{position, CheckFrameSequence}
	}
	item := c.items[position]
	actual := c.kind(position)
	if item.kind != kind || actual != frameKind {
		return structureItem{}, &canonicalDifference{position, wrongKind(actual)}
	}
	c.position++
	return item, nil
}

// parityDue is the number of parity frames that a stored item of the size brings due
// (python `parity_due`); the closing index also owes the frame of the short span.
func (c *comparison) parityDue(size int, closing bool) int {
	total := c.pending + size
	spans := total / canonicalSpanLength
	c.pending = total % canonicalSpanLength
	if closing && c.pending != 0 {
		spans++
		c.pending = 0
	}
	return spans
}

// splitIndexPayload is the six fields of the payload of an index frame, or nil when it
// is not an array of six items that fill it.
func splitIndexPayload(payload []byte) [][]byte {
	if len(payload) == 0 || payload[0] != 0x86 {
		return nil
	}
	fields := make([][]byte, 0, 6)
	offset := 1
	for range 6 {
		end, reason := itemEnd(payload, offset)
		if reason != "" {
			return nil
		}
		fields = append(fields, payload[offset:end])
		offset = end
	}
	if offset != len(payload) {
		return nil
	}
	return fields
}

// indexMatches compares the payload of a stored index with the canonical one: the type
// runs, the directory, the range root and the pack members always; the statistics and
// the form of the content digest when the labelling of the own fold succeeded.
func indexMatches(actual, expected []byte, labelled bool) bool {
	fields := splitIndexPayload(actual)
	canonical := splitIndexPayload(expected)
	if fields == nil || canonical == nil {
		return false
	}
	if labelled {
		digest := fields[4]
		if !bytes.Equal(fields[2], canonical[2]) || len(digest) != 36 || !bytes.Equal(digest[:4], []byte{0x82, 0x02, 0x58, 0x20}) {
			return false
		}
	}
	for _, index := range []int{0, 1, 3, 5} {
		if !bytes.Equal(fields[index], canonical[index]) {
			return false
		}
	}
	return true
}

// frame compares the next stored item with a canonical frame of the kind and returns
// the identifier of the stored frame, then takes the parity frames that it brings due.
func (c *comparison) frame(kind int, encoded encodedFrame, labelled bool) (Digest, *canonicalDifference) {
	position := c.position
	item, difference := c.take(FrameItem, kind)
	if difference != nil {
		return Digest{}, difference
	}
	check, _ := structureCheckOf(kind)
	mismatch := &canonicalDifference{position, check}
	if item.envelope == nil || !item.hasDecoded || item.envelope.EffectiveID == nil {
		return Digest{}, mismatch
	}
	matches := bytes.Equal(item.decoded, encoded.payload)
	if kind == indexType {
		matches = indexMatches(item.decoded, encoded.payload, labelled)
	}
	if !bytes.Equal(item.envelope.Content, encoded.content) || !matches {
		return Digest{}, mismatch
	}
	for range c.parityDue(item.size, kind == indexType) {
		if _, difference := c.take(FrameItem, parityType); difference != nil {
			return Digest{}, difference
		}
	}
	return *item.envelope.EffectiveID, nil
}

// finish takes the offsets item and the locator and requires that nothing follows.
func (c *comparison) finish() *canonicalDifference {
	if _, difference := c.take(OffsetsItem, noFrameKind); difference != nil {
		return difference
	}
	if _, difference := c.take(LocatorItem, noFrameKind); difference != nil {
		return difference
	}
	if c.position < len(c.items) {
		return &canonicalDifference{c.position, wrongKind(c.kind(c.position))}
	}
	return nil
}

// itemKey is the kind of an item as the order of a canonical segment names it; ok is
// false for an item that no canonical segment holds.
func (c *comparison) itemKey(position int) (key int, ok bool) {
	item := c.items[position]
	switch item.kind {
	case FrameItem:
		frameKind := c.kind(position)
		return frameKind, frameKind != noFrameKind
	case OffsetsItem:
		return offsetsKey, true
	case LocatorItem:
		return locatorKey, true
	}
	return 0, false
}

// firstWithIncompleteFold judges the sequence of the items before the first counted
// failure, which keeps the own fold from being formed: the first item that no canonical
// segment holds in its place, or the counted item itself (python
// `_first_with_incomplete_fold`).
func (c *comparison) firstWithIncompleteFold(failed int) *canonicalDifference {
	items := c.items
	closingIndex := -1
	for position := len(items) - 1; position > 0; position-- {
		if items[position].frameType == indexType {
			closingIndex = position
			break
		}
	}
	previous, spans := headerKey, 0
	for position := 1; position < failed; position++ {
		item := items[position]
		frameKind := c.kind(position)
		if spans != 0 {
			if item.kind != FrameItem || frameKind != parityType {
				return &canonicalDifference{position, wrongKind(frameKind)}
			}
			spans--
			continue
		}
		if frameKind == parityType && item.kind == FrameItem && previous == indexType && c.pending != 0 {
			// An append can preserve the short span after its earlier index.
			c.pending = 0
			continue
		}
		if frameKind >= 8 && frameKind <= 11 {
			return &canonicalDifference{position, wrongKind(frameKind)}
		}
		key, held := c.itemKey(position)
		rank, ranked := canonicalOrder(key)
		before, _ := canonicalOrder(previous)
		if previous == headerKey {
			before = -1
		}
		required, hasRequired := requiredBefore(key)
		if !held || !ranked || rank < before || key == commitType && previous == commitType || hasRequired && required != previous {
			return &canonicalDifference{position, CheckFrameSequence}
		}
		previous = key
		if item.kind == FrameItem {
			spans = c.parityDue(item.size, position == closingIndex)
		}
	}
	check := CheckFrameSequence
	if kind := c.kind(failed); kind != noFrameKind {
		if known, ok := structureCheckOf(kind); ok {
			check = known
		}
	}
	return &canonicalDifference{failed, check}
}

// recordCount is the number of record lines of the fold of a segment: its bindings,
// suppression entries, blob entries and typed values, each once.
func recordCount(fold *contentFold) uint64 {
	bindings := make(map[resolvedBinding]struct{}, len(fold.records.bindings))
	for _, binding := range fold.records.bindings {
		bindings[binding] = struct{}{}
	}
	suppression := make(map[resolvedSuppression]struct{}, len(fold.records.suppression))
	for _, entry := range fold.records.suppression {
		suppression[entry] = struct{}{}
	}
	return uint64(len(bindings) + len(suppression) + len(fold.blobs.entries) + len(typedValueOf(fold.graph.values)))
}

// compareFold forms the canonical file of the own fold and compares its frames, in
// order, with the stored items (python `_compare_fold`).
func (c *comparison) compareFold(fold *contentFold, opener Digest, verified map[blobRef][]byte, labelled bool) (diff *canonicalDifference, unavailable bool) {
	graph := newCanonicalGraph(fold)
	blobFrames, err := canonicalBlobFrames(fold.blobs, verified)
	if err != nil {
		return nil, true
	}
	claims := newCanonicalClaims()
	var leaves prefixRange
	leaves.push(opener)
	regions := []struct {
		region int
		frames []encodedFrame
	}{
		{valueRegion, canonicalValueFrames(graph.valueOctets)},
		{packFrameType, blobFrames},
		{noFrameKind, graph.frames()},
		{noFrameKind, canonicalRecordFrames(fold.records, graph.termIDs)},
	}
	for _, region := range regions {
		for _, encoded := range region.frames {
			kind := int(encoded.kind)
			if kind == packFrameType && region.region != noFrameKind {
				kind = region.region
			}
			identifier, difference := c.frame(kind, encoded, false)
			if difference != nil {
				return difference, false
			}
			leaves.push(identifier)
			claims.add(encoded)
		}
	}
	root := leaves.root()
	commit := encodedFrame{kind: commitType, content: encArray(encUint(leaves.count-1), encBytes(root[:])), payload: []byte{}}
	head, difference := c.frame(commitType, commit, false)
	if difference != nil {
		return difference, false
	}
	leaves.push(head)
	claims.add(commit)
	root = leaves.root()
	var digest *Digest
	if labelled {
		digest = new(Digest)
	}
	index := encodedFrame{
		kind:    indexType,
		content: encArray(encUint(leaves.count-1), encBytes(head[:])),
		payload: claims.payload(uint64(len(fold.graph.lines.lines)), recordCount(fold), graph.blankTerms(), root, digest),
	}
	if _, difference := c.frame(indexType, index, labelled); difference != nil {
		return difference, false
	}
	return c.finish(), false
}

// checkStructure judges a claimed segment once the whole read permits this level
// (python `check_structure`). The header must be the canonical header with the profile
// of the segment. Its registry version is 3, or the constant 1 with which the claim of a
// segment of version 1 or 2 is compared (P7 sections 4.2 and 4.6, HISTORICAL CANONICAL
// CHECK). A counted failure permits a sequence check without forming the own fold. It is
// that of a frame: a finding at the header (P8-28) is no difference of this level (P7-41).
// unavailable is set when the own fold cannot be formed because the bytes of a present
// blob are not held.
func checkStructure(opener Opener, openerID Digest, items []structureItem, fold *contentFold, verified map[blobRef][]byte, labelled bool) (diff *canonicalDifference, unavailable bool) {
	if (opener.Registry != 1 && opener.Registry != 3) || opener.HashAlgorithm != 1 || opener.Lineage != nil || opener.Canonical != 1 ||
		len(items) == 0 || items[0].kind != HeaderItem {
		return &canonicalDifference{0, CheckHeader}, false
	}
	c := newComparison(items)
	for position, item := range items {
		if position > 0 && item.counted && item.frameType != parityType {
			return c.firstWithIncompleteFold(position), false
		}
	}
	return c.compareFold(fold, openerID, verified, labelled)
}

// countedFinding reports whether section 4.6 counts a finding as a failure of the frame
// that holds it (python `_COUNTED_FINDINGS` and the rules that `_canonical_levels` adds).
func countedFinding(f Finding) bool {
	switch f.Code {
	case FindingCommitCountMismatch, FindingCommitRootMismatch, FindingDamagedFrame, FindingDeclaredOrderViolated,
		FindingForwardReference, FindingIllFormedTerm, FindingMalformedValue, FindingOpaqueTerm,
		FindingPositionConstraint, FindingUnreferencedUnit:
		return true
	case FindingIndexClaimFailed:
		return f.Reason != ReasonIndexOffsets && f.Reason != ReasonIndexLocator && f.Reason != ReasonIndexDigest
	case FindingMissingDependency:
		return f.Reason == ReasonChunk || f.Reason == ReasonValue
	}
	return false
}

// canonicalStructure judges the structure level of the canonical claim of segment index
// (P7 section 4.6, STRUCTURE). own is the own fold of the segment, whose findings are
// those that the section counts; labellingSucceeded says that the labelling of the own
// fold succeeded. The result is nil and false when the level verified, a difference when
// it failed, and nil and true when the level is unchecked with the reason
// exceeds_capacity: a capacity refused a payload or a rebuild or the total formed
// length, or the bytes of a present blob are not held.
func (b *resultBuild) canonicalStructure(index int, own *contentFold, labellingSucceeded bool) (diff *canonicalDifference, exceedsCapacity bool) {
	s := b.wire.Segments[index]
	content := b.content
	rebuilt := content.blobs[index]
	for _, item := range s.Items {
		if item.Frame != nil && payloadRefused(item.Frame) {
			return nil, true
		}
	}
	if rebuilt != nil {
		for _, rebuild := range rebuilt.rebuilds {
			if rebuild.outcome.kind == rebuildRefused {
				return nil, true
			}
		}
	}
	for _, found := range own.findings {
		if found.Reason == ReasonTotalFormed {
			return nil, true
		}
	}
	counted := make(map[int]struct{})
	for position := range content.segments[index].opaque {
		counted[position] = struct{}{}
	}
	note := func(f Finding) {
		if f.Position != nil && countedFinding(f) {
			counted[int(*f.Position)] = struct{}{}
		}
	}
	for _, found := range own.findings {
		note(found.Finding)
	}
	for _, notes := range b.commitFindings(index) {
		for _, found := range notes {
			note(found.Finding)
		}
	}
	for _, notes := range b.prefixClaimFindings(index) {
		for _, found := range notes {
			note(found.Finding)
		}
	}
	for _, location := range own.blobs.lengthConflicts {
		counted[location.position] = struct{}{}
	}
	for position, item := range s.Items {
		if item.Frame != nil && item.Frame.Link == Healed {
			counted[position] = struct{}{}
		}
	}
	packs := make(map[int][]foldPackMember)
	for _, blob := range content.segments[index].blobs {
		if blob.content != nil && blob.content.isPack {
			packs[blob.position] = blob.content.pack
		}
	}
	items := make([]structureItem, len(s.Items))
	for position, item := range s.Items {
		built := structureItem{kind: item.Kind, size: item.End - item.Offset, frameType: noFrameKind}
		if frame := item.Frame; frame != nil {
			if kind := item.frameType(); kind != nil {
				built.frameType = int(min(*kind, math.MaxInt32))
			}
			if envelopeHolds(frame) {
				built.envelope = frame
			}
			built.decoded, built.hasDecoded = frame.Payload.Decoded, frame.Payload.State == Verified
			built.members, built.isPack = packs[position]
		}
		_, built.counted = counted[position]
		items[position] = built
	}
	lengths := make(map[blobRef]uint64, len(own.blobs.entries))
	for _, entry := range own.blobs.entries {
		lengths[entry.name] = entry.length
	}
	verified := make(map[blobRef][]byte)
	if rebuilt != nil {
		for _, declaration := range rebuilt.declarations {
			if length, known := lengths[declaration.name]; known && declaration.length == length {
				if body, held := declaration.bytes(); held {
					verified[declaration.name] = body
				}
			}
		}
	}
	if s.Opener.ID == nil {
		return &canonicalDifference{0, CheckHeader}, false
	}
	return checkStructure(s.Opener, *s.Opener.ID, items, own, verified, labellingSucceeded)
}
