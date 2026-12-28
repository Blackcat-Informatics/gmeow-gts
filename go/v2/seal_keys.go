// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

type keyUses struct {
	layout  memberLayout
	missing bool
	first   int
	count   uint64
}

// keyUseTable holds the uses of each key index. A projection adds its own uses
// over those of the live reader, which stay readable and unchanged below them.
// The live reader then records the same uses without meeting them.
type keyUseTable struct {
	below *keyUseTable
	own   map[uint64]keyUses
}

func (t *keyUseTable) get(index uint64) (keyUses, bool) {
	for ; t != nil; t = t.below {
		if use, ok := t.own[index]; ok {
			return use, true
		}
	}
	return keyUses{}, false
}

func (t *keyUseTable) set(index uint64, use keyUses) {
	if t.own == nil {
		t.own = make(map[uint64]keyUses)
	}
	t.own[index] = use
}

type segmentKeyTable struct {
	projection *forwardJournal
	// private is true when no other table shares the array of entries.
	private bool
	newer   bool
	entries []keyEntry
	byID    map[[32]byte]uint64
	uses    *keyUseTable
	// neighbour and unattributed are the values of P8-62 that the whole segment has: the last
	// ordinary frame, and L, the ordinal of the last unattributed sealed frame.
	neighbour    layoutNeighbour
	unattributed uint64
}

func newSegmentKeyTable(newer bool) *segmentKeyTable {
	return &segmentKeyTable{newer: newer, byID: make(map[[32]byte]uint64), uses: &keyUseTable{}}
}

func (s Segment) keyTable(reader uint64) *segmentKeyTable {
	table := newSegmentKeyTable(s.Opener.Registry > reader)
	for i, item := range s.Items {
		table.observeUse(item, i)
	}
	return table
}

func (table *segmentKeyTable) observeUse(item Item, position int) {
	index, ok := sealedKeyIndex(item)
	if !ok {
		return
	}
	use, _ := table.uses.get(index)
	if use.count == 0 {
		use.first = position
	}
	use.count++
	table.uses.set(index, use)
}

// apply judges the frame under P8 sections 4.2 and 4.3. Only a structurally
// valid applied frame contributes a key or per-wrapper observations.
func (table *segmentKeyTable) apply(s Segment, i int) {
	next := i + 1
	for next < len(s.Items) && s.Items[next].Frame != nil && s.Items[next].Frame.Transparent {
		next++
	}
	frame := s.Items[i].Frame
	if reason := table.install(frame, next, table.declaration(frame)); reason != "" {
		s.reportSealed(i, Finding{Code: FindingMalformedValue, Reason: reasonCode(reason)}, true)
	}
}

type keyDeclaration struct {
	reason   Reason
	key      keyEntry
	wrappers []recipientEntry
}

// declaration checks P8-59 in order up to the following item's layout.
// An unjudged frame supplies no declaration. A rejected one keeps the reason.
func (table *segmentKeyTable) declaration(frame *Frame) *keyDeclaration {
	if frame.Critical || frame.Transparent || frame.Malformed != "" ||
		(frame.Link != Linked && frame.Link != Healed) || frame.Payload.State != Verified {
		return nil
	}
	d := &keyDeclaration{}
	if !frame.storedPlain {
		d.reason = ForbiddenCombination
		return d
	}
	counts := rdfCursor{data: frame.Content}
	counts.record(2)
	entryCount, recipientCount := counts.uint(), counts.uint()
	counts.check(entryCount != 0 || recipientCount != 0, OutOfRange)
	if d.reason = counts.end(); d.reason != "" {
		return d
	}
	c := newFoldCursor(frame.Payload.Decoded)
	c.record(2)
	registryCode := func(last uint64) uint64 {
		n := c.uint()
		c.check(n != 0 && (table.newer || n <= last), UnregisteredValue)
		return n
	}
	entries := c.list()
	var longContext bool
	for i := uint64(0); i < entries && c.reason == ""; i++ {
		c.record(3)
		copy(d.key.id[:], c.bytesOf(32))
		d.key.cipher = registryCode(sealingCipher)
		d.key.context = c.body(2)
		longContext = longContext || len(d.key.context) > maxKeyContext
	}
	recipients := c.list()
	for i := uint64(0); i < recipients && c.reason == ""; i++ {
		var row recipientEntry
		c.record(5)
		row.suite = registryCode(XWingSuite)
		copy(row.id[:], c.bytesOf(32))
		copy(row.target[:], c.bytesOf(32))
		row.encapsulation, row.wrapped = c.body(2), c.body(2)
		if entries == 1 && entryCount == 1 && recipientCount == recipients {
			d.wrappers = append(d.wrappers, row)
		}
	}
	if d.reason = c.end(); d.reason != "" {
		return d
	}
	if entries != entryCount || recipients != recipientCount {
		d.reason = inconsistentCounts
		return d
	}
	_, repeated := table.byID[d.key.id]
	switch {
	case longContext:
		d.reason = WrongLength
	case repeated || entries != 1:
		d.reason = UnorderedOrRepeated
	}
	return d
}

func (table *segmentKeyTable) install(frame *Frame, next int, declaration *keyDeclaration) Reason {
	if declaration == nil {
		return ""
	}
	if declaration.reason != "" {
		return declaration.reason
	}
	entry, wrappers := declaration.key, declaration.wrappers
	n := uint64(len(table.entries))
	use, seen := table.uses.get(n)
	if !seen || use.first != next {
		return UnorderedOrRepeated
	}
	if table.projection != nil {
		saveMapEntry(table.projection, table.byID, entry.id)
	}
	table.byID[entry.id] = n
	for index, wrapper := range wrappers {
		if wrapper.suite != XWingSuite {
			continue
		}
		var reason Reason
		target, found := table.byID[wrapper.target]
		switch {
		case len(wrapper.encapsulation) != 1120 || len(wrapper.wrapped) != 48:
			reason = WrongLength
		case !found:
			reason = OutOfRange
		case target != n:
			// Every earlier applied entry has already had its first sealed frame.
			reason = UnorderedOrRepeated
		case index > 0 && wrappers[index-1].compare(wrapper) >= 0:
			reason = UnorderedOrRepeated
		}
		if reason != "" {
			frame.RecipientIssues = append(frame.RecipientIssues, RecipientIssue{Index: index, Reason: reason})
			continue
		}
		entry.recipients = append(entry.recipients, wrapper)
	}
	table.entries = append(table.entries, entry)
	return ""
}

type recipientEntry struct {
	suite                  uint64
	id, target             [32]byte
	encapsulation, wrapped []byte
}

func (r recipientEntry) compare(other recipientEntry) int {
	if order := bytes.Compare(r.id[:], other.id[:]); order != 0 {
		return order
	}
	return bytes.Compare(r.target[:], other.target[:])
}
