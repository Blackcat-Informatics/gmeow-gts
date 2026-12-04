// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

type keyUses struct {
	first int
	count uint64
}

type segmentKeyTable struct {
	newer   bool
	entries []keyEntry
	byID    map[[32]byte]uint64
	uses    map[uint64]keyUses
}

func (s Segment) keyTable(reader uint64) *segmentKeyTable {
	table := &segmentKeyTable{newer: s.Opener.Registry > reader, byID: make(map[[32]byte]uint64), uses: make(map[uint64]keyUses)}
	for i, item := range s.Items {
		if index, ok := sealedKeyIndex(item); ok {
			use := table.uses[index]
			if use.count == 0 {
				use.first = i
			}
			use.count++
			table.uses[index] = use
		}
	}
	return table
}

// apply judges the frame under P8 sections 4.2 and 4.3. Only a structurally
// valid applied frame contributes a key or per-wrapper observations.
func (table *segmentKeyTable) apply(s Segment, i int) {
	frame := s.Items[i].Frame
	if frame.Critical || frame.Transparent || frame.Malformed != "" ||
		(frame.Link != Linked && frame.Link != Healed) || frame.Payload.State != Verified {
		return
	}
	declaration, reason := table.declaration(frame)
	n := uint64(len(table.entries))
	if reason == "" && !table.layoutHolds(s, i, n) {
		reason = UnorderedOrRepeated
	}
	if reason != "" {
		s.reportSealed(i, Finding{Code: FindingMalformedValue, Reason: reasonCode(reason)}, true)
		return
	}
	entry, wrappers := declaration.key, declaration.wrappers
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
}

type keyDeclaration struct {
	key      keyEntry
	wrappers []recipientEntry
}

// declaration judges P8-59 through the number of entries. The first
// violation rejects every key and wrapper in the frame before installation.
func (table *segmentKeyTable) declaration(frame *Frame) (keyDeclaration, Reason) {
	var d keyDeclaration
	if !frame.storedPlain {
		return d, ForbiddenCombination
	}
	counts := rdfCursor{data: frame.Content}
	counts.record(2)
	entryCount, recipientCount := counts.uint(), counts.uint()
	counts.check(entryCount != 0 || recipientCount != 0, OutOfRange)
	if why := counts.end(); why != "" {
		return d, why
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
	if reason := c.end(); reason != "" {
		return d, reason
	}
	if entries != entryCount || recipients != recipientCount {
		return d, inconsistentCounts
	}
	if longContext {
		return d, WrongLength
	}
	if _, repeated := table.byID[d.key.id]; repeated || entries != 1 {
		return d, UnorderedOrRepeated
	}
	return d, ""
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

// layoutHolds judges P8-61 for the keys frame at index i whose entry takes key
// index n: the next item that is not a transparent frame is a sealed frame with
// key_index n, and no earlier sealed frame has it.
func (table *segmentKeyTable) layoutHolds(s Segment, i int, n uint64) bool {
	next := i + 1
	for next < len(s.Items) && s.Items[next].Frame != nil && s.Items[next].Frame.Transparent {
		next++
	}
	use, exists := table.uses[n]
	return exists && use.first == next
}
