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
	if frame.Critical || frame.Transparent || frame.Malformed != "" || !frame.storedPlain ||
		(frame.Link != Linked && frame.Link != Healed) || frame.Payload.State != Verified {
		return
	}
	counts, reason := array(frame.Content, 2)
	if reason != "" {
		return
	}
	entryCount, first := uintValue(counts.next())
	recipientCount, second := uintValue(counts.next())
	if first != "" || second != "" || entryCount+recipientCount < 1 || entryCount+recipientCount < entryCount {
		return
	}
	decoded := frame.Payload.Decoded
	if end, reason := itemEnd(decoded, 0); reason != "" || end != len(decoded) {
		return
	}
	payload, reason := array(decoded, 2)
	if reason != "" {
		return
	}
	entries, recipients := payload.next(), payload.next()
	entryHead, first := typedHead(entries, 4)
	recipientHead, second := typedHead(recipients, 4)
	if first != "" || second != "" || entryHead.value != entryCount || recipientHead.value != recipientCount {
		return
	}
	// The layout of P8-58 and P8-61: exactly one key entry.
	if entryCount != 1 {
		return
	}
	entryList := itemValues{remaining: entries[entryHead.end:]}
	entry, ok := table.keyEntryOf(entryList.next())
	if !ok {
		return
	}
	list := itemValues{remaining: recipients[recipientHead.end:]}
	var wrappers []recipientEntry
	for range recipientCount {
		row, ok := table.recipientEntry(list.next())
		if !ok {
			return
		}
		wrappers = append(wrappers, row)
	}
	n := uint64(len(table.entries))
	if _, exists := table.byID[entry.id]; exists || !table.layoutHolds(s, i, n) {
		return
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
}

func (table *segmentKeyTable) keyEntryOf(item []byte) (keyEntry, bool) {
	fields, reason := array(item, 3)
	if reason != "" {
		return keyEntry{}, false
	}
	id, first := byteValue(fields.next(), 32)
	cipher, second := uintValue(fields.next())
	context, third := byteValue(fields.next(), -1)
	if first != "" || second != "" || third != "" || len(context) > maxKeyContext ||
		(cipher == 0 || !table.newer && cipher != sealingCipher) {
		return keyEntry{}, false
	}
	entry := keyEntry{cipher: cipher, context: context}
	copy(entry.id[:], id)
	return entry, true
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

func (table *segmentKeyTable) recipientEntry(item []byte) (recipientEntry, bool) {
	var row recipientEntry
	fields, reason := array(item, 5)
	if reason != "" {
		return row, false
	}
	suite, first := uintValue(fields.next())
	id, second := byteValue(fields.next(), 32)
	target, third := byteValue(fields.next(), 32)
	enc, fourth := byteValue(fields.next(), -1)
	wrapped, fifth := byteValue(fields.next(), -1)
	if firstReason(first, second, third, fourth, fifth) != "" || suite == 0 || !table.newer && suite != XWingSuite {
		return row, false
	}
	return recipientEntry{suite, [32]byte(id), [32]byte(target), enc, wrapped}, true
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
