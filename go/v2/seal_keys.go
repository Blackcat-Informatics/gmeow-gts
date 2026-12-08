// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

// keysVerdict is the judgement of one keys frame (P8 sections 4.2, 4.3 and 9.3): the
// reason of the one malformed_value of a frame that breaks a rule of P8-6, 4.2 or 4.3,
// with no entry, or the key entry that the frame applies with one reason for each
// recipient entry that breaks a rule of 9.3, in list order.
type keysVerdict struct {
	reason           Reason
	entry            *keyEntry
	recipientReasons []Reason
}

// judgeKeys judges the keys frame at item index i in the order of P8-59 and then its
// recipient entries (python/src/gts/v2/sealed.py, `_judge_keys`). table is the key
// table of the segment so far and sealedIndexes the key indexes that a sealed frame of
// the segment before it names. It returns nil for a frame that is not judged: its
// envelope is malformed or its link is broken, or its payload is not verified.
func (s Segment) judgeKeys(i int, table []keyEntry, sealedIndexes map[uint64]bool) *keysVerdict {
	frame := s.Items[i].Frame
	if !envelopeHolds(frame) || frame.Link == Broken {
		return nil
	}
	refuse := func(reason Reason) *keysVerdict { return &keysVerdict{reason: reason} }
	if frame.Transparent || frame.Critical {
		return refuse(ForbiddenCombination)
	}
	if frame.Payload.State != Verified {
		return nil
	}
	if !frame.storedPlain {
		return refuse(ForbiddenCombination)
	}
	entryCount, recipientCount, reason := keysCounts(frame.Content)
	if reason != "" {
		return refuse(reason)
	}
	if entryCount+recipientCount < 1 || entryCount+recipientCount < entryCount {
		return refuse(OutOfRange)
	}
	decoded := frame.Payload.Decoded
	end, _, ok := decodeFirst(decoded)
	if !ok {
		return refuse(DecodeFailed)
	}
	payload := decoded[:end]
	parts := arrayElements(payload)
	if kindOfItem(payload) != cborArray || len(parts) != 2 || kindOfItem(parts[0]) != cborArray || kindOfItem(parts[1]) != cborArray {
		return refuse(WrongType)
	}
	entries, recipients := arrayElements(parts[0]), arrayElements(parts[1])
	var keys []keyEntry
	for _, item := range entries {
		fields := arrayElements(item)
		if kindOfItem(item) != cborArray || len(fields) != 3 {
			return refuse(WrongType)
		}
		if kindOfItem(fields[0]) != cborBytes || kindOfItem(fields[1]) != cborUint || kindOfItem(fields[2]) != cborBytes {
			return refuse(WrongType)
		}
		id := bytesOf(fields[0])
		if len(id) != 32 {
			return refuse(WrongLength)
		}
		entry := keyEntry{cipher: uintOf(fields[1]), context: bytesOf(fields[2])}
		copy(entry.id[:], id)
		keys = append(keys, entry)
	}
	rows := make([]parsedRecipient, 0, len(recipients))
	for _, item := range recipients {
		row, reason := recipientShape(item)
		if reason != "" {
			return refuse(reason)
		}
		rows = append(rows, row)
	}
	if entryCount != uint64(len(entries)) || recipientCount != uint64(len(recipients)) {
		return refuse(inconsistentCounts)
	}
	for _, key := range keys {
		if len(key.context) > maxKeyContext {
			return refuse(WrongLength)
		}
	}
	seen := make(map[[32]byte]bool, len(table)+len(keys))
	for _, existing := range table {
		seen[existing.id] = true
	}
	for _, key := range keys {
		if seen[key.id] {
			return refuse(UnorderedOrRepeated)
		}
		seen[key.id] = true
	}
	index := uint64(len(table))
	// P8-61: exactly one entry, the next item is a sealed frame under it, and no sealed
	// frame earlier in the segment is under it.
	if len(keys) != 1 || !s.nextSealedUnder(i, index) || sealedIndexes[index] {
		return refuse(UnorderedOrRepeated)
	}
	entry := keys[0]
	admitted, reasons := judgeRecipients(rows, entry.id, table, sealedIndexes)
	entry.recipients = admitted
	return &keysVerdict{entry: &entry, recipientReasons: reasons}
}

// nextSealedUnder reports whether the next item after i that is not a transparent
// frame is a sealed frame whose envelope names key entry n.
func (s Segment) nextSealedUnder(i int, n uint64) bool {
	for next := i + 1; next < len(s.Items); next++ {
		frame := s.Items[next].Frame
		if frame == nil {
			continue
		}
		if frame.Transparent {
			continue
		}
		index, ok := sealedKeyIndex(s.Items[next])
		return ok && index == n
	}
	return false
}

// parsedRecipient is the typed content of a recipient_entry (P8 section 9.2).
type parsedRecipient struct {
	suite          uint64
	recipientKeyID [32]byte
	target         []byte
	encapsulation  []byte
	wrapped        []byte
}

// keysCounts decodes the two counts of the content of a keys frame (P8 section 4.2).
func keysCounts(content []byte) (entries, recipients uint64, reason Reason) {
	end, _, ok := decodeFirst(content)
	if !ok {
		return 0, 0, DecodeFailed
	}
	fields := arrayElements(content[:end])
	if kindOfItem(content[:end]) != cborArray || len(fields) != 2 ||
		kindOfItem(fields[0]) != cborUint || kindOfItem(fields[1]) != cborUint {
		return 0, 0, WrongType
	}
	return uintOf(fields[0]), uintOf(fields[1]), ""
}

// recipientShape returns one recipient entry as its five fields, or the P1 reason of
// its shape.
func recipientShape(item []byte) (parsedRecipient, Reason) {
	var row parsedRecipient
	fields := arrayElements(item)
	if kindOfItem(item) != cborArray || len(fields) != 5 || kindOfItem(fields[0]) != cborUint {
		return row, WrongType
	}
	for _, field := range fields[1:] {
		if kindOfItem(field) != cborBytes {
			return row, WrongType
		}
	}
	id, target := bytesOf(fields[1]), bytesOf(fields[2])
	if len(id) != 32 || len(target) != 32 {
		return row, WrongLength
	}
	row.suite = uintOf(fields[0])
	copy(row.recipientKeyID[:], id)
	row.target = target
	row.encapsulation, row.wrapped = bytesOf(fields[3]), bytesOf(fields[4])
	return row, ""
}

// judgeRecipients judges the recipient entries of an applied frame (P8 section 9.3),
// in list order: the recipient entries that it admits and one reason for each that it
// refuses.
func judgeRecipients(rows []parsedRecipient, keyID [32]byte, table []keyEntry, sealedIndexes map[uint64]bool) ([]recipientEntry, []Reason) {
	known := make(map[[32]byte]uint64, len(table)+1)
	for index, entry := range table {
		known[entry.id] = uint64(index)
	}
	known[keyID] = uint64(len(table))
	var admitted []recipientEntry
	var reasons []Reason
	var previous [64]byte
	for position, row := range rows {
		var pair [64]byte
		copy(pair[:32], row.recipientKeyID[:])
		copy(pair[32:], row.target)
		inOrder := position == 0 || bytes.Compare(pair[:], previous[:]) > 0 // P8-57
		previous = pair
		var target [32]byte
		copy(target[:], row.target)
		index, named := known[target]
		switch {
		case len(row.encapsulation) != wrapEncapsulationLength || len(row.wrapped) != wrapWrappedLength:
			reasons = append(reasons, WrongLength) // P8-48
		case !named:
			reasons = append(reasons, OutOfRange) // P8-49, first clause
		case sealedIndexes[index]:
			reasons = append(reasons, UnorderedOrRepeated) // P8-49, second clause
		case !inOrder:
			reasons = append(reasons, UnorderedOrRepeated) // P8-57
		case row.suite != hpkeBaseXWing:
			reasons = append(reasons, OutOfRange) // not a value of key_wrap_suite (P8 9.1)
		default:
			admitted = append(admitted, recipientEntry{
				suite: row.suite, recipientKeyID: row.recipientKeyID, encapsulation: row.encapsulation, wrapped: row.wrapped,
			})
		}
	}
	return admitted, reasons
}
