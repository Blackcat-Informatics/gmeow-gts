// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

// This file ports python/src/gts/v2/sealed.py, `open_segment`: it applies the keys
// frames of a segment and opens its sealed frames by the steps of P8 section 7.2, in
// the order of the frames, and keeps what the content fold takes from them.

// registeredInnerTypes are the sealed_inner_type codes that registry version 2 holds
// (P8 section 3.2), and innerFrameTypes the frame type of each that is a frame.
const (
	innerExternal = 8
	// innerSealedMembers is the sealed member index, which is no frame type.
	innerSealedMembers = sealedMembersInner
	// minSealedPayload and maxSealedPayload bound the ciphertext of a sealed frame (P8-22).
	minSealedPayload = gcmSIVTagLength + 1
	maxSealedPayload = maxSealedPlaintext + gcmSIVTagLength
)

// innerFrameTypes is the frame type of each sealed_inner_type that this reader folds as
// a frame (P8 section 3.2, P1 section 3.1): inner types 1 to 7 are the frame types of
// the same number, external (8) is frame type 12 and pack (9) is frame type 13.
var innerFrameTypes = map[uint64]uint64{1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 12, 9: 13}

// sealedMember is an entry of a sealed member index (P8 section 8.3): the digest of a
// unit, the ordinal of its pack and its index in the pack.
type sealedMember struct {
	digest        [32]byte
	packOrdinal   uint64
	memberOrdinal uint64
}

// memberIndex is an opened sealed member index whose content and payload pass P8-43.
type memberIndex struct {
	position int
	ordinal  uint64
	keyIndex uint64
	first    uint64
	entries  []sealedMember
}

// sealedOpening is what the opening of a segment gives to the fold (P8 sections 6.7 and
// 7.2).
type sealedOpening struct {
	// inner is the inner frame of each sealed frame that opened to a frame, keyed by the
	// position of the sealed frame.
	inner map[int]*Frame
	// applied holds the positions of the keys frames that the key table applies.
	applied map[int]bool
	// reasons is the opaque reason of each sealed frame that did not open.
	reasons map[int]OpaqueReason
	// payloads is the payload check of each sealed frame whose opening changed its
	// payload state (P8 section 7.2, steps 6, 7 and 9); a frame not listed keeps its own.
	payloads map[int]Payload
	// members is each sealed member index that opened (P8 section 8.3), keyed by
	// position; the value is nil when its content or payload fails P8-43, so that its
	// layout is not judged.
	members map[int]*memberIndex
}

func newSealedOpening() *sealedOpening {
	return &sealedOpening{
		inner: make(map[int]*Frame), applied: make(map[int]bool), reasons: make(map[int]OpaqueReason),
		payloads: make(map[int]Payload), members: make(map[int]*memberIndex),
	}
}

// underEntry is the first sealed frame under a key entry and the number of them.
type underEntry struct {
	first int
	count uint64
}

// segmentOpener is the state of the opening of one segment: its key table, the segment
// keys it resolved and the capacity and budgets of the read.
type segmentOpener struct {
	s        *Segment
	keys     readKeys
	capacity ReadCapacity
	failed   map[[32]byte]int
	work     *workBudget
	payloads *payloadBudget
	// under is the first sealed frame under each key index and the number of those
	// frames, judged on the envelope alone (P8 section 4.3).
	under    map[uint64]underEntry
	table    []keyEntry
	resolved map[uint64]resolution
	out      *sealedOpening
}

// sealedOutcome is the outcome of the opening of one sealed frame: an inner frame, a
// sealed member index or the opaque reason of a frame that did not open.
type sealedOutcome struct {
	inner    *Frame
	isMember bool
	member   *memberIndex
	reason   OpaqueReason
}

// openSegment applies the keys frames of the segment and opens its sealed frames (P8
// sections 4.3 and 7.2). The debits are made in the order of the frames: the unwrap of
// each admitted recipient entry (tag 1) before the first sealed frame under its key
// entry, and the opening (tag 2) of each sealed frame before its decryption. failed
// counts, per segment key and within the read, the openings that end at step 6 or 7
// (P8-37). payloads is the decoded total of the read, charged by the inner payloads.
// stop is the stop of a debit that failed or a signal that was observed.
func (s *Segment) openSegment(keys readKeys, capacity ReadCapacity, failed map[[32]byte]int, work *workBudget, payloads *payloadBudget) (*sealedOpening, *ReadStopped) {
	out := newSealedOpening()
	// A segment read at registry version 1 opens no sealed frame (P8 section 7.2).
	if s.Opener.ID == nil || !s.openerReadable() || s.Opener.Registry < 2 || keys.registry < 2 || keys.keepsNoPayload {
		return out, nil
	}
	o := &segmentOpener{
		s: s, keys: keys, capacity: capacity, failed: failed, work: work, payloads: payloads,
		under: make(map[uint64]underEntry), resolved: make(map[uint64]resolution), out: out,
	}
	for i, item := range s.Items {
		if index, ok := sealedKeyIndex(item); ok {
			entry, seen := o.under[index]
			if !seen {
				entry.first = i
			}
			entry.count++
			o.under[index] = entry
		}
	}
	sealedIndexes := make(map[uint64]bool)
	var ordinal uint64
	for i, item := range s.Items {
		frame := item.Frame
		if frame == nil {
			continue
		}
		thisOrdinal := ordinal
		if !frame.Transparent && frame.EffectiveID != nil {
			ordinal++
		}
		switch frame.Type {
		case keysType:
			o.applyKeys(i, sealedIndexes)
		case sealedType:
			index, hasIndex := sealedKeyIndex(item)
			if hasIndex {
				sealedIndexes[index] = true
			}
			if frame.Transparent || frame.Link == Broken {
				continue // P8 7.2 step 1: not judged, not opened, no opening counted
			}
			if !hasIndex {
				out.reasons[i] = OpaqueMalformed // P8-19: the content names no key index
				continue
			}
			outcome, stop := o.openSealed(i, thisOrdinal)
			if stop != nil {
				return nil, stop
			}
			switch {
			case outcome.inner != nil:
				out.inner[i] = outcome.inner
			case outcome.isMember:
				out.members[i] = outcome.member
				if outcome.member == nil {
					out.reasons[i] = OpaqueMalformed
				}
			default:
				out.reasons[i] = outcome.reason
			}
		}
	}
	return out, nil
}

// applyKeys judges the keys frame at item index i and applies it to the key table.
func (o *segmentOpener) applyKeys(i int, sealedIndexes map[uint64]bool) {
	verdict := o.s.judgeKeys(i, o.table, sealedIndexes)
	switch {
	case verdict == nil:
		return
	case verdict.reason != "":
		// P8-13: one finding, and the frame is not applied.
		o.s.report(i, Finding{Code: FindingMalformedValue, Reason: reasonCode(verdict.reason)}, true)
		return
	}
	for _, reason := range verdict.recipientReasons { // P8 9.3: one per entry
		o.s.report(i, Finding{Code: FindingMalformedValue, Reason: reasonCode(reason)}, true)
	}
	o.table = append(o.table, *verdict.entry)
	o.out.applied[i] = true
}

// malformed reports a malformed_value of reason for the sealed frame at i and returns
// the opaque reason malformed.
func (o *segmentOpener) malformed(i int, reason Reason) sealedOutcome {
	o.s.report(i, Finding{Code: FindingMalformedValue, Reason: reasonCode(reason)}, true)
	return sealedOutcome{reason: OpaqueMalformed}
}

// damagedPayload gives the sealed frame at i the payload state damaged (P8 section 7.2).
func (o *segmentOpener) damagedPayload(i int) sealedOutcome {
	o.out.payloads[i] = Payload{State: Damaged}
	return sealedOutcome{reason: OpaqueDamaged}
}

// openSealed runs steps 1 to 9 of P8 section 7.2 for the sealed frame at item index i,
// whose ordinal is ordinal. A frame that is not transparent and whose link is not
// broken is judged (step 1).
func (o *segmentOpener) openSealed(i int, ordinal uint64) (sealedOutcome, *ReadStopped) {
	frame := o.s.Items[i].Frame
	if frame.Payload.State != Verified {
		if frame.Payload.State == Unchecked && frame.Payload.Reason == StoredSize {
			// Above the reader's capacity the frame is opaque with exceeds_capacity; its
			// finding is the payload check's.
			return sealedOutcome{reason: OpaqueExceedsCapacity}, nil
		}
		return sealedOutcome{reason: OpaqueDamaged}, nil
	}
	// Step 2: P8-19 to P8-22 in order; the first violation is the finding.
	content := frame.Content
	fields := arrayElements(content)
	switch {
	case kindOfItem(content) != cborArray:
		return o.malformed(i, WrongType), nil
	case len(fields) != 3:
		return o.malformed(i, WrongLength), nil
	case kindOfItem(fields[0]) != cborUint || kindOfItem(fields[1]) != cborUint || kindOfItem(fields[2]) != cborBytes:
		return o.malformed(i, WrongType), nil // P8-19
	}
	keyIndex, claimed, sv := uintOf(fields[0]), uintOf(fields[1]), bytesOf(fields[2])
	switch {
	case len(sv) != 32:
		return o.malformed(i, WrongLength), nil // P8-19, the bytes32 sv
	case !frame.storedPlain:
		return o.malformed(i, ForbiddenCombination), nil // P8-19: a sealed frame is stored plain
	}
	ciphertext := frame.Payload.Decoded
	switch {
	case keyIndex >= uint64(len(o.table)):
		return o.malformed(i, OutOfRange), nil // P8-20
	case claimed != ordinal:
		return o.malformed(i, sealedOrdinalReason), nil // P8-21
	case len(ciphertext) < minSealedPayload || len(ciphertext) > maxSealedPayload:
		return o.malformed(i, OutOfRange), nil // P8-22
	}
	// Step 3: the key.
	segmentKey, stop := o.resolveEntry(keyIndex)
	if stop != nil {
		return sealedOutcome{}, stop
	}
	if !segmentKey.held { // P8 9.4: no candidate, or a conflict
		return sealedOutcome{reason: OpaqueMissingKey}, nil
	}
	secret := segmentKey.key
	// Step 4: the count of failed openings.
	if o.failed[secret] >= maxFailedOpenings { // P8-37
		o.s.report(i, Finding{Code: FindingExceedsCapacity, Reason: ReasonFailedOpenings, Count: uintPointer(maxFailedOpenings)}, true)
		return sealedOutcome{reason: OpaqueExceedsCapacity}, nil
	}
	entry := o.table[keyIndex]
	// Steps 5 to 7: derive, decrypt, and compare the commitment whole. The opening is
	// debited before the decryption (P7 section 2.2).
	aeadKey, commitKey := keySchedule(secret)
	if stop := o.work.debitCryptographic(StageSealedOpening, primitiveCharge(openingCharge, uint64(len(ciphertext)))); stop != nil {
		return sealedOutcome{}, stop
	}
	associated := arrayHead(5)
	associated = appendBytes(associated, o.s.Opener.ID[:])
	associated = appendBytes(associated, entry.id[:])
	associated = appendBytes(associated, entry.context)
	associated = appendUint(associated, keyIndex)
	associated = appendUint(associated, claimed)
	plaintext, refusal := decryptSealed(aeadKey, commitKey, sv, associated, ciphertext)
	if refusal != 0 {
		o.failed[secret]++
		o.s.report(i, Finding{Code: FindingSealFailed, Reason: refusal}, true)
		return o.damagedPayload(i), nil
	}
	return o.inner(i, plaintext, ordinal, keyIndex), nil
}

// resolveEntry resolves the segment key of key entry n once for the read (P8 section
// 9.4) and reports it. The findings are reported at the first sealed frame under the
// entry: one unwrap_failed for each unwrap that fails, a key_conflict when two
// candidates differ, and one segment_key_not_held with the number of frames under the
// entry when there is no candidate.
func (o *segmentOpener) resolveEntry(n uint64) (resolution, *ReadStopped) {
	if r, done := o.resolved[n]; done {
		return r, nil
	}
	r, stop := o.s.resolveSegmentKey(o.table[n], o.keys, o.work)
	if stop != nil {
		return r, stop
	}
	o.resolved[n] = r
	under := o.under[n]
	for range r.unwrapFailures {
		o.s.report(under.first, Finding{Code: FindingUnwrapFailed}, false)
	}
	switch {
	case r.conflict:
		o.s.report(under.first, Finding{Code: FindingKeyConflict}, false)
	case !r.held:
		o.s.report(under.first, Finding{Code: FindingSegmentKeyMissing, Count: uintPointer(under.count)}, false)
	}
	return r, nil
}

// sealedStorage judges sealed_storage (P8 section 6.6) and returns its codec, or the
// reason that it is malformed: zero codec for stored_plain, and the codec for
// stored_compressed, which step 9 judges.
func sealedStorage(storage []byte) (codec uint64, compressed bool, reason Reason) {
	elements := arrayElements(storage)
	if kindOfItem(storage) != cborArray || len(elements) == 0 || kindOfItem(elements[0]) != cborUint {
		return 0, false, WrongType
	}
	switch uintOf(elements[0]) {
	case 1:
		if len(elements) != 1 {
			return 0, false, WrongLength
		}
		return 0, false, ""
	case 2:
		switch {
		case len(elements) != 2:
			return 0, false, WrongLength
		case kindOfItem(elements[1]) != cborUint:
			return 0, false, WrongType
		}
		return uintOf(elements[1]), true, ""
	}
	return 0, false, UnregisteredValue
}

// inner judges the padded plaintext (P8 sections 6.5 and 6.6, steps 8 and 9 of 7.2) and
// makes the inner frame. Each violation is the malformed_value of the sealed frame at
// i with the reason that P1 gives.
func (o *segmentOpener) inner(i int, plain []byte, ordinal, keyIndex uint64) sealedOutcome {
	end, eof, ok := decodeFirst(plain)
	switch {
	case eof:
		return o.malformed(i, WrongLength)
	case !ok:
		return o.malformed(i, WrongType)
	case !deterministic(plain[:end]):
		return o.malformed(i, NotDeterministic) // P8-32
	}
	item := plain[:end]
	// P8-32 judges the item before P8-31 judges the bytes after it (step 8).
	fields := arrayElements(item)
	switch {
	case kindOfItem(item) != cborArray:
		return o.malformed(i, WrongType)
	case len(fields) != 6:
		return o.malformed(i, WrongLength)
	case kindOfItem(fields[0]) != cborUint:
		return o.malformed(i, WrongType)
	}
	innerType := uintOf(fields[0])
	if innerType == 0 || innerType > sealedMembersInner { // 11 is registry version 3 (P8 section 6.8)
		return o.malformed(i, UnregisteredValue)
	}
	if kindOfItem(fields[2]) != cborUint || kindOfItem(fields[3]) != cborBytes {
		return o.malformed(i, WrongType)
	}
	digest := bytesOf(fields[3])
	if len(digest) != 32 || kindOfItem(fields[5]) != cborBytes {
		return o.malformed(i, WrongLength)
	}
	codec, compressed, reason := sealedStorage(fields[4])
	if reason != "" {
		return o.malformed(i, reason)
	}
	decodedLength := uintOf(fields[2])
	if uint64(len(plain)-end) != padme(uint64(end))-uint64(end) || !zeroed(plain[end:]) { // P8-31
		return o.malformed(i, paddingReason)
	}
	// P4-18: the field rule of an external frame, judged at 7.2 step 8.
	if innerType == innerExternal && decodedLength != 0 {
		return o.malformed(i, OutOfRange)
	}
	decoded, outcome, ok := o.innerPayload(i, bytesOf(fields[5]), decodedLength, digest, codec, compressed)
	if !ok {
		return outcome
	}
	if innerType == innerSealedMembers {
		return o.memberIndex(i, ordinal, keyIndex, fields[1], decoded)
	}
	outer := o.s.Items[i].Frame
	opened := *outer
	opened.Type, opened.Critical, opened.Transparent = innerFrameTypes[innerType], true, false
	opened.Content, opened.DecodedLength = fields[1], decodedLength
	opened.Payload = Payload{State: Verified, Decoded: decoded}
	opened.Signatures, opened.records, opened.signed, opened.signable = nil, nil, false, false
	opened.Findings, opened.storedPlain, opened.Malformed, opened.StoredMatches = nil, true, "", nil
	return sealedOutcome{inner: &opened}
}

// innerPayload checks the inner payload by steps 1 to 7 of the payload check of P1 (P8
// section 7.2, step 9): the decoded size against the reader's per-frame limit and the
// decoded length charged to the total of the read before any decoding. A zstd payload is
// decoded and checked as the container checks a clear compressed payload; another codec
// is unknown_codec with payload state unchecked. ok is false for a payload that is
// refused, and outcome then states the opaque reason.
func (o *segmentOpener) innerPayload(i int, payload []byte, length uint64, digest []byte, codec uint64, compressed bool) (decoded []byte, outcome sealedOutcome, ok bool) {
	refuse := func(finding Finding, state Payload, reason OpaqueReason) ([]byte, sealedOutcome, bool) {
		o.s.report(i, finding, finding.Code != FindingUnknownEnumerationValue)
		o.out.payloads[i] = state
		return nil, sealedOutcome{reason: reason}, false
	}
	damaged := func(reason Reason) ([]byte, sealedOutcome, bool) {
		return refuse(Finding{Code: FindingDamagedFrame, Reason: reasonCode(reason)}, Payload{State: Damaged}, OpaqueDamaged)
	}
	if length > o.capacity.DecodedBytesPerFrame { // P1 5.4, step 1: decoded_size
		return refuse(Finding{Code: FindingExceedsCapacity, Reason: ReasonDecodedSize, Count: uintPointer(length)},
			Payload{State: Unchecked, Reason: DecodedSize}, OpaqueExceedsCapacity)
	}
	if reason, total := o.payloads.charge(length); reason != "" { // P1 5.4, step 1: total
		return refuse(Finding{Code: FindingExceedsCapacity, Reason: ReasonTotalDecoded, Count: uintPointer(total)},
			Payload{State: Unchecked, Reason: TotalDecoded, Count: total}, OpaqueExceedsCapacity)
	}
	switch {
	case !compressed:
		if uint64(len(payload)) != length { // P1 5.4, step 5
			return damaged(DecodedLength)
		}
		decoded = payload
	case codec != 1:
		return refuse(Finding{
			Code: FindingUnknownEnumerationValue, Reason: ReasonUnknownCodec, Subject: &Subject{Kind: SubjectCodec, Value: codec},
		}, Payload{State: Unchecked, Reason: UnknownCodec}, OpaqueUnknownCodec)
	default:
		blocks, matched := bytes.CutPrefix(payload, zstdHeader(length))
		if length == 0 || !matched {
			// The codec constraint is the malformed_value of a clear frame as well.
			o.s.report(i, Finding{Code: FindingMalformedValue, Reason: ReasonCodecConstraint}, true)
			o.out.payloads[i] = Payload{State: Damaged}
			return nil, sealedOutcome{reason: OpaqueMalformed}, false
		}
		if decoded = decodeZstd(payload, blocks, length); decoded == nil {
			return damaged(DecodeFailed)
		}
	}
	if got := hash("gts2 payload", decoded); !bytes.Equal(got[:], digest) { // P1 5.4, step 7
		return damaged(PayloadDigest)
	}
	return decoded, sealedOutcome{}, true
}

// memberIndex judges the content and the decoded payload of a sealed member index (P8
// section 8.3, P8-43). The payload is the list of member entries. The layout and the
// claims of the index are judged after the fold, from the frames of the segment (P8-62
// and P8-44).
func (o *segmentOpener) memberIndex(i int, ordinal, keyIndex uint64, content, decoded []byte) sealedOutcome {
	refuse := func(reason Reason) sealedOutcome {
		o.malformed(i, reason)
		return sealedOutcome{isMember: true}
	}
	fields := arrayElements(content)
	switch {
	case kindOfItem(content) != cborArray:
		return refuse(WrongType)
	case len(fields) != 2:
		return refuse(WrongLength)
	case kindOfItem(fields[0]) != cborUint || kindOfItem(fields[1]) != cborUint:
		return refuse(WrongType)
	}
	first, count := uintOf(fields[0]), uintOf(fields[1])
	end, eof, ok := decodeFirst(decoded)
	switch {
	case eof:
		return refuse(WrongLength)
	case !ok:
		return refuse(WrongType)
	case !deterministic(decoded[:end]):
		return refuse(NotDeterministic)
	case end != len(decoded):
		return refuse(WrongLength)
	case kindOfItem(decoded) != cborArray:
		return refuse(WrongType)
	}
	elements := arrayElements(decoded)
	entries := make([]sealedMember, 0, len(elements))
	for _, element := range elements {
		parts := arrayElements(element)
		switch {
		case kindOfItem(element) != cborArray:
			return refuse(WrongType)
		case len(parts) != 3:
			return refuse(WrongLength)
		case kindOfItem(parts[0]) != cborBytes:
			return refuse(WrongType)
		case len(bytesOf(parts[0])) != 32:
			return refuse(WrongLength)
		case kindOfItem(parts[1]) != cborUint || kindOfItem(parts[2]) != cborUint:
			return refuse(WrongType)
		}
		entry := sealedMember{packOrdinal: uintOf(parts[1]), memberOrdinal: uintOf(parts[2])}
		copy(entry.digest[:], bytesOf(parts[0]))
		entries = append(entries, entry)
	}
	switch {
	case count != uint64(len(entries)): // P8-43: entry_count is the length of the list
		return refuse(inconsistentCounts)
	case first >= ordinal: // P8-43: first names an earlier frame
		return refuse(OutOfRange)
	}
	for at := 1; at < len(entries); at++ {
		if !entries[at-1].less(entries[at]) {
			return refuse(UnorderedOrRepeated) // P8-43
		}
	}
	return sealedOutcome{isMember: true, member: &memberIndex{
		position: i, ordinal: ordinal, keyIndex: keyIndex, first: first, entries: entries,
	}}
}

// less reports whether e stands before other in the order of P8-43: the digest, then the
// pack ordinal, then the member index.
func (e sealedMember) less(other sealedMember) bool {
	if c := bytes.Compare(e.digest[:], other.digest[:]); c != 0 {
		return c < 0
	}
	if e.packOrdinal != other.packOrdinal {
		return e.packOrdinal < other.packOrdinal
	}
	return e.memberOrdinal < other.memberOrdinal
}

// sealedKeyIndex is the key_index of a sealed frame, read from its envelope alone (P8
// section 6.1): the first element of its content when that is an unsigned integer. A
// frame whose envelope is malformed has none.
func sealedKeyIndex(item Item) (uint64, bool) {
	frame := item.Frame
	if frame == nil || frame.Type != sealedType || !envelopeHolds(frame) {
		return 0, false
	}
	content := frame.Content
	if kindOfItem(content) != cborArray {
		return 0, false
	}
	fields := arrayElements(content)
	if len(fields) == 0 || kindOfItem(fields[0]) != cborUint {
		return 0, false
	}
	return uintOf(fields[0]), true
}

const (
	// The reasons of P8 section 3.5 and of P1 that the wire reasons do not name.
	paddingReason       Reason = "padding"
	sealedOrdinalReason Reason = "sealed_ordinal"
)
