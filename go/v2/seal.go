// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"math"
	"math/bits"
)

const (
	suppressType = 7
	keysType     = 17
	sealedType   = 18

	// sealingCipher is aes256_gcm_siv, the one sealing cipher of registry
	// version 2 (P8 section 3.2).
	sealingCipher = 1
	// maxKeyContext is max_key_context (P8 section 7.1).
	maxKeyContext = 64
	// sealedMembersInner is the highest sealed_inner_type of registry version 2.
	sealedMembersInner = 10
	// maxSealedPlaintext is max_sealed_plaintext (P8 section 7.1).
	maxSealedPlaintext = 1 << 27
	// maxFailedOpenings is max_failed_openings (P8 section 7.1).
	maxFailedOpenings = 1 << 10
	gcmSIVTagLength   = 16
)

// SegmentKey is an entry of the segment_keys list of a sealing input (P8
// section 4.4): the key identifier a key entry names and its segment key.
type SegmentKey struct {
	KeyID [32]byte
	Key   [32]byte
}

// SealingInput supplies direct segment keys and recipient decapsulation seeds (P8 section 4.4).
type SealingInput struct {
	SegmentKeys   []SegmentKey
	RecipientKeys []RecipientKey
}

// RecipientKey holds a recipient's suite, public-key identifier and decapsulation seed.
type RecipientKey struct {
	Suite          uint64
	RecipientKeyID [32]byte
	Seed           [32]byte
}

// Validate checks both lists and returns the first refusal in caller order.
func (in SealingInput) Validate() error {
	work := wireSignatureBudget{remaining: math.MaxUint64}
	_, refused := work.admitSealing(in)
	if work.stopped != nil {
		return work.stopped
	}
	if refused != nil {
		return refused
	}
	return nil
}

// SealingInputRefused gives the P8 interface outcome and the index in the offending list.
type SealingInputRefused struct {
	Reason Reason
	Index  int
}

func (e *SealingInputRefused) Error() string {
	return fmt.Sprintf("sealing input refused: %s at index %d", e.Reason, e.Index)
}

func (in SealingInput) segmentKeyIndex() (map[[32]byte][32]byte, *SealingInputRefused) {
	if len(in.SegmentKeys) == 0 {
		return nil, nil
	}
	keys := make(map[[32]byte][32]byte, len(in.SegmentKeys))
	for i, entry := range in.SegmentKeys {
		if _, exists := keys[entry.KeyID]; exists {
			return nil, &SealingInputRefused{Reason: DuplicateSegmentKey, Index: i}
		}
		keys[entry.KeyID] = entry.Key
	}
	return keys, nil
}

// keyEntry is an entry of the key table of a segment (P8 section 4.3).
type keyEntry struct {
	forwardResolution *resolvedEntry
	declarationOffset int
	id                [32]byte
	cipher            uint64
	context           []byte
	recipients        []recipientEntry
	resolved          bool
	held              bool
	key               [32]byte
}

// sealedFields reads the envelope fields of a sealed frame that name its place
// (P8 section 6.1): key_index, ordinal and sv.
func sealedFields(content []byte) (keyIndex, ordinal uint64, sv []byte, ok bool) {
	fields, reason := array(content, 3)
	if reason != "" {
		return 0, 0, nil, false
	}
	var first, second, third Reason
	keyIndex, first = uintValue(fields.next())
	ordinal, second = uintValue(fields.next())
	sv, third = byteValue(fields.next(), 32)
	return keyIndex, ordinal, sv, first == "" && second == "" && third == ""
}

// sealedKeyIndex is the key index of a sealed frame, judged on its envelope
// alone.
func sealedKeyIndex(item Item) (uint64, bool) {
	frame := item.Frame
	if frame == nil || frame.Type != sealedType {
		return 0, false
	}
	if frame.wireKeyIndex != nil {
		return *frame.wireKeyIndex, true
	}
	head, reason := typedHead(frame.Content, 4)
	if reason != "" || head.value == 0 {
		return 0, false
	}
	fields := itemValues{remaining: frame.Content[head.end:]}
	index, reason := uintValue(fields.next())
	return index, reason == ""
}

// keySchedule derives K_aead and K_commit from a segment key (P8 section 5).
func keySchedule(segmentKey [32]byte) (aead, commit []byte) {
	extract := hmac.New(sha256.New, make([]byte, 32))
	extract.Write(segmentKey[:])
	prk := extract.Sum(nil)
	expand := func(info []byte) []byte {
		mac := hmac.New(sha256.New, prk)
		mac.Write(info)
		mac.Write([]byte{1})
		return mac.Sum(nil)
	}
	return expand([]byte{0x82, 1, 1}), expand([]byte{0x82, 1, 2})
}

// padme is the padded length of n bytes (P8 section 6.5).
func padme(n uint64) uint64 {
	if n < 2 {
		return n
	}
	e := uint(bits.Len64(n) - 1)
	z := e - uint(bits.Len(e))
	return (n + 1<<z - 1) >> z << z
}

// sealedInner is the decoded inner record of a sealed frame (P8 section 6.6).
type sealedInner struct {
	innerType     uint64
	content       []byte
	decodedLength uint64
	payloadDigest []byte
	storageTag    uint64
	codec         uint64
	payload       []byte
}

// parseInner decodes the inner record that starts the padded plaintext of a
// sealed frame and judges the padding after it (P8-31, P8-32 and step 8 of
// section 7.2).
func parseInner(plaintext []byte, depthLimit int, newer bool) (sealedInner, Reason) {
	var inner sealedInner
	end, reason := itemEndWithin(plaintext, 0, depthLimit)
	if reason == TornTail {
		reason = WrongLength
	}
	if reason != "" {
		return inner, reason
	}
	item, padding := plaintext[:end], plaintext[end:]
	if reason := grammar(item); reason != "" {
		return inner, reason
	}
	fields, reason := array(item, 6)
	if reason != "" {
		return inner, reason
	}
	var first, second, third, fourth, fifth Reason
	inner.innerType, first = uintValue(fields.next())
	inner.content = fields.next()
	inner.decodedLength, second = uintValue(fields.next())
	inner.payloadDigest, third = byteValue(fields.next(), 32)
	storage := fields.next()
	inner.payload, fourth = byteValue(fields.next(), -1)
	h, fifth := typedHead(storage, 4)
	if reason := firstReason(first, second, third, fifth, fourth); reason != "" {
		return inner, reason
	}
	if inner.innerType == 0 {
		return inner, UnregisteredValue
	}
	if h.value == 0 {
		return inner, WrongLength
	}
	values := itemValues{remaining: storage[h.end:]}
	inner.storageTag, reason = uintValue(values.next())
	switch {
	case reason != "":
		return inner, reason
	case inner.storageTag == 1 && h.value != 1, inner.storageTag == 2 && h.value != 2:
		return inner, WrongLength
	case inner.storageTag == 2:
		inner.codec, reason = uintValue(values.next())
		if reason != "" {
			return inner, reason
		}
		if inner.codec == 0 {
			return inner, UnregisteredValue
		}
		if inner.decodedLength == 0 {
			return inner, ForbiddenCombination
		}
	case inner.storageTag > 2 && newer:
		if reason := grammar(storage); reason != "" {
			return inner, reason
		}
	case inner.storageTag != 1:
		return inner, UnregisteredValue
	}
	if uint64(len(padding)) != padme(uint64(end))-uint64(end) || bytes.Count(padding, []byte{0}) != len(padding) {
		return inner, "padding"
	}
	return inner, ""
}

// contentShape checks the record selected by the inner type before its payload
// uses decoded-byte credit. Content values and counts are judged at step 10.
func (inner sealedInner) contentShape(known bool) Reason {
	if !known {
		return grammar(inner.content)
	}
	switch inner.innerType {
	case 8: // external
		return checkContent(12, inner.content)
	case 9: // pack
		return checkContent(13, inner.content)
	case sealedMembersInner:
		return checkRecord(inner.content, checkUint, checkUint)
	case 11: // snapshot
		return checkRecord(inner.content)
	default:
		return checkContent(inner.innerType, inner.content)
	}
}

// innerPayload checks P8 step 9 against the same decoded-byte capacity as
// the enclosing frames. The caller records its outcome at the outer frame.
func (inner sealedInner) innerPayload(budget *payloadBudget) Payload {
	if inner.decodedLength > budget.capacity.DecodedBytesPerFrame {
		return Payload{State: Unchecked, Reason: DecodedSize, Count: inner.decodedLength}
	}
	if reason, count := budget.charge(inner.decodedLength); reason != "" {
		return Payload{State: Unchecked, Reason: reason, Count: count}
	}
	decoded := inner.payload
	switch {
	case inner.storageTag == 1:
		if uint64(len(decoded)) != inner.decodedLength {
			return Payload{State: Damaged, Reason: DecodedLength}
		}
	case inner.storageTag == 2 && inner.codec == 1:
		blocks, ok := bytes.CutPrefix(decoded, zstdHeader(inner.decodedLength))
		if !ok {
			return Payload{State: Damaged, Reason: CodecConstraint}
		}
		if decoded = decodeZstd(decoded, blocks, inner.decodedLength); decoded == nil {
			return Payload{State: Damaged, Reason: DecodeFailed}
		}
	default:
		return Payload{State: Unchecked, Reason: UnknownCodec}
	}
	digest := hash("gts2 payload", decoded)
	if !bytes.Equal(digest[:], inner.payloadDigest) {
		return Payload{State: Damaged, Reason: PayloadDigest}
	}
	return Payload{State: Verified, Decoded: decoded}
}

type sealedFrameOutcome struct {
	frame    *Frame
	member   *memberIndex
	isMember bool
	reason   OpaqueReason
	finding  Finding
	payload  *Payload
}

func malformedInner(reason FindingReason) sealedFrameOutcome {
	return sealedFrameOutcome{reason: OpaqueMalformed, finding: Finding{Code: FindingMalformedValue, Reason: reason}}
}

// openFrame resolves and opens one eligible sealed frame using the key table
// at its position. The outer frame retains its wire link and signatures.
func (s Segment) openFrame(i int, ordinal uint64, table *segmentKeyTable, keys sealKeys, payloads *payloadBudget, failed map[[32]byte]int, work *wireSignatureBudget) sealedFrameOutcome {
	return s.Opener.openFrame(s.Items[i].Frame, i, ordinal, table, keys, payloads, failed, work, nil, func(position int, resolution KeyResolution) {
		s.Items[position].Frame.KeyResolution = &resolution
	})
}

// openFrame resolves and opens one decided sealed frame. A streaming caller receives
// the key resolution at the position of its first sealed use, even when a later
// frame is the first one eligible for an actual opening.
func (o Opener) openFrame(frame *Frame, i int, ordinal uint64, table *segmentKeyTable, keys sealKeys, payloads *payloadBudget, failed map[[32]byte]int, work *wireSignatureBudget, replay *forwardSealingAttempt, report func(int, KeyResolution)) sealedFrameOutcome {
	if frame.Malformed != "" || !frame.Critical || frame.Transparent {
		return sealedFrameOutcome{reason: OpaqueMalformed}
	}
	if frame.Link != Linked && frame.Link != Healed {
		return sealedFrameOutcome{reason: OpaqueChainBreak}
	}
	if frame.Payload.State != Verified {
		if frame.Payload.State == Unchecked {
			return sealedFrameOutcome{reason: OpaqueExceedsCapacity}
		}
		return sealedFrameOutcome{reason: OpaqueDamaged}
	}
	keyIndex, claimed, sv, ok := sealedFields(frame.Content)
	if !ok {
		return malformedInner(ReasonWrongType)
	}
	if !frame.storedPlain {
		return malformedInner(ReasonForbiddenCombination)
	}
	if keyIndex >= uint64(len(table.entries)) {
		return malformedInner(ReasonOutOfRange)
	}
	if claimed != ordinal {
		return malformedInner(ReasonSealedOrdinal)
	}
	ciphertext := frame.Payload.Decoded
	if len(ciphertext) < gcmSIVTagLength+1 || len(ciphertext) > maxSealedPlaintext+gcmSIVTagLength {
		return malformedInner(ReasonOutOfRange)
	}
	entry := &table.entries[keyIndex]
	if !entry.resolved {
		resolution := replay.resolve(entry, *o.ID, keys, work)
		if work.stopped != nil {
			return sealedFrameOutcome{}
		}
		use, _ := table.uses.get(keyIndex)
		if resolution.Status == KeyNotHeld {
			resolution.SealedFrames = use.count
		}
		report(use.first, resolution)
	}
	if !entry.held {
		return sealedFrameOutcome{reason: OpaqueMissingKey}
	}
	segmentKey := entry.key
	if failed[segmentKey] >= maxFailedOpenings {
		return sealedFrameOutcome{reason: OpaqueExceedsCapacity, finding: Finding{Code: FindingExceedsCapacity, Reason: ReasonFailedOpenings, Count: uintPointer(maxFailedOpenings)}}
	}
	associated := arrayHead(5)
	associated = appendBytes(associated, o.ID[:])
	associated = appendBytes(associated, entry.id[:])
	associated = appendBytes(associated, entry.context)
	associated = appendUint(associated, keyIndex)
	associated = appendUint(associated, claimed)
	plaintext, reason := replay.open(entry, *o.ID, ciphertext, sv, associated, work)
	if work.stopped != nil {
		return sealedFrameOutcome{}
	}
	if reason == 0 {
		out := o.openInner(plaintext, payloads)
		if out.isMember && out.member != nil {
			out.member.position, out.member.ordinal, out.member.keyIndex = i, ordinal, keyIndex
			if out.member.first >= ordinal {
				out = malformedInner(ReasonOutOfRange)
				out.isMember = true
			}
		}
		if out.frame != nil {
			out.frame.Link = frame.Link
			out.frame.EffectiveID = frame.EffectiveID
		}
		return out
	}
	failed[segmentKey]++
	return sealedFrameOutcome{reason: OpaqueDamaged, finding: Finding{Code: FindingSealFailed, Reason: reason}, payload: &Payload{State: Damaged}}
}

func openCommitted(key [32]byte, ciphertext, sv, associated []byte, work *wireSignatureBudget) ([]byte, FindingReason) {
	if !work.debit(StageSealedOpening, 8+blocksOfEight(uint64(len(ciphertext))), true) {
		return nil, 0
	}
	aeadKey, commitKey := keySchedule(key)
	plaintext, err := gcmSIVOpen(aeadKey, sv[:12], associated, ciphertext)
	reason := ReasonAEAD
	if err == nil {
		mac := hmac.New(sha256.New, commitKey)
		mac.Write(associated)
		mac.Write(plaintext)
		if hmac.Equal(mac.Sum(nil), sv) {
			return plaintext, 0
		}
		reason = ReasonCommitment
	}
	return nil, reason
}

// openInner checks the authenticated record, the decoded-byte charge and the
// typed payload, in the order of P8 steps 8 to 10.
func (o Opener) openInner(plaintext []byte, payloads *payloadBudget) sealedFrameOutcome {
	reader := payloads.capacity.RegistryVersion
	newer := o.Registry > reader
	inner, reason := parseInner(plaintext, payloads.capacity.depthLimit(), newer)
	if reason != "" {
		return malformedInner(reasonCode(reason))
	}
	known := inner.innerType <= sealedMembersInner || inner.innerType == 11 && min(reader, o.Registry) >= 3
	if (!known || inner.codec > 1) && !newer {
		return malformedInner(ReasonUnregisteredValue)
	}
	if reason := inner.contentShape(known); reason != "" {
		return malformedInner(reasonCode(reason))
	}
	if inner.innerType == 8 && inner.decodedLength != 0 {
		return malformedInner(ReasonOutOfRange)
	}
	payload := inner.innerPayload(payloads)
	if payload.State != Verified {
		found := Finding{Code: FindingDamagedFrame, Reason: reasonCode(payload.Reason)}
		opaque := OpaqueDamaged
		if payload.State == Unchecked {
			if payload.Reason == UnknownCodec {
				found.Code = FindingUnknownEnumerationValue
				opaque = OpaqueUnknownCodec
			} else {
				found.Code = FindingExceedsCapacity
				opaque = OpaqueExceedsCapacity
				found.Count = uintPointer(payload.Count)
			}
		}
		return sealedFrameOutcome{reason: opaque, finding: found, payload: &payload}
	}
	if !known {
		return sealedFrameOutcome{reason: OpaqueUnsupportedCritical, finding: Finding{Code: FindingUnsupportedCritical}}
	}
	types := [...]uint64{0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 0, 19}
	kind := types[inner.innerType]
	if cborPayload(kind) || inner.innerType == sealedMembersInner || kind == 19 {
		if at, deep := firstDeepOffset(payload.Decoded, nestingLimit); deep && payloads.capacity.depthLimit() != 0 {
			if inner.innerType != sealedMembersInner {
				if failure := firstTypedFailure(kind, inner.content, payload.Decoded, at, o.Registry, reader); failure != nil {
					return malformedInner(reasonCode(failure.Reason))
				}
			}
			return sealedFrameOutcome{reason: OpaqueExceedsCapacity, finding: Finding{Code: FindingExceedsCapacity, Reason: reasonCode(NestingDepth), Count: uintPointer(nestingLimit + 1)}, payload: &Payload{State: Unchecked, Reason: NestingDepth, Count: nestingLimit + 1}}
		}
	}
	if inner.innerType == sealedMembersInner {
		return openedMember(inner.content, payload.Decoded)
	}
	return sealedFrameOutcome{frame: &Frame{typeKnown: true, flagsKnown: true, Type: kind, Critical: kind < commitType, Content: inner.content, DecodedLength: inner.decodedLength, Payload: payload, storedPlain: inner.storageTag == 1, contentWithinCapacity: uint64(len(inner.content)) <= payloads.capacity.StoredBytesPerFrame}}
}

func (s Segment) suppressOutcome(out sealedFrameOutcome, reader uint64) (bool, bool) {
	if out.reason == OpaqueUnsupportedCritical {
		return false, true
	}
	if out.frame == nil || out.frame.Type != suppressType {
		return false, false
	}
	outcome := s.judgeSuppress(out.frame.Content, out.frame.Payload.Decoded, reader)
	return outcome == suppressFolds, outcome == suppressUnknownValue
}
