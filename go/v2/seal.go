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

// innerTypes maps each sealed_inner_type to the frame type of the same label (P8 section 3.2).
// sealed_members is no frame type.
var innerTypes = [...]uint64{0, 1, 2, 3, 4, 5, 6, 7, externalFrameType, packFrameType, 0, snapshotType}

const (
	externalInner = 8
	snapshotInner = 11
)

// holdsInnerType reports whether a reader of registry version reader holds an inner type.
func holdsInnerType(kind, reader uint64) bool {
	return kind >= 1 && kind <= sealedMembersInner || kind == snapshotInner && reader >= 3
}

// innerShape is the record of inner_content that a held inner type names, as element 4 of a
// clear frame is judged: its fields and their types, and not their values.
func innerShape(kind uint64) contentShape {
	if kind == sealedMembersInner {
		return contentShape{fields: []shapeField{shapeArray2, shapeUint, shapeUint}}
	}
	return contentShape{fields: shapeByType[innerTypes[kind]]}
}

// parseInner judges step 8 of P8 section 7.2: the inner record that starts the padded
// plaintext of a sealed frame, by the first violation in the order of its bytes (P8-32), the
// padding after it (P8-31), then the rules that relate fields of the record alone (P8-33 and
// P8-66). An item deeper than the nesting limit ends the record: the failure is then short
// unless the bytes before that item decide one.
func (o Opener) parseInner(plaintext []byte, capacity ReadCapacity) (sealedInner, *contentFailure) {
	var inner sealedInner
	reader := capacity.RegistryVersion
	newer := o.Registry > reader
	end, framing := itemEndWithin(plaintext, 0, capacity.depthLimit())
	if framing != "" && framing != NestingDepth {
		// The plaintext holds no complete item.
		return inner, &contentFailure{reason: WrongLength}
	}
	c := newPayloadCursor(plaintext[:end])
	c.record(6)
	inner.innerType = c.uintBetween(1, math.MaxUint64, UnregisteredValue)
	held := holdsInnerType(inner.innerType, reader)
	// The reader can hold a type that the version of the segment does not (P2-57).
	c.check(!held || holdsInnerType(inner.innerType, o.Registry), ForbiddenCombination)
	c.check(held || newer, UnregisteredValue)
	inner.content = c.innerContent(inner.innerType, held)
	inner.decodedLength = c.uint()
	inner.payloadDigest = c.bytesOf(32)
	inner.storageTag, inner.codec = c.sealedStorage(newer, reader)
	inner.payload = c.body(2)
	if failure := c.done(); failure != nil {
		return inner, failure
	}
	padding := plaintext[end:]
	compressed := inner.storageTag == 2
	switch {
	case uint64(len(padding)) != padme(uint64(end))-uint64(end) || bytes.Count(padding, []byte{0}) != len(padding):
		return inner, &contentFailure{reason: "padding"}
	case inner.innerType == externalInner && inner.decodedLength != 0:
		return inner, &contentFailure{reason: OutOfRange}
	case compressed && (inner.decodedLength == 0 || inner.innerType == snapshotInner && held):
		return inner, &contentFailure{reason: ForbiddenCombination}
	}
	return inner, nil
}

// innerContent reads the content record of an inner frame. Only its shape is judged
// here, before the payload uses decoded-byte credit; its values are judged at step 10. The
// content of a type that the reader does not hold is any one item of the closed grammar (P8-32).
func (c *foldCursor) innerContent(kind uint64, held bool) []byte {
	if !held || c.reason != "" {
		return c.closedItem()
	}
	shape := innerShape(kind)
	end, reason := itemEnd(c.data, c.pos)
	if reason != "" {
		end = len(c.data)
	}
	item := c.data[c.pos:end]
	shape.feed(item)
	if reason == "" {
		c.reason = shape.verdict()
	} else if c.reason = shape.reason; c.reason == "" {
		c.reason, c.short = WrongLength, true
	}
	c.pos = end
	return item
}

// sealedStorage reads the storage of an inner frame: its tag, then the length that the tag
// fixes, then its fields (P8-32). A tag or a codec that only a segment above the reader's
// version can hold has the closed grammar alone here and is judged at step 9.
func (c *foldCursor) sealedStorage(newer bool, reader uint64) (tag, codec uint64) {
	size := c.list()
	c.check(size != 0, WrongLength)
	tag = c.uint()
	c.check(tag != 3 || reader < 3, ForbiddenCombination)
	c.check(tag >= 1 && (tag <= 2 || newer), UnregisteredValue)
	c.check(tag > 2 || size == tag, WrongLength)
	if tag == 2 {
		codec = c.uint()
		c.check(codec == 1 || codec > 1 && newer, UnregisteredValue)
		return tag, codec
	}
	for field := uint64(1); field < size && c.reason == ""; field++ {
		c.closedItem()
	}
	return tag, codec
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
	// innerType is the type of the inner frame, which exists once steps 8 and 9 of P8 section 7.2
	// passed, whatever step 10 then gives; 0 is an unresolved frame (P8-62).
	innerType uint64
	frame     *Frame
	member    *memberIndex
	reason    OpaqueReason
	finding   Finding
	payload   *Payload
	// terms is the content of an inner terms frame whose payload is refused for its depth. The
	// frame is not folded, and the ids of its well-formed runs stay reserved (P3 section 2.1).
	terms []byte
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
		out := o.openInner(plaintext, ordinal, payloads)
		if out.member != nil {
			out.member.position, out.member.keyIndex = i, keyIndex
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

// openInner checks the authenticated record and its payload, steps 8 and 9 of P8 section 7.2,
// and then judges the inner frame that they give. ordinal is that of the sealed frame.
func (o Opener) openInner(plaintext []byte, ordinal uint64, payloads *payloadBudget) sealedFrameOutcome {
	inner, failure := o.parseInner(plaintext, payloads.capacity)
	if failure != nil {
		if failure.short {
			return depthRefusedSealed()
		}
		return malformedInner(reasonCode(failure.reason))
	}
	payload := inner.innerPayload(payloads)
	if payload.State != Verified {
		return inner.refusedPayload(payload)
	}
	out := judgeInner(inner, payload, ordinal, payloads.capacity)
	out.innerType = inner.innerType
	return out
}

// judgeInner applies step 10 of P8 section 7.2 to an inner frame whose payload is verified. The
// content phase judges the frame that it gives and settles the refusal of its payload for depth.
func judgeInner(inner sealedInner, payload Payload, ordinal uint64, capacity ReadCapacity) sealedFrameOutcome {
	if !holdsInnerType(inner.innerType, capacity.RegistryVersion) {
		// The finding names the type of the outer envelope (P8-33).
		return sealedFrameOutcome{reason: OpaqueUnsupportedCritical, finding: Finding{
			Code: FindingUnsupportedCritical, Subject: &Subject{Kind: SubjectFrameType, Value: sealedType},
		}}
	}
	if inner.innerType == sealedMembersInner {
		return openedMember(inner.content, payload.Decoded, ordinal)
	}
	kind := innerTypes[inner.innerType]
	frame := &Frame{typeKnown: true, flagsKnown: true, Type: kind, Critical: kind < commitType, Content: inner.content, DecodedLength: inner.decodedLength, Payload: payload, storedPlain: inner.storageTag == 1, contentWithinCapacity: uint64(len(inner.content)) <= capacity.StoredBytesPerFrame}
	if cborPayload(kind) {
		frame.Payload = frame.admitDepth(payload.Decoded, capacity.depthLimit())
	}
	return sealedFrameOutcome{frame: frame}
}

// refusedPayload is the outcome of an inner payload that step 9 of P8 section 7.2 refuses:
// what the same failure gives a clear frame.
func (inner sealedInner) refusedPayload(payload Payload) sealedFrameOutcome {
	out := sealedFrameOutcome{reason: OpaqueDamaged, finding: Finding{Code: FindingDamagedFrame, Reason: reasonCode(payload.Reason)}, payload: &payload}
	switch {
	case payload.Reason == CodecConstraint:
		out.reason, out.finding.Code = OpaqueMalformed, FindingMalformedValue
	case payload.State == Unchecked && payload.Reason == UnknownCodec:
		subject := Subject{Kind: SubjectCodec, Value: inner.codec}
		if inner.storageTag > 2 {
			subject.Value = inner.storageTag
		}
		out.reason, out.finding.Code, out.finding.Subject = OpaqueUnknownCodec, FindingUnknownEnumerationValue, &subject
	case payload.State == Unchecked:
		out.reason, out.finding.Code, out.finding.Count = OpaqueExceedsCapacity, FindingExceedsCapacity, uintPointer(payload.Count)
	}
	return out
}

func (s Segment) suppressOutcome(out sealedFrameOutcome, reader uint64) (bool, bool) {
	if out.reason == OpaqueUnsupportedCritical {
		return false, true
	}
	if out.frame == nil || out.frame.Type != suppressType || out.frame.Payload.State != Verified {
		return false, false
	}
	outcome := s.judgeSuppress(out.frame.Content, out.frame.Payload.Decoded, reader)
	return outcome == suppressFolds, outcome == suppressUnknownValue
}
