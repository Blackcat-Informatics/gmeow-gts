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

// innerShape is the record of inner_content that an inner type names, as element 4 of a
// clear frame is judged: its fields and their types, and not their values. The content of a
// type that the reader does not hold is any one item of the closed grammar (P8-32).
func innerShape(kind, reader uint64) contentShape {
	switch {
	case !holdsInnerType(kind, reader):
		return contentShape{anyLow: 1}
	case kind == sealedMembersInner:
		return contentShape{fields: []shapeField{shapeArray2, shapeUint, shapeUint}}
	}
	return contentShape{fields: shapeByType[innerTypes[kind]]}
}

// innerCursor reads the fields of an inner record in the order of their bytes. Its data end
// at the record, or at the first item below the nesting limit, which no field may read.
type innerCursor struct {
	data   []byte
	pos    int
	reason Reason
}

func (c *innerCursor) refuse(reason Reason) {
	if c.reason == "" {
		c.reason = reason
	}
}

func (c *innerCursor) check(ok bool, reason Reason) {
	if !ok {
		c.refuse(reason)
	}
}

func (c *innerCursor) head(major byte) uint64 {
	if c.reason != "" {
		return 0
	}
	if c.pos == len(c.data) {
		c.refuse(NestingDepth)
		return 0
	}
	h, reason := typedHead(c.data[c.pos:], major)
	if reason != "" {
		c.refuse(reason)
		return 0
	}
	c.pos += h.end
	return h.value
}

func (c *innerCursor) bytes() []byte {
	length := c.head(2)
	if c.reason != "" {
		return nil
	}
	start := c.pos
	c.pos += int(length)
	return c.data[start:c.pos]
}

// shaped reads the items that shape describes, of which the first starts at the cursor and
// the last ends with the item that starts at from.
func (c *innerCursor) shaped(shape contentShape, from int) []byte {
	if c.reason != "" {
		return nil
	}
	end, reason := itemEnd(c.data, from)
	if reason != "" {
		end = len(c.data)
	}
	body := c.data[c.pos:end]
	shape.feed(body)
	c.refuse(shape.reason)
	if reason != "" {
		c.refuse(NestingDepth)
	}
	c.refuse(shape.verdict())
	c.pos = end
	return body
}

// parseInner judges step 8 of P8 section 7.2: the inner record that starts the
// padded plaintext of a sealed frame, by the first violation in the order of its bytes
// (P8-32), the padding after it (P8-31), then the rules that relate fields of the record
// alone (P8-33 and P8-66). The reason NestingDepth is the refusal of an item of the record
// for its depth and no violation.
func parseInner(plaintext []byte, depthLimit int, registry, reader uint64) (sealedInner, Reason) {
	var inner sealedInner
	end, framing := itemEndWithin(plaintext, 0, depthLimit)
	if framing != "" && framing != NestingDepth {
		return inner, WrongLength
	}
	newer := registry > reader
	c := innerCursor{data: plaintext[:end]}
	c.check(c.head(4) == 6, WrongLength)
	inner.innerType = c.head(0)
	switch kind := inner.innerType; {
	case kind == 0 || !holdsInnerType(kind, reader) && !newer:
		c.refuse(UnregisteredValue)
	case holdsInnerType(kind, reader) && !holdsInnerType(kind, registry):
		c.refuse(ForbiddenCombination)
	}
	inner.content = c.shaped(innerShape(inner.innerType, reader), c.pos)
	inner.decodedLength = c.head(0)
	inner.payloadDigest = c.bytes()
	c.check(len(inner.payloadDigest) == 32, WrongLength)
	inner.readStorage(&c, newer, reader)
	inner.payload = c.bytes()
	if c.reason != "" {
		return inner, c.reason
	}
	padding := plaintext[end:]
	compressed := inner.storageTag == 2
	switch {
	case uint64(len(padding)) != padme(uint64(end))-uint64(end) || bytes.Count(padding, []byte{0}) != len(padding):
		return inner, "padding"
	case inner.innerType == externalInner && inner.decodedLength != 0:
		return inner, OutOfRange
	case compressed && (inner.decodedLength == 0 || inner.innerType == snapshotInner && reader >= 3):
		return inner, ForbiddenCombination
	}
	return inner, ""
}

// readStorage reads the storage form of the record: its tag, then the length that the tag
// fixes, then its fields. The rest of a form that the reader does not hold in a newer segment
// has the closed grammar alone (P8-32).
func (inner *sealedInner) readStorage(c *innerCursor, newer bool, reader uint64) {
	start := c.pos
	length := c.head(4)
	c.check(length != 0, WrongLength)
	inner.storageTag = c.head(0)
	switch tag := inner.storageTag; {
	case tag == 0:
		c.refuse(UnregisteredValue)
	case tag == 1:
		c.check(length == 1, WrongLength)
	case tag == 2:
		c.check(length == 2, WrongLength)
		inner.codec = c.head(0)
		c.check(inner.codec == 1 || inner.codec != 0 && newer, UnregisteredValue)
	case tag == 3 && reader >= 3:
		c.refuse(ForbiddenCombination)
	case !newer:
		c.refuse(UnregisteredValue)
	default:
		c.shaped(contentShape{anyLow: length - 1}, start)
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
	reader := payloads.capacity.RegistryVersion
	inner, reason := parseInner(plaintext, payloads.capacity.depthLimit(), o.Registry, reader)
	switch reason {
	case "":
	case NestingDepth:
		return deepInner()
	default:
		return malformedInner(reasonCode(reason))
	}
	payload := inner.innerPayload(payloads)
	if payload.State != Verified {
		return inner.refusedPayload(payload)
	}
	out := o.judgeInner(inner, payload, ordinal, payloads.capacity)
	out.innerType = inner.innerType
	return out
}

// judgeInner applies step 10 of P8 section 7.2 to an inner frame whose payload is verified.
func (o Opener) judgeInner(inner sealedInner, payload Payload, ordinal uint64, capacity ReadCapacity) sealedFrameOutcome {
	reader := capacity.RegistryVersion
	if !holdsInnerType(inner.innerType, reader) {
		return sealedFrameOutcome{reason: OpaqueUnsupportedCritical, finding: Finding{
			Code: FindingUnsupportedCritical, Subject: &Subject{Kind: SubjectFrameType, Value: sealedType},
		}}
	}
	if inner.innerType == sealedMembersInner {
		return openedMember(inner.content, payload.Decoded, ordinal)
	}
	kind := innerTypes[inner.innerType]
	if cborPayload(kind) || kind == snapshotType {
		if at, deep := firstDeepOffset(payload.Decoded, nestingLimit); deep && capacity.depthLimit() != 0 {
			// The fold meets a violation before the deep item, and a terms frame that has one
			// still reserves its ids (P3 section 2.1).
			if firstTypedFailure(kind, inner.content, payload.Decoded, at, o.Registry, reader) == nil {
				out := deepInner()
				if kind == 1 {
					out.terms = inner.content
				}
				return out
			}
		}
	}
	return sealedFrameOutcome{frame: &Frame{typeKnown: true, flagsKnown: true, Type: kind, Critical: kind < commitType, Content: inner.content, DecodedLength: inner.decodedLength, Payload: payload, storedPlain: inner.storageTag == 1, contentWithinCapacity: uint64(len(inner.content)) <= capacity.StoredBytesPerFrame}}
}

// deepInner is the refusal of an item of the inner record or of its decoded payload for its
// depth (P8 section 7.2, DEPTH).
func deepInner() sealedFrameOutcome {
	return sealedFrameOutcome{
		reason:  OpaqueExceedsCapacity,
		finding: Finding{Code: FindingExceedsCapacity, Reason: reasonCode(NestingDepth), Count: uintPointer(nestingLimit + 1)},
		payload: &Payload{State: Unchecked, Reason: NestingDepth, Count: nestingLimit + 1},
	}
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
	if out.frame == nil || out.frame.Type != suppressType {
		return false, false
	}
	outcome := s.judgeSuppress(out.frame.Content, out.frame.Payload.Decoded, reader)
	return outcome == suppressFolds, outcome == suppressUnknownValue
}
