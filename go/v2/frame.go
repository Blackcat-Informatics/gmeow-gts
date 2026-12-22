// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "github.com/zeebo/blake3"

const (
	commitType = 14
	parityType = 16
	// stringIndexType is the unit substring index frame of registry version 3.
	stringIndexType = 25
	// sourceIndexType is the source index frame of registry version 3. Its envelope is
	// judged here; no reader of its content exists, so the frame stays an unknown type.
	sourceIndexType = 26
)

// Digest is a GTS v2 BLAKE3 identifier.
type Digest [32]byte

func hash(context string, parts ...[]byte) (digest Digest) {
	h := blake3.NewDeriveKey(context)
	for _, part := range parts {
		_, _ = h.Write(part)
	}
	h.Sum(digest[:0])
	return digest
}

// Link identifies the outcome of comparing a computed and stored frame ID.
type Link string

// Link check outcomes.
const (
	Linked Link = "linked"
	Healed Link = "healed"
	Broken Link = "broken"
)

// Frame holds envelope observations and the independent link and payload checks.
// A nil StoredMatches means the stored check was unavailable or did not apply.
type Frame struct {
	typeKnown, flagsKnown bool
	structural            bool // The segment and the reader both register this structural index.
	stringIndex           bool // The segment and the reader both register this string index.
	// reference is true for a stored_reference payload; referenceTarget is its
	// ordinary position and inherited is true when its unchecked state is the target's.
	reference       bool
	referenceTarget uint64
	inherited       bool
	codecSubject    uint64
	wireKeyIndex    *uint64
	Findings        []Finding
	Type            uint64 // The typed uint value, or zero if the field is ill typed.
	Critical        bool
	Transparent     bool
	Content         []byte
	DecodedLength   uint64
	StoredID        *Digest
	ComputedID      *Digest
	EffectiveID     *Digest
	Link            Link
	StoredMatches   *bool
	Payload         Payload
	// Signatures holds the result of each signature of the frame, in envelope
	// order. It is empty when the frame is transparent, has no effective
	// identifier, or its signatures element is outside the grammar or the capacity.
	Signatures []SignatureResult
	// RecipientIssues records rejected wrappers of an applied keys frame, in wire order.
	RecipientIssues []RecipientIssue
	// KeyResolution belongs to the first sealed frame under a resolved key entry.
	// It contains public outcomes only and is nil when resolution was never reached.
	KeyResolution *KeyResolution
	// signed is true when Signatures was computed, so that an empty Signatures
	// is a frame with no signature and not a frame whose signatures were not read.
	signed bool
	// records are retained until the wire walk settles the frames to verify.
	records []SignatureRecord
	// parityFindings are the findings of a parity frame that a forward read judged at its arrival.
	parityFindings []stepFinding
	// unlisted is true for a frame that a depth refusal left without a witness. It enters
	// the result and not the arrival listing.
	unlisted bool
	// storedPlain is true when the storage field is well formed and stored_plain.
	storedPlain bool
	// Malformed is the first envelope field violation or codec constraint.
	Malformed Reason
	// cleanParity is true for a parity frame whose critical, transparent, storage and
	// signatures fields are as its type states, whatever else of the envelope fails (P5
	// section 6.6).
	cleanParity bool
	// detached is true for an ordinary frame whose predecessor is the anchor of the
	// parity frame at which reading resumed, when that anchor is not the head before it
	// (P1 section 3.4, step 4).
	detached bool
	// PayloadFailure is the first typed failure of the grammar of a verified
	// payload that holds CBOR, with its reason and its offset in the decoded
	// payload (offset 0 for a failure of the content record). It is nil for a
	// payload without one and for a frame whose payload is not CBOR; when it is
	// set and no envelope field is malformed, Malformed holds its reason.
	PayloadFailure        *PayloadFailure
	contentWithinCapacity bool
	// contentSize, storedSize and signaturesSize are the lengths of the content
	// element, the stored payload and the signatures element as the envelope reads
	// them; the profile checks of PF-dist read them from the envelope of an item.
	contentSize, storedSize, signaturesSize uint64
}

// PayloadFailure is a violation of the typed grammar of a decoded payload.
type PayloadFailure struct {
	Reason Reason
	// Offset is the offset in the decoded payload of the byte that decides it.
	Offset int
}

type frameFields struct {
	Frame
	streamingIDs   []computedID
	identity       []byte
	storage        storage
	payloadDigest  []byte
	storedPayload  []byte
	encodedPayload []byte
	// signaturesTyped is true when the signatures element is inside the grammar.
	signaturesTyped bool
	payloadTyped    bool
	framingFailed   bool
}

type identityReasons struct {
	kind, critical, transparent, content, length, digest Reason
}

// readIdentity consumes the six fields in the P1 frame identifier preimage.
// Later registry and envelope rules do not change whether that preimage exists.
func (f *frameFields) readIdentity(v *itemValues, reader uint64) identityReasons {
	start := v.remaining
	var r identityReasons
	f.Type, r.kind = uintValue(v.next())
	if r.kind != "" {
		f.Type = 0
	}
	f.Critical, r.critical = boolValue(v.next())
	f.Transparent, r.transparent = boolValue(v.next())
	f.typeKnown, f.flagsKnown = r.kind == "", r.critical == "" && r.transparent == ""
	f.Content = v.next()
	f.contentSize = uint64(len(f.Content))
	shape := shapeFor(f.Type, reader)
	shape.feed(f.Content)
	r.content = shape.verdict()
	f.DecodedLength, r.length = uintValue(v.next())
	f.payloadDigest, r.digest = byteValue(v.next(), 32)
	if firstReason(r.kind, r.critical, r.transparent, r.content, r.length, r.digest) == "" {
		f.identity = start[:len(start)-len(v.remaining)]
	}
	return r
}

func decodeFrame(item []byte, segment, reader, signatureLimit uint64) frameFields {
	var f frameFields
	v := itemValues{remaining: item[2:]}
	r := f.readIdentity(&v, reader)
	var storageReason, payloadReason Reason
	f.storage, storageReason = decodeStorage(v.next(), segment > 1, reader >= 3)
	f.storedPlain = storageReason == "" && f.storage.tag == 1
	f.encodedPayload = v.next()
	f.storedPayload, payloadReason = byteValue(f.encodedPayload, -1)
	f.storedSize = uint64(len(f.storedPayload))
	identifier := v.next()
	f.StoredID = storedID(identifier)
	signatures := v.remaining
	f.signaturesSize = uint64(len(signatures))
	list := signatureList{newer: segment > 1}
	f.records = list.decode(signatures, !f.Transparent && f.signaturesSize <= signatureLimit)
	f.completeEnvelope(segment, reader, signatures[0] != 0x80, list.sawUnassigned, frameReasons{
		r.kind, r.critical, r.transparent, r.content, r.length,
		r.digest, storageReason, payloadReason, checkDigest(identifier), list.verdict(),
	})
	return f
}

type frameReasons struct {
	kind, critical, transparent, content, length, digest, storage, payload, id, signatures Reason
}

func (f *frameFields) completeEnvelope(segment, reader uint64, hasSignatures, sawUnassigned bool, r frameReasons) {
	newer := segment > 1
	if f.storage.reference {
		f.reference, f.referenceTarget = true, f.storage.target
		// P1-40b: an eligible type, a registry 3 segment and a positive length.
		if r.storage == "" && (segment < 3 || !referenceEligible(f.Type) || f.DecodedLength == 0 && r.length == "") {
			r.storage = ForbiddenCombination
		}
		if r.payload == "" && f.storedSize != 0 {
			r.payload = ForbiddenCombination
		}
	}
	f.codecSubject = f.storage.codec
	if f.storage.tag > 2 {
		f.codecSubject = f.storage.tag
	}
	if r.kind == "" && (f.Type == 0 || (!newer && f.Type > parityType)) {
		r.kind = UnregisteredValue
		// A type that a later version the reader implements registers is a forbidden
		// combination in this segment (P1 section 2.7).
		if since := frameTypeSince(f.Type); f.Type != 0 && since > segment && since <= reader {
			r.kind = ForbiddenCombination
		}
	}
	if f.Type > 0 && f.Type <= parityType {
		if r.critical == "" && f.Critical != (f.Type < commitType) {
			r.critical = ForbiddenCombination
		}
		if r.transparent == "" && f.Transparent != (f.Type == parityType) {
			r.transparent = ForbiddenCombination
		}
	}
	f.cleanParity = f.Type == parityType && !f.Critical && f.Transparent && f.storedPlain && !hasSignatures
	f.payloadTyped = firstReason(r.length, r.digest, r.storage, r.payload) == ""
	if r.storage == "" && ((f.storage.tag == 2 && f.DecodedLength == 0 && r.length == "") ||
		(f.Type == parityType && f.storage.tag != 1)) {
		r.storage = ForbiddenCombination
	}
	f.signaturesTyped = r.signatures == ""
	if r.signatures == "" && f.Type == parityType && hasSignatures {
		r.signatures = ForbiddenCombination
	}
	tailReason := firstReason(r.content, r.length, r.digest, r.storage, r.payload, r.id)
	// P1-100 uses the common framing grammar even when the declared reader
	// rejects a P8 flag or an unassigned algorithm.
	f.framingFailed = firstReason(r.kind, r.critical, r.transparent, tailReason, r.signatures) != ""
	if segment <= reader {
		// P2-57: the type, the storage tag and the codec are judged against the
		// version of the segment. A tag or a codec precedes the rest of its record.
		if since := frameTypeSince(f.Type); r.kind == "" && f.Type > parityType {
			r.kind, _ = unknownCode(segment, reader, since)
		}
		if f.storage.tag > 2 && !f.storage.reference || f.storage.codec > 1 {
			r.storage = UnregisteredValue
			f.storage.check, f.StoredMatches, f.payloadTyped = nil, nil, false
			tailReason = firstReason(r.content, r.length, r.digest, r.storage, r.payload, r.id)
		}
	}
	// An unassigned algorithm can be the first invalid field for this reader
	// even when later bytes also violate the common list grammar.
	if segment <= reader && sawUnassigned {
		r.signatures = UnregisteredValue
		f.signaturesTyped = false
		f.records = nil
	}
	if (f.Type == 19 || f.Type == 20 || f.Type == executableType || f.Type == sourceIndexType) && min(segment, reader) >= 3 {
		if r.critical == "" && f.Critical {
			r.critical = ForbiddenCombination
		}
		if r.transparent == "" && f.Transparent {
			r.transparent = ForbiddenCombination
		}
	}
	if f.Type == statePageType && min(segment, reader) >= 3 {
		if r.critical == "" && f.Critical {
			r.critical = ForbiddenCombination
		}
		if r.transparent == "" && !f.Transparent {
			r.transparent = ForbiddenCombination
		}
		storage := r.storage
		if storage == "" && !f.storedPlain {
			storage = ForbiddenCombination
		}
		if r.signatures == "" && hasSignatures {
			r.signatures = ForbiddenCombination
		}
		tailReason = firstReason(r.content, r.length, r.digest, storage, r.payload, r.id)
	}
	if f.Type == sourceIndexType && min(segment, reader) >= 3 {
		storage, content := r.storage, r.content
		if storage == "" && !f.storedPlain {
			storage = ForbiddenCombination
		}
		if content == "" && f.Content != nil {
			content = checkSourceIndexContent(f.Content)
		}
		tailReason = firstReason(content, r.length, r.digest, storage, r.payload, r.id)
	}
	f.structural = f.Type == structuralIndexType && min(segment, reader) >= 3
	if (f.Type == structuralIndexType || f.Type == stringIndexType) && segment < 3 && segment <= reader {
		r.kind, _ = unknownCode(segment, reader, 3)
	}
	f.stringIndex = f.Type == stringIndexType && min(segment, reader) >= 3
	if f.stringIndex {
		if r.critical == "" && f.Critical {
			r.critical = ForbiddenCombination
		}
		if r.transparent == "" && f.Transparent {
			r.transparent = ForbiddenCombination
		}
		storage := r.storage
		if storage == "" && !f.storedPlain {
			storage = ForbiddenCombination
		}
		content := r.content
		if content == "" && f.Content != nil {
			content = checkStringIndexContent(f.Content)
		}
		tailReason = firstReason(content, r.length, r.digest, storage, r.payload, r.id)
	}
	if f.structural && f.Content != nil {
		tailReason = firstReason(r.content, checkContent(indexType, f.Content), tailReason)
	}
	if f.structural || newer && reader >= 2 && (f.Type == keysType || f.Type == sealedType) {
		if r.critical == "" && f.Critical != (f.Type == sealedType) {
			r.critical = ForbiddenCombination
		}
		if r.transparent == "" && f.Transparent {
			r.transparent = ForbiddenCombination
		}
	}
	f.Malformed = firstReason(r.kind, r.critical, r.transparent, tailReason, r.signatures)
	if f.Malformed == "" {
		f.Malformed = checkPayloadLength(f.Type, f.DecodedLength)
	}
}

// referenceEligible reports whether a frame type may refer to an earlier payload (P1-40a).
func referenceEligible(frameType uint64) bool {
	return frameType >= 1 && frameType <= 11 || frameType == packFrameType
}

func checkPayloadLength(frameType, length uint64) Reason {
	if (frameType == 8 && length == 0) ||
		((frameType == 12 || frameType == commitType) && length != 0) {
		return OutOfRange
	}
	return ""
}

func firstReason(reasons ...Reason) Reason {
	for _, reason := range reasons {
		if reason != "" {
			return reason
		}
	}
	return ""
}

func storedID(item []byte) *Digest {
	var digest Digest
	length := 0
	for chunk := range byteChunks(item) {
		if len(chunk) > len(digest)-length {
			return nil
		}
		length += copy(digest[length:], chunk)
	}
	if length != len(digest) {
		return nil
	}
	return &digest
}

func byteChunks(item []byte) func(func([]byte) bool) {
	return func(yield func([]byte) bool) {
		h, _ := readHead(item, 0)
		if h.major != 2 {
			return
		}
		if !h.indefinite {
			yield(item[h.end:])
			return
		}
		for at := h.end; item[at] != 0xff; {
			chunk, _ := readHead(item, at)
			at = chunk.end + int(chunk.value)
			if !yield(item[chunk.end:at]) {
				return
			}
		}
	}
}

func (f *frameFields) computeID(pred Digest) *Digest {
	for i := range f.streamingIDs {
		if f.streamingIDs[i].predecessor == pred {
			return &f.streamingIDs[i].id
		}
	}
	if f.identity == nil {
		return nil
	}
	id := frameID(pred, f.identity)
	return &id
}

func frameID(predecessor Digest, identity []byte) Digest {
	return hash("gts2 frame", []byte{0x87, 0x58, 0x20}, predecessor[:], identity)
}

func (f *frameFields) checkLink(pred Digest, witness *frameFields) {
	f.ComputedID = f.computeID(pred)
	f.Link = Broken
	f.EffectiveID = f.StoredID
	if f.StoredID == nil {
		f.EffectiveID = f.ComputedID
	} else if f.ComputedID != nil {
		if *f.ComputedID == *f.StoredID {
			f.Link = Linked
		} else if !f.Transparent && witness != nil && witness.StoredID != nil {
			witnessID := witness.computeID(*f.ComputedID)
			if witnessID != nil && *witnessID == *witness.StoredID {
				f.Link = Healed
				f.EffectiveID = f.ComputedID
			}
		}
	}
	if f.Transparent {
		f.EffectiveID = nil
	}
}

// tryHealing tests a complete immediate successor against the pending frame's
// computed identifier. P1 §5.2 permits a witness with later envelope violations.
func (f *frameFields) tryHealing(item []byte, reader uint64) {
	if len(item) < 2 || item[0] != 0x8b || item[1] != 2 {
		return
	}
	v := itemValues{remaining: item[2:]}
	var witness frameFields
	witness.readIdentity(&v, reader)
	if witness.identity == nil {
		return
	}
	v.next() // storage
	v.next() // stored payload
	id := storedID(v.next())
	if id != nil && frameID(*f.ComputedID, witness.identity) == *id {
		f.Link, f.EffectiveID = Healed, f.ComputedID
	}
}

// checkSourceIndexContent judges the record of a source index: its family, revision, law, first
// position and count (P1 section 3.2).
func checkSourceIndexContent(item []byte) Reason {
	shape := contentShape{fields: []shapeField{shapeArray5, shapeUint, shapeUint, shapeUint, shapeUint, shapeUint}}
	shape.feed(item)
	return shape.verdict()
}

func checkContent(frameType uint64, item []byte) Reason {
	shape := shapeOf(frameType)
	shape.feed(item)
	return shape.verdict()
}
