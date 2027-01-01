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
	// depth is the refusal of the payload for its depth until the content phase settles it.
	depth                 *depthRefusal
	contentWithinCapacity bool
	// contentSize, storedSize and signaturesSize are the lengths of the content
	// element, the stored payload and the signatures element as the envelope reads
	// them; the profile checks of PF-dist read them from the envelope of an item.
	contentSize, storedSize, signaturesSize uint64
}

type frameFields struct {
	Frame
	// ids holds the identifiers computed so far, one for each predecessor.
	ids []computedID
	// identity is nil where a reader of registry version 1 computes no identifier.
	identity []byte
	// wellTyped is true when this reader finds elements 1 to 6 well typed (P1 section 5.1).
	wellTyped      bool
	storage        storage
	payloadDigest  []byte
	storedPayload  []byte
	encodedPayload []byte
	// signaturesTyped is true when the signatures element is inside the grammar.
	signaturesTyped bool
	payloadTyped    bool
	// framingFailed is true when a field rule of the envelope fails for a reader of
	// registry version 1 (P1 section 6.7, test 3).
	framingFailed bool
}

// readIdentity consumes the six fields in the P1 frame identifier preimage.
// Later registry and envelope rules do not change whether that preimage exists.
func (f *frameFields) readIdentity(v *itemValues, reader uint64) frameReasons {
	start := v.remaining
	var r frameReasons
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
	r.framingContent = r.content
	if r.content != "" && versionedShape(f.Type, reader) {
		shape = shapeOf(f.Type)
		shape.feed(f.Content)
		r.framingContent = shape.verdict()
	}
	f.DecodedLength, r.length = uintValue(v.next())
	f.payloadDigest, r.digest = byteValue(v.next(), 32)
	if f.wellTyped = r.identity(r.content) == ""; r.identity(r.framingContent) == "" {
		f.identity = start[:len(start)-len(v.remaining)]
	}
	return r
}

func decodeFrame(item []byte, segment, reader, signatureLimit uint64) frameFields {
	var f frameFields
	v := itemValues{remaining: item[2:]}
	r := f.readIdentity(&v, reader)
	record := v.next()
	f.storage, r.storage = decodeStorage(record, segment > 1, reader >= 3)
	r.framingStorage = f.storage.framingReason(r.storage, grammar(record), segment > 1)
	f.storedPlain = r.storage == "" && f.storage.tag == 1
	f.encodedPayload = v.next()
	f.storedPayload, r.payload = byteValue(f.encodedPayload, -1)
	f.storedSize = uint64(len(f.storedPayload))
	identifier := v.next()
	f.StoredID, r.id = storedID(identifier), checkDigest(identifier)
	signatures := v.remaining
	f.signaturesSize = uint64(len(signatures))
	list := signatureList{newer: segment > 1}
	f.records = list.decode(signatures, !f.Transparent && f.signaturesSize <= signatureLimit)
	r.signatures = list.verdict()
	f.completeEnvelope(segment, reader, signatures[0] != 0x80, list.sawUnassigned, r)
	return f
}

// frameReasons holds the first violation of each element of the envelope.
type frameReasons struct {
	kind, critical, transparent, content, length, digest, storage, payload, id, signatures Reason
	// The content and storage reasons of a reader of registry version 1, which judges
	// the framing test for every reader (P1-100).
	framingContent, framingStorage Reason
}

// identity is the first violation in elements 1 to 6 with the given reason of the content.
func (r *frameReasons) identity(content Reason) Reason {
	return firstReason(r.kind, r.critical, r.transparent, content, r.length, r.digest)
}

func (f *frameFields) completeEnvelope(segment, reader uint64, hasSignatures, sawUnassigned bool, r frameReasons) {
	newer := segment > 1
	framingPayload := r.payload
	if reader >= 3 && f.storage.tag == 3 {
		// P1-40b: a registry 3 segment, an eligible type and a positive length. The tag
		// is judged against the version of the segment before the rest of its record.
		if segment < 3 || f.storage.reference && (!referenceEligible(f.Type) || f.DecodedLength == 0 && r.length == "") {
			r.storage = ForbiddenCombination
		}
	}
	if f.storage.reference {
		f.reference, f.referenceTarget = true, f.storage.target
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
	if f.storage.tag == 2 && f.DecodedLength == 0 && r.length == "" || f.Type == parityType && f.storage.tag != 1 {
		r.storage = firstReason(r.storage, ForbiddenCombination)
		r.framingStorage = firstReason(r.framingStorage, ForbiddenCombination)
	}
	f.signaturesTyped = r.signatures == ""
	if r.signatures == "" && f.Type == parityType && hasSignatures {
		r.signatures = ForbiddenCombination
	}
	tailReason := firstReason(r.content, r.length, r.digest, r.storage, r.payload, r.id)
	// P1-100 uses the grammar of registry version 1 even when the declared reader
	// rejects a P8 flag, a content record, a stored reference or an unassigned algorithm.
	f.framingFailed = firstReason(r.identity(r.framingContent), r.framingStorage, framingPayload, r.id, r.signatures) != ""
	if segment <= reader {
		// P2-57: the type, the storage tag and the codec are judged against the
		// version of the segment. A tag or a codec precedes the rest of its record.
		if since := frameTypeSince(f.Type); r.kind == "" && f.Type > parityType {
			r.kind, _ = unknownCode(segment, reader, since)
		}
		if f.storage.tag > 2 && (f.storage.tag != 3 || reader < 3) || f.storage.codec > 1 {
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
		tailReason = firstReason(r.content, r.length, r.digest, storage, r.payload, r.id)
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

// computeID is the identifier of the frame over pred, or nil when this reader finds the
// identity record ill typed (P1 section 5.1, step 1).
func (f *frameFields) computeID(pred Digest) *Digest {
	if !f.wellTyped {
		return nil
	}
	return f.framingID(pred)
}

// framingID is the identifier over pred as a reader of registry version 1 computes it.
func (f *frameFields) framingID(pred Digest) *Digest {
	for i := range f.ids {
		if f.ids[i].predecessor == pred {
			return &f.ids[i].id
		}
	}
	if f.identity == nil {
		return nil
	}
	f.ids = append(f.ids, computedID{pred, frameID(pred, f.identity)})
	return &f.ids[len(f.ids)-1].id
}

func frameID(predecessor Digest, identity []byte) Digest {
	return hash("gts2 frame", []byte{0x87, 0x58, 0x20}, predecessor[:], identity)
}

func (f *frameFields) checkLink(pred Digest, witness *frameFields) {
	f.ComputedID = f.computeID(pred)
	healed := false
	if witness != nil && f.ComputedID != nil {
		healed = witness.storedOver(witness.computeID(*f.ComputedID))
	}
	f.Link, f.EffectiveID = f.linkOver(f.ComputedID, healed)
}

// framingLink is the link of a frame as a reader of registry version 1 judges it. It
// decides framing (P1 section 6.7, test 3) and is no part of the result.
type framingLink struct {
	link                Link
	before              Digest
	computed, effective *Digest
}

func (f *frameFields) checkFraming(pred Digest, witness *frameFields) framingLink {
	l := framingLink{before: pred, computed: f.framingID(pred)}
	healed := false
	if witness != nil && l.computed != nil {
		healed = witness.storedOver(witness.framingID(*l.computed))
	}
	l.link, l.effective = f.linkOver(l.computed, healed)
	return l
}

// storedOver reports whether id is the stored identifier of the frame.
func (f *frameFields) storedOver(id *Digest) bool {
	return id != nil && f.StoredID != nil && *id == *f.StoredID
}

// linkOver is the link and the effective identifier of a frame whose computed identifier
// is computed (P1 section 5.2). healed is true when the next item is a witness of it.
func (f *frameFields) linkOver(computed *Digest, healed bool) (Link, *Digest) {
	link, effective := Broken, f.StoredID
	switch {
	case f.StoredID == nil:
		effective = computed
	case f.storedOver(computed):
		link = Linked
	case healed && !f.Transparent:
		link, effective = Healed, computed
	}
	if f.Transparent {
		effective = nil
	}
	return link, effective
}

// awaitsWitness reports whether the item after the frame can still heal its link, for
// this reader or for the framing test.
func (f *frameFields) awaitsWitness(framing framingLink) bool {
	return !f.Transparent && f.StoredID != nil &&
		(f.Link == Broken && f.ComputedID != nil || framing.link == Broken && framing.computed != nil)
}

// readWitness reads the fields of a complete item that can witness the link of the frame
// before it, or nil. P1 section 5.2 permits a witness with later envelope violations.
func readWitness(item []byte, reader uint64) *frameFields {
	if len(item) < 2 || item[0] != 0x8b || item[1] != 2 {
		return nil
	}
	v := itemValues{remaining: item[2:]}
	var witness frameFields
	witness.readIdentity(&v, reader)
	v.next() // storage
	v.next() // stored payload
	witness.StoredID = storedID(v.next())
	return &witness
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

// unknownCode judges a code above the last code of registry version 1 in a
// segment of registry version segment, for a reader that implements version
// reader (P1 section 2.7). introduced is the version that registers the code, or
// zero when none does. A segment above the reader's version decides nothing: the
// table of P2 section 3.3 handles the value and nothing is malformed for being
// unknown. So does a code that the segment's own version registers, which the
// grammar does not read. Otherwise the value is forbidden_combination when a
// later version that the reader implements registers it, and unregistered_value
// when none does.
func unknownCode(segment, reader, introduced uint64) (reason Reason, decided bool) {
	switch {
	case segment > reader, introduced != 0 && introduced <= segment:
		return "", false
	case introduced != 0 && introduced <= reader:
		return ForbiddenCombination, true
	}
	return UnregisteredValue, true
}

// frameTypeSince gives the registry version that registers a frame type above
// the last of version 1: keys and sealed in version 2 and the extension frames
// in version 3 (P2).
func frameTypeSince(code uint64) uint64 {
	switch code {
	case 17, 18:
		return 2
	case 19, 20, structuralIndexType, 22, statePageType, executableType, stringIndexType, sourceIndexType:
		return 3
	}
	return 0
}

// heldFrameType reports whether a reader of registry version reader holds a frame type above the
// last of version 1.
func heldFrameType(code, reader uint64) bool {
	since := frameTypeSince(code)
	return since != 0 && since <= reader
}
