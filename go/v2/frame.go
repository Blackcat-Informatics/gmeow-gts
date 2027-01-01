// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "github.com/zeebo/blake3"

const (
	commitType = 14
	parityType = 16
	// stringIndexType is the unit substring index frame of registry version 3.
	stringIndexType = 25
	// sourceIndexType is the source index frame of registry version 3.
	sourceIndexType = 26
	// summaryType is the segment summary frame of registry version 3.
	summaryType = 22
	// certificationType is the certification frame of registry version 3.
	certificationType = 20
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
	// countsOne is true for a commit whose content states the count one.
	countsOne bool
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
	f.countsOne = f.Type == commitType && commitCountsOne(f.Content)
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
	f.storage, r.storage = decodeStorage(record, f.judgesNewerStorage(segment, reader), reader >= 3)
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

// judgesNewerStorage reports whether the grammar of the storage record is read past a tag or
// codec that registry version 1 does not hold. The payload check of a sealed frame rests on
// that grammar in a segment of every version, and storageReason judges the value.
func (f *frameFields) judgesNewerStorage(segment, reader uint64) bool {
	return segment > 1 || f.Type == sealedType && reader >= 2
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
	unknown := newerSegment(segment, reader)
	// P1-100: the framing test judges the flags, the storage and the signatures as a reader of
	// registry version 1 does, whatever this reader holds.
	framing := r
	framing.kind = firstReason(r.kind, f.typeReason(segment, 1))
	framing.critical, framing.transparent = f.flagReasons(r, 1)
	if hasSignatures && f.Type == parityType {
		framing.signatures = firstReason(r.signatures, ForbiddenCombination)
	}
	if f.storage.tag == 2 && f.DecodedLength == 0 && r.length == "" || f.Type == parityType && f.storage.tag != 1 {
		framing.framingStorage = firstReason(r.framingStorage, ForbiddenCombination)
	}
	f.framingFailed = firstReason(framing.identity(r.framingContent), framing.framingStorage, r.payload, r.id, framing.signatures) != ""

	r.kind = firstReason(r.kind, f.typeReason(segment, reader))
	r.critical, r.transparent = f.flagReasons(r, reader)
	f.reference, f.referenceTarget = f.storage.reference, f.storage.target
	sealed := f.Type == sealedType && reader >= 2
	if f.storage.reference && !sealed && r.payload == "" && f.storedSize != 0 {
		r.payload = ForbiddenCombination
	}
	f.codecSubject = f.storage.codec
	if f.storage.tag > 2 {
		f.codecSubject = f.storage.tag
	}
	f.cleanParity = f.Type == parityType && !f.Critical && f.Transparent && f.storedPlain && !hasSignatures
	written := r.storage
	r.storage = f.storageReason(segment, reader, r)
	unusable := r.storage
	if sealed && (written == "" || written == UnregisteredValue) {
		// The payload of a sealed frame is checked against its length and digest whatever
		// form its storage names (P8 section 7.2, step 1), in a segment of every version, since
		// its type is the value of element 1 alone (P1 section 2.6). Only an ill typed storage stops it.
		unusable = ""
	}
	f.payloadTyped = firstReason(r.length, r.digest, unusable, r.payload) == ""
	r.storage = firstReason(r.storage, f.storageCombination(reader, r))
	f.signaturesTyped = r.signatures == ""
	switch {
	case !unknown && sawUnassigned:
		// An unassigned algorithm can be the first invalid field for this reader
		// even when later bytes also violate the common list grammar.
		r.signatures = UnregisteredValue
		f.signaturesTyped = false
		f.records = nil
	case r.signatures == "" && hasSignatures && unsignedType(f.Type, reader):
		r.signatures = ForbiddenCombination
	}
	f.structural = f.Type == structuralIndexType && min(segment, reader) >= 3
	f.Malformed = firstReason(r.identity(r.content), r.storage, r.payload, r.id, r.signatures)
	if f.Malformed == "" {
		f.Malformed = checkPayloadLength(f.Type, f.DecodedLength)
	}
}

// typeReason judges the value of element 1 by the version of the segment (P1 sections 2.7 and
// 3.3). A type above the version of the reader is no violation in a segment above it.
func (f *frameFields) typeReason(segment, reader uint64) Reason {
	switch {
	case !f.typeKnown:
		return ""
	case f.Type == 0:
		return UnregisteredValue
	case f.Type > parityType:
		reason, _ := unknownCode(segment, max(1, reader), frameTypeSince(f.Type))
		return reason
	}
	return ""
}

// flagReasons judges critical and transparent, which equal the registry columns of a type that
// the reader holds, whatever version the segment states (P1-35).
func (f *frameFields) flagReasons(r frameReasons, reader uint64) (critical, transparent Reason) {
	critical, transparent = r.critical, r.transparent
	if f.Type == 0 || f.Type > parityType && !heldFrameType(f.Type, reader) {
		return critical, transparent
	}
	if critical == "" && f.Critical != (f.Type < commitType || f.Type == sealedType) {
		critical = ForbiddenCombination
	}
	if transparent == "" && f.Transparent != (f.Type == parityType || f.Type == statePageType) {
		transparent = ForbiddenCombination
	}
	return critical, transparent
}

// storageReason is the violation of element 7 that leaves the payload damaged (P1 section 5.4,
// step 0) in a frame that is not sealed: of its grammar, of the rules of stored_reference (P1-40b), of its values in a segment
// that the reader holds (P2-57), or a string or source index in another recognized form than
// stored_plain (P1 section 3.2). It takes the reason of the grammar from r.
func (f *frameFields) storageReason(segment, reader uint64, r frameReasons) Reason {
	tag := f.storage.tag
	unheld := tag > 3 || tag == 3 && reader < 3
	switch {
	case tag == 3 && reader >= 3 && segment < 3:
		// The tag is judged against the version of the segment before the rest of its record.
		return ForbiddenCombination
	case f.storage.reference && f.Type != sealedType && (!referenceEligible(f.Type) || f.DecodedLength == 0 && r.length == ""):
		// The container checks of a sealed frame come before its rule on storage (P8-19).
		return ForbiddenCombination
	case !newerSegment(segment, reader) && (unheld || f.storage.codec > 1):
		f.storage.check, f.StoredMatches = nil, nil
		return UnregisteredValue
	case r.storage == "" && tag == 2 && reader >= 3 && (f.Type == stringIndexType || f.Type == sourceIndexType):
		return ForbiddenCombination
	}
	return r.storage
}

// storageCombination is the violation of a well formed element 7 that leaves its checks running:
// a compressed payload of no bytes, and a recognized form on a type that requires stored_plain.
// An unknown tag is an unknown codec (P1 section 3.3) and breaks the rule of parity alone.
func (f *frameFields) storageCombination(reader uint64, r frameReasons) Reason {
	plain := f.Type == certificationType || f.Type == statePageType || f.Type == executableType
	switch {
	case f.storage.tag == 2 && (f.DecodedLength == 0 && r.length == "" || plain && reader >= 3),
		f.Type == parityType && f.storage.tag != 1:
		return ForbiddenCombination
	}
	return ""
}

// unsignedType reports whether the part of a type that the reader holds requires an empty
// signature list (P1 sections 3.1 and 3.2, P11 section 1.1).
func unsignedType(frameType, reader uint64) bool {
	return frameType == parityType || reader >= 3 && (frameType == certificationType || frameType == statePageType)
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
