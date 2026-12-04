// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "github.com/zeebo/blake3"

const (
	commitType = 14
	parityType = 16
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
	Findings      []Finding
	Type          uint64 // The typed uint value, or zero if the field is ill typed.
	Critical      bool
	Transparent   bool
	Content       []byte
	DecodedLength uint64
	StoredID      *Digest
	ComputedID    *Digest
	EffectiveID   *Digest
	Link          Link
	StoredMatches *bool
	Payload       Payload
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
	// storedPlain is true when the storage field is well formed and stored_plain.
	storedPlain bool
	// Malformed is the first envelope field violation or codec constraint.
	Malformed Reason
	// PayloadFailure is the first typed failure of the grammar of a verified
	// payload that holds CBOR, with its reason and its offset in the decoded
	// payload (offset 0 for a failure of the content record). It is nil for a
	// payload without one and for a frame whose payload is not CBOR; when it is
	// set and no envelope field is malformed, Malformed holds its reason.
	PayloadFailure        *PayloadFailure
	contentWithinCapacity bool
}

// PayloadFailure is a violation of the typed grammar of a decoded payload.
type PayloadFailure struct {
	Reason Reason
	// Offset is the offset in the decoded payload of the byte that decides it.
	Offset int
}

type frameFields struct {
	Frame
	identity       []byte
	storage        storage
	payloadDigest  []byte
	storedPayload  []byte
	encodedPayload []byte
	signaturesSize int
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
func (f *frameFields) readIdentity(v *itemValues) identityReasons {
	start := v.remaining
	var r identityReasons
	f.Type, r.kind = uintValue(v.next())
	if r.kind != "" {
		f.Type = 0
	}
	f.Critical, r.critical = boolValue(v.next())
	f.Transparent, r.transparent = boolValue(v.next())
	f.Content = v.next()
	r.content = checkContent(f.Type, f.Content)
	f.DecodedLength, r.length = uintValue(v.next())
	f.payloadDigest, r.digest = byteValue(v.next(), 32)
	if firstReason(r.kind, r.critical, r.transparent, r.content, r.length, r.digest) == "" {
		f.identity = start[:len(start)-len(v.remaining)]
	}
	return r
}

func decodeFrame(item []byte, segment, reader, signatureLimit uint64) frameFields {
	newer := segment > 1
	var f frameFields
	v := itemValues{remaining: item[2:]}
	r := f.readIdentity(&v)
	if r.kind == "" && (f.Type == 0 || (!newer && f.Type > parityType)) {
		r.kind = UnregisteredValue
	}
	if f.Type > 0 && f.Type <= parityType {
		if r.critical == "" && f.Critical != (f.Type < commitType) {
			r.critical = ForbiddenCombination
		}
		if r.transparent == "" && f.Transparent != (f.Type == parityType) {
			r.transparent = ForbiddenCombination
		}
	}
	var storageReason, payloadReason Reason
	f.storage, storageReason = decodeStorage(v.next(), newer)
	f.storedPlain = storageReason == "" && f.storage.tag == 1
	f.encodedPayload = v.next()
	f.storedPayload, payloadReason = byteValue(f.encodedPayload, -1)
	f.payloadTyped = firstReason(r.length, r.digest, storageReason, payloadReason) == ""
	if storageReason == "" && ((f.storage.tag == 2 && f.DecodedLength == 0 && r.length == "") ||
		(f.Type == parityType && f.storage.tag != 1)) {
		storageReason = ForbiddenCombination
	}

	identifier := v.next()
	f.StoredID = storedID(identifier)
	identifierReason := checkDigest(identifier)
	signatures := v.remaining
	f.signaturesSize = len(signatures)
	list := signatureList{newer: newer}
	f.records = list.decode(signatures, !f.Transparent && uint64(f.signaturesSize) <= signatureLimit)
	signatureReason := list.verdict()
	f.signaturesTyped = signatureReason == ""
	if signatureReason == "" && f.Type == parityType && signatures[0] != 0x80 {
		signatureReason = ForbiddenCombination
	}
	tailReason := firstReason(r.content, r.length, r.digest, storageReason, payloadReason, identifierReason)
	// P1-100 judges loss of framing with registry 1. The declared reader
	// still reports P8-6 at the flag's place in the envelope.
	f.framingFailed = firstReason(r.kind, r.critical, r.transparent, tailReason, signatureReason) != ""
	// A higher algorithm can pass the registry 1 framing test but be the
	// first invalid field for this reader, even if later list bytes also fail.
	if segment <= reader && list.sawUnassigned {
		signatureReason = UnregisteredValue
		f.signaturesTyped = false
		f.records = nil
	}
	if newer && reader >= 2 && (f.Type == keysType || f.Type == sealedType) {
		if r.critical == "" && f.Critical != (f.Type == sealedType) {
			r.critical = ForbiddenCombination
		}
		if r.transparent == "" && f.Transparent {
			r.transparent = ForbiddenCombination
		}
	}
	f.Malformed = firstReason(r.kind, r.critical, r.transparent, tailReason, signatureReason)
	if f.Malformed == "" {
		f.Malformed = checkPayloadLength(f.Type, f.DecodedLength)
	}
	return f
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
	if f.identity == nil {
		return nil
	}
	id := frameID(pred, f.identity)
	return &id
}

func frameID(predecessor Digest, identity []byte) Digest {
	return hash("gts2 frame", []byte{0x87, 0x58, 0x20}, predecessor[:], identity)
}

func (f *frameFields) checkLink(pred Digest) {
	f.ComputedID = f.computeID(pred)
	f.Link = Broken
	f.EffectiveID = f.StoredID
	if f.StoredID == nil {
		f.EffectiveID = f.ComputedID
	} else if f.ComputedID != nil && *f.ComputedID == *f.StoredID {
		f.Link = Linked
	}
	if f.Transparent {
		f.EffectiveID = nil
	}
}

// tryHealing tests a complete immediate successor against the pending frame's
// computed identifier. P1 §5.2 permits a witness with later envelope violations.
func (f *frameFields) tryHealing(item []byte) {
	if len(item) < 2 || item[0] != 0x8b || item[1] != 2 {
		return
	}
	v := itemValues{remaining: item[2:]}
	var witness frameFields
	witness.readIdentity(&v)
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

func checkContent(frameType uint64, item []byte) Reason {
	switch frameType {
	case 1:
		return checkRecord(item, checkUint, checkRuns, checkUint, checkUint)
	case 2, 3, 4, 13:
		return checkRecord(item, checkUint, checkUint)
	case 5, 6, 7:
		return checkRecord(item, checkUint)
	case 8:
		return checkRecord(item, checkDigest)
	case 9:
		return checkRecord(item, checkDigest, checkTextOption)
	case 10:
		return checkRecord(item, checkDigest, checkUint, checkTextOption, checkUint)
	case 11:
		return checkRecord(item, checkDigest, checkUint, checkUint)
	case 12:
		return checkRecord(item, checkQualifiedName, checkUint, checkTextOption)
	case commitType, 15:
		return checkRecord(item, checkUint, checkDigest)
	case parityType:
		return checkRecord(item, checkUint, checkUint, checkUint, checkDigest, checkDigest)
	default:
		return grammar(item)
	}
}

func checkRuns(item []byte) Reason {
	h, reason := typedHead(item, 4)
	if reason != "" {
		return reason
	}
	values := itemValues{remaining: item[h.end:]}
	for len(values.remaining) != 0 {
		if reason := checkRecord(values.next(), checkUint, checkUint); reason != "" {
			return reason
		}
	}
	return ""
}

func checkQualifiedName(item []byte) Reason {
	fields, reason := array(item, 2)
	if reason != "" {
		return reason
	}
	code, reason := uintValue(fields.next())
	if reason != "" {
		return reason
	}
	length := -1
	if code == 1 {
		length = 32
	}
	_, reason = byteValue(fields.next(), length)
	return reason
}
