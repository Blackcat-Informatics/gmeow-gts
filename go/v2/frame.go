// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"

	"github.com/zeebo/blake3"
)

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
	// signed is true when Signatures was computed, so that an empty Signatures
	// is a frame with no signature and not a frame whose signatures were not read.
	signed bool
	// Findings are the findings that the opening of the keys and sealed frames of the
	// segment attached to this frame, ordered by code: those of P8 section 3.4, the
	// malformed_value of a keys frame or a sealed frame, and the findings of the inner
	// payload and of the failed-openings capacity of 7.2. All stand at step 11 of the
	// procedure of P7 section 3.
	Findings []Finding
	// records are the decoded signature records, kept until the signature
	// verification of the read, which is debited as it runs (P7 section 2.2);
	// signable says the read verifies them.
	records  []SignatureRecord
	signable bool
	// detached is true for an ordinary frame whose predecessor is not the frame
	// before it: reading resumed at a parity frame whose anchor is an earlier frame.
	detached bool
	// storedPlain is true when the storage field is well formed and stored_plain.
	storedPlain bool
	// Malformed is the first envelope field violation or codec constraint.
	Malformed             Reason
	contentWithinCapacity bool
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

// implementedRegistry is the registry version this engine implements in full.
const implementedRegistry = 2

// decodeFrame reads the envelope of a frame of a segment whose header registry version
// is above 1 when newer is set, for a reader that implements registry version reader.
func decodeFrame(item []byte, newer bool, reader uint64) frameFields {
	var f frameFields
	values := itemValues{remaining: item[2:]}
	var fields [10][]byte
	for i := range fields {
		fields[i] = values.next()
	}

	var typeReason, criticalReason, transparentReason, lengthReason Reason
	f.Type, typeReason = uintValue(fields[0])
	if typeReason != "" {
		f.Type = 0
	}
	f.Critical, criticalReason = boolValue(fields[1])
	f.Transparent, transparentReason = boolValue(fields[2])
	f.Content = fields[3]
	contentReason := checkContent(f.Type, f.Content, reader)
	f.DecodedLength, lengthReason = uintValue(fields[4])
	f.payloadDigest, _ = byteValue(fields[5], 32)
	digestReason := checkDigest(fields[5])

	if firstReason(typeReason, criticalReason, transparentReason, contentReason, lengthReason, digestReason) == "" {
		f.identity = item[2 : len(item)-len(fields[6])-len(fields[7])-len(fields[8])-len(fields[9])]
	}
	if typeReason == "" && (f.Type == 0 || (!newer && f.Type > parityType)) {
		typeReason = UnregisteredValue
		// A type of registry version 2 in a segment of version 1 is a value the
		// reader knows from a later version (P2 section 7, case (a)).
		if reader >= 2 && f.Type <= sealedType && f.Type > 0 {
			typeReason = ForbiddenCombination
		}
	}
	if f.Type > 0 && f.Type <= parityType {
		if criticalReason == "" && f.Critical != (f.Type < commitType) {
			criticalReason = ForbiddenCombination
		}
		if transparentReason == "" && f.Transparent != (f.Type == parityType) {
			transparentReason = ForbiddenCombination
		}
	}
	var storageReason, payloadReason Reason
	f.storage, storageReason = decodeStorage(fields[6], newer)
	f.storedPlain = storageReason == "" && f.storage.tag == 1
	f.encodedPayload = fields[7]
	f.storedPayload, payloadReason = byteValue(fields[7], -1)
	f.payloadTyped = firstReason(lengthReason, digestReason, storageReason, payloadReason) == ""
	if storageReason == "" && ((f.storage.tag == 2 && f.DecodedLength == 0 && lengthReason == "") ||
		(f.Type == parityType && f.storage.tag != 1)) {
		storageReason = ForbiddenCombination
	}

	f.StoredID = storedID(fields[8])
	identifierReason := checkDigest(fields[8])
	f.signaturesSize = len(fields[9])
	records, signatureReason := decodeSignatures(fields[9], newer)
	f.records = records
	f.signaturesTyped = signatureReason == ""
	if signatureReason == "" && f.Type == parityType && fields[9][0] != 0x80 {
		signatureReason = ForbiddenCombination
	}
	f.Malformed = firstReason(typeReason, criticalReason, transparentReason, contentReason, lengthReason,
		digestReason, storageReason, payloadReason, identifierReason, signatureReason)
	f.framingFailed = f.Malformed != ""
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

func checkContent(frameType uint64, item []byte, reader uint64) Reason {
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
	case keysType:
		if reader >= 2 {
			return checkRecord(item, checkUint, checkUint)
		}
		return grammar(item)
	case sealedType:
		if reader >= 2 {
			return checkRecord(item, checkUint, checkUint, checkDigest)
		}
		return grammar(item)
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

// decodeSignatures reads the signature records of a frame's signatures element
// (P6 section 1). The order key includes the full length head and a bounded value prefix.
func decodeSignatures(item []byte, newer bool) ([]SignatureRecord, Reason) {
	h, reason := typedHead(item, 4)
	if reason != "" {
		return nil, reason
	}
	signatures := itemValues{remaining: item[h.end:]}
	var records []SignatureRecord
	var previous []byte
	for len(signatures.remaining) != 0 {
		encoded := signatures.next()
		fields, reason := array(encoded, 3)
		if reason != "" {
			return nil, reason
		}
		algorithm, reason := uintValue(fields.next())
		if reason != "" {
			return nil, reason
		}
		if algorithm == 0 || (!newer && algorithm > 2) {
			return nil, UnregisteredValue
		}
		keyID, reason := byteValue(fields.next(), 32)
		if reason != "" {
			return nil, reason
		}
		value, reason := byteValue(fields.next(), -1)
		if reason != "" {
			return nil, reason
		}
		const orderPrefix = 3373
		orderKey := encoded[:len(encoded)-max(0, len(value)-orderPrefix)]
		if previous != nil && bytes.Compare(previous, orderKey) >= 0 {
			return nil, UnorderedOrRepeated
		}
		previous = orderKey
		record := SignatureRecord{Algorithm: algorithm, Value: value}
		copy(record.KeyID[:], keyID)
		records = append(records, record)
	}
	return records, ""
}
