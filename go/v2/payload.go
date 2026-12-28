// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"

	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/blake3"
)

// ReadCapacity bounds verification over one ReadWire call.
type ReadCapacity struct {
	StoredBytesPerFrame  uint64
	DecodedBytesPerFrame uint64
	DecodedBytesPerRead  uint64
	ItemsPerRead         uint64
	LabellingUnits       uint64
	LabelledLines        uint64
	RebuiltBytesPerRead  uint64
	FormedBytesPerRead   uint64
	LabelledBytesPerRead uint64
	Access               Access
	// CryptographicUnits bounds key admission, sealed openings and ordinary signature verification.
	CryptographicUnits uint64
	// RegistryVersion is the registry version the reader declares. From
	// version 3 the reader refuses an item deeper than the nesting limit.
	RegistryVersion uint64
}

// depthLimit returns the nesting limit the reader applies, or zero when the
// declared registry version sets none.
func (c ReadCapacity) depthLimit() int {
	if c.RegistryVersion >= 3 {
		return nestingLimit
	}
	return 0
}

// DefaultReadCapacity returns the P7 registry 1 capacity for these wire checks.
func DefaultReadCapacity() ReadCapacity {
	return ReadCapacity{
		StoredBytesPerFrame: 1 << 26, DecodedBytesPerFrame: 1 << 26,
		DecodedBytesPerRead: 1 << 36, ItemsPerRead: 1 << 26, RegistryVersion: 1,
		CryptographicUnits: math.MaxUint64, LabellingUnits: math.MaxUint64, Access: AccessWhole,
		LabelledLines: 1 << 26, RebuiltBytesPerRead: 1 << 37, FormedBytesPerRead: 1 << 37, LabelledBytesPerRead: 1 << 37,
	}
}

// ReaderCapacity returns DefaultReadCapacity with RegistryVersion 3, for a reader of
// registries 1, 2 and 3. The writers declare registry 3, so this capacity reads their output
// without unsupported_registry_version, which a read at DefaultReadCapacity reports.
func ReaderCapacity() ReadCapacity {
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 3
	return capacity
}

// PayloadState identifies whether the decoded bytes could be verified.
type PayloadState string

// Payload check outcomes.
const (
	Verified  PayloadState = "verified"
	Damaged   PayloadState = "damaged"
	Unchecked PayloadState = "unchecked"
)

// Payload contains the outcome of verifying a frame's decoded bytes.
// Count is the measured value for a capacity refusal.
type Payload struct {
	State   PayloadState
	Reason  Reason
	Count   uint64
	Decoded []byte
}

type storage struct {
	tag          uint64
	codec        uint64
	encodedCodec []byte
	check        []byte
	// reference is true for a stored_reference, which names the ordinary position target.
	reference bool
	target    uint64
}

func decodeStorage(item []byte, newer, reference bool) (storage, Reason) {
	s, reason := storagePrefix(item, newer, reference)
	if reason == "" && s.tag > 2 && !s.reference {
		reason = grammar(item)
	}
	return s, reason
}

// framingReason is the reason for which a reader of registry version 1 refuses the storage
// record, which decides framing (P1 section 6.7). That reader does not know
// stored_reference: reason is this reader's own, and grammar that of the record alone.
func (s storage) framingReason(reason, grammar Reason, newer bool) Reason {
	switch {
	case s.tag != 3:
		return reason
	case !newer:
		return UnregisteredValue
	}
	return grammar
}

// storagePrefix judges the fixed fields of storage. Their longest valid
// encoding fits within the bounded field prefix. An unrecognized storage tag
// in a newer registry also requires checking the grammar of the full record.
func storagePrefix(item []byte, newer, reference bool) (storage, Reason) {
	var s storage
	h, reason := typedHead(item, 4)
	if reason != "" {
		return s, reason
	}
	if h.value == 0 {
		return s, WrongLength
	}
	next := item[h.end:]
	tag, reason := typedHead(next, 0)
	if reason != "" {
		return s, reason
	}
	s.tag = tag.value
	switch {
	case s.tag == 0 || (!newer && s.tag > 2 && (s.tag != 3 || !reference)):
		return s, UnregisteredValue
	case s.tag == 1 && h.value != 1, s.tag == 2 && h.value != 3:
		return s, WrongLength
	case s.tag == 3 && reference:
		if h.value != 2 {
			return s, WrongLength
		}
		target, reason := typedHead(next[tag.end:], 0)
		if reason != "" {
			return s, reason
		}
		s.reference, s.target = true, target.value
		return s, ""
	case s.tag != 2:
		return s, ""
	}
	next = next[tag.end:]
	codec, reason := typedHead(next, 0)
	if reason != "" {
		return s, reason
	}
	s.codec, s.encodedCodec = codec.value, next[:codec.end]
	if s.codec == 0 || (!newer && s.codec != 1) {
		return s, UnregisteredValue
	}
	next = next[codec.end:]
	check, reason := typedHead(next, 2)
	if reason != "" {
		return s, reason
	}
	if check.value != 16 {
		return s, WrongLength
	}
	s.check = next[check.end : check.end+16]
	return s, ""
}

func (f *frameFields) checkStored() {
	if f.storage.check == nil || f.encodedPayload == nil {
		return
	}
	h, _ := readHead(f.encodedPayload, 0)
	if h.major != 2 {
		return
	}
	hash := blake3.NewDeriveKey("gts2 stored")
	_, _ = hash.Write([]byte{0x81})
	_, _ = hash.Write(f.storage.encodedCodec)
	for chunk := range byteChunks(f.encodedPayload) {
		_, _ = hash.Write(chunk)
	}
	sum := hash.Sum(nil)
	match := bytes.Equal(sum[:16], f.storage.check)
	f.StoredMatches = &match
}

type payloadBudget struct {
	marks     *Limits
	capacity  ReadCapacity
	total     uint64
	exhausted bool
	// prepaid is the decoded length of the parity candidate at which reading resumed,
	// which the scan charged and the payload check of its frame does not charge again.
	prepaid *uint64
}

func (b *payloadBudget) admit(f *frameFields) (Reason, uint64) {
	if !b.exhausted {
		for _, length := range [...]uint64{f.storedSize, f.contentSize, f.signaturesSize} {
			if length > b.capacity.StoredBytesPerFrame {
				return StoredSize, length
			}
		}
		if f.DecodedLength > b.capacity.DecodedBytesPerFrame {
			return DecodedSize, f.DecodedLength
		}
	}
	owed := f.DecodedLength
	if b.prepaid != nil && *b.prepaid == owed {
		owed = 0
	}
	b.prepaid = nil
	return b.charge(owed)
}

func (b *payloadBudget) charge(length uint64) (Reason, uint64) {
	next := b.total + length
	if next < b.total {
		next = math.MaxUint64
		b.exhausted = true
	}
	if b.exhausted || next > b.capacity.DecodedBytesPerRead {
		b.exhausted = true
		return TotalDecoded, next
	}
	b.total = next
	return "", 0
}

// check verifies the decoded bytes of a frame. A decoded CBOR payload that
// holds an item deeper than the limit is refused for depth by a reader that
// declares registry version 3, unless the typed grammar of the frame type, run
// over the bytes in order, fails at a byte before that item: that failure
// stands, so the payload stays verified and the frame is judged as malformed by
// its own grammar. The failure is recorded on the frame as PayloadFailure and
// its reason as Malformed, at every registry version.
func (b *payloadBudget) check(f *frameFields, s *Segment) Payload {
	f.checkStored()
	if !f.payloadTyped {
		return Payload{State: Damaged}
	}
	if reason, count := b.admit(f); reason != "" {
		return Payload{State: Unchecked, Reason: reason, Count: count}
	}

	if scope := s.hostileScope(b); scope != nil {
		if reason, count := scope.admit(f); reason != "" {
			return Payload{State: Unchecked, Reason: reason, Count: count}
		}
	}
	decoded := f.storedPayload
	switch {
	case f.Type == sealedType && b.capacity.RegistryVersion >= 2:
		// P8 7.2 step 1: the payload of a sealed frame is the ciphertext, checked
		// against decoded_length and payload_digest whatever its storage holds;
		// no step that decodes a payload runs, and P8-19 judges the storage.
		if uint64(len(decoded)) != f.DecodedLength {
			return Payload{State: Damaged, Reason: DecodedLength}
		}
	case !f.storage.reference && (f.storage.tag > 2 || f.storage.codec > 1):
		return Payload{State: Unchecked, Reason: UnknownCodec}
	case f.storage.reference:
		target, found := s.referenced(f)
		if found != nil {
			f.inherited = found.State == Unchecked
			return *found
		}
		decoded = target
		if uint64(len(decoded)) != f.DecodedLength {
			return Payload{State: Damaged, Reason: DecodedLength}
		}
	case f.storage.tag == 1:
		if uint64(len(decoded)) != f.DecodedLength {
			return Payload{State: Damaged, Reason: DecodedLength}
		}
	default:
		header := zstdHeader(f.DecodedLength)
		blocks, ok := bytes.CutPrefix(decoded, header)
		if f.DecodedLength == 0 || !ok {
			if f.Malformed == "" {
				f.Malformed = CodecConstraint
			}
			return Payload{State: Damaged, Reason: CodecConstraint}
		}
		decoded = decodeZstd(decoded, blocks, f.DecodedLength)
		if decoded == nil {
			return Payload{State: Damaged, Reason: DecodeFailed}
		}
	}

	digest := hash("gts2 payload", decoded)
	if !bytes.Equal(digest[:], f.payloadDigest) {
		return Payload{State: Damaged, Reason: PayloadDigest}
	}
	// The payload of a type that the reader does not hold for the segment has no grammar.
	held := f.Type <= lastRegisteredFrame || heldFrameType(f.Type, min(s.Opener.Registry, b.capacity.RegistryVersion))
	if held && (cborPayload(f.Type) || f.Type == structuralIndexType || f.Type == snapshotType) {
		// The grammar decides only what stands before the first item deeper than the
		// limit, at every registry version; a payload that holds no such item has no
		// refusal to precede, and the wire read judges no content.
		if refusal, deep := firstDeepOffset(decoded, nestingLimit); deep {
			if failure := firstTypedFailure(f.Type, f.Content, decoded, refusal, s.Opener.Registry, b.capacity.RegistryVersion); failure != nil {
				f.PayloadFailure = failure
				if f.Malformed == "" {
					f.Malformed = failure.Reason
				}
				return Payload{State: Verified, Decoded: decoded}
			}
			if b.capacity.depthLimit() != 0 {
				return Payload{State: Unchecked, Reason: NestingDepth, Count: nestingLimit + 1}
			}
		}
	}
	return Payload{State: Verified, Decoded: decoded}
}

// ordinaryFrame is an ordinary frame of a registry 3 segment in delimiting order, the
// lookup table of P1-40c. decoded is kept for a verified payload even when the read
// releases decoded payloads.
type ordinaryFrame struct {
	frame   *Frame
	decoded []byte
}

// noteOrdinary appends a delimited ordinary frame to the reference table.
func (s *Segment) noteOrdinary(f *Frame, decoded []byte) {
	s.ordinary = append(s.ordinary, ordinaryFrame{f, decoded})
}

// referenced looks up the target of a stored_reference among the ordinary frames
// already delimited in this segment (P1-40c). It returns the verified decoded bytes of
// the target, or the payload that the reference takes: damaged for any lookup
// failure, unchecked with the target's reason for a refused target.
func (s *Segment) referenced(f *frameFields) ([]byte, *Payload) {
	damaged := &Payload{State: Damaged, Reason: ReferenceTarget}
	if f.referenceTarget >= uint64(len(s.ordinary)) {
		return nil, damaged
	}
	entry := s.ordinary[f.referenceTarget]
	target := entry.frame
	if target.Type != f.Type || target.reference || !envelopeSound(target) || target.Link != Linked && target.Link != Healed {
		return nil, damaged
	}
	switch target.Payload.State {
	case Unchecked:
		return nil, &Payload{State: Unchecked, Reason: target.Payload.Reason, Count: target.Payload.Count}
	case Verified:
		return entry.decoded, nil
	}
	return nil, damaged
}

// envelopeSound reports whether the envelope decoded: a typed failure of the payload
// grammar is a failure of the content, not of the envelope.
func envelopeSound(f *Frame) bool {
	return envelopeHolds(f) || f.PayloadFailure != nil && f.Malformed == f.PayloadFailure.Reason
}

// cborPayload reports whether the decoded payload of a frame type is a CBOR
// root. Chunk, blob and external payloads are not.
func cborPayload(frameType uint64) bool {
	switch frameType {
	case 1, 2, 3, 4, 5, 6, 7, 10, 11, 13, 15, stringIndexType:
		return true
	}
	return false
}

func zstdHeader(size uint64) []byte {
	header := []byte{0x28, 0xb5, 0x2f, 0xfd}
	sizeBytes := binary.LittleEndian.AppendUint64(nil, size)
	switch {
	case size < 256:
		return append(header, 0x20, sizeBytes[0])
	case size <= 65791:
		return binary.LittleEndian.AppendUint16(append(header, 0x60), uint16(size-256))
	case size <= 1<<26:
		return append(append(header, 0xa0), sizeBytes[:4]...)
	case size < 1<<32-1:
		return append(append(header, 0x80, 0x80), sizeBytes[:4]...)
	default:
		return append(append(header, 0xc0, 0x80), sizeBytes...)
	}
}

// The zstd decoder accepts concatenated frames. Check the block boundaries to
// ensure this payload contains exactly the single frame declared by the header.
func singleZstdFrame(blocks []byte) bool {
	for len(blocks) >= 3 {
		header := int(blocks[0]) | int(blocks[1])<<8 | int(blocks[2])<<16
		size := header >> 3
		switch (header >> 1) & 3 {
		case 1:
			size = 1 // RLE stores one octet regardless of its expanded size.
		case 3:
			return false
		}
		blocks = blocks[3:]
		if size > len(blocks) {
			return false
		}
		blocks = blocks[size:]
		if header&1 != 0 {
			return len(blocks) == 0
		}
	}
	return false
}

func decodeZstd(stored, blocks []byte, size uint64) []byte {
	if size > uint64(math.MaxInt) || !singleZstdFrame(blocks) {
		return nil
	}
	decoder, err := zstd.NewReader(bytes.NewReader(stored), zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(1<<26), zstd.WithDecoderMaxMemory(1<<26))
	if err != nil {
		return nil
	}
	defer decoder.Close()
	decoded, err := io.ReadAll(io.LimitReader(decoder, int64(size)))
	if err != nil || uint64(len(decoded)) != size {
		return nil
	}
	var extra [1]byte
	if _, err := io.ReadFull(decoder, extra[:]); err != io.EOF {
		return nil
	}
	return decoded
}
