// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
)

// SegmentOptions supplies the optional fields of a segment header.
// The caller prepares the segment content for any profile or canonical claim.
type SegmentOptions struct {
	Profile   uint64
	Canonical bool
	Lineage   *Lineage
}

// SegmentWriter assembles one header-led GTS v2 segment with unsigned, plain
// frames. It derives frame identifiers and commits over the segment prefix.
// Use the pointer returned by NewSegmentWriter for the life of the segment.
type SegmentWriter struct {
	data                 []byte
	head                 Digest
	opener               Digest
	rangePrefix          prefixRange
	structural           *indexClaims
	needsStructuralIndex bool
	// itemEnds holds the end offset of each item written so far, the header first.
	itemEnds []int
	// indexStart is the offset of the latest index frame, or -1 when there is none.
	indexStart int
	// segmentStart is the offset of the first item of the current segment.
	segmentStart int
	// ordinal is the lineage ordinal of the current segment, or 0 when it has no lineage.
	ordinal uint64
	// closing records the last closing item or an explicit Finish.
	// Once it is not closingNone, the segment accepts no frame and no further closing item
	// except a locator after offsets.
	closing int
}

const (
	closingNone = iota
	closingOffsets
	closingLocator
	closingFinished
)

// writerRegistry is the registry version of every segment opener a writer emits (P2-15).
const writerRegistry = 3

// NewSegmentWriter writes a header and starts a segment with its opener as
// the first leaf of the prefix range. The opener declares registry version 3.
func NewSegmentWriter(options SegmentOptions) (*SegmentWriter, error) {
	return newSegmentWriter(options)
}

// NewStructuralSegmentWriter starts a segment that takes a structural index, with
// the opener that NewSegmentWriter writes. The segment refuses offsets, a locator,
// Finish and Resync until AppendStructuralIndex has been called. The constructor
// rejects canonical claims, which require a full index, and the same invalid
// profiles and lineages as NewSegmentWriter.
func NewStructuralSegmentWriter(options SegmentOptions) (*SegmentWriter, error) {
	if options.Canonical {
		return nil, fmt.Errorf("canonical segments require a full index")
	}
	w, err := newSegmentWriter(options)
	if err != nil {
		return nil, err
	}
	w.structural = newIndexClaims()
	w.needsStructuralIndex = true
	return w, nil
}

func newSegmentWriter(options SegmentOptions) (*SegmentWriter, error) {
	if options.Profile > 6 {
		return nil, fmt.Errorf("cannot write GTS v2 profile %d", options.Profile)
	}
	data := appendEnumOption([]byte{0x87, 1, 2, writerRegistry, 1}, options.Profile)
	if options.Canonical {
		data = appendEnumOption(data, 1)
	} else {
		data = appendEnumOption(data, 0)
	}
	if lineage := options.Lineage; lineage != nil {
		if len(lineage.PreviousHead) != len(Digest{}) || lineage.Ordinal == 0 {
			return nil, fmt.Errorf("lineage requires a 32-byte previous head and a positive ordinal")
		}
		data = append(data, 0x82, 2, 0x82)
		data = appendByteString(data, lineage.PreviousHead)
		data = appendHead(data, 0, lineage.Ordinal)
	} else {
		data = append(data, 0x81, 1)
	}

	var ordinal uint64
	if options.Lineage != nil {
		ordinal = options.Lineage.Ordinal
	}
	return segmentWriterFromHeader(data, ordinal), nil
}

// segmentWriterFromHeader returns a writer whose segment starts with the encoded header and
// whose lineage ordinal is ordinal. The caller supplies a well-formed header.
func segmentWriterFromHeader(header []byte, ordinal uint64) *SegmentWriter {
	writer := &SegmentWriter{data: header, head: hash("gts2 header", header), itemEnds: []int{len(header)}, indexStart: -1, ordinal: ordinal}
	writer.opener = writer.head
	writer.rangePrefix.push(writer.head)
	return writer
}

// Head returns the identifier of the opener or latest ordinary frame.
func (w *SegmentWriter) Head() Digest {
	return w.head
}

// Bytes returns a snapshot of the segment in wire order, including an
// unfinished prefix. Use Finish to obtain a complete segment.
func (w *SegmentWriter) Bytes() []byte {
	return bytes.Clone(w.data)
}

func (w *SegmentWriter) checkRegistryUse() error {
	if w.needsStructuralIndex {
		return fmt.Errorf("append a structural index before closing a segment started by NewStructuralSegmentWriter")
	}
	return nil
}

// Finish closes the segment and returns a snapshot in wire order. It
// rejects an uninitialized writer, and a segment started by
// NewStructuralSegmentWriter that holds no structural index. After success
// only Resync can start another segment.
func (w *SegmentWriter) Finish() ([]byte, error) {
	if w.rangePrefix.count == 0 {
		return nil, fmt.Errorf("initialize the segment writer before finishing")
	}
	if err := w.checkRegistryUse(); err != nil {
		return nil, err
	}
	w.closing = closingFinished
	return w.Bytes(), nil
}

// Append writes a frame with one encoded content record and a decoded payload.
// The caller constructs the payload and applies the frame type's content rules.
// Use Commit to add a commit over the current prefix.
func (w *SegmentWriter) Append(frameType uint64, content, payload []byte) (Digest, error) {
	if err := checkFrame(frameType, content, payload); err != nil {
		return Digest{}, err
	}
	return w.append(frameType, content, payload, nil)
}

// checkFrame applies the content and payload rules that Append and AppendSigned share.
func checkFrame(frameType uint64, content, payload []byte) error {
	if frameType == commitType {
		return fmt.Errorf("use Commit to append a commit frame")
	}
	if frameType == 0 || frameType > parityType {
		return fmt.Errorf("cannot write GTS v2 frame type %d", frameType)
	}
	if end, reason := itemEnd(content, 0); reason != "" || end != len(content) {
		return fmt.Errorf("frame type %d requires one complete content record", frameType)
	}
	// The content record stands at depth 2 of the envelope; a CBOR payload is a root of its own.
	if _, reason := itemEndWithin(content, 0, nestingLimit-1); reason == NestingDepth {
		return fmt.Errorf("frame type %d content nests deeper than %d", frameType, nestingLimit)
	}
	if _, deep := firstDeepOffset(payload, nestingLimit); cborPayload(frameType) && deep {
		return fmt.Errorf("frame type %d payload nests deeper than %d", frameType, nestingLimit)
	}
	if reason := grammar(content); reason != "" {
		return fmt.Errorf("frame type %d content: %s", frameType, reason)
	}
	if reason := checkContent(frameType, content); reason != "" {
		return fmt.Errorf("frame type %d content: %s", frameType, reason)
	}
	if reason := checkPayloadLength(frameType, uint64(len(payload))); reason != "" {
		return fmt.Errorf("frame type %d payload length: %s", frameType, reason)
	}
	return nil
}

// Commit appends a commitment to the opener and all preceding ordinary
// frames, including any earlier commits in the segment.
func (w *SegmentWriter) Commit() (Digest, error) {
	if w.rangePrefix.count == 0 {
		return Digest{}, fmt.Errorf("initialize the segment writer with NewSegmentWriter")
	}
	return w.append(commitType, w.rangePrefix.commitContent(), nil, nil)
}

// AppendStructuralIndex writes the four P5 claims over the ordinary frames
// of the current segment. It fails without writing if the writer was not
// started by NewStructuralSegmentWriter, has resynced or is closed.
func (w *SegmentWriter) AppendStructuralIndex() (Digest, error) {
	claims := w.structural
	if claims == nil {
		return Digest{}, fmt.Errorf("a structural index requires a segment started by NewStructuralSegmentWriter")
	}
	root := w.rangePrefix.root()
	content := encArray(encUint(claims.position), encBytes(w.head[:]))
	runs := appendHead(nil, 4, uint64(len(claims.runs)))
	for _, run := range claims.runs {
		runs = append(runs, encArray(encUint(run.frameType), encUint(run.count))...)
	}
	payload := encArray(runs, claims.directory(), encBytes(root[:]), claims.packMembers())
	return w.append(structuralIndexType, content, payload, nil)
}

// Resync starts a new segment at the end of the file. It appends a resync opener of registry
// version 3 with BLAKE3-256, no profile and no canonical claim. Its lineage is present, with
// previous_head the head of the file and ordinal one more than the ordinal of the previous segment,
// or 1 when the previous segment has no lineage (P1-85, LINEAGE OF AN APPENDED SEGMENT). It records
// the offset at which the opener lands. Frames written after it are predecessored by the opener's
// identifier. It writes the opener as a file that is appended to, so the bytes before it are left
// unchanged. It returns an error, and writes nothing, when the lineage ordinal of the current
// segment is at its maximum or the segment still requires a structural index.
func (w *SegmentWriter) Resync() error {
	return w.resync(writerRegistry)
}

// resync is Resync with the registry version that the resync opener declares.
func (w *SegmentWriter) resync(registry uint64) error {
	if err := w.checkRegistryUse(); err != nil {
		return err
	}
	if w.ordinal == math.MaxUint64 {
		return fmt.Errorf("the lineage ordinal is at its maximum and no further segment can follow")
	}
	landing := uint64(len(w.data))
	ordinal := w.ordinal + 1
	marker := hash("gts2 header", []byte{0x81, 0x05})
	elements := appendUint(nil, 5)
	elements = appendUint(elements, 2)
	elements = appendBytes(elements, marker[:16])
	elements = appendUint(elements, registry)
	elements = appendUint(elements, 1)
	elements = append(elements, 0x81, 0x01)
	elements = append(elements, arrayHead(2)...)
	elements = appendUint(elements, 2)
	elements = append(elements, arrayHead(2)...)
	elements = appendByteString(elements, w.head[:])
	elements = appendUint(elements, ordinal)
	elements = appendUint(elements, landing)
	elements = append(elements, 0x81, 0x01)
	elements = append(elements, 0x80)
	identifier := hash("gts2 header", append([]byte{0x8a}, elements...))
	item := append([]byte{0x8b}, elements...)
	item = appendBytes(item, identifier[:])
	w.data = append(w.data, item...)
	w.segmentStart = int(landing)
	w.ordinal = ordinal
	w.itemEnds = []int{len(w.data)}
	w.opener = identifier
	w.head = identifier
	w.rangePrefix = prefixRange{}
	w.rangePrefix.push(identifier)
	w.indexStart = -1
	w.structural = nil
	w.closing = closingNone
	return nil
}

// WriteOffsets appends the offsets item: the length of the header and of every frame written so
// far, opener first. It is written after the last frame and before WriteLocator.
func (w *SegmentWriter) WriteOffsets() error {
	if err := w.checkRegistryUse(); err != nil {
		return err
	}
	if w.closing != closingNone {
		return fmt.Errorf("the segment already has its closing items; an offsets item must come once, after the last frame")
	}
	if len(w.itemEnds) < 2 {
		return fmt.Errorf("offsets require the header and at least one frame")
	}
	lengths := make([]uint64, 0, len(w.itemEnds))
	previous := w.segmentStart
	for _, end := range w.itemEnds {
		lengths = append(lengths, uint64(end-previous))
		previous = end
	}
	item := appendUint(arrayHead(2), 4)
	item = append(item, arrayHead(uint64(len(lengths)))...)
	for _, length := range lengths {
		item = appendUint(item, length)
	}
	w.data = append(w.data, item...)
	w.itemEnds = append(w.itemEnds, len(w.data))
	w.closing = closingOffsets
	return nil
}

// WriteLocator appends the locator: the distance from the latest index frame to the locator
// itself. It fails when the segment has no index frame, or when a locator is already written.
// It is the last item of the segment.
func (w *SegmentWriter) WriteLocator() error {
	if err := w.checkRegistryUse(); err != nil {
		return err
	}
	if w.closing == closingFinished {
		return fmt.Errorf("the segment is finished")
	}
	if w.closing == closingLocator {
		return fmt.Errorf("the segment already has a locator")
	}
	if w.indexStart < 0 {
		return fmt.Errorf("a locator requires an index frame")
	}
	distance := uint64(len(w.data) - w.indexStart)
	item := appendUint(arrayHead(2), 3)
	item = append(item, 0x1b)
	item = binary.BigEndian.AppendUint64(item, distance)
	w.data = append(w.data, item...)
	w.itemEnds = append(w.itemEnds, len(w.data))
	w.closing = closingLocator
	return nil
}

// append writes one frame. The signatures element is the list that sign returns for the
// frame's effective identifier, or the empty list when sign is nil. The identity of the
// frame is complete before sign runs, so nothing is written when sign fails.
func (w *SegmentWriter) append(frameType uint64, content, payload []byte, sign func(Digest) ([]byte, error)) (Digest, error) {
	if w.rangePrefix.count == 0 {
		return Digest{}, fmt.Errorf("initialize the segment writer with NewSegmentWriter")
	}
	if w.closing != closingNone {
		return Digest{}, fmt.Errorf("the segment already has its closing items; no frame follows them")
	}
	transparent := frameType == parityType
	if !transparent && w.rangePrefix.count == math.MaxUint64 {
		return Digest{}, fmt.Errorf("segment prefix exceeds the maximum leaf count")
	}

	id, frame := plainFrame(w.head, frameType, content, payload)
	signatures := []byte{0x80}
	if sign != nil {
		var err error
		if signatures, err = sign(id); err != nil {
			return Digest{}, err
		}
	}
	frame = append(frame, signatures...)
	if w.structural != nil && !transparent {
		if err := w.structural.observeWritten(frameType, content, payload); err != nil {
			return Digest{}, err
		}
	}
	if frameType == structuralIndexType {
		w.needsStructuralIndex = false
	}
	if frameType == indexType || frameType == structuralIndexType {
		w.indexStart = len(w.data)
	}
	w.data = append(w.data, frame...)
	w.itemEnds = append(w.itemEnds, len(w.data))
	if !transparent {
		w.rangePrefix.push(id)
		w.head = id
	}
	return id, nil
}

// plainFrame returns the identifier and the elements before the signatures of a
// stored_plain frame with the predecessor, frame type, encoded content record and
// decoded payload. A frame type below commit is critical; parity is transparent.
func plainFrame(predecessor Digest, frameType uint64, content, payload []byte) (Digest, []byte) {
	identity := appendHead(nil, 0, frameType)
	identity = append(identity, boolByte(frameType < commitType), boolByte(frameType == parityType))
	identity = append(identity, content...)
	identity = appendHead(identity, 0, uint64(len(payload)))
	payloadID := hash("gts2 payload", payload)
	identity = appendByteString(identity, payloadID[:])
	id := frameID(predecessor, identity)
	frame := append([]byte{0x8b, 2}, identity...)
	frame = append(frame, 0x81, 1)
	frame = appendByteString(frame, payload)
	return id, appendByteString(frame, id[:])
}

func appendEnumOption(data []byte, code uint64) []byte {
	if code == 0 {
		return append(data, 0x81, 1)
	}
	return appendHead(append(data, 0x82, 2), 0, code)
}

func boolByte(value bool) byte {
	if value {
		return 0xf5
	}
	return 0xf4
}

func appendByteString(data, value []byte) []byte {
	return append(appendHead(data, 2, uint64(len(value))), value...)
}

func appendHead(data []byte, major byte, value uint64) []byte {
	tag := major << 5
	switch {
	case value < 24:
		return append(data, tag|byte(value))
	case value <= math.MaxUint8:
		return append(data, tag|24, byte(value))
	case value <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(data, tag|25), uint16(value))
	case value <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(data, tag|26), uint32(value))
	default:
		return binary.BigEndian.AppendUint64(append(data, tag|27), value)
	}
}

type rangePeak struct {
	height int
	digest Digest
}

type prefixRange struct {
	count uint64
	peaks []rangePeak
}

func (r *prefixRange) push(identifier Digest) {
	var encoded [69]byte
	leaf := appendByteString(appendHead(encoded[:0], 4, 1), identifier[:])
	peak := rangePeak{digest: hash("gts2 range leaf", leaf)}
	for len(r.peaks) != 0 && r.peaks[len(r.peaks)-1].height == peak.height {
		left := r.peaks[len(r.peaks)-1].digest
		r.peaks = r.peaks[:len(r.peaks)-1]
		node := appendByteString(appendHead(encoded[:0], 4, 2), left[:])
		node = appendByteString(node, peak.digest[:])
		peak.digest = hash("gts2 range node", node)
		peak.height++
	}
	r.peaks = append(r.peaks, peak)
	r.count++
}

// commitContent is the content record [count, root] of a P5 commit over the range:
// the count of ordinary frames, excluding the opener, and the range root.
func (r *prefixRange) commitContent() []byte {
	root := r.root()
	content := appendHead(appendHead(nil, 4, 2), 0, r.count-1)
	return appendByteString(content, root[:])
}

func (r *prefixRange) root() Digest {
	record := appendHead(appendHead(nil, 4, 2), 0, r.count)
	record = appendHead(record, 4, uint64(len(r.peaks)))
	for _, peak := range r.peaks {
		record = appendByteString(record, peak.digest[:])
	}
	return hash("gts2 range root", record)
}
