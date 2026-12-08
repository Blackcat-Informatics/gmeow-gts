// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"errors"
	"fmt"
)

// ErrReadResult is wrapped by every error that DecodeReadResult and
// DecodeReadStopped return for bytes that are not a deterministic encoding of the
// record.
var ErrReadResult = errors.New("not a read_result record")

// resultDecoder is a strict decoder of the deterministic CBOR subset that the
// records of P7 section 1.1 use: unsigned integers, definite byte strings, definite
// arrays and the simple values false and true. It stops at the first violation and
// keeps it; every later call returns a zero value.
type resultDecoder struct {
	data []byte
	err  error
}

func (d *resultDecoder) fail(format string, args ...any) {
	if d.err == nil {
		d.err = fmt.Errorf("%w: "+format, append([]any{ErrReadResult}, args...)...)
	}
}

// head reads one item head of the given major type in its shortest form. The first
// result is the argument; for major 7 it is the simple value.
func (d *resultDecoder) head(major byte) uint64 {
	if d.err != nil {
		return 0
	}
	if len(d.data) == 0 {
		d.fail("truncated before an item of major type %d", major)
		return 0
	}
	first := d.data[0]
	if first>>5 != major {
		d.fail("item of major type %d where %d is required", first>>5, major)
		return 0
	}
	info := first & 31
	if info < 24 {
		d.data = d.data[1:]
		return uint64(info)
	}
	if info > 27 {
		d.fail("indefinite or reserved head 0x%02x", first)
		return 0
	}
	width := 1 << (info - 24)
	if len(d.data) < 1+width {
		d.fail("truncated head")
		return 0
	}
	var value uint64
	for _, octet := range d.data[1 : 1+width] {
		value = value<<8 | uint64(octet)
	}
	if value < [...]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24] {
		d.fail("head 0x%02x not in its shortest form", first)
		return 0
	}
	d.data = d.data[1+width:]
	return value
}

func (d *resultDecoder) uint() uint64 { return d.head(0) }

// array reads an array head and requires every element to start inside the
// remaining bytes, so that a corrupt count cannot allocate without bound.
func (d *resultDecoder) list() int {
	count := d.head(4)
	if d.err == nil && count > uint64(len(d.data)) {
		d.fail("array of %d elements in %d bytes", count, len(d.data))
	}
	if d.err != nil {
		return 0
	}
	return int(count)
}

// record reads an array head that must hold exactly n fields.
func (d *resultDecoder) record(name string, n int) {
	count := d.head(4)
	if d.err == nil && count != uint64(n) {
		d.fail("%s has %d fields, want %d", name, count, n)
	}
}

func (d *resultDecoder) bytes(n int) []byte {
	length := d.head(2)
	if d.err != nil {
		return nil
	}
	if length > uint64(len(d.data)) || (n >= 0 && length != uint64(n)) {
		d.fail("byte string of %d bytes", length)
		return nil
	}
	out := d.data[:length:length]
	d.data = d.data[length:]
	return out
}

func (d *resultDecoder) digest() Digest {
	var out Digest
	copy(out[:], d.bytes(len(out)))
	return out
}

func (d *resultDecoder) boolean() bool {
	switch {
	case d.err != nil:
	case len(d.data) == 0:
		d.fail("truncated before a bool")
	case d.data[0] == 0xf4 || d.data[0] == 0xf5:
		value := d.data[0] == 0xf5
		d.data = d.data[1:]
		return value
	default:
		d.fail("0x%02x is not a bool", d.data[0])
	}
	return false
}

// variant reads the head of a variant and its tag, and returns the tag and the
// number of fields that follow it.
func (d *resultDecoder) variant() (tag uint64, fields int) {
	count := d.head(4)
	if d.err == nil && (count == 0 || count > uint64(len(d.data))) {
		d.fail("variant of %d fields", count)
		return 0, 0
	}
	tag = d.uint()
	return tag, int(count) - 1
}

// closed requires a variant tag to carry exactly the fields its definition gives.
func (d *resultDecoder) closed(name string, tag uint64, fields, want int) {
	if d.err == nil && fields != want {
		d.fail("%s tag %d has %d fields, want %d", name, tag, fields, want)
	}
}

// option reads an option(T) and calls element for the value of a present one.
func decodeOption[T any](d *resultDecoder, element func(*resultDecoder) T) *T {
	tag, fields := d.variant()
	switch {
	case d.err != nil:
		return nil
	case tag == 1:
		d.closed("option", tag, fields, 0)
		return nil
	case tag == 2:
		d.closed("option", tag, fields, 1)
		value := element(d)
		return &value
	}
	d.fail("option tag %d", tag)
	return nil
}

func decodeList[T any](d *resultDecoder, element func(*resultDecoder) T) []T {
	count := d.list()
	if count == 0 {
		return nil
	}
	out := make([]T, 0, count)
	for range count {
		if d.err != nil {
			return nil
		}
		out = append(out, element(d))
	}
	return out
}

func (d *resultDecoder) reasonOption() FindingReason {
	if value := decodeOption(d, (*resultDecoder).uint); value != nil {
		if *value == 0 {
			d.fail("reason code 0")
		}
		return FindingReason(*value)
	}
	return 0
}

// DecodeReadResult decodes the deterministic encoding of a read_result (P7 section
// 1.1) into its typed record. It is strict: the bytes must be one definite item
// that is a read_result, every unsigned integer in its shortest form, every array of
// the length its record has, every variant tag one that P2 defines for it and no
// byte after the record. An enumeration that is a plain unsigned integer keeps any
// value, so that a code outside this engine's registry version is read as it was
// written (P7-3). The error wraps ErrReadResult.
func DecodeReadResult(data []byte) (ReadResult, error) {
	d := resultDecoder{data: data}
	var r ReadResult
	d.record("read_result", 7)
	r.Readers = ReadersClaim(d.uint())
	r.RegistryVersion = d.uint()
	r.Profiles = decodeList(&d, func(d *resultDecoder) ProfileChecks {
		d.record("profile_checks", 2)
		return ProfileChecks{Profile: d.uint(), Checks: d.uint()}
	})
	r.Capacity = d.capacity()
	r.Marks = decodeOption(&d, (*resultDecoder).limits)
	r.Inputs = d.inputs()
	r.File = d.file()
	if d.err == nil && len(d.data) != 0 {
		d.fail("%d bytes after the record", len(d.data))
	}
	if d.err != nil {
		return ReadResult{}, d.err
	}
	return r, nil
}

// DecodeReadStopped decodes the deterministic encoding of a read_stopped record: [1,
// resource, stage] or [2]. It is strict in the same way as DecodeReadResult, and
// requires resource to be a value of budget_resource.
func DecodeReadStopped(data []byte) (ReadStopped, error) {
	d := resultDecoder{data: data}
	tag, fields := d.variant()
	var stopped ReadStopped
	switch {
	case d.err != nil:
	case tag == uint64(StoppedBudget):
		d.closed("read_stopped", tag, fields, 2)
		stopped = ReadStopped{Kind: StoppedBudget, Resource: BudgetResource(d.uint()), Stage: Stage(d.uint())}
		if stopped.Resource > CryptographicCredit {
			d.fail("budget_resource %d", stopped.Resource)
		}
	case tag == uint64(StoppedCancelled):
		d.closed("read_stopped", tag, fields, 0)
		stopped = ReadStopped{Kind: StoppedCancelled}
	default:
		d.fail("read_stopped tag %d", tag)
	}
	if d.err == nil && len(d.data) != 0 {
		d.fail("%d bytes after the record", len(d.data))
	}
	if d.err != nil {
		return ReadStopped{}, d.err
	}
	return stopped, nil
}

func (d *resultDecoder) capacity() ReadCapacity {
	d.record("capacity", 11)
	return ReadCapacity{
		StoredBytesPerFrame: d.uint(), DecodedBytesPerFrame: d.uint(),
		LabellingUnits: d.uint(), CryptographicUnits: d.uint(),
		LabelledLines: d.uint(), DecodedBytesPerRead: d.uint(), ItemsPerRead: d.uint(),
		RebuiltBytesPerRead: d.uint(), FormedBytesPerRead: d.uint(),
		LabelledBytesPerRead: d.uint(), Access: Access(d.uint()),
	}
}

func (d *resultDecoder) limits() Limits {
	d.record("limits", 8)
	return Limits{
		StoredBytesPerFrame: d.uint(), DecodedBytesPerFrame: d.uint(),
		LabellingUnits: d.uint(), LabelledLines: d.uint(), DecodedBytesPerRead: d.uint(),
		RebuiltBytesPerRead: d.uint(), FormedBytesPerRead: d.uint(), LabelledBytesPerRead: d.uint(),
	}
}

func (d *resultDecoder) inputs() ResultInputs {
	d.record("inputs", 2)
	trusted := decodeList(d, (*resultDecoder).digest)
	held := decodeList(d, func(d *resultDecoder) HeldKey {
		d.record("held_key", 3)
		return HeldKey{KeyID: d.digest(), Algorithm: d.uint(), PublicKey: bytes.Clone(d.bytes(-1))}
	})
	return ResultInputs{TrustedKeys: trusted, HeldKeys: held}
}

func (d *resultDecoder) visibility() Visibility {
	tag, fields := d.variant()
	switch tag {
	case 1:
		d.closed("visibility", tag, fields, 1)
		return Visibility{Complete: true, UnauthenticatedSuppress: d.uint()}
	case 2:
		d.closed("visibility", tag, fields, 3)
		return Visibility{UnfoldedSuppress: d.uint(), UnopenedSealed: d.uint(), UnauthenticatedSuppress: d.uint()}
	}
	d.fail("visibility tag %d", tag)
	return Visibility{}
}

func (d *resultDecoder) file() FileResult {
	tag, fields := d.variant()
	switch tag {
	case FileTagFirstGeneration:
		d.closed("file_result", tag, fields, 1)
		return FileResult{Tag: tag, FirstGeneration: bytes.Clone(d.bytes(-1))}
	case FileTagSecondGeneration:
		d.closed("file_result", tag, fields, 6)
		return FileResult{
			Tag:           tag,
			Segments:      decodeList(d, (*resultDecoder).segment),
			Findings:      decodeList(d, (*resultDecoder).finding),
			ContentDigest: decodeOption(d, (*resultDecoder).digest),
			Visible:       d.visibility(),
			End:           FileEnd(d.uint()),
			LeftOut:       d.uint(),
		}
	}
	d.fail("file_result tag %d", tag)
	return FileResult{}
}

func (d *resultDecoder) opener() OpenerResult {
	tag, fields := d.variant()
	switch tag {
	case OpenerTagHeader:
		d.closed("opener", tag, fields, 0)
		return OpenerResult{Tag: tag}
	case OpenerTagResync:
		d.closed("opener", tag, fields, 4)
		return OpenerResult{
			Tag: tag, Reached: ResyncReach(d.uint()), Displaced: d.boolean(),
			Past: PastState(d.uint()), MarksIgnored: d.uint(),
		}
	}
	d.fail("opener tag %d", tag)
	return OpenerResult{}
}

func (d *resultDecoder) checkState(name string) CheckState {
	tag, fields := d.variant()
	switch tag {
	case CheckTagVerified, CheckTagFailed:
		d.closed(name, tag, fields, 0)
		return CheckState{Tag: tag}
	case CheckTagUnchecked:
		d.closed(name, tag, fields, 1)
		return CheckState{Tag: tag, Reason: UncheckedReason(d.uint())}
	}
	d.fail("%s tag %d", name, tag)
	return CheckState{}
}

func (d *resultDecoder) canonical() CanonicalResult {
	d.record("canonical_result", 5)
	return CanonicalResult{
		Claimed:   d.boolean(),
		Structure: d.checkState("check_state"),
		Labelling: d.checkState("check_state"),
		Storage:   d.checkState("storage_check_state"),
		FirstDifference: decodeOption(d, func(d *resultDecoder) CanonicalDifference {
			d.record("difference", 2)
			return CanonicalDifference{Check: CanonicalCheck(d.uint()), ItemPosition: d.uint()}
		}),
	}
}

func (d *resultDecoder) segment() SegmentResult {
	d.record("segment_result", 18)
	return SegmentResult{
		Ordinal: d.uint(), Offset: d.uint(), Length: d.uint(),
		Opener:              d.opener(),
		HeaderIdentifier:    decodeOption(d, (*resultDecoder).digest),
		RegistryVersion:     decodeOption(d, (*resultDecoder).uint),
		HashAlgorithm:       decodeOption(d, (*resultDecoder).uint),
		Profile:             decodeOption(d, (*resultDecoder).uint),
		Integrity:           IntegrityState(d.uint()),
		Authenticity:        AuthenticityState(d.uint()),
		AnchoredFrames:      d.uint(),
		CommittedFrames:     d.uint(),
		AuthenticatedFrames: d.uint(),
		TransparentFrames:   decodeList(d, (*resultDecoder).uint),
		Canonical:           d.canonical(),
		ContentDigest:       decodeOption(d, (*resultDecoder).digest),
		Frames:              decodeList(d, (*resultDecoder).frame),
		Findings:            decodeList(d, (*resultDecoder).finding),
	}
}

func (d *resultDecoder) signature() SignatureOutcome {
	d.record("signature_result", 7)
	return SignatureOutcome{
		Status: SignatureStatusCode(d.uint()), Reason: d.reasonOption(), Algorithm: d.uint(),
		KeyID: d.digest(), CoverageFirst: d.uint(), CoverageEnd: d.uint(), Authenticated: d.boolean(),
	}
}

func (d *resultDecoder) rebuild() RebuildResult {
	d.record("rebuild_result", 2)
	member := decodeOption(d, (*resultDecoder).uint)
	tag, fields := d.variant()
	switch tag {
	case RebuildTagVerified, RebuildTagRefused, RebuildTagNotRun:
		d.closed("rebuild_state", tag, fields, 0)
		return RebuildResult{Member: member, State: RebuildState{Tag: tag}}
	case RebuildTagIncomplete:
		d.closed("rebuild_state", tag, fields, 1)
		return RebuildResult{Member: member, State: RebuildState{Tag: tag, Reason: FindingReason(d.uint())}}
	}
	d.fail("rebuild_state tag %d", tag)
	return RebuildResult{}
}

func (d *resultDecoder) payload() PayloadRecord {
	tag, fields := d.variant()
	switch tag {
	case PayloadTagVerified, PayloadTagDamaged:
		d.closed("payload_state", tag, fields, 0)
		return PayloadRecord{Tag: tag}
	case PayloadTagUnchecked:
		d.closed("payload_state", tag, fields, 1)
		return PayloadRecord{Tag: tag, Reason: UncheckedReason(d.uint())}
	}
	d.fail("payload_state tag %d", tag)
	return PayloadRecord{}
}

func (d *resultDecoder) fold() FoldRecord {
	tag, fields := d.variant()
	switch tag {
	case FoldTagFolded, FoldTagNotContent:
		d.closed("fold_state", tag, fields, 0)
		return FoldRecord{Tag: tag}
	case FoldTagOpaque:
		d.closed("fold_state", tag, fields, 1)
		return FoldRecord{Tag: tag, Reason: OpaqueReason(d.uint())}
	}
	d.fail("fold_state tag %d", tag)
	return FoldRecord{}
}

func (d *resultDecoder) frame() FrameResult {
	d.record("frame_result", 11)
	return FrameResult{
		Position: d.uint(), Offset: d.uint(), Length: d.uint(),
		FrameType:  decodeOption(d, (*resultDecoder).uint),
		Link:       LinkState(d.uint()),
		Payload:    d.payload(),
		Stored:     decodeOption(d, func(d *resultDecoder) StoredState { return StoredState(d.uint()) }),
		Signatures: decodeList(d, (*resultDecoder).signature),
		Fold:       d.fold(),
		Rebuilds:   decodeList(d, (*resultDecoder).rebuild),
		Findings:   decodeList(d, (*resultDecoder).finding),
	}
}

func (d *resultDecoder) subject() Subject {
	tag, fields := d.variant()
	switch tag {
	case SubjectCodec, SubjectFrameType, SubjectSignatureAlgorithm, SubjectItemKind:
		d.closed("subject_kind", tag, fields, 1)
		return Subject{Kind: tag, Value: d.uint()}
	case SubjectProfile:
		d.closed("subject_kind", tag, fields, 2)
		return Subject{Kind: tag, Value: d.uint(), Check: decodeOption(d, (*resultDecoder).uint)}
	}
	d.fail("subject_kind tag %d", tag)
	return Subject{}
}

func (d *resultDecoder) finding() Finding {
	d.record("finding", 7)
	return Finding{
		Code:     FindingCode(d.uint()),
		Reason:   d.reasonOption(),
		Subject:  decodeOption(d, (*resultDecoder).subject),
		Position: decodeOption(d, (*resultDecoder).uint),
		Offset:   decodeOption(d, (*resultDecoder).uint),
		Length:   decodeOption(d, (*resultDecoder).uint),
		Count:    decodeOption(d, (*resultDecoder).uint),
	}
}
