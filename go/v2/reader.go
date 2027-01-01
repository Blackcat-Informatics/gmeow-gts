// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Package v2 reads GTS v2 item boundaries, segment openers, frame links and
// payloads. Its wire observations are inputs to a content and recovery reader.
package v2

import (
	"context"
	"errors"
	"slices"
)

// Reason is a wire finding reason or the reason forward framing stopped.
type Reason string

// Wire diagnostics use the spellings in the specification.
const (
	TornTail             Reason = "torn_tail"
	UndelimitableInput   Reason = "undelimitable_input"
	NestingDepth         Reason = "nesting_depth"
	ItemLimit            Reason = "items_per_read"
	NotDeterministic     Reason = "not_deterministic"
	WrongType            Reason = "wrong_type"
	WrongLength          Reason = "wrong_length"
	OutOfRange           Reason = "out_of_range"
	UnregisteredValue    Reason = "unregistered_value"
	ForbiddenCombination Reason = "forbidden_combination"
	UnorderedOrRepeated  Reason = "unordered_or_repeated"
	UnknownItemKind      Reason = "unknown_item_kind"
	StoredSize           Reason = "stored_size"
	DecodedSize          Reason = "decoded_size"
	TotalDecoded         Reason = "total_decoded"
	UnknownCodec         Reason = "unknown_codec"
	CodecConstraint      Reason = "codec_constraint"
	DecodeFailed         Reason = "decode_failed"
	DecodedLength        Reason = "decoded_length"
	PayloadDigest        Reason = "payload_digest"
	ReferenceTarget      Reason = "reference_target"
)

// Grammar identifies the grammar that supplied the first item's generation.
type Grammar string

// The two generation field grammars.
const (
	RecordGrammar Grammar = "record"
	LegacyGrammar Grammar = "first_generation"
)

// Dispatch describes the generation decision made before reading v2 segments.
type Dispatch string

// Generation dispatch outcomes.
const (
	Empty                 Dispatch = "empty_input"
	FirstGeneration       Dispatch = "first_generation"
	SecondGeneration      Dispatch = "second_generation"
	UnsupportedGeneration Dispatch = "unsupported_generation"
	NotThisFormat         Dispatch = "not_this_format"
)

// Kind classifies a complete item within a v2 segment.
type Kind string

// Item kinds, including observations for unknown or unchecked items.
const (
	HeaderItem  Kind = "header"
	ResyncItem  Kind = "resync"
	FrameItem   Kind = "frame"
	OffsetsItem Kind = "offsets"
	LocatorItem Kind = "locator"
	// SnapshotLocatorItem closes a dedicated P10 publication segment (P1 section 2.6a).
	SnapshotLocatorItem Kind = "snapshot_locator"
	OpaqueItem          Kind = "opaque"
	UncheckedItem       Kind = "unchecked"
	DamagedRegion       Kind = "damaged_region"
)

// closing reports whether the kind is a closing item, outside every hash and
// every parity stream.
func (k Kind) closing() bool {
	return k == OffsetsItem || k == LocatorItem || k == SnapshotLocatorItem
}

// Item describes one outer CBOR item. Frame is populated for frame items in a
// readable segment.
type Item struct {
	Offset int
	End    int
	Kind   Kind
	Reason Reason
	Frame  *Frame
	// enveloped is the type of the frame that an unchecked item of a forward read holds, or 0.
	enveloped uint64
	// kind is the kind number of an opaque item whose kind decided its reason.
	kind uint64
	// healed is true for a frame whose link the framing test judges as healed.
	healed bool
	// ClosingClaimFailure is separate from malformed item grammar or placement.
	ClosingClaimFailure Reason
}

// Segment begins with one opener, followed by all its delimited items in
// wire order. Head is nil when the opener could not supply an identifier.
// End is the exclusive segment boundary. A complete item can reach past End
// when a scan finds the next opener inside that item.
type Segment struct {
	opening             *sealedOpening
	scope               *payloadBudget
	scoped              bool
	foldedSuppressItems []int
	Opener              Opener
	Items               []Item
	Head                *Digest
	End                 int
	Scanned             bool
	FramingGap          *FramingGap
	ResyncRefusal       *ResyncRefusal
	// ParityRefusal is the parity candidate of the resumption scan whose charge the
	// total decoded length refused first (P5 section 7.2, step 6, part 3).
	ParityRefusal *ResyncRefusal
	// ordinary is the reference table of a registry 3 segment (P1-40c).
	ordinary []ordinaryFrame
	// anchor is the anchor of the parity frame at which reading resumed, the
	// predecessor until the next ordinary frame (P1 section 3.4).
	anchor *Digest
	// framing is the predecessor of the next frame as a reader of registry version 1
	// computes it. It only decides framing (P1 section 6.7, test 3), and is nil where that
	// reader has no link to check. An opener that only this reader refuses leaves it set.
	framing *Digest
	// resumptions holds the anchor of each resumption by the position of its damaged
	// region item.
	resumptions map[int]Digest
	// earlier is what condition 6 of P5 section 6.6 keeps of the parity frames read.
	earlier parityEarlier
	// publication is the commit identifier of a verified publication close (P1 section 2.6a).
	publication *Digest
}

// FramingGap identifies the bytes between a framing failure and a recovered opener.
type FramingGap struct {
	Offset, Length int
	Reason         Reason
}

// WireResult holds the generation decision and observations from the wire walk.
// Dispatch can be empty if the first item could not be delimited.
type WireResult struct {
	data  []byte
	Spent WorkSpent
	// Stopped holds a P7 work refusal. No wire observations accompany it.
	Stopped *ReadStopped
	// Refused is the input error that ended this invocation before framing.
	Refused    error
	trusted    map[Digest]bool
	registry   uint64 // The registry version of the reader.
	Dispatch   Dispatch
	Grammar    Grammar
	Generation uint64
	Segments   []Segment
	// Stop is the reason forward framing stopped. For NestingDepth, StopOffset
	// is the offset of the one byte of the refused item and nothing after it is read.
	Stop          Reason
	StopOffset    int
	PrefixGap     *FramingGap
	ResyncRefusal *ResyncRefusal
}

// WireInspection holds wire observations without retaining decoded payloads.
type WireInspection WireResult

// ErrSealingRegistry means the caller supplied sealing keys to a read that
// declares a registry without P8 sealing inputs.
var ErrSealingRegistry = errors.New("sealing input requires reader registry version 2 or later")

// ReadInputs supplies caller authority and key material for a whole wire read.
// Keep these lists and their bytes unchanged until the call returns.
type ReadInputs struct {
	ReadFailure *ReadFailure
	// ReadFirstGeneration supplies the encoded legacy result for first-generation bytes.
	ReadFirstGeneration func(context.Context, []byte) ([]byte, error)
	// ReadFirstGenerationPoint supplies the encoded legacy result at a declared
	// end or read failure of a forward stream. Its first-generation reader
	// receives the same chunks from the caller. Offset counts received bytes.
	ReadFirstGenerationPoint func(ctx context.Context, offset uint64, failure *ReadFailure) ([]byte, error)
	Profiles                 []ProfileChecks
	Marks                    *Limits
	HoldsReferenceEncoder    bool
	TrustedKeys              []Digest
	HeldKeys                 []HeldKey
	Sealing                  SealingInput
	// nested marks the read of a nested file of PF-bundle, which makes no nested read.
	nested bool
}

// ReadWith uses the supplied trust, verification and sealing inputs. It charges
// key admission before reading the file and opens eligible sealed frames before
// verifying ordinary signatures. CheckEvidence uses the resulting judgments.
// Keep data unchanged while the result is in use. The caller can release or
// change the key inputs after the read returns.
func ReadWith(ctx context.Context, data []byte, capacity ReadCapacity, inputs ReadInputs) WireResult {
	return readWire(ctx, data, capacity, true, inputs)
}

// ReadWire walks a byte input, scanning for valid resync openers when framing
// fails. It checks frame links, stored and decoded payloads, and offsets and
// locator claims. The input buffer must remain unchanged while the result is
// in use because encoded content and plain payloads borrow slices of it.
//
// ReadWire reports a first generation input for the legacy reader to process.
// It verifies eligible ordinary signatures under the cryptographic credit.
// A payload refused for nesting_depth can still have a typed failure that stands
// before the refusal. ReadWhole, WholeRDFProjection and InspectWire decide that.
// The caller must keep the held key list and its public key bytes unchanged
// until the read returns.
func ReadWire(data []byte, capacity ReadCapacity, keys ...HeldKey) WireResult {
	return ReadWireContext(context.Background(), data, capacity, keys...)
}

// ReadWireContext runs ReadWire with a caller's cancellation signal. Cancellation
// at a P7 stage boundary or debit returns only the cancelled outcome in Stopped.
func ReadWireContext(ctx context.Context, data []byte, capacity ReadCapacity, keys ...HeldKey) WireResult {
	return ReadWith(ctx, data, capacity, ReadInputs{HeldKeys: keys})
}

// InspectWire performs the same wire checks as ReadWire and releases each
// decoded payload after verification. It settles each refusal for nesting_depth: a
// frame with a typed failure that stands before the refusal has a verified payload
// and that failure as its Malformed. Its result carries the payload statuses
// and encoded frame content, which borrows the input buffer.
func InspectWire(data []byte, capacity ReadCapacity, keys ...HeldKey) WireInspection {
	return InspectWireContext(context.Background(), data, capacity, keys...)
}

// InspectWireContext runs InspectWire with the same cancellation and held key
// lifetime as ReadWireContext.
func InspectWireContext(ctx context.Context, data []byte, capacity ReadCapacity, keys ...HeldKey) WireInspection {
	return WireInspection(readWire(ctx, data, capacity, false, ReadInputs{HeldKeys: keys}))
}

func readWire(ctx context.Context, data []byte, capacity ReadCapacity, retainPayload bool, inputs ReadInputs) WireResult {
	work := newWork(ctx, capacity)
	admitted, err := work.admitInputs(capacity, inputs)
	if err != nil {
		if work.stopped != nil {
			return WireResult{Stopped: work.stopped, Spent: work.spent}
		}
		return WireResult{Refused: err, Spent: work.spent}
	}
	if !work.boundary() {
		return WireResult{Stopped: work.stopped, Spent: work.spent}
	}
	payloads := payloadBudget{capacity: capacity, marks: inputs.Marks}
	result := walkWire(data, &payloads, retainPayload, &work)
	result.data, result.trusted, result.registry = data, admitted.trusted, capacity.RegistryVersion
	if work.stopped != nil {
		return WireResult{Stopped: work.stopped, Spent: work.spent}
	}
	if retainPayload && (capacity.RegistryVersion >= 2 || slices.ContainsFunc(result.Segments, func(s Segment) bool {
		return s.Opener.ID != nil && s.Opener.Profile == EvidenceProfile
	})) {
		failed := make(map[[32]byte]int)
		for index := range result.Segments {
			if !work.boundary() {
				return WireResult{Stopped: work.stopped, Spent: work.spent}
			}
			segment := &result.Segments[index]
			segment.foldedSuppressItems = segment.foldedSuppress(admitted.sealing, &payloads, failed, &work)
			if work.stopped != nil {
				return WireResult{Stopped: work.stopped, Spent: work.spent}
			}
		}
	}
	if !work.boundary() {
		return WireResult{Stopped: work.stopped, Spent: work.spent}
	}
	for i := range result.Segments {
		if !result.Segments[i].verifySignatures(admitted.held, &work) {
			return WireResult{Stopped: work.stopped, Spent: work.spent}
		}
	}
	if !work.boundary() {
		return WireResult{Stopped: work.stopped, Spent: work.spent}
	}
	if !retainPayload {
		for i := range result.Segments {
			result.Segments[i].settleInspected(capacity.RegistryVersion)
		}
	}
	result.Spent = work.spent
	return result
}

type admittedInputs struct {
	trusted map[Digest]bool
	held    map[Digest]heldPublic
	sealing sealKeys
}

func newWork(ctx context.Context, capacity ReadCapacity) wireSignatureBudget {
	return wireSignatureBudget{done: ctx.Done(), remaining: capacity.CryptographicUnits,
		labellingRemaining: capacity.LabellingUnits}
}

func (work *wireSignatureBudget) admitInputs(capacity ReadCapacity, inputs ReadInputs) (admittedInputs, error) {
	var admitted admittedInputs
	// A trusted key is E(bytes32), 34 bytes. A direct sealing key is
	// E([bytes32, bytes32]), 69 bytes. Charge before building either index.
	if !work.boundary() {
		return admitted, work.stopped
	}
	if capacity.RegistryVersion < 2 && (len(inputs.Sealing.SegmentKeys) != 0 || len(inputs.Sealing.RecipientKeys) != 0) {
		return admitted, ErrSealingRegistry
	}
	if !work.admitFixed(len(inputs.TrustedKeys), 34) {
		return admitted, work.stopped
	}
	trusted := make(map[Digest]bool, len(inputs.TrustedKeys))
	for _, id := range inputs.TrustedKeys {
		trusted[id] = true
	}
	held := work.admitHeld(inputs.HeldKeys)
	if work.stopped != nil {
		return admitted, work.stopped
	}
	var keys sealKeys
	if capacity.RegistryVersion >= 2 {
		var refused *SealingInputRefused
		keys, refused = work.admitSealing(inputs.Sealing)
		if work.stopped != nil {
			return admitted, work.stopped
		}
		if refused != nil {
			return admitted, refused
		}
	}
	return admittedInputs{trusted: trusted, held: held, sealing: keys}, nil
}

func (s *Segment) verifySignatures(held map[Digest]heldPublic, work *wireSignatureBudget) bool {
	if !work.boundary() {
		return false
	}
	for _, item := range s.Items {
		if item.Frame != nil && !item.Frame.verifySignatures(s.Opener.ID, held, work) {
			return false
		}
	}
	return true
}

// verifySignatures observes R20 once for a frame after its effective identifier
// is settled. It releases the on-wire signature records after checking them.
func (frame *Frame) verifySignatures(opener *Digest, held map[Digest]heldPublic, work *wireSignatureBudget) bool {
	if !frame.signed {
		return true
	}
	frame.Signatures = verifyFrame(frame.records, *opener, *frame.EffectiveID, held, work)
	frame.records = nil
	return work.stopped == nil
}

func walkWire(data []byte, budget *payloadBudget, retainPayload bool, work *wireSignatureBudget) WireResult {
	capacity := budget.capacity
	var result WireResult
	if len(data) == 0 {
		result.Dispatch = Empty
		return result
	}

	walk := itemWalk{data: data, limit: capacity.ItemsPerRead, depthLimit: capacity.depthLimit()}
	scanner := resyncScanner{data: data}
	segment := result.firstSegment(&walk, &scanner, budget)
	if segment == nil {
		return result
	}
	for work.boundary() {
		current, ok := walk.take()
		if !ok {
			break
		}
		// Framing has delimited the item. Its envelope and payload checks follow.
		if !work.boundary() {
			return WireResult{}
		}
		item, next, failed := segment.inspect(&walk, current, budget, retainPayload)
		if failed && current.reason != NestingDepth {
			last := &segment.Items[len(segment.Items)-1]
			start := last.Offset + 1
			if last.healed {
				start = current.offset
			}
			var parity *Segment
			if current.reason != "" && segment.headerOutcome() == openerReadable && segment.Opener.ID != nil {
				parity = segment
			}
			recovered, resumed, refusal := walk.recover(&scanner, start, current, budget, parity)
			if resumed != nil {
				// A parity candidate passed: the bytes before it are one damaged region of
				// the segment, and its anchor is the predecessor of the frames after it.
				if segment.resumptions == nil {
					segment.resumptions = make(map[int]Digest)
				}
				segment.resumptions[len(segment.Items)] = resumed.anchor
				segment.Items = append(segment.Items, Item{Kind: DamagedRegion, Offset: current.offset, End: resumed.offset})
				segment.End = resumed.offset
				segment.anchor, segment.framing = &resumed.anchor, &resumed.anchor
				continue
			}
			if refusal != nil && refusal.parity {
				refusal.Position = len(segment.Items)
				segment.ParityRefusal = &refusal.ResyncRefusal
				refusal = nil
			}
			if refusal != nil {
				refusal.Position = len(segment.Items)
				if refusal.Offset < current.offset {
					refusal.Position--
				}
				segment.ResyncRefusal = &refusal.ResyncRefusal
			}
			if recovered != nil {
				segment.endAtResync(data, current.offset, recovered.Items[0].Offset)
				result.addSegment(data, segment)
				segment = recovered
				continue
			}
		}
		if current.reason != "" {
			result.Stop, result.StopOffset = current.reason, current.stopOffset()
			break
		}
		if next != nil {
			result.addSegment(data, segment)
			segment = next
			continue
		}
		segment.appendItem(item, budget.capacity.RegistryVersion)
	}
	if work.stopped != nil {
		return WireResult{}
	}
	if result.Stop == "" && walk.offset < len(data) {
		result.Stop, result.StopOffset = ItemLimit, walk.offset
	}
	result.addSegment(data, segment)
	return result
}

func (result *WireResult) firstSegment(walk *itemWalk, scanner *resyncScanner, budget *payloadBudget) *Segment {
	first, ok := walk.take()
	if !ok {
		result.Stop = ItemLimit
		return nil
	}
	var segment *Segment
	switch {
	case first.reason == NestingDepth:
		result.Stop, result.StopOffset = first.reason, first.refusedAt
		return nil
	case first.reason != "":
		result.Stop = first.reason
	case result.dispatch(walk.data[:first.end]):
		item := classifyItem(walk.data[:first.end], true, snapshotUnregistered)
		item.End = first.end
		segment = openSegment(walk.data, item, budget.capacity.RegistryVersion)
		if segment.Opener.opens {
			return segment
		}
	case result.Dispatch != NotThisFormat:
		return nil
	}

	recovered, _, refused := walk.recover(scanner, 0, first, budget, nil)
	if recovered != nil {
		result.Dispatch, result.Grammar, result.Generation = SecondGeneration, RecordGrammar, 2
		result.Stop = ""
		result.PrefixGap = gapBefore(walk.data, 0, recovered.Items[0].Offset)
		return recovered
	}
	var refusal *ResyncRefusal
	if refused != nil {
		refusal = &refused.ResyncRefusal
	}
	if segment != nil {
		segment.ResyncRefusal = refusal
	} else {
		result.ResyncRefusal = refusal
	}
	return segment
}

func (result *WireResult) addSegment(data []byte, s *Segment) {
	s.checkClosing(data)
	result.Segments = append(result.Segments, *s)
}

func openSegment(data []byte, item Item, reader uint64) *Segment {
	opener, reason := readOpener(data[item.Offset:item.End], item.Offset, item.Kind == ResyncItem, reader)
	item.Reason = reason
	return &Segment{Opener: opener, Head: opener.ID, framing: opener.framing, End: item.End, Items: []Item{item}}
}

func (result *WireResult) dispatch(item []byte) bool {
	result.Grammar, result.Generation = generation(item)
	return result.classifyGeneration()
}

func (result *WireResult) classifyGeneration() bool {
	switch {
	case result.Grammar == RecordGrammar && result.Generation == 2:
		result.Dispatch = SecondGeneration
		return true
	case result.Grammar == LegacyGrammar && result.Generation == 1:
		result.Dispatch = FirstGeneration
	case result.Grammar == LegacyGrammar || (result.Grammar == RecordGrammar && result.Generation > 2):
		result.Dispatch = UnsupportedGeneration
	default:
		result.Dispatch = NotThisFormat
	}
	return false
}

// failsFraming applies the classification part of the framing test (P1 section 6.7)
// to an item of segment s. The test reads as registry version 1 in every reader, so
// a kind outside that version fails only where a readable opener states version 1.
func (item Item) failsFraming(s *Segment) bool {
	if item.Kind != OpaqueItem {
		return false
	}
	return item.kind == 0 || s.Opener.ID != nil && s.Opener.Registry == 1
}

// newerSegment reports whether the registry version of a segment header is above that
// of the reader, so that an unregistered item kind in the segment is unknown.
func newerSegment(segment, reader uint64) bool { return segment > max(1, reader) }

// classifyItem applies P1 section 2.2 to one complete item. newer selects the finding
// of an unregistered kind: unknown, or malformed. It is also true where no opener
// states a version, and the item then has no finding. snapshot states how kind 6
// classifies in the segment.
func classifyItem(body []byte, newer bool, snapshot snapshotItemKind) Item {
	h, _ := readHead(body, 0)
	var kind head
	if h.major == 4 && (h.indefinite || h.value != 0) {
		kind, _ = readHead(body, h.end)
		if kind.major == 0 {
			switch kind.value {
			case 1:
				return Item{Kind: HeaderItem}
			case 5:
				return Item{Kind: ResyncItem}
			}
		}
	}
	item := Item{Kind: OpaqueItem}
	switch {
	case h.major != 4 || (!h.indefinite && h.value == 0) || kind.major != 0:
		item.Reason = WrongType
	case !h.shortest || !kind.shortest:
		item.Reason = NotDeterministic
	case kind.value == 2 && h.value == 11:
		item.Kind = FrameItem
	case kind.value == 2:
		item.Reason = WrongLength
	case kind.value == 3:
		item.Kind = LocatorItem
	case kind.value == 4:
		item.Kind = OffsetsItem
	case kind.value == 6 && snapshot == snapshotRegistered:
		item.Kind = SnapshotLocatorItem
	case kind.value == 6 && snapshot == snapshotForbidden:
		item.Reason, item.kind = ForbiddenCombination, kind.value
	case kind.value != 0 && newer:
		item.Reason, item.kind = UnknownItemKind, kind.value
	default:
		item.Reason, item.kind = UnregisteredValue, kind.value
	}
	return item
}

func (s *Segment) inspect(walk *itemWalk, current boundary, budget *payloadBudget, retainPayload bool) (Item, *Segment, bool) {
	if current.reason != "" {
		return Item{}, nil, true
	}
	newer := newerSegment(s.Opener.Registry, budget.capacity.RegistryVersion)
	body := walk.data[current.offset:current.end]
	item := classifyItem(body, newer || s.Opener.ID == nil, snapshotKindIn(s.Opener.Registry, budget.capacity.RegistryVersion))
	item.Offset, item.End = current.offset, current.end
	if item.Kind == HeaderItem || item.Kind == ResyncItem {
		next := openSegment(walk.data, item, budget.capacity.RegistryVersion)
		return item, next, !next.Opener.opens
	}
	failed := item.failsFraming(s)
	// Without a predecessor no field, link or closing grammar decides framing.
	switch {
	case s.framing == nil:
	case item.Kind == FrameItem:
		fields := decodeFrame(body, s.Opener.Registry, budget.capacity.RegistryVersion, budget.capacity.StoredBytesPerFrame)
		framing := s.checkLinks(walk, &fields, budget.capacity.RegistryVersion)
		item.healed = framing.link == Healed
		failed = fields.framingFailed || framing.link == Broken
		if s.Opener.ID != nil {
			fields.observePayload(s, budget, retainPayload)
			item.Frame = &fields.Frame
		}
	case item.Kind == OffsetsItem:
		_, reason := checkOffsets(body, nil)
		failed = reason != ""
	case item.Kind == LocatorItem:
		// The grammar of a snapshot locator, a kind of registry version 3, is no term
		// of the framing test.
		_, reason := locatorDistance(body)
		failed = reason != ""
	}
	if s.Opener.ID == nil {
		item.Kind, item.Reason = UncheckedItem, ""
	}
	return item, nil, failed
}

// checkLinks judges the link of a frame for this reader, when it read the opener, and
// for the framing test, whose chain it advances. The item after the frame is the one
// witness of either.
func (s *Segment) checkLinks(walk *itemWalk, fields *frameFields, reader uint64) framingLink {
	check := func(witness *frameFields) framingLink {
		if s.Opener.ID != nil {
			predecessor := *s.Head
			if s.anchor != nil {
				predecessor = *s.anchor
				fields.detached = !fields.Transparent && *s.anchor != *s.Head
			}
			fields.checkLink(predecessor, witness)
		}
		return fields.checkFraming(*s.framing, witness)
	}
	framing := check(nil)
	if fields.awaitsWitness(framing) {
		if next, ok := walk.peek(); ok && next.reason == "" {
			if witness := readWitness(walk.data[next.offset:next.end], reader); witness != nil {
				framing = check(witness)
			}
		}
	}
	if framing.effective != nil {
		s.framing = framing.effective
	}
	return framing
}

// observePayload performs R6/R7 and retains ordinary signatures eligible for R20.
func (f *frameFields) observePayload(s *Segment, budget *payloadBudget, retainPayload bool) {
	f.Payload = budget.check(f, s)
	if s.Opener.Registry >= 3 && budget.capacity.RegistryVersion >= 3 && !f.Transparent && f.EffectiveID != nil {
		decoded := f.Payload.Decoded
		if f.depth != nil {
			decoded = f.depth.decoded
		}
		s.noteOrdinary(&f.Frame, decoded)
	}
	if !retainPayload {
		f.Payload.Decoded = nil
		if f.depth != nil {
			f.depth.release(f)
		}
	}
	f.contentWithinCapacity = f.contentSize <= budget.capacity.StoredBytesPerFrame
	if !f.Transparent && f.EffectiveID != nil && f.signaturesSize <= budget.capacity.StoredBytesPerFrame {
		f.signed = f.signaturesTyped
	}
	if !f.signed {
		f.records = nil
	}
}

func (s *Segment) appendItem(item Item, reader uint64) {
	s.End = item.End
	s.Items = append(s.Items, item)
	if item.Frame != nil && item.Frame.Type == parityType && item.Frame.typeKnown && item.Frame.Link != Broken {
		s.earlier.remember(item.Frame, newerSegment(s.Opener.Registry, reader))
	}
	if item.Frame != nil && item.Frame.EffectiveID != nil {
		s.anchor = nil
		s.Head = item.Frame.EffectiveID
	}
}

func (s *Segment) endAtResync(data []byte, failedAt, resumedAt int) {
	if previous := s.Items[len(s.Items)-1].Frame; previous != nil && previous.Link == Healed {
		previous.Link, previous.EffectiveID = Broken, previous.StoredID
		s.Head = previous.StoredID
	}
	s.End = resumedAt
	s.FramingGap = gapBefore(data, failedAt, resumedAt)
	if s.FramingGap == nil {
		return
	}
	if s.FramingGap.Reason == TornTail {
		s.End = failedAt
	} else {
		s.Items = append(s.Items, Item{Kind: DamagedRegion, Offset: failedAt, End: resumedAt})
	}
}

func gapBefore(data []byte, start, end int) *FramingGap {
	if start < end {
		if _, reason := itemEnd(data[:end], start); reason != "" {
			return &FramingGap{Offset: start, Length: end - start, Reason: reason}
		}
	}
	return nil
}
