// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Package v2 reads GTS v2 item boundaries, segment openers, frame links and
// payloads. Its wire observations are inputs to a content and recovery reader.
package v2

// Reason is a wire finding reason or the reason forward framing stopped.
type Reason string

// Wire diagnostics use the spellings in the specification.
const (
	TornTail             Reason = "torn_tail"
	UndelimitableInput   Reason = "undelimitable_input"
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
	HeaderItem    Kind = "header"
	ResyncItem    Kind = "resync"
	FrameItem     Kind = "frame"
	OffsetsItem   Kind = "offsets"
	LocatorItem   Kind = "locator"
	OpaqueItem    Kind = "opaque"
	UncheckedItem Kind = "unchecked"
	DamagedRegion Kind = "damaged_region"
)

// Item describes one outer CBOR item. Frame is populated for frame items in a
// readable segment.
type Item struct {
	Offset int
	End    int
	Kind   Kind
	Reason Reason
	Frame  *Frame
	// ClosingClaimFailure is separate from malformed item grammar or placement.
	ClosingClaimFailure Reason
}

// Segment begins with one opener, followed by all its delimited items in
// wire order. Head is nil when the opener could not supply an identifier.
// End is the exclusive segment boundary. A complete item can reach past End
// when a scan finds the next opener inside that item.
type Segment struct {
	Opener        Opener
	Items         []Item
	Head          *Digest
	End           int
	Scanned       bool
	FramingGap    *FramingGap
	ResyncRefusal *ResyncRefusal
	// folded is the item index of every folded suppress frame of the segment,
	// clear or opened from a sealed frame, set when the read completes.
	folded []int
	// opening is what the opening of the segment gives to the content fold: the inner
	// frames of the sealed frames that opened, the applied keys frames and the opaque
	// reason of each sealed frame that did not open.
	opening *sealedOpening
	// pred is the predecessor of the next frame when it is not Head: the anchor of the
	// parity frame at which reading resumed. A frame whose predecessor is not Head is
	// detached.
	pred *Digest
	// parity tests the parity frames at which reading resumes; parityNotes are the
	// findings of the parity of the finished segment and parityFuture the positions of
	// its parity frames of a geometry that this reader does not know.
	parity       *parityScanner
	parityNotes  []stepFinding
	parityFuture map[int]bool
	// parityRefusals are the parity candidates that the total decoded length refused.
	parityRefusals []parityRefusal
	// scope is the budget of the limits of an honoured hostile mark of the scope that
	// the opener opens (P7 section 2.1); scoped is set once it was decided.
	scope  *payloadBudget
	scoped bool
}

// FramingGap identifies the bytes between a framing failure and a recovered opener.
type FramingGap struct {
	Offset, Length int
	Reason         Reason
}

// WireResult holds the generation decision and observations from the wire walk.
// Dispatch can be empty if the first item could not be delimited.
type WireResult struct {
	Dispatch      Dispatch
	Grammar       Grammar
	Generation    uint64
	Segments      []Segment
	Stop          Reason
	StopOffset    int
	PrefixGap     *FramingGap
	ResyncRefusal *ResyncRefusal
	// Stopped is set when a failed debit of the work budget or the caller's
	// signal ended the read (P7 section 2.2). No other field then holds a claim
	// of the read.
	Stopped *ReadStopped
	// Refused is set when the sealing input is not valid (P8 section 4.4); the
	// read ended before it read the file. No other field then holds a claim.
	Refused *SealingInputRefused
	// Failed is set when the inputs cannot be honoured: ErrReferenceEncoderUnavailable
	// when HoldsReferenceEncoder is true in a build that does not hold the reference
	// encoder. The read ended before it read the file. No other field then holds a claim.
	Failed error
	// Spent is what the read debited from each credit, also when it stopped.
	Spent WorkSpent
	// capacity is the capacity the read ran with; later judgements of inner
	// payloads use it.
	capacity ReadCapacity
	// payloads is the decoded total of the read as the wire walk left it; the inner
	// payloads of the opened sealed frames are charged to it (P8 section 7.2, step 9).
	payloads *payloadBudget
	// trusted is the canonical set of the trusted key identifiers of the read.
	trusted []Digest
	// data is the input read, kept so that the result of the read can state the
	// offsets, lengths and past checks that the items do not hold.
	data []byte
	// work is the work budget of the read as the wire read left it; BuildReadResult
	// goes on debiting the labelling credit from it (the credits are per read).
	work *workBudget
}

// err is the error that a method of a result that did not complete returns, or
// nil for a completed read.
func (result WireResult) err() error {
	switch {
	case result.Stopped != nil:
		return result.Stopped
	case result.Refused != nil:
		return result.Refused
	}
	return result.Failed
}

// WireInspection holds wire observations without retaining decoded payloads.
type WireInspection WireResult

// ReadWire reads with the held keys it is given and no other key input; it is
// ReadWith for a caller that trusts no key, holds no sealing key and observes no
// signal. See ReadWith.
func ReadWire(data []byte, capacity ReadCapacity, keys ...HeldKey) WireResult {
	return ReadWith(data, capacity, ReadInputs{HeldKeys: keys})
}

// ReadWith walks a byte input, scanning for valid resync openers when framing
// fails. It checks frame links, stored and decoded payloads, and offsets and
// locator claims, opens the sealed frames that the sealing input holds a key for,
// and verifies signatures with the held keys. The input buffer must remain
// unchanged while the result is in use because encoded content and plain payloads
// borrow slices of it.
//
// The read keeps the work budget of P7 section 2.2: it debits the cryptographic
// credit of capacity for the key inputs (tag 9, before a byte of the file is read),
// for each opening of a sealed frame (tag 2) and for each signature it verifies
// (tag 5), each before the operation starts. A debit that the credit cannot cover,
// or the caller's signal observed at an observation point, ends the read: the
// result then has only Stopped (and Spent), no segment and no claim. A sealing
// input that repeats a segment key ends it with only Refused. Inputs that state
// HoldsReferenceEncoder in a build that does not hold the encoder end it, before
// anything is debited, with only Failed (ErrReferenceEncoderUnavailable). Every method of a
// result that stopped or refused returns that error.
//
// ReadWith reports a first generation input for the legacy reader to process.
// Content folding and parity recovery belong to layers above this function.
func ReadWith(data []byte, capacity ReadCapacity, inputs ReadInputs) WireResult {
	return readWire(data, capacity, true, inputs)
}

// InspectWire performs the same wire checks as ReadWire and releases each
// decoded payload after verification. Its result carries the payload statuses
// and encoded frame content, which borrows the input buffer. It opens no sealed
// frame, since it keeps no payload to open.
func InspectWire(data []byte, capacity ReadCapacity, keys ...HeldKey) WireInspection {
	return WireInspection(readWire(data, capacity, false, ReadInputs{HeldKeys: keys}))
}

func readWire(data []byte, capacity ReadCapacity, retainPayload bool, inputs ReadInputs) WireResult {
	if err := inputs.checkEncoder(); err != nil {
		return WireResult{Failed: err}
	}
	work := newWorkBudget(capacity, inputs.Cancelled)
	if stop := work.boundary(); stop != nil {
		return WireResult{Stopped: stop}
	}
	keys, stop, refused := work.takeKeyInputs(inputs)
	if stop != nil {
		return WireResult{Stopped: stop, Spent: work.spent()}
	}
	if refused != nil {
		return WireResult{Refused: refused, Spent: work.spent()}
	}
	if stop := work.boundary(); stop != nil {
		return WireResult{Stopped: stop, Spent: work.spent()}
	}
	keys.keepsNoPayload = !retainPayload
	result := walkWire(data, capacity, retainPayload, keys.registry, inputs.Marks)
	result.data = data
	if stop := result.complete(work, keys); stop != nil {
		return WireResult{Stopped: stop, Spent: work.spent()}
	}
	result.trusted = keys.trusted
	result.work = work
	result.Spent = work.spent()
	return result
}

// complete runs the stages of the read that spend the cryptographic credit after
// the wire walk, in the event sequence of the whole access (P7 section 2.2): the
// openings of sealed frames of every segment in file order, then the signature
// verifications of every segment in file order, each frame in ascending position.
func (result *WireResult) complete(work *workBudget, keys readKeys) *ReadStopped {
	failed := make(map[[32]byte]int)
	for index := range result.Segments {
		if stop := work.boundary(); stop != nil {
			return stop
		}
		folded, opening, stop := result.Segments[index].foldedSuppress(keys, result.capacity, failed, work, result.payloads)
		if stop != nil {
			return stop
		}
		result.Segments[index].folded, result.Segments[index].opening = folded, opening
	}
	for index := range result.Segments {
		if stop := work.boundary(); stop != nil {
			return stop
		}
		if stop := result.Segments[index].verifySignatures(keys.held, work); stop != nil {
			return stop
		}
	}
	return work.boundary()
}

// verifySignatures verifies the signatures of every frame of the segment that a
// read verifies, in ascending position, debiting each at tag 5.
func (s *Segment) verifySignatures(held heldKeys, work *workBudget) *ReadStopped {
	for index := range s.Items {
		frame := s.Items[index].Frame
		if frame == nil || !frame.signable {
			continue
		}
		results := make([]SignatureResult, 0, len(frame.records))
		for _, record := range frame.records {
			result, stop := held.verify(record, *s.Opener.ID, *frame.EffectiveID, work)
			if stop != nil {
				return stop
			}
			results = append(results, result)
		}
		frame.Signatures, frame.signed = results, true
	}
	return nil
}

func walkWire(data []byte, capacity ReadCapacity, retainPayload bool, reader uint64, marks *Limits) WireResult {
	result := WireResult{capacity: capacity}
	if len(data) == 0 {
		result.Dispatch = Empty
		return result
	}

	walk := itemWalk{data: data, limit: capacity.ItemsPerRead}
	scanner := resyncScanner{data: data}
	budget := payloadBudget{capacity: capacity, reader: reader, marks: marks}
	result.payloads = &budget
	segment := result.firstSegment(&walk, &scanner, &budget)
	if segment == nil {
		return result
	}
	for current, ok := walk.take(); ok; current, ok = walk.take() {
		item, next, failed := segment.inspect(&walk, current, &budget, retainPayload)
		if failed {
			last := &segment.Items[len(segment.Items)-1]
			start := last.Offset + 1
			if last.Frame != nil && last.Frame.Link == Healed {
				start = current.offset
			}
			found := walk.recover(&scanner, segment.parity, start, current, &budget)
			if refusal := found.refusal; refusal != nil {
				refusal.Position = len(segment.Items)
				if refusal.Offset < current.offset {
					refusal.Position--
				}
				segment.ResyncRefusal = refusal
			}
			if found.resync != nil {
				segment.endAtResync(data, current.offset, found.resync.Items[0].Offset)
				result.addSegment(data, segment, &budget)
				segment = found.resync
				continue
			}
			if found.parityRefusal != nil {
				segment.parityRefusals = append(segment.parityRefusals, *found.parityRefusal)
			}
			if found.parity != nil {
				segment.resumeAtParity(current.offset, found.parity)
				continue
			}
		}
		if current.reason != "" {
			result.Stop, result.StopOffset = current.reason, current.offset
			break
		}
		if next != nil {
			result.addSegment(data, segment, &budget)
			segment = next
			continue
		}
		segment.appendItem(item)
	}
	if result.Stop == "" && walk.offset < len(data) {
		result.Stop, result.StopOffset = ItemLimit, walk.offset
	}
	result.addSegment(data, segment, &budget)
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
	case first.reason != "":
		result.Stop = first.reason
	case result.dispatch(walk.data[:first.end]):
		item := classifyItem(walk.data[:first.end], true)
		item.End = first.end
		segment = openSegment(walk.data, item)
		if segment.Items[0].Reason == "" {
			return segment
		}
	case result.Dispatch != NotThisFormat:
		return nil
	}

	found := walk.recover(scanner, nil, 0, first, budget)
	recovered, refusal := found.resync, found.refusal
	if recovered != nil {
		result.Dispatch, result.Grammar, result.Generation = SecondGeneration, RecordGrammar, 2
		result.Stop = ""
		result.PrefixGap = gapBefore(walk.data, 0, recovered.Items[0].Offset)
		return recovered
	}
	if segment != nil {
		segment.ResyncRefusal = refusal
	} else {
		result.ResyncRefusal = refusal
	}
	return segment
}

func (result *WireResult) addSegment(data []byte, s *Segment, budget *payloadBudget) {
	s.checkClosing(data)
	s.checkParity(data, budget)
	result.Segments = append(result.Segments, *s)
}

func openSegment(data []byte, item Item) *Segment {
	opener, reason := readOpener(data[item.Offset:item.End], item.Offset, item.Kind == ResyncItem)
	item.Reason = reason
	segment := &Segment{Opener: opener, Head: opener.ID, End: item.End, Items: []Item{item}}
	if opener.ID != nil {
		segment.parity = newParityScanner(data, *opener.ID)
	}
	return segment
}

func (result *WireResult) dispatch(item []byte) bool {
	result.Grammar, result.Generation = generation(item)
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

func classifyItem(body []byte, newer bool) Item {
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
	case kind.value != 0 && newer:
		item.Reason = UnknownItemKind
	default:
		item.Reason = UnregisteredValue
	}
	return item
}

func (s *Segment) inspect(walk *itemWalk, current boundary, budget *payloadBudget, retainPayload bool) (Item, *Segment, bool) {
	if current.reason != "" {
		return Item{}, nil, true
	}
	newer := s.Opener.Registry > 1
	body := walk.data[current.offset:current.end]
	item := classifyItem(body, newer || s.Opener.ID == nil)
	item.Offset, item.End = current.offset, current.end
	if item.Kind == HeaderItem || item.Kind == ResyncItem {
		next := openSegment(walk.data, item)
		return item, next, next.Items[0].Reason != ""
	}
	failed := item.Kind == OpaqueItem && item.Reason != UnknownItemKind
	if s.Opener.ID == nil {
		item.Kind, item.Reason = UncheckedItem, ""
		return item, nil, failed
	}
	switch item.Kind {
	case FrameItem:
		fields := decodeFrame(body, newer, budget.reader)
		predecessor := *s.Head
		if s.pred != nil {
			predecessor = *s.pred
		}
		fields.detached = !fields.Transparent && predecessor != *s.Head
		fields.checkLink(predecessor, nil)
		if !fields.Transparent && fields.Link == Broken && fields.ComputedID != nil && fields.StoredID != nil {
			if next, ok := walk.peek(); ok && next.reason == "" {
				witness := walk.data[next.offset:next.end]
				if len(witness) >= 2 && witness[0] == 0x8b && witness[1] == 2 {
					f := decodeFrame(witness, newer, budget.reader)
					fields.checkLink(predecessor, &f)
				}
			}
		}
		budget.scope = s.hostileScope(budget)
		fields.Payload = budget.check(&fields)
		budget.scope = nil
		if !retainPayload {
			fields.Payload.Decoded = nil
		}
		fields.contentWithinCapacity = uint64(len(fields.Content)) <= budget.capacity.StoredBytesPerFrame
		if !fields.Transparent && fields.EffectiveID != nil && uint64(fields.signaturesSize) <= budget.capacity.StoredBytesPerFrame {
			fields.signable = fields.signaturesTyped
		}
		item.Frame = &fields.Frame
		failed = fields.framingFailed || fields.Link == Broken
	case OffsetsItem:
		_, reason := checkOffsets(body, nil)
		failed = reason != ""
	case LocatorItem:
		_, reason := locatorDistance(body)
		failed = reason != ""
	}
	return item, nil, failed
}

func (s *Segment) appendItem(item Item) {
	s.End = item.End
	s.Items = append(s.Items, item)
	if item.Frame != nil && item.Frame.EffectiveID != nil {
		s.Head, s.pred = item.Frame.EffectiveID, nil
	}
	if item.Frame != nil && item.Frame.Type == parityType && item.Frame.Link != Broken && s.parity != nil {
		s.parity.remember(item.Frame, s.Opener.Registry > 1)
	}
}

// demoteHealed drops the witness of a healed last frame: the item that followed it is
// not kept, so the link of the frame stands without it.
func (s *Segment) demoteHealed() {
	if previous := s.Items[len(s.Items)-1].Frame; previous != nil && previous.Link == Healed {
		previous.Link, previous.EffectiveID = Broken, previous.StoredID
		s.Head, s.pred = previous.StoredID, nil
	}
}

// resumeAtParity continues the segment at a parity frame after a damaged region that
// starts at failedAt (P5 section 7.2): the damaged region and the parity frame are
// items of the segment, and the frames after them follow the anchor of the parity frame.
func (s *Segment) resumeAtParity(failedAt int, candidate *parityCandidate) {
	s.demoteHealed()
	s.Items = append(s.Items, Item{Kind: DamagedRegion, Offset: failedAt, End: candidate.offset})
	anchor := candidate.anchor
	s.pred = &anchor
	frame := candidate.frame
	s.Items = append(s.Items, Item{Kind: FrameItem, Offset: candidate.offset, End: candidate.end, Frame: &frame})
	s.End = candidate.end
	s.parity.remember(&frame, s.Opener.Registry > 1)
}

func (s *Segment) endAtResync(data []byte, failedAt, resumedAt int) {
	s.demoteHealed()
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
