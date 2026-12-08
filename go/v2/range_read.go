// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/binary"
	"errors"
	"sort"
)

// This file is the procedure of a read by range (P7 section 3.9, THE PROCEDURE): the
// steps LOCATE, INDEX, OFFSETS, HEADER, QUERY, THE INDEX VERIFIED and PLACE, which
// reach the covered frames of the segment that a query names. The steps that read the
// frames of the target are in range_target.go.

// locatorLength is the length of a locator item (P1 section 2.6).
const locatorLength = 11

// rangeProc is the state of one read by range.
type rangeProc struct {
	r        *rangeReader
	registry uint64
	query    Query
	// locator is the offset of the locator, the end of the covered part of the segment.
	locator uint64
	// indexAt is the offset q of the index that the locator names, and indexItem its
	// item number.
	indexAt   uint64
	indexItem int
	// lens and offs are the item_lengths and the offsets of the items 0 to n - 1; n is
	// their number.
	lens []uint64
	offs []uint64
	// opener is the opener of the segment, h0 its identifier and header its offset.
	opener Opener
	h0     Digest
	header uint64
	// index is the verified index: its frame, its payload and its claims.
	index *indexClaimsRead
	// known and preds hold the predecessor value of the items whose item before has been
	// read.
	known map[int]bool
	preds map[int]Digest
	scope *AnswerScope
}

// offset is the offset that the offsets item gives item i.
func (p *rangeProc) offset(i int) uint64 {
	if i == len(p.offs) {
		return p.indexAt
	}
	return p.offs[i]
}

// itemEndOf is the offset of the end of item i.
func (p *rangeProc) itemEndOf(i int) uint64 { return p.offs[i] + p.lens[i] }

// ReadByRange reads the segment of src that ends at query.SegmentEnd by byte ranges and
// returns the answer to the query (P7 section 3.9), with the total decoded length that
// the read charged. registry is the registry version of the reader; capacity holds the
// limits of the read, whose access is set to sparse in the answer.
//
// It reads exactly the ranges that the steps of the procedure name, in order, through
// src.ReadRange, charges each before it is read and never reads or charges a range
// twice. A read that src fails, a refusal by a capacity and a check that fails end the
// read with the outcome Unknown and the reason of that failure. A sparse read takes no
// key input and runs no labelling or cryptographic operation, so the work budget debits
// nothing.
func ReadByRange(src RangeSource, capacity ReadCapacity, registry uint64, query Query) (Answer, uint64) {
	if registry == 0 {
		registry = 2
	}
	capacity.Access = AccessSparse
	p := &rangeProc{
		r: newRangeReader(src, capacity), registry: registry, query: query,
		known: make(map[int]bool), preds: make(map[int]Digest),
	}
	answer := Answer{RegistryVersion: registry, Capacity: capacity, Query: query, Outcome: Answered}
	items, err := p.run()
	answer.Scope = p.scope
	if err != nil {
		var stop rangeStop
		if !errors.As(err, &stop) {
			stop = rangeStop(RangeRead)
		}
		answer.Outcome, answer.Reason = Unknown, RangeReason(stop)
	} else {
		answer.Items = items
	}
	return answer, p.r.total
}

// run makes the steps of the procedure.
func (p *rangeProc) run() ([]AnswerItem, error) {
	if err := p.locate(); err != nil {
		return nil, err
	}
	walked, err := p.readIndexItem()
	if err != nil {
		return nil, err
	}
	if err := p.readOffsets(walked); err != nil {
		return nil, err
	}
	if err := p.readHeader(); err != nil {
		return nil, err
	}
	p.scope = &AnswerScope{HeaderOffset: p.header, IndexOffset: p.indexAt}
	if err := p.checkQuery(); err != nil {
		return nil, err
	}
	if err := p.verifyIndex(); err != nil {
		return nil, err
	}
	return p.fetchTarget()
}

// locate is step LOCATE: the locator at the end of the segment names the index.
func (p *rangeProc) locate() error {
	end := p.query.SegmentEnd
	if end < locatorLength || end > p.r.length {
		return rangeStop(RangeLocator)
	}
	p.locator = end - locatorLength
	bytes, err := p.r.take(p.locator, locatorLength)
	if err != nil {
		return err
	}
	if bytes[0] != 0x82 || bytes[1] != 0x03 || bytes[2] != 0x1b {
		return rangeStop(RangeLocator)
	}
	distance := binary.BigEndian.Uint64(bytes[3:])
	if distance == 0 || distance > p.locator {
		return rangeStop(RangeLocator)
	}
	p.indexAt = p.locator - distance
	return nil
}

// judgeHead makes the judgements of a frame read whole that its head allows: the
// content record against stored_bytes_per_frame as the walk passes it, and the
// payload and the decoded length against stored_bytes_per_frame and
// decoded_bytes_per_frame.
func (p *rangeProc) contentLimit() func(uint64) error {
	return func(length uint64) error {
		if length > p.r.capacity.StoredBytesPerFrame {
			return stopCapacity
		}
		return nil
	}
}

// judgeLengths judges the declared lengths of a frame whose head has been walked.
func (p *rangeProc) judgeLengths(f *rangeFrame) error {
	if f.payloadLen > p.r.capacity.StoredBytesPerFrame {
		return stopCapacity
	}
	if length, ok := p.r.valueAt(f.starts[5], f.starts[6]); ok && length > p.r.capacity.DecodedBytesPerFrame {
		return stopCapacity
	}
	return nil
}

// walkedItems are the items that step INDEX walked: the index, the items after it and
// the offsets item, with their offsets and lengths.
type walkedItems struct {
	offsets []uint64
	lengths []uint64
}

// readIndexItem is step INDEX: the item at q whole, then the items from its end to the
// locator by their heads.
func (p *rangeProc) readIndexItem() (walkedItems, error) {
	var none walkedItems
	indexFail := rangeStop(RangeIndexItem)
	p.r.bound = p.locator
	defer func() { p.r.bound = p.r.length }()
	hooks := frameHooks{
		typed: func(kind uint64) error {
			if kind != indexType {
				return indexFail
			}
			return nil
		},
		content: p.contentLimit(),
	}
	f, err := p.r.frameHead(p.indexAt, readAllStrings, hooks)
	switch {
	case errors.Is(err, errNotBytes):
		return none, rangeStop(RangePayload)
	case err != nil:
		return none, p.mapError(err, RangeIndexItem)
	}
	if !p.headOfEnvelope(f) {
		return none, rangeStop(RangeIndexItem)
	}
	if err := p.judgeLengths(f); err != nil {
		return none, err
	}
	if _, err := p.r.take(f.payloadStart, f.payloadLen); err != nil {
		return none, p.mapError(err, RangeIndexItem)
	}
	offset := f.payloadEnd
	for range 2 {
		// The identifier and the signatures are walked by their heads.
		end, err := p.r.walk(offset, readAllStrings2)
		if err != nil {
			return none, p.mapError(err, RangeIndexItem)
		}
		offset = end
	}
	f.end = offset
	walked := walkedItems{offsets: []uint64{p.indexAt}, lengths: []uint64{f.end - p.indexAt}}
	for offset < p.locator {
		start := offset
		end, err := p.walkLater(offset)
		if err != nil {
			return none, err
		}
		walked.offsets, walked.lengths = append(walked.offsets, start), append(walked.lengths, end-start)
		offset = end
	}
	last := len(walked.offsets) - 1
	if offset != p.locator || last == 0 {
		return none, indexFail
	}
	// The last item is an offsets item, which the reader reads whole.
	start := walked.offsets[last]
	first, reason := readHead(p.r.view(start, min(walked.lengths[last], 9)), 0)
	if reason != "" || first.major != 4 || walked.lengths[last] < uint64(first.end)+1 || p.r.view(start+uint64(first.end), 1)[0] != 4 {
		return none, indexFail
	}
	if _, err := p.r.walk(start, readAllStrings2); err != nil {
		return none, p.mapError(err, RangeIndexItem)
	}
	p.index = &indexClaimsRead{frame: f}
	return walked, nil
}

// walkLater walks an item after the index by its heads. A frame is walked by its head
// and its tail, so that an element 8 that is not a bytes item is found.
func (p *rangeProc) walkLater(offset uint64) (uint64, error) {
	first, err := p.r.take(offset, 1)
	if err != nil {
		return 0, p.mapError(err, RangeIndexItem)
	}
	if first[0] == 0x8b {
		f, err := p.r.frameHead(offset, nil, frameHooks{})
		switch {
		case errors.Is(err, errNotBytes):
			return 0, rangeStop(RangePayload)
		case err == nil:
			end := f.payloadEnd
			for range 2 {
				if end, err = p.r.walk(end, nil); err != nil {
					return 0, p.mapError(err, RangeIndexItem)
				}
			}
			return end, nil
		case !errors.Is(err, errNotFrame):
			return 0, p.mapError(err, RangeIndexItem)
		}
	}
	end, err := p.r.walk(offset, nil)
	if err != nil {
		return 0, p.mapError(err, RangeIndexItem)
	}
	return end, nil
}

// readAllStrings2 reads every string of a walk.
func readAllStrings2([]uint64, uint64, uint64) bool { return true }

// readOffsets is step OFFSETS: the offsets item gives the offset of every item.
func (p *rangeProc) readOffsets(walked walkedItems) error {
	fail := rangeStop(RangeOffsets)
	last := len(walked.offsets) - 1
	body := p.r.view(walked.offsets[last], walked.lengths[last])
	lengths, ok := parseOffsetsItem(body)
	if !ok {
		return fail
	}
	for _, length := range lengths {
		if length < 1 {
			return fail
		}
	}
	n := uint64(len(lengths))
	if n+1 > p.r.capacity.ItemsPerRead {
		return stopCapacity
	}
	var sum uint64
	for _, length := range lengths {
		if sum+length < sum {
			return fail
		}
		sum += length
	}
	offsetsAt := walked.offsets[last]
	if sum > offsetsAt {
		return fail
	}
	p.header = offsetsAt - sum
	p.lens = lengths
	p.offs = make([]uint64, len(lengths))
	at := p.header
	for i, length := range lengths {
		p.offs[i] = at
		at += length
	}
	item := sort.Search(len(p.offs), func(i int) bool { return p.offs[i] >= p.indexAt })
	if item == len(p.offs) || p.offs[item] != p.indexAt || len(lengths)-item != last {
		return fail
	}
	for i := range last {
		if p.lens[item+i] != walked.lengths[i] {
			return fail
		}
	}
	p.indexItem = item
	return nil
}

// parseOffsetsItem reads the offsets item [4, item_lengths] in its grammar (P1 section
// 2.5) and returns the lengths.
func parseOffsetsItem(item []byte) ([]uint64, bool) {
	pair, reason := readHead(item, 0)
	if reason != "" || pair.major != 4 || pair.indefinite || pair.value != 2 || !pair.shortest {
		return nil, false
	}
	if len(item) <= pair.end || item[pair.end] != 4 {
		return nil, false
	}
	list, reason := readHead(item, pair.end+1)
	if reason != "" || list.major != 4 || list.indefinite || !list.shortest {
		return nil, false
	}
	at := list.end
	lengths := make([]uint64, 0, min(list.value, uint64(len(item))))
	for range list.value {
		h, reason := readHead(item, at)
		if reason != "" || h.major != 0 || !h.shortest {
			return nil, false
		}
		lengths = append(lengths, h.value)
		at = h.end
	}
	return lengths, at == len(item)
}

// readHeader is step HEADER: the opener of the segment, read as one range.
func (p *rangeProc) readHeader() error {
	fail := rangeStop(RangeHeader)
	if len(p.lens) == 0 {
		return fail
	}
	end := p.header + p.lens[0]
	p.r.bound = end
	defer func() { p.r.bound = p.r.length }()
	body, err := p.r.take(p.header, p.lens[0])
	if err != nil {
		return p.mapError(err, RangeHeader)
	}
	item := classifyItem(body, true)
	if item.Kind != HeaderItem && item.Kind != ResyncItem {
		return fail
	}
	itemEnd, reason := itemEnd(body, 0)
	if reason != "" || uint64(itemEnd) != uint64(len(body)) {
		return fail
	}
	opener, reason := readOpener(body, int(p.header), item.Kind == ResyncItem)
	if reason != "" || opener.ID == nil || opener.Registry > p.registry {
		return fail
	}
	p.opener, p.h0 = opener, *opener.ID
	return nil
}

// checkQuery is step QUERY: a target digest has the length of the segment's digest.
func (p *rangeProc) checkQuery() error {
	if p.query.Target == TargetUnit && len(p.query.Digest) != len(Digest{}) {
		return rangeStop(RangeQuery)
	}
	return nil
}
