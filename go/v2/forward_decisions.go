// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// A decided wire item waits here only while its P8 key layout awaits a
// non-transparent witness. Link healing and recovery are settled upstream.
type forwardFrameAt struct {
	item     Item
	position int
	ordinal  uint64
	entry    *keyDeclaration
}

// frameHandover belongs to one input boundary. The caller can retain or
// discard it independently of subsequent input.
type frameHandover struct {
	frame  forwardFrameAt
	checks decidedContent
}

type forwardDecisions struct {
	content                 forwardContent
	segmentNumber, position int
	ordinary                uint64
	keys                    *forwardFrameAt
}

// begin opens a segment after flushing the preceding layout witness.
func (r *forwardDecisions) begin(ordinal int, item Item, opener Opener) {
	r.segmentNumber, r.position, r.ordinary = ordinal, 1, 0
	r.content.segment(ordinal, item, opener)
}

func (r *forwardDecisions) decide(f forwardFrameAt, next int, out *[]frameHandover) error {
	checks, err := r.content.decide(f.item, f.entry, f.position, next, f.ordinal)
	if err != nil {
		return err
	}
	// The transient parsed declaration can borrow key-input bytes; consumers
	// receive the public frame and its checks alone.
	f.entry = nil
	*out = append(*out, frameHandover{f, checks})
	return nil
}

func (r *forwardDecisions) closeKeys(next int, out *[]frameHandover) error {
	f := r.keys
	r.keys = nil
	if f != nil {
		return r.decide(*f, next, out)
	}
	return nil
}

// observe receives wire-final items in physical order. Transparent frames may
// pass a pending keys frame. The current item is observed before the previous
// declaration is judged, so its sealed key index is available as a witness.
func (r *forwardDecisions) observe(item Item, atLimit bool, out *[]frameHandover) error {
	position := r.position
	r.position++
	r.content.crypto.observe(item, position)
	f := item.Frame
	if f == nil || !f.Transparent {
		if err := r.closeKeys(position, out); err != nil {
			return err
		}
	}
	if f == nil {
		if item.Kind == OpaqueItem || item.Kind == DamagedRegion {
			r.content.fold.docDoubt = min(r.content.fold.docDoubt, position)
		}
		return nil
	}
	r.content.fold.ordinary = r.ordinary
	r.content.fold.settle(f)
	current := forwardFrameAt{item: item, position: position, ordinal: r.ordinary}
	if !f.Transparent && f.EffectiveID != nil {
		r.ordinary++
	}
	if f.Type == keysType && !r.content.fold.stopped && r.content.crypto.table != nil {
		current.entry = r.content.crypto.table.declaration(f)
		if current.entry != nil {
			current.entry.key.declarationOffset = item.Offset
		}
		if current.entry != nil && current.entry.reason == "" && !atLimit {
			r.keys = &current
			return nil
		}
	}
	return r.decide(current, r.position, out)
}
