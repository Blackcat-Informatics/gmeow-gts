// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// A located frame whose stored and computed identifiers differ can be healed
// by exactly one following item. The witness may itself lose framing. Its
// physical presence then establishes a possible healing but only the recovery
// decision can make it final.
type pendingLink struct {
	item   Item
	fields *frameFields
	before Digest
}

type forwardLinks struct {
	head    *Digest
	pending *pendingLink
}

// predecessors are the only two candidate frame identities needed while
// receiving a witness. Its bytes are hashed with each available predecessor.
func (r *forwardLinks) predecessors() (primary, alternative *Digest) {
	if p := r.pending; p != nil {
		return p.fields.StoredID, p.fields.ComputedID
	}
	return r.head, nil
}

// witness judges the pending frame against its immediately following wire
// frame. It is also used with nil when the witness is displaced or absent.
func (r *forwardLinks) witness(next *frameFields) *Item {
	p := r.pending
	if p == nil {
		return nil
	}
	p.fields.checkLink(p.before, next)
	r.head = p.fields.EffectiveID
	return &p.item
}

// observe checks this frame without its later witness. R6 and R7 run once,
// independently of whether that witness changes its link.
func (r *forwardLinks) observe(o *wireObservation, budget *payloadBudget, segment *Segment, atLimit bool) (Item, bool) {
	f := o.fields
	before := *r.head
	f.checkLink(before, nil)
	f.observePayload(segment, budget, true)
	item := Item{Offset: int(o.start), End: int(o.end), Kind: FrameItem, Frame: &f.Frame}
	r.pending = nil
	if !atLimit && !f.Transparent && f.Link == Broken && f.StoredID != nil && f.ComputedID != nil {
		r.pending = &pendingLink{item: item, fields: f, before: before}
		return item, true
	}
	if f.EffectiveID != nil {
		r.head = f.EffectiveID
	}
	return item, false
}
