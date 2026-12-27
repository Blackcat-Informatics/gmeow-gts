// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// A located frame whose stored and computed identifiers differ can be healed
// by exactly one following item. The witness may itself lose framing. Its
// physical presence then establishes a possible healing but only the recovery
// decision can make it final. The item has no frame in a segment whose opener
// only the framing test reads.
type pendingLink struct {
	item    Item
	fields  *frameFields
	before  Digest
	framing framingLink
}

type forwardLinks struct {
	head *Digest
	// framing is the predecessor of the next frame as a reader of registry version 1
	// computes it, nil where that reader checks no link (P1 section 6.7, test 3).
	framing *Digest
	pending *pendingLink
}

// predecessors are the only candidate frame identities needed while
// receiving a witness. Its bytes are hashed with each available predecessor.
func (r *forwardLinks) predecessors() [3]*Digest {
	if p := r.pending; p != nil {
		return [3]*Digest{p.fields.StoredID, p.fields.ComputedID, p.framing.computed}
	}
	return [3]*Digest{r.head, r.framing}
}

// witness settles the links of the pending frame by its immediately following
// wire frame, which is nil when the witness is displaced or absent.
func (r *forwardLinks) witness(next *frameFields) {
	p := r.pending
	r.pending = nil
	if p.item.Frame != nil {
		p.fields.checkLink(p.before, next)
		r.head = p.fields.EffectiveID
	}
	p.framing = p.fields.checkFraming(p.framing.before, next)
	r.framing = p.framing.effective
}

// observe checks this frame without its later witness, for the framing test and, in a
// segment whose opener this reader read, for the result. R6 and R7 run once,
// independently of whether that witness changes its link. lost is true when the frame
// fails the framing test at its own end.
func (r *forwardLinks) observe(o *wireObservation, item Item, budget *payloadBudget, segment *Segment, atLimit bool) (observed Item, lost bool) {
	f := o.fields
	p := pendingLink{fields: f}
	if segment.Opener.ID != nil {
		p.before = *r.head
		f.checkLink(p.before, nil)
		f.observePayload(segment, budget, true)
		item = Item{Offset: item.Offset, End: item.End, Kind: FrameItem, Frame: &f.Frame}
	}
	p.item, p.framing = item, f.checkFraming(*r.framing, nil)
	waits := !atLimit && f.awaitsWitness(p.framing)
	if f.framingFailed || !waits && p.framing.link == Broken {
		lost = true
	} else if waits {
		r.pending = &p
		return item, false
	}
	if f.EffectiveID != nil {
		r.head = f.EffectiveID
	}
	if p.framing.effective != nil {
		r.framing = p.framing.effective
	}
	return item, lost
}
