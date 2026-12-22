// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"slices"
)

// forwardSegmentReader is the bounded processing state downstream of wire
// recovery. Its batch contains every mutation that became final at a boundary.
// A refused boundary discloses no part of its batch.
type forwardSegmentReader struct {
	decisions forwardDecisions
	links     forwardLinks
	progress  *forwardProgress
}

type forwardBatch struct {
	at       uint64
	events   []forwardEvent
	deferred []func() error
	// stores are the string indexes of the prefix that a projection read.
	stores []*stringIndexStore
}

// finish computes signatures and coverage only after every R11 operation of
// this boundary succeeded. Deferred writes retain their wire event positions.
func (b *forwardBatch) finish() error {
	if b == nil {
		return nil
	}
	for _, apply := range b.deferred {
		if err := apply(); err != nil {
			return err
		}
	}
	b.deferred = nil
	return nil
}

type forwardEvent struct {
	leftOut        bool
	end            FileEnd
	damaged        bool
	closeAt        *uint64
	note           *stepFinding
	fileNote       bool
	replaceClosing bool
	// publish sets the publication of the current segment to publication, which is
	// nil when a later item withdraws it.
	publish     bool
	publication *Digest
	// tail replaces the unprotected_tail finding of the current segment by note, or removes it.
	tail bool
	// profile is a profile finding at its position; restate replaces an earlier finding
	// of the same check there.
	profile *Finding
	restate bool
	onFrame bool
	opened  *SegmentResult
	frame   *forwardFrameDelta
}

func newForwardSegmentReader(ctx context.Context, capacity ReadCapacity, in ReadInputs) (*forwardSegmentReader, error) {
	crypto, err := newForwardCrypto(ctx, capacity, in)
	return &forwardSegmentReader{progress: &forwardProgress{end: EndNoCommit}, decisions: forwardDecisions{content: forwardContent{crypto: crypto}}}, err
}

func (r *forwardSegmentReader) start(ordinal int, item Item, opener Opener, result SegmentResult, batch *forwardBatch) {
	r.decisions.begin(ordinal, item, opener)
	r.links = forwardLinks{head: opener.ID}
	next := forwardProgress{end: EndNoCommit}
	if opener.ID != nil {
		next = newForwardProgress(*opener.ID)
	}
	r.progress = &next
	batch.events = append(batch.events, forwardEvent{opened: &result})
}

// release pushes settled items through R11/R12 and R20 in delivery order.
// A caller holds a complete batch until all releases at its boundary succeed.
func (r *forwardSegmentReader) release(item Item, atLimit bool, batch *forwardBatch) error {
	var handovers []frameHandover
	if err := r.decisions.observe(item, atLimit, &handovers); err != nil {
		return err
	}
	r.describe(handovers, batch)
	return nil
}

func (r *forwardSegmentReader) endKeys(batch *forwardBatch) error {
	var handovers []frameHandover
	if err := r.decisions.closeKeys(r.decisions.position, &handovers); err != nil {
		return err
	}
	r.describe(handovers, batch)
	return nil
}

func (r *forwardSegmentReader) describe(handovers []frameHandover, batch *forwardBatch) {
	progress, ordinal := r.progress, r.decisions.segmentNumber
	crypto := r.decisions.content.crypto
	opener := crypto.opener.ID
	for _, h := range handovers {
		i := len(batch.events)
		batch.events = append(batch.events, forwardEvent{})
		batch.deferred = append(batch.deferred, func() error {
			if err := crypto.verify(h.frame.item, opener); err != nil {
				return err
			}
			delta := progress.describe(h, ordinal, crypto.keys.trusted)
			if crypto.projection != nil {
				delta.arrivals = nil
			}
			batch.events[i].frame = &delta
			return nil
		})
	}
}

// receive applies a successful input boundary to the caller's stream history.
func (r *forwardResults) receive(batch forwardBatch) {
	for _, event := range batch.events {
		switch {
		case event.leftOut:
			r.result.File.LeftOut++
			if event.end != 0 {
				r.result.File.End = event.end
			}
		case event.profile != nil:
			r.placeProfile(profileNote{*event.profile, event.restate, event.onFrame})
		case event.publish:
			if len(r.result.File.Segments) > 0 {
				r.result.File.Segments[len(r.result.File.Segments)-1].Publication = event.publication
			}
		case event.tail:
			if len(r.result.File.Segments) > 0 {
				s := &r.result.File.Segments[len(r.result.File.Segments)-1]
				s.Findings = slices.DeleteFunc(slices.Clone(s.Findings), func(f Finding) bool { return f.Code == FindingUnprotectedTail })
				if event.note != nil {
					s.Findings = addSegmentFinding(s.Findings, *event.note)
				}
			}
		case event.closeAt != nil && len(r.result.File.Segments) > 0:
			s := &r.result.File.Segments[len(r.result.File.Segments)-1]
			s.Length = *event.closeAt - s.Offset
		case event.damaged && len(r.result.File.Segments) > 0:
			s := &r.result.File.Segments[len(r.result.File.Segments)-1]
			if s.Integrity != IntegrityNotChecked {
				s.Integrity = IntegrityDamaged
			}
		case event.note != nil:
			if event.fileNote || len(r.result.File.Segments) == 0 {
				if event.note.Code == FindingTornTail {
					r.result.File.LeftOut++
				}
				r.result.File.Findings = mergeFindings([]stepFinding{*event.note}, r.result.File.Findings)
			} else {
				s := &r.result.File.Segments[len(r.result.File.Segments)-1]
				if event.replaceClosing {
					position := *event.note.Position
					s.Findings = slices.DeleteFunc(s.Findings, func(f Finding) bool {
						return f.Position != nil && *f.Position == position && (f.Code == FindingMalformedValue || f.Code == FindingIndexClaimFailed)
					})
				}
				s.Findings = addSegmentFinding(s.Findings, *event.note)
				s.Integrity = integrityAfter(s.Integrity, event.note.Finding)
			}
		case event.opened != nil:
			r.begin(*event.opened)
		default:
			r.accept(*event.frame)
		}
	}
	if len(r.result.File.Segments) != 0 {
		current := &r.result.File.Segments[len(r.result.File.Segments)-1]
		current.Length = batch.at - current.Offset
	}
}

// Malformed physical items belong to the opener or item step. Content-level
// findings at segment scope, including forbidden canonical sealing, use R11.
func addSegmentFinding(existing []Finding, next stepFinding) []Finding {
	all := make([]stepFinding, 0, len(existing)+1)
	for _, f := range existing {
		note := stepped(f)
		if f.Code == FindingMalformedValue && f.Position != nil && f.Offset != nil {
			note.step = 4
			if *f.Position == 0 {
				note.step = 3
			}
		}
		all = append(all, note)
	}
	return mergeFindings(append(all, next), nil)
}
