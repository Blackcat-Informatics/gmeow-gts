// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// This file runs the checks of the profile stream under forward access (PF-stream section
// 5, A READ AS A STREAM): the checks run on the frames that have arrived, and a due span is
// judged when the ordinary frame after its reaching item has arrived.

// streamReach is an item of the stream that reaches at least one full span.
type streamReach struct {
	position           int
	firstSpan, reached uint64
	onFrame            bool
}

// forwardStreamChecks is the state of the stream profile checks of the current segment.
type forwardStreamChecks struct {
	claim    uint64
	upto     uint64
	progress commitProgress
	run      uint64
	overAt   int
	reaching []streamReach
}

func newForwardStreamChecks(profiles []ProfileChecks) *forwardStreamChecks {
	s := &forwardStreamChecks{}
	for _, p := range profiles {
		if p.Profile == ProfileStream {
			s.claim = min(p.Checks, streamChecks)
		}
	}
	return s
}

// open starts the checks of a segment whose readable header declares the profile.
func (s *forwardStreamChecks) open(item Item, op Opener) {
	*s = forwardStreamChecks{claim: s.claim}
	segment := Segment{Opener: op, Items: []Item{item}}
	if s.claim == 0 || op.Profile != ProfileStream || op.ID == nil || segment.headerOutcome() != openerReadable {
		return
	}
	s.upto = s.claim
	s.progress = newCommitProgress(*op.ID)
}

// release takes the released item at position, its range in the parity stream and the
// parity frames whose place counts for check 2, and appends the findings it decides.
func (s *forwardStreamChecks) release(item Item, position int, entry *parityCommitted, places map[int]parityPlace, batch *forwardBatch) {
	if s.upto == 0 {
		return
	}
	_, valid := s.progress.observe(position, item)
	f := item.Frame
	if f != nil && !f.Transparent && s.upto >= 2 {
		// The ordinary frame after each waiting reaching item has arrived.
		for _, r := range s.reaching {
			missing := r.reached
			for distance := uint64(1); distance <= r.reached; distance++ {
				expected := (r.firstSpan + distance - 1) * paritySpanOctets
				if place, ok := places[r.position+int(distance)]; ok && place.first == expected && place.end == expected+paritySpanOctets {
					missing--
				}
			}
			if missing > 0 {
				count := missing
				streamFinding(batch, profileViolation(ProfileStream, 2, uintPointer(uint64(r.position)), &count), false, r.onFrame)
			}
		}
		s.reaching = s.reaching[:0]
	}
	if s.upto >= 2 && entry != nil && entry.included {
		first := uint64(entry.start) / paritySpanOctets
		if reached := uint64(entry.end)/paritySpanOctets - first; reached > 0 {
			s.reaching = append(s.reaching, streamReach{position, first, reached, f != nil})
		}
	}
	if f == nil || f.Transparent || f.EffectiveID == nil {
		return
	}
	if valid {
		s.run = 0
		return
	}
	s.run++
	if s.run == streamCadence+1 {
		s.overAt = position
	}
	if s.run > streamCadence {
		// The commit interval stays open: its finding is restated with each frame.
		count := s.run
		streamFinding(batch, profileViolation(ProfileStream, 1, uintPointer(uint64(s.overAt)), &count), true, true)
	}
}

// streamFinding appends a profile finding at its position, on a frame or on an item that is
// not a frame; restate replaces an earlier finding of the same check there.
func streamFinding(batch *forwardBatch, finding Finding, restate, onFrame bool) {
	batch.events = append(batch.events, forwardEvent{profile: &finding, restate: restate, onFrame: onFrame})
}

// clone returns an independent copy for a projection of the reader.
func (s *forwardStreamChecks) clone() *forwardStreamChecks {
	c := *s
	c.reaching = slices.Clone(s.reaching)
	c.progress.prefix.peaks = slices.Clone(s.progress.prefix.peaks)
	return &c
}
