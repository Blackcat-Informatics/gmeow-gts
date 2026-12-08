// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// StreamCommitCadence is Ns of the profile stream: the most ordinary frames that a
// commit interval may hold.
const StreamCommitCadence = 200

// The checks of the profile stream (PF-stream, section 1).
const (
	streamCommitInterval uint64 = 1
	streamParityMissing  uint64 = 2
)

// interval is a commit interval that holds more frames than a cadence allows: the
// position of its frame that is one above the cadence and the number of its frames.
type interval struct {
	position, count uint64
}

// overlongIntervals lists the commit intervals of the segment that hold more than
// limit frames. A commit interval is a maximal run of consecutive ordinary frames that
// are not valid commits (valid marks their positions); transparent frames, items that
// are not frames and frames with no effective identifier neither belong to one nor end
// one.
func (s Segment) overlongIntervals(valid map[int]bool, limit uint64) []interval {
	var out []interval
	var run uint64
	var over int
	end := func() {
		if run > limit {
			out = append(out, interval{uint64(over), run})
		}
		run = 0
	}
	for i, item := range s.Items {
		if item.Frame == nil || item.Frame.EffectiveID == nil {
			continue
		}
		if valid[i] {
			end()
			continue
		}
		run++
		if run == limit+1 {
			over = i
		}
	}
	end()
	return out
}

// checkStream runs the checks 1 to upto of the profile stream on every segment that
// declares it (PF-stream, section 5).
func (b *resultBuild) checkStream(upto uint64) []profileFound {
	var out []profileFound
	for _, index := range b.declaringSegments(ProfileStream) {
		s := b.wire.Segments[index]
		if upto >= streamCommitInterval {
			valid := make(map[int]bool)
			for _, position := range s.CheckCommits().ValidCommits {
				valid[position] = true
			}
			for _, over := range s.overlongIntervals(valid, StreamCommitCadence) {
				out = append(out, profileFound{index, profileViolation(ProfileStream, streamCommitInterval, uintPointer(over.position), uintPointer(over.count))})
			}
		}
		if upto >= streamParityMissing {
			for _, missing := range s.missingParity() {
				out = append(out, profileFound{index, profileViolation(ProfileStream, streamParityMissing, uintPointer(missing.position), uintPointer(missing.count))})
			}
		}
	}
	return out
}

// missingParity lists the items that reach at least one due span with no parity frame
// (PF-stream, check 2): the item and the number of such spans it reaches. The stream S
// is the bytes of the items of the segment but transparent frames, offsets and locator
// items (P5 section 2.1); a full span is reached when its end is at most the length of
// S, and is due when the item that reaches it, the first item whose end in S is at least
// the end of the span, is followed by a further ordinary frame.
func (s Segment) missingParity() []interval {
	type reached struct {
		position int
		first    uint64
		end      uint64
	}
	var spans []reached
	var length uint64
	next := uint64(paritySpanBytes)
	for position, item := range s.Items {
		if (item.Frame != nil && item.Frame.Transparent) || item.Kind == OffsetsItem || item.Kind == LocatorItem {
			continue
		}
		length += uint64(item.End - item.Offset)
		for length >= next {
			spans = append(spans, reached{position, next - paritySpanBytes, next})
			next += paritySpanBytes
		}
	}
	lastOrdinary := -1
	for position, item := range s.Items {
		if item.Frame != nil && !item.Frame.Transparent {
			lastOrdinary = position
		}
	}
	damaged := make(map[int]bool)
	for _, note := range s.parityNotes {
		if note.Code == FindingParityDamaged && note.Position != nil {
			damaged[int(*note.Position)] = true
		}
	}
	var out []interval
	before := 0
	for index, span := range spans {
		if index > 0 && spans[index-1].position != span.position {
			before = 0
		}
		place := span.position + 1 + before
		before++
		if span.position >= lastOrdinary || s.hasParityAt(place, span.first, span.end, damaged) {
			continue
		}
		if n := len(out); n > 0 && out[n-1].position == uint64(span.position) {
			out[n-1].count++
			continue
		}
		out = append(out, interval{uint64(span.position), 1})
	}
	slices.SortStableFunc(out, func(a, b interval) int { return int(a.position) - int(b.position) })
	return out
}

// hasParityAt reports whether the item at place is a parity frame of the span [first,
// end) that P5 section 7.1 does not report parity_damaged.
func (s Segment) hasParityAt(place int, first, end uint64, damaged map[int]bool) bool {
	if place >= len(s.Items) || damaged[place] {
		return false
	}
	frame := s.Items[place].Frame
	if frame == nil || frame.Type != parityType {
		return false
	}
	c := cborCursor{data: frame.Content}
	content, ok := readParityContent(&c)
	return ok && content.first == first && content.end == end
}
