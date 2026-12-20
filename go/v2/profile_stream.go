// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// streamChecks is the number of checks of the profile stream (PF-stream, section 1).
const streamChecks = 2

// streamCadence is the commit cadence Ns of PF-stream section 2.
const streamCadence uint64 = 200

// checkStreamProfile runs the checks 1 to upto of the profile stream (PF-stream, section
// 5) for every segment that declares it. Both checks stand at the frame that they name.
func (b *resultBuild) checkStreamProfile(upto uint64) []profileFound {
	var out []profileFound
	for _, index := range b.declaringSegments(ProfileStream) {
		segment := b.wire.Segments[index]
		if upto >= 1 {
			valid := make(map[int]bool)
			for _, position := range segment.CheckCommits().ValidCommits {
				valid[position] = true
			}
			var run uint64
			var overAt int
			endInterval := func() {
				if run > streamCadence {
					count := run
					out = append(out, profileFound{index, profileViolation(ProfileStream, 1, uintPointer(uint64(overAt)), &count)})
				}
				run = 0
			}
			for position, item := range segment.Items {
				if item.Frame == nil || item.Frame.Transparent || item.Frame.EffectiveID == nil {
					continue
				}
				if valid[position] {
					endInterval()
					continue
				}
				run++
				if run == streamCadence+1 {
					overAt = position
				}
			}
			endInterval()
		}
		if upto >= 2 {
			out = append(out, b.streamParityMissing(index)...)
		}
	}
	return out
}

// streamParityMissing judges check 2 of PF-stream: each item before the last ordinary
// frame that reaches a full span of the stream is followed, at the place that P5 gives,
// by a parity frame of that span that is not parity_damaged (PF-stream-8, PF-stream-9).
func (b *resultBuild) streamParityMissing(index int) []profileFound {
	segment := b.wire.Segments[index]
	lastOrdinary := 0
	for position, item := range segment.Items {
		if item.Frame != nil && !item.Frame.Transparent {
			lastOrdinary = position
		}
	}
	damaged := make(map[int]bool)
	for _, finding := range b.parity(index).findings {
		if finding.Code == FindingParityDamaged && finding.Position != nil {
			damaged[int(*finding.Position)] = true
		}
	}
	var out []profileFound
	var size uint64
	for position, item := range segment.Items {
		if position >= lastOrdinary {
			break
		}
		if item.Frame != nil && item.Frame.Transparent || item.Kind == OffsetsItem || item.Kind == LocatorItem {
			continue
		}
		firstSpan := size / paritySpanOctets
		size += uint64(item.End - item.Offset)
		reached := size/paritySpanOctets - firstSpan
		if reached == 0 {
			continue
		}
		missing := reached
		for distance := uint64(1); distance <= reached && position+int(distance) < len(segment.Items); distance++ {
			at := position + int(distance)
			candidate := segment.Items[at]
			if candidate.Frame == nil || candidate.Frame.Type != parityType || damaged[at] {
				continue
			}
			content, _, _, ok := parityItemParts(b.wire.data[candidate.Offset:candidate.End], candidate)
			if !ok {
				continue
			}
			record, ok := readParityContent(content)
			if !ok {
				continue
			}
			expected := (firstSpan + distance - 1) * paritySpanOctets
			if record.first == expected && record.end == expected+paritySpanOctets {
				missing--
			}
		}
		if missing > 0 {
			out = append(out, profileFound{index, profileViolation(ProfileStream, 2, uintPointer(uint64(position)), &missing)})
		}
	}
	return out
}
