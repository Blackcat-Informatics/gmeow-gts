// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// The ceilings of the profile dist (PF-dist, section 2): the minimum values of
// decoded_bytes_per_frame and stored_bytes_per_frame.
const (
	distDecodedCeiling uint64 = 1 << 26
	distStoredCeiling  uint64 = 1 << 26
)

// The checks of the profile dist (PF-dist, section 1).
const (
	distNotCanonical uint64 = 1 + iota
	distNotAlone
	distDecodedSize
	distStoredSize
	distSealedFrame
)

// checkDist runs the checks 1 to upto of the profile dist on every segment that
// declares it (PF-dist, section 5). Checks 3 to 5 read the envelope of each frame item
// that passes the envelope test, without decoding a payload.
func (b *resultBuild) checkDist(upto uint64) []profileFound {
	var out []profileFound
	for _, index := range b.declaringSegments(ProfileDist) {
		s := b.wire.Segments[index]
		add := func(check uint64, position, count *uint64) {
			if check <= upto {
				out = append(out, profileFound{index, profileViolation(ProfileDist, check, position, count)})
			}
		}
		canonical := b.canonical(index)
		if !canonical.Claimed || canonical.Structure.Tag == CheckTagFailed || canonical.Labelling.Tag == CheckTagFailed {
			add(distNotCanonical, nil, nil)
		}
		if len(b.wire.Segments) > 1 {
			add(distNotAlone, nil, uintPointer(uint64(len(b.wire.Segments))))
		}
		for position, item := range s.Items {
			frame := item.Frame
			if frame == nil || !envelopeHolds(frame) {
				continue
			}
			at := uintPointer(uint64(position))
			if frame.DecodedLength > distDecodedCeiling {
				add(distDecodedSize, at, uintPointer(frame.DecodedLength))
			}
			if size, over := b.envelopeSizeAbove(item, distStoredCeiling); over {
				add(distStoredSize, at, uintPointer(size))
			}
			if frame.Type == keysType || frame.Type == sealedType {
				add(distSealedFrame, at, nil)
			}
		}
	}
	return out
}

// envelopeSizeAbove is the length of the first of the payload, the content element and
// the signatures element of the frame item, in that order, that is above the ceiling.
func (b *resultBuild) envelopeSizeAbove(item Item, ceiling uint64) (uint64, bool) {
	values := itemValues{remaining: b.wire.data[item.Offset:item.End][2:]}
	var fields [10][]byte
	for i := range fields {
		fields[i] = values.next()
	}
	payload, _ := byteValue(fields[7], -1)
	for _, size := range [...]uint64{uint64(len(payload)), uint64(len(fields[3])), uint64(len(fields[9]))} {
		if size > ceiling {
			return size, true
		}
	}
	return 0, false
}
