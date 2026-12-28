// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// distChecks is the number of checks of the profile dist (PF-dist, section 1).
const distChecks = 5

// The decoded ceiling Cd and the stored ceiling Cs of PF-dist section 2: the minimum
// values of decoded_bytes_per_frame and stored_bytes_per_frame of P7.
const (
	distDecodedCeiling uint64 = 1 << 26
	distStoredCeiling  uint64 = 1 << 26
)

// checkDistProfile runs the checks 1 to upto of the profile dist (PF-dist, section 5) for
// every segment that declares it. Checks 1 and 2 stand in the segment; checks 3 to 5
// stand at each frame that fails them, in the order of the checks.
func (b *resultBuild) checkDistProfile(upto uint64) []profileFound {
	var out []profileFound
	for _, index := range b.declaringSegments(ProfileDist) {
		canonical := b.canonical(index)
		if upto >= 1 && (!canonical.Claimed || canonical.Structure.Tag == CheckTagFailed || canonical.Labelling.Tag == CheckTagFailed) {
			out = append(out, profileFound{index, profileViolation(ProfileDist, 1, nil, nil)})
		}
		if segments := uint64(len(b.wire.Segments)); upto >= 2 && segments > 1 {
			out = append(out, profileFound{index, profileViolation(ProfileDist, 2, nil, &segments)})
		}
		for position, item := range b.wire.Segments[index].Items {
			// An item without a known frame type gives none of the checks (PF-dist section 5).
			if item.Frame == nil || !item.Frame.typeKnown {
				continue
			}
			out = append(out, distFrameFailures(index, position, item.Frame, upto)...)
		}
	}
	return out
}

// distFrameFailures runs checks 3 to 5 of the profile dist on the frame at position of
// segment index, which is read from its envelope alone.
func distFrameFailures(segment, position int, frame *Frame, upto uint64) []profileFound {
	var out []profileFound
	if upto >= 3 && frame.DecodedLength > distDecodedCeiling {
		length := frame.DecodedLength
		out = append(out, profileFound{segment, profileViolation(ProfileDist, 3, uintPointer(uint64(position)), &length)})
	}
	if upto >= 4 {
		// The stored payload, the content element and the signatures element, in that order.
		for _, length := range [...]uint64{frame.storedSize, frame.contentSize, frame.signaturesSize} {
			if length > distStoredCeiling {
				out = append(out, profileFound{segment, profileViolation(ProfileDist, 4, uintPointer(uint64(position)), &length)})
				break
			}
		}
	}
	if upto >= 5 && (frame.Type == keysType || frame.Type == sealedType) {
		out = append(out, profileFound{segment, profileViolation(ProfileDist, 5, uintPointer(uint64(position)), nil)})
	}
	return out
}
