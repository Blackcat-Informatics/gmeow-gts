// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// The finding lists of a read (P7 section 1.4): each finding stands in the one list
// that 1.4 assigns and each list is sorted by the number of the step of the procedure
// that produced it, then by position, then by encoding. The findings of the wire
// domains are produced by wire_findings_build.go; the findings of the content fold
// are those of the content read (fold_read.go), merged by the caller; those of the
// profile checks (profile.go) stand at the step PROFILE CHECKS, step 21.

// contentFindingsAt lists the findings of the content fold that stand at the given
// segment (-1 for the file) and position (-1 for none).
func (b *resultBuild) contentFindingsAt(segment, position int) []Finding {
	return slices.Concat(b.content.placed()[[2]int{segment, position}], b.profileFindingsAt(segment, position))
}

// fileFindings are the findings of the content fold that stand in the file.
func (b *resultBuild) fileFindings() []Finding { return b.contentFindingsAt(-1, -1) }

// segmentFindings are the findings of the content fold of segment index that no frame
// holds.
func (b *resultBuild) segmentFindings(index int) []Finding {
	return slices.Concat(b.contentFindingsAt(index, -1), b.unframedFindings(index))
}

// frameFindings are the findings of the content fold at the frame at position of
// segment index.
func (b *resultBuild) frameFindings(index, position int) []Finding {
	return b.contentFindingsAt(index, position)
}

// sealedFindings are the findings that the opening of the sealed frames of segment index
// attached to the frame at position (P8 section 3.4 and 7.2); each stands at step 11 of
// the procedure of P7 section 3, CONTENT, whatever its code and reason.
func (b *resultBuild) sealedFindings(index, position int) []stepFinding {
	frame := b.wire.Segments[index].Items[position].Frame
	out := make([]stepFinding, len(frame.Findings))
	for at, finding := range frame.Findings {
		out[at] = stepFinding{finding, sealedFindingStep}
	}
	return keyResolutionFindings(out, position, frame.KeyResolution)
}

func keyResolutionFindings(out []stepFinding, position int, resolution *KeyResolution) []stepFinding {
	if resolution != nil {
		note := func(f Finding) {
			f.Position = uintPointer(uint64(position))
			out = append(out, stepFinding{f, sealedFindingStep})
		}
		for range resolution.UnwrapFailures {
			note(Finding{Code: FindingUnwrapFailed})
		}
		switch resolution.Status {
		case KeyConflict:
			note(Finding{Code: FindingKeyConflict})
		case KeyNotHeld:
			note(Finding{Code: FindingSegmentKeyMissing, Count: uintPointer(resolution.SealedFrames)})
		}
	}
	return out
}

// sealedFindingStep is the step of the procedure that produces every finding of an
// opened sealed frame: CONTENT (P7 section 1.4 and 3.6).
const sealedFindingStep = 11
