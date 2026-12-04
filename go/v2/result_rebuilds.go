// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// rebuilds lists the rebuild_result of each declaration of the frame at position of
// segment index that P4 charges ("The total rebuilt length": a recipe or value frame,
// a recipe or value member of a pack or of an opened sealed pack), in the order of
// the charges; empty for every other frame and for a frame that is not folded.
func (b *resultBuild) rebuilds(index, position int) []RebuildResult {
	blobs := b.content().blobs[index]
	if blobs == nil {
		return nil
	}
	var out []RebuildResult
	for _, charged := range blobs.rebuilds {
		if charged.location.position != position {
			continue
		}
		result := RebuildResult{}
		if charged.location.hasMember {
			member := uint64(charged.location.member)
			result.Member = &member
		}
		switch charged.outcome.kind {
		case rebuildVerified:
			result.State = RebuildState{Tag: RebuildTagVerified}
		case rebuildIncomplete:
			result.State = RebuildState{Tag: RebuildTagIncomplete, Reason: charged.outcome.reason}
		default:
			result.State = RebuildState{Tag: RebuildTagRefused}
		}
		out = append(out, result)
	}
	return out
}
