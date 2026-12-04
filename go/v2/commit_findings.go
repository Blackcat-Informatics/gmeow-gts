// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// commitFindings are the findings of the commits of segment index (P5, "The checks of
// a commit"; python/src/gts/v2/content.py, `_commits`), by the position of the frame
// that holds each: commit_count_mismatch and commit_root_mismatch at the commit that
// states a wrong claim, and uncommitted_tail at the first frame of the run of frames
// after the last valid commit, with the count of the run.
func (b *resultBuild) commitFindings(index int) map[int][]stepFinding {
	s := b.wire.Segments[index]
	if s.headerOutcome() != openerReadable {
		return nil
	}
	found := make(map[int][]stepFinding)
	var prefix prefixRange
	prefix.push(*s.Opener.ID)
	tailStart, tailCount := 0, uint64(0)
	lastCommit := -1
	for position, item := range s.Items {
		frame := item.Frame
		if frame == nil {
			continue
		}
		if frame.Type == commitType && frame.Malformed == "" && frame.contentWithinCapacity {
			check := prefix.checkCommit(item.Offset, frame.Content)
			if check.CountMismatch {
				found[position] = append(found[position], stepFinding{Finding{
					Code: FindingCommitCountMismatch, Position: uintPointer(uint64(position)),
					Count: uintPointer(check.ExpectedCount),
				}, 13})
			}
			if check.RootMismatch {
				found[position] = append(found[position], stepFinding{Finding{
					Code: FindingCommitRootMismatch, Position: uintPointer(uint64(position)),
				}, 13})
			}
			if !check.CountMismatch && !check.RootMismatch && frame.Link != Broken {
				lastCommit, tailCount = position, 0
			}
		}
		if frame.EffectiveID != nil {
			prefix.push(*frame.EffectiveID)
			if position != lastCommit && frame.Type != indexType {
				if tailCount == 0 {
					tailStart = position
				}
				tailCount++
			}
		}
	}
	if tailCount != 0 {
		found[tailStart] = append(found[tailStart], stepFinding{Finding{
			Code: FindingUncommittedTail, Position: uintPointer(uint64(tailStart)), Count: uintPointer(tailCount),
		}, 13})
	}
	return found
}
