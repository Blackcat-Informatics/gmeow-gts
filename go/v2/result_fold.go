// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// foldState is the fold_state of the frame at position of segment index (P7 section
// 1.3, FOLD): `opaque` with the reason that the precedence of P2 selects among those
// that apply, otherwise `not_content` for a commit, index or parity frame and
// otherwise `folded`.
func (b *resultBuild) foldState(index, position int) FoldRecord {
	if segment := b.content.segments[index]; segment != nil {
		if reason, opaque := segment.reasons[position]; opaque {
			return FoldRecord{Tag: FoldTagOpaque, Reason: reason}
		}
	}
	switch b.kindOfFrame(b.wire.Segments[index].Items[position]) {
	case commitType, indexType, parityType, snapshotType, certificationType, structuralIndexType, summaryType, statePageType, executableType, stringIndexType, sourceIndexType:
		return FoldRecord{Tag: FoldTagNotContent}
	}
	return FoldRecord{Tag: FoldTagFolded}
}
