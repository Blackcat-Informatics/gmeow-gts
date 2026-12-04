// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// segmentContentDigest is the content_digest of the own fold of segment index (P7
// section 1.2; P3 "The content digest"): the digest of the canonical line sequence that
// the L1 run of the fold gave, and `absent` (nil) when the labelling of the fold was
// refused, when a row, a binding or an entry of the fold was held, when the opener is
// not readable, when a read of the input failed and when the read stopped at items_per_read.
func (b *resultBuild) segmentContentDigest(index int) *Digest {
	if b.inputs.ReadFailure != nil {
		return nil
	}
	if run := b.labels.own[index]; run != nil {
		return run.digest
	}
	return nil
}

// fileContentDigest is the content_digest of the fold of the whole file (P7 section
// 1.2): the digest of the L1 run of the fold, which is the digest of the empty sequence
// for a file whose every segment is not readable, and `absent` in the cases of
// segmentContentDigest, when the file has no segment and when a read of the input failed.
func (b *resultBuild) fileContentDigest() *Digest {
	if b.inputs.ReadFailure != nil {
		return nil
	}
	if run := b.labels.file; run != nil {
		return run.digest
	}
	return nil
}
