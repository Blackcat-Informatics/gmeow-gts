// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// fileEnd is the `end` of the file result: the first value of the list of P7 section
// 1.2 that holds, computed from the results of the read alone (P7-79).
//
// The finding conditions of that list are decided by the wire observations that
// produce those findings: the walk that stopped at items_per_read, a read failure,
// bytes that cannot be delimited and run to the end of the input, or an item that the
// input ends inside. A torn_tail that ends at an accepted resync item is a framing
// gap of a segment and is no stop.
func (b *resultBuild) fileEnd() FileEnd {
	switch {
	case b.wire.Stop == ItemLimit || b.inputs.ReadFailure != nil:
		return EndNotRead
	case b.wire.Stop == UndelimitableInput:
		return EndUndelimitable
	case b.wire.Stop == TornTail:
		return EndTorn
	case len(b.wire.Segments) == 0:
		return EndNoCommit
	}
	last := b.wire.Segments[len(b.wire.Segments)-1]
	if last.headerOutcome() != openerReadable {
		return EndNoCommit
	}
	valid := last.CheckCommits().ValidCommits
	if len(valid) == 0 {
		return EndNoCommit
	}
	commit := valid[len(valid)-1]
	for _, item := range last.Items[commit+1:] {
		frame := item.Frame
		switch {
		case frame != nil && !frame.Transparent && frame.Type != indexType:
			return EndAfterCommit
		case frame == nil && (item.Kind == OpaqueItem || item.Kind == DamagedRegion || item.Kind == UncheckedItem):
			return EndAfterCommit
		}
	}
	if b.commitAuthenticates(last, commit) {
		return EndAtAuthenticatedCommit
	}
	return EndAtValidCommit
}

// commitAuthenticates reports whether the commit at position of the segment carries
// an authenticating signature (P6 "Authentication"): a signature that verifies under
// a trusted key.
func (b *resultBuild) commitAuthenticates(s Segment, position int) bool {
	frame := s.Items[position].Frame
	return slices.ContainsFunc(frame.Signatures, func(signature SignatureResult) bool {
		return signature.Status == SignatureValid && slices.Contains(b.wire.trusted, signature.KeyID)
	})
}
