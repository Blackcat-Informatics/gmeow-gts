// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// The frame types that the visibility of a fold counts: the clear suppress frame, whose
// hiding the fold applies, and the sealed frame, which hides its inner frame until it
// is opened (P8 section 7.2).
const (
	suppressVisibilityType = 7
	sealedVisibilityType   = 18
)

// visibility is the visibility state of the fold of the whole file (P7 section 1.3,
// VISIBILITY; P3 "The visible dataset and visibility"; python/src/gts/v2/content.py):
// `complete` when every suppress frame is folded and no sealed frame is unopened, otherwise
// `incomplete` with unfolded_suppress and unopened_sealed; in both tags
// unauthenticated_suppress counts the folded suppress frames that are not authenticated. A
// frame counts by its type alone, in a segment of every version and under every opener. A
// read that stopped counts the items before the stop, which it judges in full (P7 section 3.1).
func (b *resultBuild) visibility() Visibility {
	var out Visibility
	for ordinal, s := range b.wire.Segments {
		if s.headerOutcome() != openerReadable {
			// No frame of such a segment is folded, so each item that has one of the two
			// types counts (P7 section 3.3).
			for _, item := range s.Items {
				if item.Kind == UncheckedItem {
					out.countUnfolded(envelopedType(b.wire.data[item.Offset:item.End]), b.registry)
				}
			}
			continue
		}
		content := b.content.segments[ordinal]
		folded := make(map[int]struct{}, len(content.records))
		for _, record := range content.records {
			folded[record.location.position] = struct{}{}
		}
		authenticated := b.authenticate(ordinal).authenticated
		for position, item := range s.Items {
			if item.Frame == nil {
				continue
			}
			switch kind := b.kindOfFrame(item); {
			case kind == suppressVisibilityType:
				if _, ok := folded[position]; !ok {
					out.UnfoldedSuppress++
				} else if !authenticated[position] {
					out.UnauthenticatedSuppress++
				}
			case b.registry >= 2 && kind == sealedVisibilityType:
				if _, opaque := content.opaque[position]; opaque {
					// A sealed frame that the fold does not fold is not opened (P8 section 7.2).
					out.UnopenedSealed++
				} else if slices.Contains(s.foldedSuppressItems, position) && !authenticated[position] {
					// An inner suppress frame is authenticated exactly when its sealed frame is.
					out.UnauthenticatedSuppress++
				}
			}
		}
	}
	out.Complete = out.UnfoldedSuppress == 0 && out.UnopenedSealed == 0
	return out
}

// countUnfolded counts a frame of the given type that the fold does not fold. A reader of
// registry version 1 counts no sealed frame.
func (v *Visibility) countUnfolded(frameType, reader uint64) {
	switch {
	case frameType == suppressVisibilityType:
		v.UnfoldedSuppress++
	case reader >= 2 && frameType == sealedVisibilityType:
		v.UnopenedSealed++
	}
	v.Complete = v.UnfoldedSuppress == 0 && v.UnopenedSealed == 0
}

// envelopedType is the type of a complete item that is a frame, or 0. A frame has its type
// by the value of element 1 alone (P1 section 2.6), so no other field is read. Every type
// that the visibility counts takes one byte.
func envelopedType(body []byte) uint64 {
	if len(body) < 3 || body[0] != 0x8b || body[1] != 2 || body[2] > 0x17 {
		return 0
	}
	return uint64(body[2])
}
