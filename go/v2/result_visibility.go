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
// `complete` when every suppress frame that passes the envelope test is folded and no
// sealed frame is unopened, otherwise `incomplete` with unfolded_suppress and
// unopened_sealed; in both tags unauthenticated_suppress counts the folded suppress
// frames that are not authenticated. A read that stopped at items_per_read, or that has
// no segment, makes no count: the state is `complete` with no unauthenticated frame.
func (b *resultBuild) visibility() Visibility {
	if len(b.wire.Segments) == 0 || b.wire.Stop == ItemLimit || b.wire.Stop == NestingDepth {
		return Visibility{Complete: true}
	}
	var out Visibility
	for ordinal, s := range b.wire.Segments {
		if s.headerOutcome() != openerReadable {
			// Nothing else of such a segment is judged, but the items that pass the
			// envelope test as a suppress frame, or as a sealed frame for a reader of
			// registry version 2, are frames that are not folded (P7 section 3.3).
			for _, item := range s.Items {
				kind, ok := b.envelopeType(item)
				if !ok {
					continue
				}
				switch {
				case kind == suppressVisibilityType:
					out.UnfoldedSuppress++
				case b.registry >= 2 && kind == sealedVisibilityType:
					out.UnopenedSealed++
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

// envelopeType returns the frame_type of an item of a segment whose opener is not
// readable, and whether the item is a frame whose envelope holds with a known type: the
// segment's items are kept unchecked and carry no frame, so the item is classified and
// its envelope read again (P1 "The frame envelope").
func (b *resultBuild) envelopeType(item Item) (uint64, bool) {
	if item.Kind != UncheckedItem {
		return 0, false
	}
	body := b.wire.data[item.Offset:item.End]
	if classifyItem(body, true, snapshotUnregistered).Kind != FrameItem {
		return 0, false
	}
	// With no readable opener, apply the permissive envelope test for a
	// segment newer than the registry 1 framing grammar (P1 §2.7).
	fields := decodeFrame(body, 2, 1, 0)
	if !envelopeHolds(&fields.Frame) || !fields.typeKnown {
		return 0, false
	}
	return fields.Type, true
}
