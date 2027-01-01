// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"slices"
	"testing"
)

// suppressSegment is a segment of the given registry version whose frames are
// verified suppress frames with the given content and payload.
func suppressSegment(registry uint64, frames ...[2][]byte) Segment {
	id := Digest{1}
	segment := Segment{
		Opener: Opener{Registry: registry, HashAlgorithm: 1, ID: &id},
		Items:  []Item{{Kind: HeaderItem}},
	}
	for _, frame := range frames {
		effective := Digest{byte(len(segment.Items) + 1)}
		segment.Items = append(segment.Items, Item{Kind: FrameItem, Frame: &Frame{
			Type: suppressType, Critical: true, Link: Linked, EffectiveID: &effective,
			Content: frame[0], Payload: Payload{State: Verified, Decoded: frame[1]},
		}})
	}
	return segment
}

var (
	// entryTerm is the entry [1, [1, 0]]: the term with id 0.
	entryTerm = []byte{0x82, 0x01, 0x82, 0x01, 0x00}
	// entryUnknown is an entry whose tag 9 is outside the registry.
	entryUnknown = []byte{0x82, 0x09, 0x00}
	// entryBadLeaf is a term entry whose leaf holds a byte string for its id.
	entryBadLeaf = []byte{0x82, 0x01, 0x82, 0x01, 0x40}
)

func payloadOf(entries ...[]byte) []byte {
	payload := []byte{0x80 | byte(len(entries))}
	for _, entry := range entries {
		payload = append(payload, entry...)
	}
	return payload
}

func contentOf(count byte) []byte { return []byte{0x81, count} }

// TestUnknownSuppressValueStopsTheFold protects P2-59 and P2-62 for a suppress
// frame: in a segment above registry version 2, a first violation in byte order
// that is an unknown entry tag stops the fold, so a later valid suppress frame is
// not folded; at registry version 2 the same tag is malformed and the fold goes
// on; a malformed value before the unknown tag decides as malformed.
func TestUnknownSuppressValueStopsTheFold(t *testing.T) {
	unknown := [2][]byte{contentOf(2), payloadOf(entryTerm, entryUnknown)}
	valid := [2][]byte{contentOf(1), payloadOf(entryTerm)}
	folded := func(segment Segment, registry uint64) []int {
		c := DefaultReadCapacity()
		c.RegistryVersion = registry
		return segment.foldedSuppress(sealKeys{}, &payloadBudget{capacity: c}, map[[32]byte]int{}, &wireSignatureBudget{})
	}
	if got := folded(suppressSegment(3, unknown, valid), 2); len(got) != 0 {
		t.Errorf("above registry 2: folded %v, want none after the stop", got)
	}
	if got := folded(suppressSegment(2, unknown, valid), 2); !slices.Equal(got, []int{2}) {
		t.Errorf("at registry 2: folded %v, want the second frame", got)
	}
	if got := suppressSegment(3).judgeSuppress(contentOf(2), payloadOf(entryBadLeaf, entryUnknown), 2); got != suppressMalformed {
		t.Errorf("malformed value before the unknown tag: verdict %d, want malformed", got)
	}
	if got := folded(suppressSegment(3, valid, valid), 2); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("valid frames above registry 2: folded %v, want both", got)
	}
	// An external frame that names a hash algorithm above registry version 2.
	external := slices.Concat([]byte{0x83, 0x82, 2, 0x58, 0x20}, make([]byte, 32), []byte{0, 0x81, 1})
	for version, want := range map[uint64][]int{2: {2}, 3: nil} {
		stopping := suppressSegment(version, [2][]byte{external, nil}, valid)
		stopping.Items[1].Frame.Type = externalFrameType
		if got := folded(stopping, 2); !slices.Equal(got, want) {
			t.Errorf("after an unknown algorithm at registry %d: folded %v, want %v", version, got, want)
		}
	}
	segment := suppressSegment(2, valid, valid)
	segment.Items[1].Frame.Type = sealedType
	if got := folded(segment, 1); len(got) != 0 {
		t.Fatalf("registry 1 folded past an unknown critical sealed frame: %v", got)
	}
	if got := folded(segment, 2); !slices.Equal(got, []int{2}) {
		t.Fatalf("registry 2 lost the clear suppress following an unopened seal: %v", got)
	}

}
