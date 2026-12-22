// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"reflect"
	"slices"
	"testing"
)

// TestTransparentFrameWithABrokenLink reads one frame that states transparent and
// whose identifier is damaged. A broken link makes only an ordinary frame opaque (P7
// section 1.3), so a state page keeps not_content. A type that registry version 3
// makes ordinary breaks its envelope (P1-35), whatever its link.
func TestTransparentFrameWithABrokenLink(t *testing.T) {
	header := []byte{0x87, 1, 2, 3, 1, 0x81, 1, 0x81, 1, 0x81, 1}
	page := appendByteString([]byte{0x86, 1}, make([]byte, 32))
	page = append(appendByteString(append(page, 0x82, 0x82, 1), make([]byte, 32)), 1, 1, 1, 1)
	malformed := FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueMalformed}
	for _, c := range []struct {
		name    string
		kind    uint64
		content []byte
		fold    FoldRecord
		want    [2]uint64
	}{
		{"state page", statePageType, page, FoldRecord{Tag: FoldTagNotContent}, [2]uint64{uint64(FindingChainBreak), 0}},
		{"snapshot", 19, []byte{0x80}, malformed, [2]uint64{uint64(FindingMalformedValue), uint64(ReasonForbiddenCombination)}},
		{"certification", 20, []byte{0x80}, malformed, [2]uint64{uint64(FindingMalformedValue), uint64(ReasonForbiddenCombination)}},
	} {
		payload := []byte{0x80}
		identity := append(appendHead(nil, 0, c.kind), boolByte(false), boolByte(true))
		identity = append(append(identity, c.content...), byte(len(payload)))
		digest := hash("gts2 payload", payload)
		identity = appendByteString(identity, digest[:])
		id := frameID(hash("gts2 header", header), identity)
		id[31] ^= 1
		data := slices.Concat(header, []byte{0x8b, 2}, identity, []byte{0x81, 1})
		data = append(appendByteString(appendByteString(data, payload), id[:]), 0x80)
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion = 3
		for access, observe := range map[string]func(context.Context, []byte, ReadCapacity, int) (snapshotObservation, error){
			"whole": observeSnapshotWhole, "forward": observeSnapshotForward,
		} {
			t.Run(c.name+"/"+access, func(t *testing.T) {
				observed, err := observe(t.Context(), data, capacity, 0)
				if err != nil {
					t.Fatal(err)
				}
				frame := observed.result.File.Segments[0].Frames[0]
				if frame.Fold != c.fold {
					t.Errorf("fold state %+v, want %+v", frame.Fold, c.fold)
				}
				var got [][2]uint64
				for _, f := range frame.Findings {
					got = append(got, [2]uint64{uint64(f.Code), uint64(f.Reason)})
				}
				if !reflect.DeepEqual(got, [][2]uint64{c.want}) {
					t.Errorf("findings %v, want %v", got, c.want)
				}
			})
		}
	}
}
