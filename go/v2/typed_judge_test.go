// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"testing"
)

// A typed failure decided before the first item deeper than the nesting limit
// stands for every frame type that holds CBOR (P1 6.3a, "Shallow findings"); a
// payload that is well formed up to that item has none.
func TestTypedFailureBeforeTheRefusedItemStandsForEveryCborType(t *testing.T) {
	chain := append(bytes.Repeat([]byte{0x81}, nestingLimit-1), 0)
	digest := append([]byte{0x58, 0x20}, make([]byte, 32)...)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	cases := []struct {
		name    string
		frame   uint64
		content []byte
		payload []byte
		offset  int
	}{
		{"reifier rows", 3, []byte{0x82, 1, 1}, join([]byte{0x83, 0x81, 0x80}, chain, []byte{0x80}), 2},
		{"annotation rows", 4, []byte{0x82, 1, 1}, join([]byte{0x85, 0x81, 0x80}, chain, []byte{0x80, 0x80, 0x80}), 2},
		{"empty graphs", 5, []byte{0x81, 1}, join([]byte{0x81, 0x82, 0x60}, chain), 2},
		{"recipe entries", 10, join([]byte{0x84}, digest, []byte{2, 0x81, 1, 2}), join([]byte{0x82, 0x80}, chain), 1},
		{"value entries", 11, join([]byte{0x83}, digest, []byte{1, 1}), join([]byte{0x82, 0x80}, chain), 1},
		{"pack directory", 13, []byte{0x82, 1, 0}, join([]byte{0x82, 0x81, 0x80}, chain), 2},
		{"suppress content", suppressType, []byte{0x80}, join([]byte{0x81}, chain), 0},
		{"snapshot content", snapshotType, []byte{0x81, 0}, join([]byte{0x82, 1}, chain), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			refusal, deep := firstDeepOffset(tc.payload, nestingLimit)
			if !deep {
				t.Fatal("the payload does not nest deeper than the limit")
			}
			failure := firstTypedFailure(tc.frame, tc.content, tc.payload, refusal, 3, 3)
			if failure == nil || failure.Reason != WrongLength && failure.Reason != WrongType || failure.Offset != tc.offset {
				t.Fatalf("failure = %+v, want a failure at payload byte %d", failure, tc.offset)
			}
		})
	}
	// Well formed up to the refused item: the grammar needs bytes at or after it.
	sound := append([]byte{0x84, 0x80, 0x80, 0x80}, chain...)
	if failure := firstTypedFailure(2, []byte{0x82, 1, 1}, sound, 4, 3, 3); failure != nil {
		t.Fatalf("failure = %+v, want none before the refused item", failure)
	}
}
