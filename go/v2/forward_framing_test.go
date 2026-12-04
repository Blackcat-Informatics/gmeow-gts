// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"testing"
)

// A caller can reuse its chunk as soon as advance returns. Continuation uses the
// enclosure counts, unfinished head and remaining body kept by the framer.
func TestFragmentedItemBoundary(t *testing.T) {
	payload := bytes.Repeat([]byte{0xff}, 257)
	item := append([]byte{0xbf, 0x01, 0x5f, 0x59, 0x01, 0x01}, payload...)
	item = append(item, 0xff, 0x02, 0x98, 0x18)
	item = append(item, bytes.Repeat([]byte{0xc0, 0x00}, 24)...)
	item = append(item, 0xff)
	for _, c := range []struct {
		name      string
		data      []byte
		limit, at int
		reason    Reason
	}{
		{"nested-map", item, 4, len(item), ""},
		{"truncated", item[:len(item)-1], 4, len(item) - 1, TornTail},
		{"missing-map-value", []byte{0xbf, 0x01, 0xff, 0x00}, 8, 3, UndelimitableInput},
		{"wrong-string-chunk", []byte{0x5f, 0x7a, 0x00}, 1, 2, UndelimitableInput},
		{"depth-before-head", []byte{0x81, 0x81, 0x1b, 0x00}, 2, 3, NestingDepth},
		{"reserved-simple", []byte{0xf8, 0x02, 0x00}, 1, 2, UndelimitableInput},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, size := range []int{1, 2, 7, 64, len(c.data)} {
				var framer itemFramer
				var got Reason
				chunk := make([]byte, size)
				at := 0
				for at < len(c.data) {
					n := copy(chunk, c.data[at:])
					var used int
					used, got = framer.advance(chunk[:n], c.limit)
					at += used
					clear(chunk)
					if got != TornTail {
						break
					}
					if used != n {
						t.Fatalf("unconsumed fragment at %d", at)
					}
				}
				if at != c.at || got != c.reason {
					t.Fatalf("chunk %d: at %d reason %q, want %d and %q", size, at, got, c.at, c.reason)
				}
			}
		})
	}
}
