// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"os"
	"path/filepath"
	"testing"
)

// TestInnerItemDeterminism protects P8-32: the item that starts the plaintext of a
// sealed frame must be its own deterministic encoding, judged as the reference decoder
// judges it, so a head that is not the shortest, an indefinite length, a float that a
// shorter float holds and a map whose keys are out of order are not deterministic.
func TestInnerItemDeterminism(t *testing.T) {
	for _, c := range []struct {
		name string
		item []byte
		want bool
	}{
		{"shortest uint", []byte{0x18, 0x18}, true},
		{"uint in a longer head", []byte{0x19, 0x00, 0x18}, false},
		{"definite array", []byte{0x82, 0x01, 0x02}, true},
		{"indefinite array", []byte{0x9f, 0x01, 0xff}, false},
		{"half float", []byte{0xf9, 0x3c, 0x00}, true},
		{"single float that a half holds", []byte{0xfa, 0x3f, 0x80, 0x00, 0x00}, false},
		{"double float that a single holds", []byte{0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0}, false},
		{"double float that no shorter float holds", []byte{0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a}, true},
		{"map in key order", []byte{0xa2, 0x01, 0x00, 0x02, 0x00}, true},
		{"map out of key order", []byte{0xa2, 0x02, 0x00, 0x01, 0x00}, false},
	} {
		if got := deterministic(c.item); got != c.want {
			t.Errorf("%s: deterministic = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestInspectionOpensNoSealedFrame protects the contract of InspectWire: it releases
// each decoded payload, so it opens no sealed frame and attaches no finding of the
// opening to a frame.
func TestInspectionOpensNoSealedFrame(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P8", "p8-aead.bin"))
	if err != nil {
		t.Skip(err)
	}
	inspected := InspectWire(data, DefaultReadCapacity())
	var sealed int
	for _, segment := range inspected.Segments {
		for _, item := range segment.Items {
			if item.Frame == nil {
				continue
			}
			if item.Frame.Type == sealedType {
				sealed++
			}
			if len(item.Frame.Findings) != 0 {
				t.Errorf("frame of type %d carries the findings %v", item.Frame.Type, item.Frame.Findings)
			}
		}
		if len(segment.opening.inner) != 0 {
			t.Errorf("the inspection opened %d sealed frames", len(segment.opening.inner))
		}
	}
	if sealed == 0 {
		t.Fatal("the vector holds no sealed frame")
	}
}
