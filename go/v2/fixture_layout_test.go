// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
	"testing"
)

// itemEnds returns the end offset of every item that begins at offset 0 and follows the
// previous one, up to the first position where no item can be delimited.
func itemEnds(data []byte) []int {
	var ends []int
	for position := 0; position < len(data); {
		end, reason := itemEnd(data, position)
		if reason != "" {
			break
		}
		ends = append(ends, end)
		position = end
	}
	return ends
}

// requireFixtureLayout relates a derived segment to a corpus file by item layout; it accepts
// byte equality but does not require it. A file derived from the
// bytes of another corpus file keeps that file's opener and may equal the corpus file. A
// file that the writer produced declares registry version 3 (P2-15), so it cannot equal a
// corpus file of registry version 1. The test then reads the corpus file as reader input, a
// second generation file whose opener the reader accepts, and checks that the written bytes
// open under registry version 3 and have the item layout of the corpus file, so each frame
// the file holds is one the writer also produces. A corpus file that no reader delimits as
// a second generation file is related by item layout alone.
func requireFixtureLayout(t *testing.T, written, stored []byte) {
	t.Helper()
	requireLayout(t, written, stored, 3)
}

// requireDerivedLayout checks item layout, not byte equality, of a derived file against a corpus file. It relates a file that a test builds by editing either a writer's output or
// a registry 1 corpus file. Such a file keeps the opener of its source, so it may open under
// registry 1 or 3; the test checks that it reads as a second generation file with the item
// layout of the corpus file. Writer output is checked by requireFixtureLayout, which requires
// registry 3 (P2-15).
func requireDerivedLayout(t *testing.T, derived, stored []byte) {
	t.Helper()
	requireLayout(t, derived, stored, 1, 3)
}

// requireLayout checks that the bytes read as a second generation file that opens under one of
// the registries, and that their item layout equals the corpus file's.
func requireLayout(t *testing.T, written, stored []byte, registries ...uint64) {
	t.Helper()
	if bytes.Equal(written, stored) {
		return
	}
	output := ReadWire(written, DefaultReadCapacity())
	if output.Dispatch != SecondGeneration || len(output.Segments) == 0 {
		t.Fatalf("the derived bytes do not read as a second generation file:\n got % x", written)
	}
	if got := output.Segments[0].Opener.Registry; !slices.Contains(registries, got) {
		t.Fatalf("the derived bytes open under registry version %d, want one of %v", got, registries)
	}
	if fixture := ReadWire(stored, DefaultReadCapacity()); fixture.Dispatch == SecondGeneration && len(fixture.Segments) == 0 {
		t.Fatal("the corpus file reads as a second generation file with no segment")
	}
	if got, want := itemEnds(written), itemEnds(stored); !slices.Equal(got, want) {
		t.Fatalf("the item layout of the written segment differs from the corpus file:\n got %v\nwant %v", got, want)
	}
}

// readerInputOpener returns a segment that holds only a minimal opener of the given registry
// version, as reader input. A writer declares registry version 3 alone (P2-15), so a test that
// reads an opener of another version builds its bytes here.
func readerInputOpener(registry byte) *SegmentWriter {
	return segmentWriterFromHeader([]byte{0x87, 1, 2, registry, 1, 0x81, 1, 0x81, 1, 0x81, 1}, 0)
}
