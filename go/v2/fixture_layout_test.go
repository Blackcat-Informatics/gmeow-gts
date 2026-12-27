// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"testing"
)

// readerInputOpener returns a segment that holds only a minimal opener of the given registry
// version, as reader input. A writer declares registry version 3 alone (P2-15), so a test that
// builds bytes under an opener of another version starts here.
func readerInputOpener(registry byte) *SegmentWriter {
	return segmentWriterFromHeader([]byte{0x87, 1, 2, registry, 1, 0x81, 1, 0x81, 1, 0x81, 1}, 0)
}

// ReaderInputSegment returns a segment whose opener holds the header fields of options under the
// given registry version, as reader input.
func ReaderInputSegment(t *testing.T, registry byte, options SegmentOptions) *SegmentWriter {
	t.Helper()
	writer, err := NewSegmentWriter(options)
	if err != nil {
		t.Fatal(err)
	}
	header := writer.Bytes()
	header[3] = registry
	return segmentWriterFromHeader(header, writer.ordinal)
}

// requireWrittenBytes judges, byte for byte, what build writes into a segment. Each corpus file
// in stored is reader input of registry version 1, so build on a registry 1 reader input segment
// must equal it. Build on a new writer must equal build on a registry 3 reader input segment, and
// its opener must declare registry version 3 (P2-15).
func requireWrittenBytes(t *testing.T, build func(*SegmentWriter) []byte, stored ...[]byte) {
	t.Helper()
	input := build(readerInputOpener(1))
	for _, want := range stored {
		if !bytes.Equal(input, want) {
			t.Fatalf("the registry 1 segment differs from the stored file:\n got % x\nwant % x", input, want)
		}
	}
	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	written := build(writer)
	if written[3] != 3 {
		t.Fatalf("the written opener declares registry version %d, want 3", written[3])
	}
	if want := build(readerInputOpener(3)); !bytes.Equal(written, want) {
		t.Fatalf("the written segment differs from the segment under a registry 3 opener:\n got % x\nwant % x", written, want)
	}
}
