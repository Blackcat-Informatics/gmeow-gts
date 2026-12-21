// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"testing"
)

// A summary frame of a registry-3 file arrives alone in a forward read (P7 3.7: a summary,
// string index or source index delivers its frame arrival alone), so the forward reader
// delivers it instead of refusing the read.
func TestForwardReadDeliversSummaryFrameArrival(t *testing.T) {
	writer, err := NewStructuralSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The public Append refuses types above parity; this test writes the registry-3 frame through the same unexported path.
	if _, err := writer.append(22, []byte{0x80}, []byte{0x80}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.AppendStructuralIndex(); err != nil {
		t.Fatal(err)
	}
	data, err := writer.Finish()
	if err != nil {
		t.Fatal(err)
	}
	capacity := DefaultReadCapacity()
	capacity.Access, capacity.RegistryVersion = AccessForward, 3
	reader, history, err := NewForwardReader(context.Background(), capacity, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	for at := 0; at < len(data); {
		n := min(len(data)-at, 97)
		if consumed, err := reader.Feed(data[at:at+n], history); err != nil || consumed != n {
			t.Fatalf("feed at %d: %d of %d, %v", at, consumed, n, err)
		}
		at += n
	}
	point, err := reader.Point(true, history)
	if err != nil {
		t.Fatal(err)
	}
	var delivered bool
	for _, segment := range point.Result.File.Segments {
		for _, frame := range segment.Frames {
			delivered = delivered || (frame.FrameType != nil && *frame.FrameType == 22)
		}
	}
	if !delivered {
		t.Fatal("the summary frame was not delivered by the forward read")
	}
}
