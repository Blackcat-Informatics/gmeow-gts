// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestForwardJudgesSnapshotAndCertification holds the forward read of the registry 3
// snapshot (19) and certification (20) frame types to the whole read: the same payload
// check, fold state and findings for every frame. The publication file carries valid and
// refused snapshot frames; the P11 files carry certification frames.
func TestForwardJudgesSnapshotAndCertification(t *testing.T) {
	limits := corpusCapacity{
		StoredBytesPerFrame: 1 << 26, DecodedBytesPerFrame: 1 << 26, LabellingUnits: 1<<64 - 1,
		CryptographicUnits: 1 << 20, LabelledLines: 1 << 26, DecodedBytesPerRead: 1 << 36,
		ItemsPerRead: 1 << 26, RebuiltBytesPerRead: 1 << 36, FormedBytesPerRead: 1 << 36,
		LabelledBytesPerRead: 1 << 37,
	}
	for _, c := range []struct {
		file    string
		frameTy uint64
	}{
		{"P10/snapshot-publication/standalone.bin", 19},
		{"P11/archival-ml-signature.bin", 20},
		{"P11/archival-3-rotation.gts", 20},
	} {
		t.Run(filepath.Base(c.file), func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", c.file))
			if err != nil {
				t.Fatal(err)
			}
			whole, forward := limits, limits
			whole.Access, forward.Access = "whole", "forward"
			want := readAt(t, data, whole, 3, ReadInputs{})
			got := readAt(t, data, forward, 3, ReadInputs{})
			judged := 0
			for i, segment := range want.File.Segments {
				for j, frame := range segment.Frames {
					other := got.File.Segments[i].Frames[j]
					if frame.FrameType == nil || other.FrameType == nil || *frame.FrameType != *other.FrameType {
						t.Fatalf("segment %d frame %d: frame types differ", i, j)
					}
					if *frame.FrameType == c.frameTy {
						judged++
					}
					if judgement(frame) != judgement(other) {
						t.Errorf("segment %d frame %d: whole %+v, forward %+v", i, j, frame, other)
					}
				}
			}
			if judged == 0 {
				t.Fatalf("no frame of type %d in %s", c.frameTy, c.file)
			}
		})
	}
}

// judgement renders what a read decided about a frame, with its findings encoded.
func judgement(frame FrameResult) string {
	var findings []byte
	for _, note := range frame.Findings {
		findings = append(findings, note.Encode()...)
	}
	return fmt.Sprintf("%d %d %d %+v %+v %x", frame.Position, frame.Offset, frame.Length, frame.Payload, frame.Fold, findings)
}
