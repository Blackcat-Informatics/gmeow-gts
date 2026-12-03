// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
	"testing"
)

// TestParityCraftedFilesAreDerivedFromTheEncoder rebuilds 10 P6 input files, each a written
// segment, from the writer and the parity encoder of parity_encoder_test.go: cov-transparent-between,
// auth-transparent-never, auth-tail, sig-transparent-signature, parity-transparent-not-bool-signed,
// auth-canonical-end, sig-resumed-frame-anchor-true, sig-detached-frame,
// sig-commit-after-detached-frame and sig-two-after-detached-frame. The ordinary frames (type,
// content record and payload) of every file are declared inputs, taken from the stored file; its
// parity frames, signatures, commits, identifiers and closing items are computed. The signer is
// the key of seed 00..1f. The last four files hold the byte ff after the first frame, a damaged
// region that the parity frame ends, so it is part of the stream that frame covers. Other
// declared inputs are named at each file.
func TestParityCraftedFilesAreDerivedFromTheEncoder(t *testing.T) {
	_, key := recoveredKeys()
	signer := key
	newWriter := func(t *testing.T) *SegmentWriter {
		t.Helper()
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return writer
	}
	appendFrame := func(t *testing.T, w *SegmentWriter, frame frameSpan) {
		t.Helper()
		if _, err := w.Append(frame.frameType, frame.content, frame.payload); err != nil {
			t.Fatal(err)
		}
	}
	appendSigned := func(t *testing.T, w *SegmentWriter, frame frameSpan) {
		t.Helper()
		if _, err := w.AppendSignedWith(frame.frameType, frame.content, frame.payload, signer); err != nil {
			t.Fatal(err)
		}
	}
	commitSigned := func(t *testing.T, w *SegmentWriter) {
		t.Helper()
		if _, err := w.CommitSignedWith(signer); err != nil {
			t.Fatal(err)
		}
	}
	// parityOverAll writes the parity frame of the whole stream written so far.
	parityOverAll := func(t *testing.T, w *SegmentWriter, sign func(Digest) ([]byte, error)) {
		t.Helper()
		stream := w.Bytes()
		appendParityFrame(t, w, stream, 0, uint64(len(stream)), w.Head(), sign)
	}

	t.Run("cov-transparent-between.bin and auth-transparent-never.bin", func(t *testing.T) {
		// A frame, the parity frame of the stream so far, then a signed frame (cov) or a signed
		// commit (auth).
		frames := storedFrames(t, vectorBytes(t, "cov-transparent-between.bin"))
		cov := newWriter(t)
		appendFrame(t, cov, frames[0])
		parityOverAll(t, cov, nil)
		appendSigned(t, cov, frames[2])
		compareDerived(t, cov.Bytes(), "cov-transparent-between.bin")

		auth := newWriter(t)
		appendFrame(t, auth, frames[0])
		parityOverAll(t, auth, nil)
		commitSigned(t, auth)
		compareDerived(t, auth.Bytes(), "auth-transparent-never.bin")
	})
	t.Run("auth-tail.bin", func(t *testing.T) {
		// A frame, a signed commit, then a frame after the last signed frame. No parity frame.
		frames := storedFrames(t, vectorBytes(t, "auth-tail.bin"))
		writer := newWriter(t)
		appendFrame(t, writer, frames[0])
		commitSigned(t, writer)
		appendFrame(t, writer, frames[2])
		compareDerived(t, writer.Bytes(), "auth-tail.bin")
	})
	t.Run("sig-transparent-signature.bin", func(t *testing.T) {
		// A frame, an unsigned commit, an index frame and a parity frame over the stream that
		// carries one signature by the signer. The format gives this frame no subject (P6 section
		// 6.2) and no reader verifies its signature (P6-3). The stored value signs the subject
		// with the zero digest as opener and as frame: a declared input chosen to match the
		// stored file. The writer's signing entry refuses a parity frame, so the
		// frame is written through the writer's append.
		frames := storedFrames(t, vectorBytes(t, "sig-transparent-signature.bin"))
		writer := newWriter(t)
		appendFrame(t, writer, frames[0])
		if _, err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		appendFrame(t, writer, frames[2])
		sign := func(Digest) ([]byte, error) {
			// A transparent frame has no subject. Its malformed signature
			// list carries a fixed 64-byte string under the composite code.
			record := SignatureRecord{
				Algorithm: CompositeAlgorithm, KeyID: mustDigest(t, grammarKeyID),
				Value: mustHex(t, "b1e0fcd59b1bab3b29dad72304c646019057cb10181e71a93e471b343781ff92967a9ff870c2038e7b46d9302be30d1f244e6b9228f6385823e94c6416014509"),
			}
			return slices.Concat(arrayHead(1), encodeSignatureRecord(record)), nil
		}
		parityOverAll(t, writer, sign)
		compareDerived(t, writer.Bytes(), "sig-transparent-signature.bin")
	})
	t.Run("parity-transparent-not-bool-signed.bin", func(t *testing.T) {
		// The segment of sig-transparent-signature under a header of registry version 2, its
		// last frame a parity frame written with its record of algorithm 1 under the key
		// identifier 00 01 .. 1f and a value of 64 zero bytes (declared inputs). The byte of its
		// transparent element is then replaced by f7, the simple value undefined, in place of a
		// bool, after the identifier is computed: the frame is ordinary and its stored identifier
		// is not recomputed.
		frames := storedFrames(t, vectorBytes(t, "parity-transparent-not-bool-signed.bin"))
		header := newWriter(t).Bytes()
		header[3] = 2
		writer := segmentWriterFromHeader(header, 0)
		appendFrame(t, writer, frames[0])
		if _, err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		appendFrame(t, writer, frames[2])

		keyID := make([]byte, 32)
		for i := range keyID {
			keyID[i] = byte(i)
		}
		var held Digest
		copy(held[:], keyID)
		signatures := slices.Concat(arrayHead(1), encodeSignatureRecord(SignatureRecord{Algorithm: CompositeAlgorithm, KeyID: held, Value: make([]byte, 64)}))
		start := len(writer.Bytes())
		parityOverAll(t, writer, func(Digest) ([]byte, error) { return signatures, nil })
		written := writer.Bytes()
		// The frame is written as a parity frame: type 0x10, critical f4, transparent f5.
		if !bytes.Equal(written[start+2:start+5], []byte{0x10, 0xf4, 0xf5}) {
			t.Fatalf("the frame does not begin with its type, critical and transparent: % x", written[start:start+5])
		}
		written[start+4] = 0xf7
		compareDerived(t, written, "parity-transparent-not-bool-signed.bin")
	})
	t.Run("auth-canonical-end.bin", func(t *testing.T) {
		// The canonical file of P7 section 7.5: a canonical header, four frames, a signed commit,
		// an index frame, the parity frame of the final span after the index, the offsets item
		// and the locator.
		data := vectorBytes(t, "auth-canonical-end.bin")
		frames, _ := storedFramesBeforeClosing(t, data)
		writer, err := NewSegmentWriter(SegmentOptions{Canonical: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, frame := range frames[:4] {
			appendFrame(t, writer, frame)
		}
		commitSigned(t, writer)
		appendFrame(t, writer, frames[5])
		parityOverAll(t, writer, nil)
		if err := writer.WriteOffsets(); err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteLocator(); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, writer.Bytes(), "auth-canonical-end.bin")
	})

	// The four detached-frame files. The segment is a first frame, the byte ff, the parity frame
	// over the stream through that byte, and the frames that follow it, whose predecessor is the
	// anchor of the parity frame. The anchor is the identifier of the first frame of
	// sig-resumed-frame-anchor-true; in the other three files the first frame differs, so the
	// anchor is not the identifier of the frame before the damaged region.
	resumedData := vectorBytes(t, "sig-resumed-frame-anchor-true.bin")
	resumedFirst, resumedEnd := storedFramesBeforeClosing(t, resumedData)
	build := func(t *testing.T, first frameSpan, anchor *Digest) (*SegmentWriter, Digest) {
		t.Helper()
		writer := newWriter(t)
		appendFrame(t, writer, first)
		frameID := writer.Head()
		if anchor == nil {
			anchor = &frameID
		}
		writer.data = append(writer.data, 0xff)
		stream := writer.Bytes()
		// Reading resumes at the parity frame, whose predecessor is its anchor (P1 section 3.4).
		writer.head = *anchor
		appendParityFrame(t, writer, stream, 0, uint64(len(stream)), *anchor, nil)
		return writer, frameID
	}
	_, resumedAnchor := build(t, resumedFirst[0], nil)
	after := func(t *testing.T, name string) (frameSpan, []frameSpan) {
		t.Helper()
		data := vectorBytes(t, name)
		first, end := storedFramesBeforeClosing(t, data)
		later, _ := storedFramesFrom(t, data, end+1)
		return first[0], later[1:]
	}

	t.Run("sig-resumed-frame-anchor-true.bin", func(t *testing.T) {
		writer, _ := build(t, resumedFirst[0], nil)
		later, _ := storedFramesFrom(t, resumedData, resumedEnd+1)
		appendSigned(t, writer, later[1])
		compareDerived(t, writer.Bytes(), "sig-resumed-frame-anchor-true.bin")
	})
	t.Run("sig-detached-frame.bin", func(t *testing.T) {
		first, later := after(t, "sig-detached-frame.bin")
		writer, _ := build(t, first, &resumedAnchor)
		appendSigned(t, writer, later[0])
		compareDerived(t, writer.Bytes(), "sig-detached-frame.bin")
	})
	t.Run("sig-commit-after-detached-frame.bin", func(t *testing.T) {
		first, later := after(t, "sig-commit-after-detached-frame.bin")
		writer, _ := build(t, first, &resumedAnchor)
		appendFrame(t, writer, later[0])
		commitSigned(t, writer)
		compareDerived(t, writer.Bytes(), "sig-commit-after-detached-frame.bin")
	})
	t.Run("sig-two-after-detached-frame.bin", func(t *testing.T) {
		first, later := after(t, "sig-two-after-detached-frame.bin")
		writer, _ := build(t, first, &resumedAnchor)
		appendSigned(t, writer, later[0])
		appendSigned(t, writer, later[1])
		compareDerived(t, writer.Bytes(), "sig-two-after-detached-frame.bin")
	})
}
