// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"slices"
	"testing"
)

// The grammar cases use fixed, deliberately short field values.
const grammarKeyID = "0b79463c662fe28d890dfbe7b32d86575c87ea6caa17891d3b37cbbffc3b905c"

func TestCraftedSignatureFilesAreDerivedFromWrittenSegments(t *testing.T) {
	_, key := recoveredKeys()
	honest := vectorBytes(t, "auth-all.bin")
	signed := KeyIdentifier(CompositeAlgorithm, key.PublicKey())
	value := signatureValueAfter(t, honest, signatureRecordPrefix(signed))

	// A held key whose identifier the record names in place of the signer's; the value is left
	// as written.
	relabel := func(t *testing.T, data []byte, from, to Digest) []byte {
		return replaceOnce(t, data, append([]byte{0x58, 0x20}, from[:]...), append([]byte{0x58, 0x20}, to[:]...))
	}
	t.Run("proc-mismatch-before-length.bin", func(t *testing.T) {
		// The signer's record with a value of 10 zero bytes in place of the signature.
		short := encodeSignatureRecord(SignatureRecord{Algorithm: CompositeAlgorithm, KeyID: signed, Value: make([]byte, 10)})
		compareDerived(t, replaceOnce(t, honest, slices.Concat(signatureRecordPrefix(signed), value), short), "proc-mismatch-before-length.bin")
	})
	t.Run("proc-unknown-algorithm.bin, reg-unknown-algorithm-version.bin and proc-unknown-algorithm-long.bin", func(t *testing.T) {
		// The honest segment under a header of registry version 2: the writer starts from the
		// edited header, writes the blob frame and an unsigned commit, and the commit's empty
		// signature list is replaced by one record of algorithm 3 under the signer's key
		// identifier. The value is 64 zero bytes in proc-unknown-algorithm and in
		// reg-unknown-algorithm-version, and 10 zero bytes in proc-unknown-algorithm-long.
		headerEnd, reason := itemEnd(honest, 0)
		if reason != "" {
			t.Fatalf("header: %s", reason)
		}
		header := bytes.Clone(honest[:headerEnd])
		if header[3] != 1 {
			t.Fatalf("the honest header does not name registry version 1: % x", header[:4])
		}
		header[3] = 2
		frames := storedFrames(t, honest)
		for _, file := range []struct {
			name   string
			length int
		}{{"proc-unknown-algorithm.bin", 64}, {"reg-unknown-algorithm-version.bin", 64}, {"proc-unknown-algorithm-long.bin", 10}} {
			writer := segmentWriterFromHeader(bytes.Clone(header), 0)
			if _, err := writer.Append(frames[0].frameType, frames[0].content, frames[0].payload); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Commit(); err != nil {
				t.Fatal(err)
			}
			written := writer.Bytes()
			if last := written[len(written)-1]; last != 0x80 {
				t.Fatalf("the segment does not end with the empty signature list of its unsigned commit: % x", last)
			}
			record := encodeSignatureRecord(SignatureRecord{Algorithm: 3, KeyID: signed, Value: make([]byte, file.length)})
			compareDerived(t, slices.Concat(written[:len(written)-1], arrayHead(1), record), file.name)
		}
	})
	t.Run("proc-no-hash.bin", func(t *testing.T) {
		// The honest segment under a header of registry version 2 and hash_algorithm 9. The writer's
		// blob frame under that header is the stored frame; the stored file's signature list holds one
		// composite record with an all-zero signature value, and no commit follows.
		headerEnd, reason := itemEnd(honest, 0)
		if reason != "" {
			t.Fatalf("header: %s", reason)
		}
		header := bytes.Clone(honest[:headerEnd])
		if header[3] != 1 || header[4] != 1 {
			t.Fatalf("the honest header does not name registry version 1 and hash algorithm 1: % x", header[:5])
		}
		header[3] = 2
		header[4] = 9
		frames := storedFrames(t, honest)
		writer := segmentWriterFromHeader(header, 0)
		if _, err := writer.Append(frames[0].frameType, frames[0].content, frames[0].payload); err != nil {
			t.Fatal(err)
		}
		written := writer.Bytes()
		if last := written[len(written)-1]; last != 0x80 {
			t.Fatalf("the frame does not end with the empty signature list: % x", last)
		}
		record := encodeSignatureRecord(SignatureRecord{Algorithm: CompositeAlgorithm, KeyID: mustDigest(t, grammarKeyID), Value: make([]byte, 64)})
		compareDerived(t, slices.Concat(written[:len(written)-1], arrayHead(1), record), "proc-no-hash.bin")
	})
	t.Run("proc-opaque-frame.bin", func(t *testing.T) {
		// Two signed frames under the registry version 2 header of proc-no-hash: a frame of the unknown
		// non-critical type 99 with empty content, and a critical quads frame whose 14-byte payload is
		// malformed: its content states row_count 5, which the 14-byte payload does not hold. Both are
		// signed by the signer's key. The writer refuses to write type 99, so the
		// first frame is written by the writer's append, which signs it as AppendSignedWith does.
		headerEnd, reason := itemEnd(honest, 0)
		if reason != "" {
			t.Fatalf("header: %s", reason)
		}
		header := bytes.Clone(honest[:headerEnd])
		if header[3] != 1 || header[4] != 1 {
			t.Fatalf("the honest header does not name registry version 1 and hash algorithm 1: % x", header[:5])
		}
		header[3] = 2
		signer := key
		writer := segmentWriterFromHeader(header, 0)
		if _, err := writer.append(99, []byte{0x80}, nil, writer.signer([]SigningKey{signer})); err != nil {
			t.Fatal(err)
		}
		malformed := []byte{0x84, 0x81, 0x82, 0x81, 0x01, 0x01, 0x81, 0x82, 0x00, 0x01, 0x81, 0x00, 0x81, 0x00}
		if _, err := writer.AppendSignedWith(2, []byte{0x82, 0x02, 0x05}, malformed, signer); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, writer.Bytes(), "proc-opaque-frame.bin")
	})
	t.Run("unsigned auth files", func(t *testing.T) {
		// auth-empty-segment is the header alone: a segment with no counted frame.
		empty, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		compareDerived(t, empty.Bytes(), "auth-empty-segment.bin")
		// auth-none and auth-proof-only are the honest blob frame and an unsigned commit over it: a root
		// that holds with no signature. Their stored bytes are the same.
		frames := storedFrames(t, honest)
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(frames[0].frameType, frames[0].content, frames[0].payload); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, writer.Bytes(), "auth-none.bin")
		compareDerived(t, writer.Bytes(), "auth-proof-only.bin")
	})
	// The coverage files start from the honest blob frame F1 and add blob frames with the payloads
	// "F2" to "F4". The content of a blob frame holds the unit digest of its payload. A frame is
	// broken by replacing that digest after writing: its stored identifier is kept, so its link
	// fails. Signatures are made by composite key B, the key the coverage files name.
	coverageWriter := func(t *testing.T) *SegmentWriter {
		t.Helper()
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		first := storedFrames(t, honest)[0]
		if _, err := writer.Append(first.frameType, first.content, first.payload); err != nil {
			t.Fatal(err)
		}
		return writer
	}
	blobRecord := func(payload string) []byte {
		unit := hash("gts2 unit", []byte(payload))
		return append(append([]byte{0x82, 0x58, 0x20}, unit[:]...), 0x81, 0x01)
	}
	breakBlob := func(t *testing.T, data []byte, payload string) []byte {
		t.Helper()
		unit := hash("gts2 unit", []byte(payload))
		altered := hash("gts2 unit", []byte("altered"))
		return replaceOnce(t, data, append([]byte{0x58, 0x20}, unit[:]...), append([]byte{0x58, 0x20}, altered[:]...))
	}
	t.Run("cov-broken-signed-frame.bin", func(t *testing.T) {
		// F2 is signed over its identifier and its content is then broken. The signature is valid
		// over the stored identifier and covers no frame.
		writer := coverageWriter(t)
		if _, err := writer.AppendSignedWith(9, blobRecord("F2"), []byte("F2"), key); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, breakBlob(t, writer.Bytes(), "F2"), "cov-broken-signed-frame.bin")
	})
	t.Run("cov-break-before.bin", func(t *testing.T) {
		// F2 is broken and unsigned, F3 links to the stored identifier of F2, and F4 is signed.
		writer := coverageWriter(t)
		if _, err := writer.Append(9, blobRecord("F2"), []byte("F2")); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(9, blobRecord("F3"), []byte("F3")); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.AppendSignedWith(9, blobRecord("F4"), []byte("F4"), key); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, breakBlob(t, writer.Bytes(), "F2"), "cov-break-before.bin")
	})
	t.Run("cov-break-after.bin", func(t *testing.T) {
		// F2 is signed and linked; F3 is broken after it.
		writer := coverageWriter(t)
		if _, err := writer.AppendSignedWith(9, blobRecord("F2"), []byte("F2"), key); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(9, blobRecord("F3"), []byte("F3")); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, breakBlob(t, writer.Bytes(), "F3"), "cov-break-after.bin")
	})
	t.Run("cov-healed.bin", func(t *testing.T) {
		// The identifier of F1 is replaced by 32 zero bytes and nothing else is changed. F2 links
		// to the identifier F1 had when it was written, so F1 is healed and F2 is linked.
		writer := coverageWriter(t)
		first := writer.Head()
		if _, err := writer.AppendSignedWith(9, blobRecord("F2"), []byte("F2"), key); err != nil {
			t.Fatal(err)
		}
		written := writer.Bytes()
		derived := replaceOnce(t, written, append([]byte{0x58, 0x20}, first[:]...), append([]byte{0x58, 0x20}, make([]byte, 32)...))
		compareDerived(t, derived, "cov-healed.bin")
	})

	composite := vectorBytes(t, "composite-honest.bin")
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	compositeKey, err := NewDeterministicCompositeKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	compositePublic := compositeKey.PublicKey()
	compositeID := KeyIdentifier(CompositeAlgorithm, compositePublic)
	t.Run("composite-key-1983.bin and composite-key-1985.bin", func(t *testing.T) {
		// The held key is one byte short, or has one zero byte appended, under its own identifier.
		short := KeyIdentifier(CompositeAlgorithm, compositePublic[:len(compositePublic)-1])
		long := KeyIdentifier(CompositeAlgorithm, append(bytes.Clone(compositePublic), 0))
		compareDerived(t, relabel(t, composite, compositeID, short), "composite-key-1983.bin")
		compareDerived(t, relabel(t, composite, compositeID, long), "composite-key-1985.bin")
	})
	t.Run("composite-hint-count-above-omega.bin", func(t *testing.T) {
		// The ML-DSA-65 half is 3309 bytes; its last k = 6 bytes are the hint counts. The first
		// count, at byte 3303 of the value, is 56, above omega = 55.
		prefix := append(arrayHead(3), byte(CompositeAlgorithm))
		prefix = appendBytes(prefix, compositeID[:])
		prefix = append(prefix, 0x59, 0x0d, 0x2d)
		if count := bytes.Count(composite, prefix); count != 1 {
			t.Fatalf("the composite record occurs %d times, want once", count)
		}
		derived := bytes.Clone(composite)
		derived[bytes.Index(composite, prefix)+len(prefix)+3303] = 56
		compareDerived(t, derived, "composite-hint-count-above-omega.bin")
	})
	t.Run("composite-label-wrong.bin", func(t *testing.T) {
		// M' with another label: both halves sign the representative under the label
		// COMPSIG-MLDSA65-Ed25519-SHA256. The ML-DSA half keeps the composite label as its context.
		message, _ := honestCompositeCommitMessage(t, compositeKey)
		rep := compositeRepresentativeWithLabel(message, "COMPSIG-MLDSA65-Ed25519-SHA256")
		ml, err := compositeKey.ml.SignDeterministic(rep, &mldsa.Options{Context: string(compositeLabel)})
		if err != nil {
			t.Fatal(err)
		}
		value := slices.Concat(ml, ed25519.Sign(compositeKey.ed, rep))
		prefix := append(arrayHead(3), byte(CompositeAlgorithm))
		prefix = appendBytes(prefix, compositeID[:])
		prefix = append(prefix, 0x59, 0x0d, 0x2d)
		honestValue := composite[bytes.Index(composite, prefix)+len(prefix):][:len(value)]
		compareDerived(t, replaceOnce(t, composite, honestValue, value), "composite-label-wrong.bin")
	})
	// compositeWithRepresentative replaces the composite value of the honest file with the halves
	// made over rep: the ML-DSA half under mlContext, and the Ed25519 half over rep.
	compositeWithRepresentative := func(t *testing.T, rep []byte, mlContext string, name string) {
		t.Helper()
		ml, err := compositeKey.ml.SignDeterministic(rep, &mldsa.Options{Context: mlContext})
		if err != nil {
			t.Fatal(err)
		}
		value := slices.Concat(ml, ed25519.Sign(compositeKey.ed, rep))
		prefix := append(arrayHead(3), byte(CompositeAlgorithm))
		prefix = appendBytes(prefix, compositeID[:])
		prefix = append(prefix, 0x59, 0x0d, 0x2d)
		honestValue := composite[bytes.Index(composite, prefix)+len(prefix):][:len(value)]
		compareDerived(t, replaceOnce(t, composite, honestValue, value), name)
	}
	t.Run("composite-context-nonempty.bin", func(t *testing.T) {
		// M' with len(ctx) 1 and the one-byte context 0x78: the representative carries a non-empty
		// context, and the ML-DSA half keeps the composite label as its context.
		message, _ := honestCompositeCommitMessage(t, compositeKey)
		digest := sha512.Sum512(message[:])
		rep := append(append(append([]byte{}, compositePrefix...), compositeLabel...), 1, 0x78)
		rep = append(rep, digest[:]...)
		compositeWithRepresentative(t, rep, string(compositeLabel), "composite-context-nonempty.bin")
	})
	t.Run("composite-prehash-wrong.bin", func(t *testing.T) {
		// M' with SHA-256 as the pre-hash: the representative holds SHA-256 of the message in place
		// of SHA-512.
		message, _ := honestCompositeCommitMessage(t, compositeKey)
		digest := sha256.Sum256(message[:])
		rep := append(append(append([]byte{}, compositePrefix...), compositeLabel...), 0)
		rep = append(rep, digest[:]...)
		compositeWithRepresentative(t, rep, string(compositeLabel), "composite-prehash-wrong.bin")
	})
	// The composite value starts after the record head, at offset 281 of the honest file: its
	// ML-DSA-65 half is the first 3309 bytes and its Ed25519 half the last 64.
	compositeValueStart := func(t *testing.T) int {
		t.Helper()
		prefix := append(arrayHead(3), byte(CompositeAlgorithm))
		prefix = appendBytes(prefix, compositeID[:])
		prefix = append(prefix, 0x59, 0x0d, 0x2d)
		at := bytes.Index(composite, prefix)
		if at < 0 || bytes.Count(composite, prefix) != 1 {
			t.Fatal("the composite record does not occur exactly once")
		}
		return at + len(prefix)
	}
	t.Run("proc-case-11.bin, proc-case-12.bin and proc-case-13.bin", func(t *testing.T) {
		// Case 11: one bit of the last 64 bytes is changed, the lowest bit of the fourth byte of
		// the Ed25519 half. Case 12: one bit of the ML-DSA-65 half, the lowest bit of its byte 100.
		// Case 13: both changes together.
		start := compositeValueStart(t)
		flip := func(data []byte, at int) []byte {
			out := bytes.Clone(data)
			out[at] ^= 0x01
			return out
		}
		edHalf := start + 3309 + 3
		mlHalf := start + 100
		compareDerived(t, flip(composite, edHalf), "proc-case-11.bin")
		compareDerived(t, flip(composite, mlHalf), "proc-case-12.bin")
		compareDerived(t, flip(flip(composite, edHalf), mlHalf), "proc-case-13.bin")
	})
	t.Run("proc-case-14.bin", func(t *testing.T) {
		// Case 14: the composite value has 3372 bytes. The record head declares that length, and
		// the last byte of the value is removed.
		start := compositeValueStart(t)
		out := bytes.Clone(composite)
		out[start-1] = 0x2c
		compareDerived(t, append(out[:start+3372], out[start+3373:]...), "proc-case-14.bin")
	})
	t.Run("composite hint block rewrites", func(t *testing.T) {
		// The hint block is the last omega + k = 61 bytes of the ML-DSA-65 half: omega index
		// bytes, then k counts. The first two files replace the whole block with the one described
		// by its leading index bytes (the rest are zero) and the six counts. The third edits the
		// block in place: it sets one index byte and clears the counts.
		prefix := append(arrayHead(3), byte(CompositeAlgorithm))
		prefix = appendBytes(prefix, compositeID[:])
		prefix = append(prefix, 0x59, 0x0d, 0x2d)
		if count := bytes.Count(composite, prefix); count != 1 {
			t.Fatalf("the composite record occurs %d times, want once", count)
		}
		hintStart := bytes.Index(composite, prefix) + len(prefix) + 3248
		withHints := func(indices []byte, counts [6]byte) []byte {
			block := make([]byte, 55, 61)
			copy(block, indices)
			block = append(block, counts[:]...)
			derived := bytes.Clone(composite)
			copy(derived[hintStart:], block)
			return derived
		}
		// Counts 2 then 1: the second count is below the index reached by the first.
		compareDerived(t, withHints([]byte{0, 1}, [6]byte{2, 1}), "composite-hint-count-decreasing.bin")
		// Two indices of the first polynomial, 5 then 3: not strictly increasing.
		compareDerived(t, withHints([]byte{5, 3}, [6]byte{2}), "composite-hint-indices-unordered.bin")
		// Every count 0 and the first index byte set to 1, the other index bytes as written: a
		// non-zero byte that no count reaches.
		padding := bytes.Clone(composite)
		padding[hintStart] = 1
		clear(padding[hintStart+55 : hintStart+61])
		compareDerived(t, padding, "composite-hint-padding-nonzero.bin")
	})
	// withSignatureList returns data with the signatures element of frame replaced by list.
	withSignatureList := func(data []byte, frame frameSpan, list []byte) []byte {
		return slices.Concat(data[:frame.end-len(frame.signatures)], list, data[frame.end:])
	}
	// commitWithContent writes a commit frame with the stated content, signed by the key of seed
	// 00..1f over the frame the content makes.
	commitWithContent := func(t *testing.T, writer *SegmentWriter, content []byte) {
		t.Helper()
		signer := key
		if _, err := writer.append(commitType, content, nil, writer.signer([]SigningKey{signer})); err != nil {
			t.Fatal(err)
		}
	}
	// commitContent is the content record of a commit: [count, root].
	commitContent := func(count uint64, root Digest) []byte {
		return appendByteString(appendHead(appendHead(nil, 4, 2), 0, count), root[:])
	}
	honestFrame := storedFrames(t, honest)[0]

	t.Run("sig-list-key-id-decides.bin and sig-list-grammar-first.bin", func(t *testing.T) {
		// The honest blob frame F1, signed by composite key B. Its signature list is then
		// replaced by two records that carry the signer's value. In sig-list-key-id-decides the
		// records name key identifiers that differ in the last byte, the signer's and the signer's
		// plus one, and the larger comes first: the list is out of order. In sig-list-grammar-first
		// the signer's record comes first and the second record names the signer's identifier
		// without its last byte, 31 bytes: the grammar of the second record is judged first.
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.AppendSignedWith(honestFrame.frameType, honestFrame.content, honestFrame.payload, key); err != nil {
			t.Fatal(err)
		}
		written := writer.Bytes()
		frame := storedFrames(t, written)[0]
		original := mustDigest(t, grammarKeyID)
		blobValue := mustHex(t, "5abcf2a1ee205aaddc26e0acbdef40f02df2ccd5af8ae15a73eeac4c6e265ed41ddcc89418edd24058758f0b6f80d43f1b81aa8d875ab831bd7da9916b4ea707")
		record := func(id []byte) []byte {
			prefix := appendBytes(appendUint(arrayHead(3), CompositeAlgorithm), id)
			return appendBytes(prefix, blobValue)
		}
		next := original
		next[len(next)-1]++
		signerRecord, nextRecord, shortRecord := record(original[:]), record(next[:]), record(original[:31])
		compareDerived(t, withSignatureList(written, frame, slices.Concat(arrayHead(2), nextRecord, signerRecord)), "sig-list-key-id-decides.bin")
		compareDerived(t, withSignatureList(written, frame, slices.Concat(arrayHead(2), signerRecord, shortRecord)), "sig-list-grammar-first.bin")
	})
	t.Run("key-id and subject inputs", func(t *testing.T) {
		// The input of key-id-composite is the public key of the seed 40..7f.
		// The input of subject-composite is K, H0 and F as 96 bytes: the runs 01..20, 21..40 and 41..60.
		compareDerived(t, compositePublic, "key-id-composite.bin")
		var subject []byte
		for _, start := range []byte{0x01, 0x21, 0x41} {
			for i := range byte(32) {
				subject = append(subject, start+i)
			}
		}
		compareDerived(t, subject, "subject-composite.bin")
	})
	t.Run("subject-healed-frame.bin", func(t *testing.T) {
		// F1 is signed by composite key B, F2 follows it unsigned, and the identifier field of F1
		// is then replaced by 32 zero bytes. F2 links to the identifier F1 was written with, so F1 is
		// healed and the signature over its written identifier stays valid.
		signedWriter, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		first, err := signedWriter.AppendSignedWith(honestFrame.frameType, honestFrame.content, honestFrame.payload, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signedWriter.Append(9, blobRecord("F2"), []byte("F2")); err != nil {
			t.Fatal(err)
		}
		derived := replaceOnce(t, signedWriter.Bytes(), append([]byte{0x58, 0x20}, first[:]...), append([]byte{0x58, 0x20}, make([]byte, 32)...))
		compareDerived(t, derived, "subject-healed-frame.bin")
	})
	t.Run("subject-other-frame.bin", func(t *testing.T) {
		// A blob frame with the payload "F1, another" and an unsigned commit over it. The signature
		// list of the commit is replaced by one record: the signature of the honest commit of the
		// honest segment, which is made over another frame.
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(9, blobRecord("F1, another"), []byte("F1, another")); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		written := writer.Bytes()
		commit := storedFrames(t, written)[1]
		compareDerived(t, withSignatureList(written, commit, slices.Concat(arrayHead(1), signatureRecordPrefix(signed), value)), "subject-other-frame.bin")
	})
	t.Run("auth commit files", func(t *testing.T) {
		// Each file is the honest blob frame and a commit signed by composite key B over its
		// own content, so the signature is valid. The commit states the count 5 with the honest root
		// (auth-commit-bad-count), the count 1 with a root of 32 zero bytes (auth-commit-bad-root),
		// or the three fields [1, root, 0] (auth-commit-malformed).
		build := func(t *testing.T, content func(root Digest) []byte) []byte {
			t.Helper()
			writer := coverageWriter(t)
			commitWithContent(t, writer, content(writer.rangePrefix.root()))
			return writer.Bytes()
		}
		compareDerived(t, build(t, func(root Digest) []byte { return commitContent(5, root) }), "auth-commit-bad-count.bin")
		compareDerived(t, build(t, func(Digest) []byte { return commitContent(1, Digest{}) }), "auth-commit-bad-root.bin")
		compareDerived(t, build(t, func(root Digest) []byte {
			return append(appendByteString(appendHead(appendHead(nil, 4, 3), 0, 1), root[:]), 0x00)
		}), "auth-commit-malformed.bin")
	})
	t.Run("auth-empty-segment-index.bin and auth-non-commit.bin", func(t *testing.T) {
		// auth-empty-segment-index: the only frame is an index frame signed by the key of seed
		// 00..1f. Its content and payload are declared inputs: frame_count 0, a head digest, and
		// the index payload of the corpus file. auth-non-commit: a frame of type 1 and a
		// frame of type 2, the second a quads frame, whose content and payload are declared inputs, the second signed by
		// the same key.
		index := storedFrames(t, vectorBytes(t, "auth-empty-segment-index.bin"))[0]
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.AppendSignedWith(index.frameType, index.content, index.payload, key); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, writer.Bytes(), "auth-empty-segment-index.bin")
		frames := storedFrames(t, vectorBytes(t, "auth-non-commit.bin"))
		other, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.Append(frames[0].frameType, frames[0].content, frames[0].payload); err != nil {
			t.Fatal(err)
		}
		if _, err := other.AppendSignedWith(frames[1].frameType, frames[1].content, frames[1].payload, key); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, other.Bytes(), "auth-non-commit.bin")
	})
	t.Run("auth-payload-damaged.bin", func(t *testing.T) {
		// A blob frame with the payload "F1 payload bytes", whose commit is signed by the key of
		// seed 00..1f. The payload bytes are then changed to "F1 qayload bytes": its stated digest
		// is kept, so the frame's integrity is damaged while the signature over the commit holds.
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(9, blobRecord("F1 payload bytes"), []byte("F1 payload bytes")); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.CommitSignedWith(key); err != nil {
			t.Fatal(err)
		}
		compareDerived(t, replaceOnce(t, writer.Bytes(), []byte("F1 payload bytes"), []byte("F1 qayload bytes")), "auth-payload-damaged.bin")
	})
}

// compareDerived fails the test unless derived is the stored P6 file name.
func compareDerived(t *testing.T, derived []byte, name string) {
	t.Helper()
	if stored := vectorBytes(t, name); !bytes.Equal(derived, stored) {
		t.Fatalf("the derived file differs from P6/%s:\n got % x\nwant % x", name, derived, stored)
	}
}

func reverse(data []byte) {
	for i, j := 0, len(data)-1; i < j; i, j = i+1, j-1 {
		data[i], data[j] = data[j], data[i]
	}
}

// honestCompositeCommitMessage returns the signed message of the honest composite commit: the
// message that the composite signature of P6/composite-honest.bin is made over.
func honestCompositeCommitMessage(t *testing.T, key CompositeKey) (Digest, Digest) {
	t.Helper()
	frames := storedFrames(t, vectorBytes(t, "composite-honest.bin"))
	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(frames[0].frameType, frames[0].content, frames[0].payload); err != nil {
		t.Fatal(err)
	}
	commit, err := writer.CommitSignedWith(key)
	if err != nil {
		t.Fatal(err)
	}
	record := SignatureRecord{Algorithm: CompositeAlgorithm, KeyID: KeyIdentifier(CompositeAlgorithm, key.PublicKey())}
	return SignedMessage(record, writer.opener, commit), commit
}

// compositeRepresentativeWithLabel is M' of P6 section 4.2 under the given label, with the empty
// context: the prefix, the label, a zero length and the SHA-512 digest of the message.
func compositeRepresentativeWithLabel(message Digest, label string) []byte {
	digest := sha512.Sum512(message[:])
	out := append(append([]byte{}, compositePrefix...), label...)
	out = append(out, 0)
	return append(out, digest[:]...)
}
