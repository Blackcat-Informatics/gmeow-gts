// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"testing"
)

// TestSubjectRelabelKeyIsDerivedFromASignedFrame rebuilds P6/subject-relabel-key.bin from
// P6/auth-all.bin. TestCompositeCommitIsReproduced writes the source. The relabelled file
// substitutes the identifier of held composite key A for that of signer B. The record's signature value is left as written. The edit refuses an input where the
// key identifier does not occur exactly once, after its byte-string head.
func TestSubjectRelabelKeyIsDerivedFromASignedFrame(t *testing.T) {
	stored := vectorBytes(t, "subject-relabel-key.bin")
	source := vectorBytes(t, "auth-all.bin")
	keyA, keyB := recoveredKeys()
	signed := KeyIdentifier(CompositeAlgorithm, keyB.PublicKey())
	relabelled := KeyIdentifier(CompositeAlgorithm, keyA.PublicKey())
	written := replaceOnce(t, source, append([]byte{0x58, 0x20}, signed[:]...), append([]byte{0x58, 0x20}, relabelled[:]...))
	if !bytes.Equal(written, stored) {
		t.Fatalf("the derived file differs from the stored one:\n got % x\nwant % x", written, stored)
	}
}
