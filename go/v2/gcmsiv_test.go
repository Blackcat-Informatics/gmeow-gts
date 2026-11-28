// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestGCMSIVKnownAnswers checks gcmSIVOpen against every known answer of
// AES-256-GCM-SIV in vectors/v2/P8/p8-aead-kat.json (RFC 8452 Appendix C.2): the
// result opens to the plaintext, and a changed tag does not open. The file must
// hold cases. There is no encryption path to check.
func TestGCMSIVKnownAnswers(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P8", "p8-aead-kat.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Label, Key, Nonce, AAD, Plaintext, Result string
		} `json:"cases"`
	}
	if err := json.Unmarshal(text, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("the known-answer file holds no case")
	}
	for _, c := range file.Cases {
		t.Run(c.Label, func(t *testing.T) {
			var fields [5][]byte
			for i, value := range []string{c.Key, c.Nonce, c.AAD, c.Plaintext, c.Result} {
				if fields[i], err = hex.DecodeString(value); err != nil {
					t.Fatal(err)
				}
			}
			key, nonce, aad, plaintext, result := fields[0], fields[1], fields[2], fields[3], fields[4]
			opened, err := gcmSIVOpen(key, nonce, aad, result)
			if err != nil || !bytes.Equal(opened, plaintext) {
				t.Fatalf("did not open to the plaintext: %v", err)
			}
			changed := bytes.Clone(result)
			changed[len(changed)-1] ^= 1
			if _, err := gcmSIVOpen(key, nonce, aad, changed); err == nil {
				t.Fatal("a changed tag opened")
			}
		})
	}
}
