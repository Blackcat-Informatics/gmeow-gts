// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math/big"
	"testing"
)

// TestMixedOrderSignatureFilesAreDerivedFromReferenceArithmetic rebuilds 2 P6 input files,
// ed25519-mixed-order-valid and ed25519-mixed-order-cofactored-only, each a written segment: the
// blob frame of P6/ed25519-honest.bin and a commit signed under a mixed-order key (P6 section 4.1,
// the mixed-order key paragraph). The signatures come from the big-integer arithmetic of
// ed25519_reference_test.go, which shares no code with crypto/ed25519 or the verifier, so the test
// protects the behaviour that a key with a component of small order is neither detected nor
// refused: the equation [S]B = R + [k]A decides, with k reduced modulo L.
//
// The declared inputs are the seed 80..9f of the key A, the point T that is the fifth encoding of
// smallOrderEncodingList (order 8), which makes the signing key A + T, and one signing nonce r per
// file (32 bytes, little endian). R is [r]B and S is r + k a modulo L, with a the scalar of A and
// k the challenge of R, A + T and the signed message. Then [S]B = R + [k]A holds for the plain key
// A, so [S]B = R + [k](A + T) - [k]T, and the equation of the format holds exactly when [k]T is the
// identity, that is when 8 divides k. The valid file has such a nonce. The cofactored-only file has
// a nonce whose k is not a multiple of 8, so its signature fails the equation of the format and
// satisfies the equation with both sides multiplied by 8. Each nonce is a declared constant, since
// nothing in the corpus states a rule that yields it.
func TestMixedOrderSignatureFilesAreDerivedFromReferenceArithmetic(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(0x80 + i)
	}
	scalar, _ := refSecret(seed)
	torsion, ok := refDecode(mustHex(t, smallOrderEncodingList[4]))
	if !ok {
		t.Fatal("the order 8 point does not decode")
	}
	if torsion.mul(big.NewInt(4)).equal(refIdentity()) || !torsion.mul(big.NewInt(8)).equal(refIdentity()) {
		t.Fatal("the point T is not of order 8")
	}
	mixed := refBase().mul(scalar).add(torsion).encode()
	keyID := KeyIdentifier(Ed25519Algorithm, mixed)

	honest := storedFrames(t, vectorBytes(t, "ed25519-honest.bin"))
	// segment returns the written segment whose commit carries the signature that sign returns
	// for the signed message of the commit; the writer's own verification of a signature is not
	// applied, because the second file holds a signature that the format does not accept.
	segment := func(t *testing.T, sign func(message []byte) []byte) []byte {
		t.Helper()
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(honest[0].frameType, honest[0].content, honest[0].payload); err != nil {
			t.Fatal(err)
		}
		root := writer.rangePrefix.root()
		content := appendHead(appendHead(nil, 4, 2), 0, writer.rangePrefix.count-1)
		content = appendByteString(content, root[:])
		signer := func(frame Digest) ([]byte, error) {
			record := SignatureRecord{Algorithm: Ed25519Algorithm, KeyID: keyID}
			message := SignedMessage(record, writer.opener, frame)
			record.Value = sign(message[:])
			return append(arrayHead(1), encodeSignatureRecord(record)...), nil
		}
		if _, err := writer.append(commitType, content, nil, signer); err != nil {
			t.Fatal(err)
		}
		return writer.Bytes()
	}
	// sign returns the value ENC(R) || ENC(S) for the nonce r and reports whether 8 divides k.
	sign := func(t *testing.T, nonce string, message []byte) ([]byte, bool) {
		t.Helper()
		r := refLittle(mustHex(t, nonce))
		big8 := big.NewInt(8)
		encodedR := refBase().mul(r).encode()
		k := refChallenge(encodedR, mixed, message)
		s := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(k, scalar)), refL)
		return append(encodedR, refLittleBytes(s, 32)...), new(big.Int).Mod(k, big8).Sign() == 0
	}

	t.Run("ed25519-mixed-order-valid", func(t *testing.T) {
		const nonce = "73a532b610e2f529fbbbc65396cd9eb7b856954c5ceb80347d68f72f0dde6c07"
		derived := segment(t, func(message []byte) []byte {
			value, multiple := sign(t, nonce, message)
			if !multiple {
				t.Fatal("the challenge is not a multiple of 8")
			}
			if !refEquation(mixed, message, value, false) {
				t.Fatal("the signature does not satisfy [S]B = R + [k]A")
			}
			return value
		})
		compareDerived(t, derived, "ed25519-mixed-order-valid.bin")
	})
	t.Run("ed25519-mixed-order-cofactored-only", func(t *testing.T) {
		const nonce = "fecf8dbbd6e2d647cbeaed7c0e1ef5259045d9b23aadae212dd0b8c251dea607"
		derived := segment(t, func(message []byte) []byte {
			value, multiple := sign(t, nonce, message)
			if multiple {
				t.Fatal("the challenge is a multiple of 8")
			}
			if refEquation(mixed, message, value, false) {
				t.Fatal("the signature satisfies [S]B = R + [k]A")
			}
			if !refEquation(mixed, message, value, true) {
				t.Fatal("the signature does not satisfy the cofactored equation")
			}
			return value
		})
		compareDerived(t, derived, "ed25519-mixed-order-cofactored-only.bin")
	})
}
