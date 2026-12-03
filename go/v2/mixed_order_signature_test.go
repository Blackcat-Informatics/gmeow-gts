// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"math/big"
	"testing"
)

func TestMixedOrderClassicalComponent(t *testing.T) {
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

	message := []byte("mixed-order classical component")
	covered := map[bool]bool{}
	for n := int64(1); len(covered) < 2 && n <= 128; n++ {
		nonce := refLittleBytes(big.NewInt(n), 32)
		value, multiple := sign(t, hex.EncodeToString(nonce), message)
		if !refEquation(mixed, message, value, true) {
			t.Fatal("cofactored reference equation failed")
		}
		if (ed25519Strict(mixed, message, value) == "") != multiple {
			t.Fatalf("wrong cofactorless result for nonce %d", n)
		}
		covered[multiple] = true
	}
	if len(covered) != 2 {
		t.Fatal("missing mixed-order case")
	}
}
