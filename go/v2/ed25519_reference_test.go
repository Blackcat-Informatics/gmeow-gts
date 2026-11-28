// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"crypto/sha512"
	"encoding/hex"
	"math/big"
	"slices"
	"testing"
)

// refPoint is a point of edwards25519 in affine coordinates. The arithmetic below is the textbook
// big-integer arithmetic of RFC 8032 section 5.1. It shares no code with crypto/ed25519 or the
// verifier of this package, so a file derived from it is evidence independent of the code under
// test. It is not constant time and it is only for tests.
type refPoint struct{ x, y *big.Int }

var (
	refP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	refL = func() *big.Int {
		l, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		return l.Add(l, new(big.Int).Lsh(big.NewInt(1), 252))
	}()
	// refD is the curve constant d = -121665/121666 modulo p.
	refD = func() *big.Int {
		d := new(big.Int).Mul(big.NewInt(-121665), refInv(big.NewInt(121666)))
		return d.Mod(d, refP)
	}()
	// refSqrtM1 is a square root of -1 modulo p, 2^((p-1)/4).
	refSqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(refP, big.NewInt(1)), 2), refP)
)

func refInv(a *big.Int) *big.Int {
	return new(big.Int).Exp(new(big.Int).Mod(a, refP), new(big.Int).Sub(refP, big.NewInt(2)), refP)
}

func refMod(a *big.Int) *big.Int { return new(big.Int).Mod(a, refP) }

// refLittle returns the integer of a little-endian byte string.
func refLittle(b []byte) *big.Int {
	r := slices.Clone(b)
	slices.Reverse(r)
	return new(big.Int).SetBytes(r)
}

// refLittleBytes returns the n-byte little-endian encoding of a.
func refLittleBytes(a *big.Int, n int) []byte {
	out := a.FillBytes(make([]byte, n))
	slices.Reverse(out)
	return out
}

// refBase returns the base point B, the point of y = 4/5 with an even x (RFC 8032 section 5.1).
func refBase() refPoint {
	b, ok := refDecode(refLittleBytes(refMod(new(big.Int).Mul(big.NewInt(4), refInv(big.NewInt(5)))), 32))
	if !ok {
		panic("the base point does not decode")
	}
	return b
}

func refIdentity() refPoint { return refPoint{big.NewInt(0), big.NewInt(1)} }

func (a refPoint) equal(b refPoint) bool { return a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0 }

// add returns a + b by the complete addition law of the twisted Edwards curve with a = -1:
// x3 = (x1 y2 + x2 y1) / (1 + d x1 x2 y1 y2), y3 = (y1 y2 + x1 x2) / (1 - d x1 x2 y1 y2).
func (a refPoint) add(b refPoint) refPoint {
	xx := new(big.Int).Mul(a.x, b.x)
	yy := new(big.Int).Mul(a.y, b.y)
	dxy := refMod(new(big.Int).Mul(refD, new(big.Int).Mul(xx, yy)))
	x := new(big.Int).Add(new(big.Int).Mul(a.x, b.y), new(big.Int).Mul(b.x, a.y))
	x = refMod(x.Mul(x, refInv(new(big.Int).Add(big.NewInt(1), dxy))))
	y := new(big.Int).Add(yy, xx)
	y = refMod(y.Mul(y, refInv(new(big.Int).Sub(big.NewInt(1), dxy))))
	return refPoint{x, y}
}

func (a refPoint) neg() refPoint { return refPoint{refMod(new(big.Int).Neg(a.x)), a.y} }

// mul returns [k]a by double and add over the bits of k, most significant first.
func (a refPoint) mul(k *big.Int) refPoint {
	acc := refIdentity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc = acc.add(acc)
		if k.Bit(i) == 1 {
			acc = acc.add(a)
		}
	}
	return acc
}

// encode returns ENC(a): y little endian with the low bit of x in the top bit (RFC 8032 section 5.1.2).
func (a refPoint) encode() []byte {
	out := refLittleBytes(a.y, 32)
	out[31] |= byte(a.x.Bit(0)) << 7
	return out
}

// refDecode decodes a 32-byte point encoding by RFC 8032 section 5.1.3. It reports false when
// y is not below p, when no square root of u/v exists, or when x is 0 with the sign bit set.
func refDecode(enc []byte) (refPoint, bool) {
	if len(enc) != 32 {
		return refPoint{}, false
	}
	sign := uint(enc[31] >> 7)
	masked := slices.Clone(enc)
	masked[31] &= 0x7f
	y := refLittle(masked)
	if y.Cmp(refP) >= 0 {
		return refPoint{}, false
	}
	y2 := new(big.Int).Mul(y, y)
	u := refMod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := refMod(new(big.Int).Add(new(big.Int).Mul(refD, y2), big.NewInt(1)))
	// x = u v^3 (u v^7)^((p-5)/8)
	v3 := new(big.Int).Mul(v, new(big.Int).Mul(v, v))
	v7 := new(big.Int).Mul(v3, new(big.Int).Mul(v3, v))
	x := new(big.Int).Exp(refMod(new(big.Int).Mul(u, v7)), new(big.Int).Rsh(new(big.Int).Sub(refP, big.NewInt(5)), 3), refP)
	x = refMod(x.Mul(x, new(big.Int).Mul(u, v3)))
	vx2 := refMod(new(big.Int).Mul(v, new(big.Int).Mul(x, x)))
	switch {
	case vx2.Cmp(u) == 0:
	case vx2.Cmp(refMod(new(big.Int).Neg(u))) == 0:
		x = refMod(x.Mul(x, refSqrtM1))
	default:
		return refPoint{}, false
	}
	if x.Sign() == 0 && sign == 1 {
		return refPoint{}, false
	}
	if x.Bit(0) != sign {
		x = refMod(new(big.Int).Neg(x))
	}
	return refPoint{x, y}, true
}

// refSecret expands a seed into the clamped scalar a and the nonce prefix (RFC 8032 section 5.1.5).
func refSecret(seed []byte) (*big.Int, []byte) {
	h := sha512.Sum512(seed)
	a := slices.Clone(h[:32])
	a[0] &= 248
	a[31] &= 127
	a[31] |= 64
	return refLittle(a), h[32:]
}

// refChallenge returns SHA-512(R || A || M) as a little-endian integer reduced modulo L.
func refChallenge(r, a, message []byte) *big.Int {
	h := sha512.New()
	h.Write(r)
	h.Write(a)
	h.Write(message)
	return new(big.Int).Mod(refLittle(h.Sum(nil)), refL)
}

// refSign signs by RFC 8032 section 5.1.6 and returns the public key and the 64-byte signature.
func refSign(seed, message []byte) ([]byte, []byte) {
	a, prefix := refSecret(seed)
	public := refBase().mul(a).encode()
	h := sha512.New()
	h.Write(prefix)
	h.Write(message)
	r := new(big.Int).Mod(refLittle(h.Sum(nil)), refL)
	rEnc := refBase().mul(r).encode()
	k := refChallenge(rEnc, public, message)
	s := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(k, a)), refL)
	return public, append(rEnc, refLittleBytes(s, 32)...)
}

// refEquation reports whether [S]B = R + [k]A for the 64-byte value, with k reduced modulo L.
// With cofactored set it compares [8S]B with [8]R + [8k]A instead. A decoding failure of R or A
// is false.
func refEquation(public, message, value []byte, cofactored bool) bool {
	a, ok := refDecode(public)
	if !ok {
		return false
	}
	r, ok := refDecode(value[:32])
	if !ok {
		return false
	}
	s := refLittle(value[32:])
	k := refChallenge(value[:32], public, message)
	left := refBase().mul(s)
	right := r.add(a.mul(k))
	if cofactored {
		eight := big.NewInt(8)
		left, right = left.mul(eight), right.mul(eight)
	}
	return left.equal(right)
}

// TestReferenceArithmeticReproducesRFC8032 protects the independence of the mixed-order
// producers: the test-only arithmetic must reproduce every vector of RFC 8032 section 7.1, the
// public key from the secret key and the signature from the message, and it must hold exactly
// the eight points of small order among the encodings the policy names (P6 section 4.1).
func TestReferenceArithmeticReproducesRFC8032(t *testing.T) {
	// The five Ed25519 vectors of RFC 8032 section 7.1: name, secret key, public key, message
	// and signature, in hexadecimal.
	vectors := [][5]string{
		{"1",
			"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
			"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
			"",
			"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
		{"2",
			"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
			"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
			"72",
			"92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
		{"3",
			"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
			"fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
			"af82",
			"6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
		{"1024",
			"f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
			"278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
			"08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98" +
				"fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8" +
				"79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d" +
				"658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc" +
				"1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe" +
				"ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e" +
				"06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef" +
				"efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7" +
				"aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1" +
				"85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2" +
				"d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24" +
				"554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270" +
				"88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc" +
				"2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07" +
				"07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba" +
				"b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a" +
				"ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e" +
				"c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7" +
				"51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c" +
				"42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8" +
				"ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df" +
				"f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08" +
				"d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649" +
				"de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4" +
				"88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3" +
				"2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e" +
				"6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f" +
				"b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5" +
				"0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1" +
				"369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d" +
				"b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c" +
				"0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
			"0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03"},
		{"SHA(abc)",
			"833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
			"ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
			"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
				"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
			"dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"},
	}
	for _, v := range vectors {
		seed, want, message, signature := mustHex(t, v[1]), mustHex(t, v[2]), mustHex(t, v[3]), mustHex(t, v[4])
		public, got := refSign(seed, message)
		if !slices.Equal(public, want) {
			t.Errorf("test %s: public key %x, want %x", v[0], public, want)
		}
		if !slices.Equal(got, signature) {
			t.Errorf("test %s: signature %x, want %x", v[0], got, signature)
		}
		if !refEquation(want, message, signature, false) || !refEquation(want, message, signature, true) {
			t.Errorf("test %s: the stored signature does not satisfy the equation", v[0])
		}
	}

	// Each of the eight encodings decodes to a point P with [8]P the identity. The group of such
	// points has exactly eight elements, so eight distinct ones are all of them.
	seen := make(map[string]bool)
	for _, encoded := range smallOrderEncodingList {
		point, ok := refDecode(mustHex(t, encoded))
		if !ok {
			t.Fatalf("%s does not decode", encoded)
		}
		if !point.mul(big.NewInt(8)).equal(refIdentity()) {
			t.Errorf("[8]P is not the identity for %s", encoded)
		}
		seen[hex.EncodeToString(point.encode())] = true
	}
	if len(seen) != 8 {
		t.Errorf("the eight encodings name %d distinct points", len(seen))
	}
	if !refBase().mul(refL).equal(refIdentity()) {
		t.Error("[L]B is not the identity")
	}
}
