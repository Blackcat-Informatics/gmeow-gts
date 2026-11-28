// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/binary"
	"slices"
	"testing"
)

// This file holds a test-only ML-DSA-65 signer written from FIPS 204 (Algorithms 2, 6, 7 and the
// functions they call) that takes the randomiser rnd as an input. The standard library signs
// either with a randomiser it draws itself or with a zero randomiser, so it cannot make the
// hedged signature of P6/composite-hedged.hedged.bin. The writer stays deterministic (P6-28); this
// signer is not part of the package. It follows the algorithms of FIPS 204 literally and favours
// plain code over speed.

const (
	mlQ      = 8380417
	mlK      = 6
	mlL      = 5
	mlEta    = 4
	mlTau    = 49
	mlGamma1 = 1 << 19
	mlGamma2 = (mlQ - 1) / 32
	mlBeta   = mlTau * mlEta
	mlOmega  = 55
	mlCTilde = 48 // lambda / 4 with lambda = 192
	mlD      = 13
)

// mlPoly is a polynomial of R_q with 256 coefficients.
type mlPoly [256]int64

// mlKey is an expanded ML-DSA-65 signing key.
type mlKey struct {
	rho, k [32]byte
	tr     [64]byte
	s1     [mlL]mlPoly
	s2     [mlK]mlPoly
	t0     [mlK]mlPoly
	public []byte
}

func mlMod(x int64) int64 {
	r := x % mlQ
	if r < 0 {
		r += mlQ
	}
	return r
}

// mlCentered returns the representative of x mod q in (-q/2, q/2].
func mlCentered(x int64) int64 {
	r := mlMod(x)
	if r > mlQ/2 {
		r -= mlQ
	}
	return r
}

func mlAbs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// mlShake256 absorbs the parts and returns n bytes of SHAKE256 output.
func mlShake256(n int, parts ...[]byte) []byte {
	h := mlAbsorb(sha3.NewSHAKE256(), parts...)
	out := make([]byte, n)
	mlRead(h, out)
	return out
}

// mlAbsorb writes the parts to h and returns it. SHAKE writes do not fail, so an error is a defect
// in the test and stops it.
func mlAbsorb(h *sha3.SHAKE, parts ...[]byte) *sha3.SHAKE {
	for _, p := range parts {
		if _, err := h.Write(p); err != nil {
			panic(err)
		}
	}
	return h
}

// mlRead fills b from h.
func mlRead(h *sha3.SHAKE, b []byte) {
	if _, err := h.Read(b); err != nil {
		panic(err)
	}
}

var mlZetas = func() (z [256]int64) {
	for k := range z {
		rev := 0
		for b := 0; b < 8; b++ {
			rev |= (k >> b & 1) << (7 - b)
		}
		r := int64(1)
		for i := 0; i < rev; i++ {
			r = r * 1753 % mlQ
		}
		z[k] = r
	}
	return z
}()

// mlNTT is FIPS 204 Algorithm 41.
func mlNTT(in mlPoly) mlPoly {
	var w mlPoly
	for i := range in {
		w[i] = mlMod(in[i])
	}
	m := 0
	for length := 128; length >= 1; length /= 2 {
		for start := 0; start < 256; start += 2 * length {
			m++
			z := mlZetas[m]
			for j := start; j < start+length; j++ {
				t := z * w[j+length] % mlQ
				w[j+length] = mlMod(w[j] - t)
				w[j] = (w[j] + t) % mlQ
			}
		}
	}
	return w
}

// mlInvNTT is FIPS 204 Algorithm 42.
func mlInvNTT(in mlPoly) mlPoly {
	w := in
	m := 256
	for length := 1; length < 256; length *= 2 {
		for start := 0; start < 256; start += 2 * length {
			m--
			z := mlMod(-mlZetas[m])
			for j := start; j < start+length; j++ {
				t := w[j]
				w[j] = (t + w[j+length]) % mlQ
				w[j+length] = mlMod(t-w[j+length]) * z % mlQ
			}
		}
	}
	const inv256 = 8347681
	for i := range w {
		w[i] = w[i] * inv256 % mlQ
	}
	return w
}

func mlMulNTT(a, b mlPoly) mlPoly {
	var out mlPoly
	for i := range out {
		out[i] = a[i] * b[i] % mlQ
	}
	return out
}

func mlAdd(a, b mlPoly) mlPoly {
	var out mlPoly
	for i := range out {
		out[i] = a[i] + b[i]
	}
	return out
}

func mlSub(a, b mlPoly) mlPoly {
	var out mlPoly
	for i := range out {
		out[i] = a[i] - b[i]
	}
	return out
}

// mlExpandA is FIPS 204 Algorithm 32 with RejNTTPoly (Algorithm 30). Its entries are in the NTT
// domain, as sampled.
func mlExpandA(rho []byte) (a [mlK][mlL]mlPoly) {
	for r := 0; r < mlK; r++ {
		for s := 0; s < mlL; s++ {
			h := mlAbsorb(sha3.NewSHAKE128(), rho, []byte{byte(s), byte(r)})
			for j := 0; j < 256; {
				var b [3]byte
				mlRead(h, b[:])
				v := int64(b[2]&0x7f)<<16 | int64(b[1])<<8 | int64(b[0])
				if v < mlQ {
					a[r][s][j] = v
					j++
				}
			}
		}
	}
	return a
}

// mlRejBoundedPoly is FIPS 204 Algorithm 31 for eta = 4.
func mlRejBoundedPoly(seed []byte) (p mlPoly) {
	h := mlAbsorb(sha3.NewSHAKE256(), seed)
	for j := 0; j < 256; {
		var b [1]byte
		mlRead(h, b[:])
		for _, half := range []byte{b[0] & 15, b[0] >> 4} {
			if half < 9 && j < 256 {
				p[j] = int64(mlEta) - int64(half)
				j++
			}
		}
	}
	return p
}

// mlPower2Round is FIPS 204 Algorithm 35.
func mlPower2Round(r int64) (r1, r0 int64) {
	rp := mlMod(r)
	r0 = rp % (1 << mlD)
	if r0 > 1<<(mlD-1) {
		r0 -= 1 << mlD
	}
	return (rp - r0) >> mlD, r0
}

// mlDecompose is FIPS 204 Algorithm 36.
func mlDecompose(r int64) (r1, r0 int64) {
	rp := mlMod(r)
	r0 = rp % (2 * mlGamma2)
	if r0 > mlGamma2 {
		r0 -= 2 * mlGamma2
	}
	if rp-r0 == mlQ-1 {
		return 0, r0 - 1
	}
	return (rp - r0) / (2 * mlGamma2), r0
}

// mlPackBits is SimpleBitPack's little-endian bit stream: value i occupies bits [i*bits, (i+1)*bits).
func mlPackBits(vals []int64, bits int) []byte {
	out := make([]byte, (len(vals)*bits+7)/8)
	for i, v := range vals {
		for b := 0; b < bits; b++ {
			if v>>b&1 == 1 {
				pos := i*bits + b
				out[pos/8] |= 1 << (pos % 8)
			}
		}
	}
	return out
}

func mlUnpackBits(data []byte, bits, n int) []int64 {
	out := make([]int64, n)
	for i := range out {
		for b := 0; b < bits; b++ {
			pos := i*bits + b
			out[i] |= int64(data[pos/8]>>(pos%8)&1) << b
		}
	}
	return out
}

// mlKeyGen is FIPS 204 Algorithm 6 (KeyGen_internal) for ML-DSA-65.
func mlKeyGen(seed []byte) *mlKey {
	expanded := mlShake256(128, seed, []byte{mlK, mlL})
	key := &mlKey{}
	copy(key.rho[:], expanded[:32])
	rhoPrime := expanded[32:96]
	copy(key.k[:], expanded[96:])
	a := mlExpandA(key.rho[:])
	for r := 0; r < mlL; r++ {
		key.s1[r] = mlRejBoundedPoly(append(bytes.Clone(rhoPrime), byte(r), 0))
	}
	for r := 0; r < mlK; r++ {
		key.s2[r] = mlRejBoundedPoly(append(bytes.Clone(rhoPrime), byte(r+mlL), 0))
	}
	var s1h [mlL]mlPoly
	for i := range s1h {
		s1h[i] = mlNTT(key.s1[i])
	}
	key.public = bytes.Clone(key.rho[:])
	for r := 0; r < mlK; r++ {
		t := mlInvNTT(mlMatrixRow(a[r], s1h))
		t = mlAdd(t, key.s2[r])
		var t1 mlPoly
		for j := range t {
			t1[j], key.t0[r][j] = mlPower2Round(t[j])
		}
		key.public = append(key.public, mlPackBits(t1[:], 10)...)
	}
	copy(key.tr[:], mlShake256(64, key.public))
	return key
}

// mlMatrixRow returns the NTT-domain sum of row[s] * v[s].
func mlMatrixRow(row [mlL]mlPoly, v [mlL]mlPoly) mlPoly {
	var sum mlPoly
	for s := 0; s < mlL; s++ {
		sum = mlAdd(sum, mlMulNTT(row[s], v[s]))
	}
	for i := range sum {
		sum[i] %= mlQ
	}
	return sum
}

// mlSampleInBall is FIPS 204 Algorithm 29 for tau = 49.
func mlSampleInBall(seed []byte) (c mlPoly) {
	h := mlAbsorb(sha3.NewSHAKE256(), seed)
	var signs [8]byte
	mlRead(h, signs[:])
	bits := binary.LittleEndian.Uint64(signs[:])
	for i := 256 - mlTau; i < 256; i++ {
		var j [1]byte
		for {
			mlRead(h, j[:])
			if int(j[0]) <= i {
				break
			}
		}
		c[i] = c[j[0]]
		c[j[0]] = 1 - 2*int64(bits>>(i+mlTau-256)&1)
	}
	return c
}

// mlSign is FIPS 204 Algorithm 2 (ML-DSA.Sign) with the randomiser rnd given, which runs
// Algorithm 7 (Sign_internal) on M' = 0x00 || len(ctx) || ctx || msg.
func mlSign(key *mlKey, ctx string, msg, rnd []byte) []byte {
	mPrime := append([]byte{0, byte(len(ctx))}, ctx...)
	mPrime = append(mPrime, msg...)
	mu := mlShake256(64, key.tr[:], mPrime)
	rhoPrimePrime := mlShake256(64, key.k[:], rnd, mu)
	a := mlExpandA(key.rho[:])
	var s1h [mlL]mlPoly
	var s2h, t0h [mlK]mlPoly
	for i := range s1h {
		s1h[i] = mlNTT(key.s1[i])
	}
	for i := range s2h {
		s2h[i] = mlNTT(key.s2[i])
		t0h[i] = mlNTT(key.t0[i])
	}
	for kappa := 0; ; kappa += mlL {
		var y, yh [mlL]mlPoly
		for r := 0; r < mlL; r++ {
			seed := binary.LittleEndian.AppendUint16(bytes.Clone(rhoPrimePrime), uint16(kappa+r))
			for i, v := range mlUnpackBits(mlShake256(640, seed), 20, 256) {
				y[r][i] = mlGamma1 - v
			}
			yh[r] = mlNTT(y[r])
		}
		var w [mlK]mlPoly
		w1 := make([]int64, 0, mlK*256)
		for r := 0; r < mlK; r++ {
			w[r] = mlInvNTT(mlMatrixRow(a[r], yh))
			for _, v := range w[r] {
				hi, _ := mlDecompose(v)
				w1 = append(w1, hi)
			}
		}
		cTilde := mlShake256(mlCTilde, mu, mlPackBits(w1, 4))
		ch := mlNTT(mlSampleInBall(cTilde))
		var z [mlL]mlPoly
		reject := false
		for r := 0; r < mlL; r++ {
			z[r] = mlAdd(y[r], mlInvNTT(mlMulNTT(ch, s1h[r])))
			for i := range z[r] {
				z[r][i] = mlCentered(z[r][i])
				if mlAbs(z[r][i]) >= mlGamma1-mlBeta {
					reject = true
				}
			}
		}
		var wcs2 [mlK]mlPoly
		for r := 0; r < mlK; r++ {
			wcs2[r] = mlSub(w[r], mlInvNTT(mlMulNTT(ch, s2h[r])))
			for _, v := range wcs2[r] {
				if _, lo := mlDecompose(v); mlAbs(lo) >= mlGamma2-mlBeta {
					reject = true
				}
			}
		}
		if reject {
			continue
		}
		hints := make([]byte, mlOmega+mlK)
		count := 0
		for r := 0; r < mlK; r++ {
			ct0 := mlInvNTT(mlMulNTT(ch, t0h[r]))
			for i := range ct0 {
				if mlAbs(mlCentered(ct0[i])) >= mlGamma2 {
					reject = true
				}
				// MakeHint(-ct0, w - cs2 + ct0): the high bits of w - cs2 + ct0 and of w - cs2 differ.
				before, _ := mlDecompose(wcs2[r][i] + ct0[i])
				after, _ := mlDecompose(wcs2[r][i])
				if before != after {
					if count < mlOmega {
						hints[count] = byte(i)
					}
					count++
				}
			}
			if count <= mlOmega {
				hints[mlOmega+r] = byte(count)
			}
		}
		if reject || count > mlOmega {
			continue
		}
		sig := bytes.Clone(cTilde)
		for r := 0; r < mlL; r++ {
			packed := make([]int64, 256)
			for i := range packed {
				packed[i] = mlGamma1 - z[r][i]
			}
			sig = append(sig, mlPackBits(packed, 20)...)
		}
		return append(sig, hints...)
	}
}

// mlSeed returns the 32 bytes first, first+1, ...
func mlSeed(first byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

// TestHedgedMLDSAKeyGenMatchesLibrary: the test-only KeyGen of the 32-byte seed 40..5f gives the
// public key that the library gives for the same seed. It compares keys, not signatures.
func TestHedgedMLDSAKeyGenMatchesLibrary(t *testing.T) {
	for _, first := range []byte{0x40, 0x00, 0xa0} {
		seed := mlSeed(first)
		lib, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := mlKeyGen(seed).public, lib.PublicKey().Bytes(); !bytes.Equal(got, want) {
			t.Fatalf("seed starting %#x: the public key differs from the library's", first)
		}
	}
}

// TestHedgedMLDSASignWithZeroRndMatchesLibrary: with rnd of 32 zero bytes the test-only signer
// returns the bytes of the library's deterministic signature, for the composite context and
// for the messages that the composite signs and for others.
func TestHedgedMLDSASignWithZeroRndMatchesLibrary(t *testing.T) {
	seed := mlSeed(0x40)
	lib, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	key := mlKeyGen(seed)
	zero := make([]byte, 32)
	for _, msg := range [][]byte{
		compositeRepresentative(bytes.Repeat([]byte{0x5a}, 32)),
		compositeRepresentative(make([]byte, 32)),
		nil,
		[]byte("a short message"),
		bytes.Repeat([]byte{0xc3}, 1000),
	} {
		want, err := lib.SignDeterministic(msg, &mldsa.Options{Context: string(compositeLabel)})
		if err != nil {
			t.Fatal(err)
		}
		if got := mlSign(key, string(compositeLabel), msg, zero); !bytes.Equal(got, want) {
			t.Fatalf("the signature of a %d-byte message differs from the library's deterministic one", len(msg))
		}
	}
}

// TestHedgedMLDSASignatureVerifies: a signature made with a non-zero rnd differs from the
// deterministic one and verifies under the library with the composite context.
func TestHedgedMLDSASignatureVerifies(t *testing.T) {
	seed := mlSeed(0x40)
	lib, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	key := mlKeyGen(seed)
	msg := compositeRepresentative(bytes.Repeat([]byte{0x5a}, 32))
	hedged := mlSign(key, string(compositeLabel), msg, mlSeed(0x80))
	deterministic := mlSign(key, string(compositeLabel), msg, make([]byte, 32))
	if bytes.Equal(hedged, deterministic) {
		t.Fatal("a non-zero rnd gave the deterministic signature")
	}
	if err := mldsa.Verify(lib.PublicKey(), msg, hedged, &mldsa.Options{Context: string(compositeLabel)}); err != nil {
		t.Fatalf("the hedged signature does not verify: %v", err)
	}
}

// TestHedgedCompositeIsDerived rebuilds P6/composite-hedged.hedged.bin from P6/composite-honest.bin.
// The composite key is the one of seed 40..7f and the subject is the commit of the honest file.
// The ML-DSA-65 half is signed with the rnd 80..9f, which the corpus records as signing_rnd, and
// the Ed25519 half is the deterministic signature over the same representative. The file differs
// from the honest one in the value of the composite signature alone.
func TestHedgedCompositeIsDerived(t *testing.T) {
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	key, err := NewCompositeKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	honest := vectorBytes(t, "composite-honest.bin")
	frames := storedFrames(t, honest)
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
	subject := SignedMessage(record, writer.opener, commit)
	prefix := compositeRecordPrefix(record.KeyID)
	if count := bytes.Count(honest, prefix); count != 1 {
		t.Fatalf("the composite record occurs %d times, want once", count)
	}
	valueStart := bytes.Index(honest, prefix) + len(prefix) + 3
	representative := compositeRepresentative(subject[:])
	hedged := mlSign(mlKeyGen(seed[:32]), string(compositeLabel), representative, mlSeed(0x80))
	value := append(bytes.Clone(hedged), ed25519.Sign(key.ed, representative)...)
	compareDerivedComposite(t, splice(honest, valueStart, value), "composite-hedged.hedged.bin")
}

// hedgedCompositeKey is the composite key whose ML-DSA-65 half is signed with a given rnd. The
// Ed25519 half is the key's own deterministic signature.
type hedgedCompositeKey struct {
	CompositeKey
	ml  *mlKey
	rnd []byte
}

func (k hedgedCompositeKey) sign(message []byte) ([]byte, error) {
	representative := compositeRepresentative(message)
	half := mlSign(k.ml, string(compositeLabel), representative, k.rnd)
	return append(half, ed25519.Sign(k.ed, representative)...), nil
}

// TestHedgedCompositeBothRecordsAreDerived rebuilds P6/composite-hedged.both.bin: the commit of
// composite-honest.bin with two records of one composite key in its signature list. The key is the
// one of seed 40..7f. One record has an ML-DSA-65 half made with the rnd 80..9f (the corpus
// signing_rnd) and the other has the deterministic half of the writer. Both sign the one subject,
// as a record's subject names the key and not the value. The records are in ascending bytewise
// order (P6-52). The test writes the commit once with each key, takes the record of each, and joins
// them under one list head. It also checks that the derived file gives two valid results.
func TestHedgedCompositeBothRecordsAreDerived(t *testing.T) {
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	plain, err := NewCompositeKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	hedged := hedgedCompositeKey{CompositeKey: plain, ml: mlKeyGen(seed[:32]), rnd: mlSeed(0x80)}
	frames := storedFrames(t, vectorBytes(t, "composite-honest.bin"))
	written := make([][]byte, 2)
	for i, key := range []SigningKey{hedged, plain} {
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(frames[0].frameType, frames[0].content, frames[0].payload); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.CommitSignedWith(key); err != nil {
			t.Fatal(err)
		}
		written[i] = writer.Bytes()
	}
	keyID := KeyIdentifier(CompositeAlgorithm, plain.PublicKey())
	prefix := compositeRecordPrefix(keyID)
	start := bytes.Index(written[0], prefix)
	if start < 1 || written[0][start-1] != 0x81 || bytes.Count(written[0], prefix) != 1 {
		t.Fatal("the written commit does not end in a list of one composite record")
	}
	if !bytes.Equal(written[0][:start], written[1][:start]) || len(written[0]) != len(written[1]) {
		t.Fatal("the two commits differ before their records")
	}
	records := [][]byte{written[0][start:], written[1][start:]}
	if bytes.Equal(records[0], records[1]) {
		t.Fatal("the hedged and the deterministic record are equal")
	}
	slices.SortFunc(records, bytes.Compare)
	both := append(bytes.Clone(written[0][:start-1]), 0x82)
	both = append(both, records[0]...)
	both = append(both, records[1]...)
	compareDerivedComposite(t, both, "composite-hedged.both.bin")

	held := HeldKey{KeyID: keyID, Algorithm: CompositeAlgorithm, PublicKey: plain.PublicKey()}
	result := ReadWire(both, DefaultReadCapacity(), held)
	valid := 0
	for i := range result.Segments {
		for _, item := range result.Segments[i].Items {
			if item.Frame == nil {
				continue
			}
			for _, signature := range item.Frame.Signatures {
				if signature.Status == SignatureValid {
					valid++
				}
			}
		}
	}
	if valid != 2 {
		t.Fatalf("got %d valid results, want the two records of one key", valid)
	}
}
