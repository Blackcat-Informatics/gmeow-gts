// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type signCase struct {
	PublicKeyFile string `json:"public_key_file"`
	ValueFile     string `json:"value_file"`
	Signer        struct {
		PublicKey string `json:"public_key"`
		Algorithm uint64 `json:"algorithm"`
		KeyID     string `json:"key_id"`
	} `json:"signer"`
	SubjectFields struct {
		HeaderIdentifier string `json:"header_identifier"`
		FrameIdentifier  string `json:"frame_identifier"`
	} `json:"subject_fields"`
	Result struct {
		Subject     string `json:"subject"`
		Message     string `json:"message"`
		Value       string `json:"value"`
		MPrime      string `json:"m_prime"`
		ValueLength int    `json:"value_length"`
		ValueSHA256 string `json:"value_sha256"`
	} `json:"result"`
}

// loadSignCase reads the single case of the P6 reproduction vector `name`.
func loadSignCase(t *testing.T, name string) signCase {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P6", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []signCase `json:"cases"`
	}
	if err := json.Unmarshal(text, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) != 1 {
		t.Fatalf("%s: want one case, have %d", name, len(file.Cases))
	}
	return file.Cases[0]
}

func vectorBytes(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P6", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustDigest(t *testing.T, value string) Digest {
	t.Helper()
	var digest Digest
	copy(digest[:], mustHex(t, value))
	return digest
}

// TestCompositeReproductionVerifies checks that the composite vector's value
// verifies over its representative, and that the representative and the value
// match the recorded bytes.
func TestCompositeReproductionVerifies(t *testing.T) {
	c := loadSignCase(t, "sign-composite-reproduce")
	publicKey := vectorBytes(t, c.PublicKeyFile)
	value := vectorBytes(t, c.ValueFile)
	keyID := KeyIdentifier(CompositeAlgorithm, publicKey)
	if keyID != mustDigest(t, c.Signer.KeyID) {
		t.Fatalf("composite key id %x, want %s", keyID, c.Signer.KeyID)
	}
	h0 := mustDigest(t, c.SubjectFields.HeaderIdentifier)
	frame := mustDigest(t, c.SubjectFields.FrameIdentifier)
	record := SignatureRecord{Algorithm: CompositeAlgorithm, KeyID: keyID, Value: value}
	if got := hex.EncodeToString(SubjectPreimage(record, h0, frame)); got != c.Result.Subject {
		t.Fatalf("subject %s, want %s", got, c.Result.Subject)
	}
	message := SignedMessage(record, h0, frame)
	if got := hex.EncodeToString(compositeRepresentative(message[:])); got != c.Result.MPrime {
		t.Fatalf("representative %s, want %s", got, c.Result.MPrime)
	}
	if len(value) != c.Result.ValueLength {
		t.Fatalf("value length %d, want %d", len(value), c.Result.ValueLength)
	}
	if digest := sha256.Sum256(value); hex.EncodeToString(digest[:]) != c.Result.ValueSHA256 {
		t.Fatalf("value digest %x, want %s", digest, c.Result.ValueSHA256)
	}
	held := []HeldKey{{KeyID: keyID, Algorithm: CompositeAlgorithm, PublicKey: publicKey}}
	if got := VerifySignature(record, h0, frame, held); got.Status != SignatureValid {
		t.Fatalf("honest composite signature: %+v", got)
	}
}

// compositeFixture returns the honest composite record and the held key of the
// reproduction vector, so each negative case alters one part of a valid signature.
func compositeFixture(t *testing.T) (SignatureRecord, Digest, Digest, []HeldKey) {
	t.Helper()
	c := loadSignCase(t, "sign-composite-reproduce")
	publicKey := vectorBytes(t, c.PublicKeyFile)
	keyID := KeyIdentifier(CompositeAlgorithm, publicKey)
	record := SignatureRecord{
		Algorithm: CompositeAlgorithm,
		KeyID:     keyID,
		Value:     vectorBytes(t, c.ValueFile),
	}
	held := []HeldKey{{KeyID: keyID, Algorithm: CompositeAlgorithm, PublicKey: publicKey}}
	return record, mustDigest(t, c.SubjectFields.HeaderIdentifier), mustDigest(t, c.SubjectFields.FrameIdentifier), held
}

// TestCompositeRefusesEachAlteredComponent: a composite signature is valid only
// when both halves hold, and the reason names the half that fails.
func TestCompositeRefusesEachAlteredComponent(t *testing.T) {
	cases := []struct {
		name   string
		alter  func(value []byte) []byte
		reason SignatureReason
	}{
		{
			name: "ML-DSA half zeroed",
			alter: func(value []byte) []byte {
				out := bytes.Clone(value)
				clear(out[:mldsa65ValueLength])
				return out
			},
			reason: ReasonCompositePostQuantum,
		},
		{
			name: "Ed25519 half zeroed",
			alter: func(value []byte) []byte {
				out := bytes.Clone(value)
				clear(out[mldsa65ValueLength:])
				return out
			},
			reason: ReasonCompositeClassical,
		},
		{
			name: "ML-DSA half stripped",
			alter: func(value []byte) []byte {
				return value[mldsa65ValueLength:]
			},
			reason: ReasonValueLength,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record, h0, frame, held := compositeFixture(t)
			record.Value = tc.alter(record.Value)
			got := VerifySignature(record, h0, frame, held)
			if got.Status != SignatureInvalid || got.Reason != tc.reason {
				t.Fatalf("got %+v, want invalid %s", got, tc.reason)
			}
		})
	}
}

// TestCompositeRefusesAKeyOfTheWrongAlgorithm: a held key whose bytes do not
// match the record's key identifier is refused as a mismatch, not verified.
func TestCompositeRefusesAKeyOfTheWrongAlgorithm(t *testing.T) {
	record, h0, frame, held := compositeFixture(t)
	held[0].Algorithm = 1
	if got := VerifySignature(record, h0, frame, held); got.Reason != ReasonKeyMismatch {
		t.Fatalf("got %+v, want key_mismatch", got)
	}
}

// heldReproductionKeys are the keys of the reproduction vectors, which the frame
// vectors named below are signed with.
func heldReproductionKeys(t *testing.T) []HeldKey {
	t.Helper()
	composite := loadSignCase(t, "sign-composite-reproduce")
	compositeKey := vectorBytes(t, composite.PublicKeyFile)
	_, fixture := recoveredKeys()
	edKey := fixture.PublicKey()
	return []HeldKey{
		{KeyID: KeyIdentifier(CompositeAlgorithm, compositeKey), Algorithm: CompositeAlgorithm, PublicKey: compositeKey},
		{KeyID: KeyIdentifier(CompositeAlgorithm, edKey), Algorithm: CompositeAlgorithm, PublicKey: edKey},
	}
}

// TestFrameSignaturesMatchTheVectors reads each frame vector through the reader with
// the reproduction keys, and checks the status and reason of its signature against
// the vector's recorded result. Each vector's signature is the first one of its frame.
func TestFrameSignaturesMatchTheVectors(t *testing.T) {
	cases := []struct {
		name   string
		status SignatureStatus
		reason SignatureReason
	}{
		{"composite-honest", SignatureValid, ""},
		{"composite-both", SignatureInvalid, ReasonCompositeClassical},
		{"composite-classical-scalar", SignatureInvalid, ReasonCompositeClassical},
		{"composite-classical-small-order", SignatureInvalid, ReasonCompositeClassical},
		{"composite-ed25519-zeroed", SignatureInvalid, ReasonCompositeClassical},
		{"composite-halves-two-keys", SignatureInvalid, ReasonCompositeClassical},
		{"composite-halves-two-subjects", SignatureInvalid, ReasonCompositeClassical},
		{"composite-label-wrong", SignatureInvalid, ReasonCompositeClassical},
		{"composite-post-quantum", SignatureInvalid, ReasonCompositePostQuantum},
		{"composite-stripped-half", SignatureInvalid, ReasonCompositePostQuantum},
	}
	keys := heldReproductionKeys(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := ReadWire(vectorBytes(t, tc.name+".bin"), DefaultReadCapacity(), keys...)
			var found *SignatureResult
			for i := range result.Segments {
				for _, item := range result.Segments[i].Items {
					if item.Frame != nil && len(item.Frame.Signatures) > 0 && found == nil {
						found = &item.Frame.Signatures[0]
					}
				}
			}
			if found == nil {
				t.Fatal("no frame carries a signature result")
			}
			if found.Status != tc.status || found.Reason != tc.reason {
				t.Fatalf("got %s %q, want %s %q", found.Status, found.Reason, tc.status, tc.reason)
			}
		})
	}
}

// smallOrderEncodingList is the eight encodings of the points of small order (P6 section 4.1).
var smallOrderEncodingList = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

// TestSmallOrderComponents exercises every forbidden Ed25519 encoding.
func TestSmallOrderComponents(t *testing.T) {
	for _, encoding := range smallOrderEncodingList {
		point := mustHex(t, encoding)
		if got := ed25519Strict(point, nil, make([]byte, 64)); got != ReasonSmallOrderKey {
			t.Fatalf("small-order key %s: %s", encoding, got)
		}
	}
}

// frameSignatureOutcomes returns each signature result of each frame of the vector, in order.
func frameSignatureOutcomes(t *testing.T, name string, keys []HeldKey) [][2]string {
	t.Helper()
	result := ReadWire(vectorBytes(t, name), DefaultReadCapacity(), keys...)
	var outcomes [][2]string
	for i := range result.Segments {
		for _, item := range result.Segments[i].Items {
			if item.Frame == nil {
				continue
			}
			for _, signature := range item.Frame.Signatures {
				outcomes = append(outcomes, [2]string{string(signature.Status), string(signature.Reason)})
			}
		}
	}
	return outcomes
}

// TestEachRecordOfAFrameGetsItsOwnResult: a frame with one record of each algorithm, or two
// records of one held key, gives one result per record, in the order the records are listed.
func TestEachRecordOfAFrameGetsItsOwnResult(t *testing.T) {
	keys := heldReproductionKeys(t)
	valid := [2]string{string(SignatureValid), ""}
	cases := []struct {
		name string
		want [][2]string
	}{
		{"sig-record-valid.bin", [][2]string{valid, valid}},
		{"composite-hedged.both.bin", [][2]string{valid, valid}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := frameSignatureOutcomes(t, tc.name, keys)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d results %v, want %d", len(got), got, len(tc.want))
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("result %d: got %v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestRepeatedRecordsAreRefusedOnceAndGiveNoResult: two equal records in one list are
// unordered_or_repeated, and the frame has no signature result (P6 section 1).
func TestRepeatedRecordsAreRefusedOnceAndGiveNoResult(t *testing.T) {
	result := ReadWire(vectorBytes(t, "sig-duplicate-records.bin"), DefaultReadCapacity(), heldReproductionKeys(t)...)
	var frames int
	for i := range result.Segments {
		for _, item := range result.Segments[i].Items {
			if item.Frame == nil {
				continue
			}
			frames++
			if item.Frame.Malformed != UnorderedOrRepeated {
				t.Fatalf("frame malformed %q, want %q", item.Frame.Malformed, UnorderedOrRepeated)
			}
			if len(item.Frame.Signatures) != 0 {
				t.Fatalf("frame has %d signature results, want none", len(item.Frame.Signatures))
			}
		}
	}
	if frames != 1 {
		t.Fatalf("got %d frames, want 1", frames)
	}
}

// The order key includes the last prefix octet and ignores the following octet.
func TestSignatureOrderPrefix(t *testing.T) {
	for _, tc := range []struct {
		name string
		want Reason
	}{
		{"sig-order-prefix.byte-3373.bin", ""},
		{"sig-order-prefix.byte-3374.bin", UnorderedOrRepeated},
	} {
		wire := vectorBytes(t, tc.name)
		result := ReadWire(wire, DefaultReadCapacity())
		items := result.Segments[0].Items
		last := items[len(items)-1]
		frame := last.Frame
		if frame == nil || frame.Malformed != tc.want {
			t.Fatalf("%s: got frame %+v, want malformed %q", tc.name, frame, tc.want)
		}
		// Grammar precedes capacity. An elided list has the same envelope
		// verdict even when the order key is split across reused chunks.
		capacity := DefaultReadCapacity()
		capacity.StoredBytesPerFrame = 128
		small := ReadWire(wire, capacity).Segments[0].Items
		refused := small[len(small)-1].Frame
		if refused.Malformed != tc.want || refused.signed || len(refused.Signatures) != 0 {
			t.Fatalf("%s: oversized list has malformed %q, signed %v", tc.name, refused.Malformed, refused.signed)
		}
		fields := itemValues{remaining: wire[last.Offset+2 : last.End]}
		for range 9 {
			fields.next()
		}
		var list signatureList
		var scratch [7]byte
		for rest := fields.remaining; len(rest) > 0; {
			n := copy(scratch[:], rest)
			list.feed(scratch[:n])
			clear(scratch[:])
			rest = rest[n:]
		}
		if got := list.verdict(); got != tc.want {
			t.Errorf("%s: fragmented list has malformed %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDiscardedSignatureRecordsUseBoundedStorage(t *testing.T) {
	list := arrayHead(512)
	for algorithm := uint64(2); algorithm < 514; algorithm++ {
		list = append(list, encArray(encUint(algorithm), encBytes(make([]byte, 32)), encBytes(nil))...)
	}
	allocs := testing.AllocsPerRun(3, func() {
		grammar := signatureList{newer: true}
		records := grammar.decode(list, false)
		reason := grammar.verdict()
		if len(records) != 0 || reason != "" {
			t.Fatalf("discarded signature list has %d records and malformed %q", len(records), reason)
		}
	})
	if allocs > 2 {
		t.Fatalf("grammar-only walk allocated %.0f times for 512 records", allocs)
	}
}

// P2-57 rejects the entire signature list before R20 when the reader knows
// the segment registry. The common framing test still judges it at registry 1.
func TestReaderRegistryGovernsSignatureListAdmission(t *testing.T) {
	wire := vectorBytes(t, "proc-unknown-algorithm.bin")
	frames := storedFrames(t, wire)
	frame := frames[len(frames)-1]
	known := heldReproductionKeys(t)[0]
	inputs := ReadInputs{HeldKeys: []HeldKey{known}}
	ordinary := encArray(encUint(CompositeAlgorithm), encBytes(known.KeyID[:]), encBytes(make([]byte, 3373)))
	future := frame.signatures[1:] // The fixture has one higher algorithm.
	prefix := wire[:frame.end-len(frame.signatures)]
	mixed := slices.Concat(prefix, arrayHead(2), ordinary, future, wire[frame.end:])
	badKey := encArray(encUint(3), encBytes(nil), encBytes(nil))
	badLater := slices.Concat(prefix, arrayHead(1), badKey, wire[frame.end:])
	for _, tc := range []struct {
		name             string
		data             []byte
		futureResults    int
		futureReason     FindingReason
		verificationCost uint64
	}{
		{"future algorithm", wire, 1, ReasonUnknownSignatureAlgorithm, 0},
		{"known then future", mixed, 2, ReasonUnknownSignatureAlgorithm, 68},
		{"future then short key", badLater, 0, ReasonWrongLength, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var futureSpent uint64
			for _, registry := range []uint64{1, 2, 3} {
				capacity := DefaultReadCapacity()
				capacity.RegistryVersion = registry
				read, spent, err := ReadWhole(t.Context(), tc.data, capacity, inputs)
				if err != nil {
					t.Fatal(err)
				}
				last := read.File.Segments[0].Frames[len(frames)-1]
				wantSignatures, wantFinding, wantReason := 0, FindingMalformedValue, ReasonUnregisteredValue
				if registry == 1 {
					futureSpent = spent.Cryptographic
					wantSignatures, wantReason = tc.futureResults, tc.futureReason
					if wantSignatures > 0 {
						wantFinding = FindingSignatureUnverified
					}
				} else if spent.Cryptographic+tc.verificationCost != futureSpent {
					t.Errorf("registry %d spent %d; registry 1 spent %d, want difference %d", registry, spent.Cryptographic, futureSpent, tc.verificationCost)
				}
				if len(last.Signatures) != wantSignatures || !slices.ContainsFunc(last.Findings, func(f Finding) bool {
					return f.Code == wantFinding && f.Reason == wantReason
				}) {
					t.Errorf("registry %d: signatures %v findings %v", registry, last.Signatures, last.Findings)
				}
			}
		})
	}
}

// TestRecordsOfOneKeyAreEachJudged: two records of one held key in one list give two results,
// and each is judged alone (P6-5): a refused record does not change its neighbour's result.
func TestRecordsOfOneKeyAreEachJudged(t *testing.T) {
	keys := heldReproductionKeys(t)
	outcomes := frameSignatureOutcomes(t, "sig-same-key-two-values.bin", keys)
	if len(outcomes) != 2 {
		t.Fatalf("got %d results %v, want 2", len(outcomes), outcomes)
	}
	valid := 0
	for _, outcome := range outcomes {
		if outcome[0] == string(SignatureValid) {
			valid++
		}
	}
	if valid != 1 {
		t.Fatalf("got %d valid results in %v, want exactly one", valid, outcomes)
	}
}

// TestAValidRecordBesideAnUnheldKeyIsStillValid: a record under a key the verifier does not hold
// is unverified, and the valid record beside it keeps its own result.
func TestAValidRecordBesideAnUnheldKeyIsStillValid(t *testing.T) {
	outcomes := frameSignatureOutcomes(t, "sig-list-independence.bin", heldReproductionKeys(t))
	if len(outcomes) != 2 {
		t.Fatalf("got %d results %v, want 2", len(outcomes), outcomes)
	}
	if outcomes[0] != [2]string{string(SignatureUnverified), string(ReasonKeyNotHeld)} {
		t.Fatalf("first result %v, want unverified key_not_held", outcomes[0])
	}
	if outcomes[1] != [2]string{string(SignatureValid), ""} {
		t.Fatalf("second result %v, want valid", outcomes[1])
	}
}

// vectorKey returns the public key that the vector's recorded read result carries for the key
// of its recorded outcome: the bytes after the identifier and algorithm code in [id, algorithm, key].
func vectorKey(t *testing.T, name string) []byte {
	t.Helper()
	var file struct {
		Cases []struct {
			ReadResult string `json:"read_result"`
			Result     struct {
				Result []any `json:"result"`
			} `json:"result"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(vectorBytes(t, name+".json"), &file); err != nil {
		t.Fatal(err)
	}
	keyID, _ := file.Cases[0].Result.Result[3].(string)
	return vectorKeyOf(t, name, keyID)
}

// vectorKeyOf is vectorKey for an identifier that the recorded read result of `name` carries.
func vectorKeyOf(t *testing.T, name, keyID string) []byte {
	t.Helper()
	var file struct {
		Cases []struct {
			ReadResult string `json:"read_result"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(vectorBytes(t, name+".json"), &file); err != nil {
		t.Fatal(err)
	}
	data := mustHex(t, file.Cases[0].ReadResult)
	id := mustHex(t, keyID)
	// The identifier occurs in several lists; the key record is the one whose algorithm code is
	// followed by a byte string.
	for from := 0; ; {
		offset := bytes.Index(data[from:], id)
		if offset < 0 {
			t.Fatalf("%s: no key record for identifier %s", name, keyID)
		}
		rest := data[from+offset+len(id):]
		from += offset + 1
		if len(rest) < 4 || rest[0] > 0x17 {
			continue
		}
		switch rest[1] {
		case 0x58:
			return rest[3 : 3+int(rest[2])]
		case 0x59:
			return rest[4 : 4+(int(rest[2])<<8|int(rest[3]))]
		}
	}
}

// TestHeldKeysOutsideTheirEncodingGiveTheCorpusOutcomes: a held composite key of the wrong
// length produces the recorded length failure.
func TestHeldKeysOutsideTheirEncodingGiveTheCorpusOutcomes(t *testing.T) {
	cases := []struct {
		name      string
		algorithm uint64
		reason    SignatureReason
	}{
		{"composite-key-1983", CompositeAlgorithm, ReasonValueLength},
		{"composite-key-1985", CompositeAlgorithm, ReasonValueLength},
	}
	for _, c := range cases {
		key := vectorKey(t, c.name)
		held := HeldKey{KeyID: KeyIdentifier(c.algorithm, key), Algorithm: c.algorithm, PublicKey: key}
		outcomes := frameSignatureOutcomes(t, c.name+".bin", []HeldKey{held})
		if len(outcomes) != 1 || outcomes[0] != [2]string{"invalid", string(c.reason)} {
			t.Fatalf("%s: got %v, want invalid %s", c.name, outcomes, c.reason)
		}
	}
}

// TestSignatureListOrderIsAscendingAndEachRecordValid: the frame of three records of three
// keys, listed in ascending bytewise order, gives three valid results in that order. The key
// of the first record is carried by the read results of the other frame vectors.
func TestSignatureListOrderIsAscendingAndEachRecordValid(t *testing.T) {
	var file struct {
		Cases []struct {
			Result map[string][][]any `json:"result"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(vectorBytes(t, "sig-list-order.json"), &file); err != nil {
		t.Fatal(err)
	}
	rows := file.Cases[0].Result["ABC"]
	fixture, _ := recoveredKeys()
	key := fixture.PublicKey()
	keys := append(heldReproductionKeys(t), HeldKey{KeyID: KeyIdentifier(CompositeAlgorithm, key), Algorithm: CompositeAlgorithm, PublicKey: key})
	outcomes := frameSignatureOutcomes(t, "sig-list-order.bin", keys)
	if len(outcomes) != len(rows) {
		t.Fatalf("got %d results %v, want %d", len(outcomes), outcomes, len(rows))
	}
	for i, outcome := range outcomes {
		if outcome != [2]string{string(SignatureValid), ""} {
			t.Fatalf("result %d is %v, want valid", i, outcome)
		}
	}
}

// TestCompositeHeldKeyVectorsGiveTheCorpusOutcome reads the corpus vectors of the composite of
// composite-honest.bin held under a partial key: the Ed25519 half of its key alone
// (unverified, key_not_held), and its key identifier with the Ed25519 bytes (invalid,
// key_mismatch). Each is read with the held keys the vector records and gives the status and
// reason the vector records.
func TestCompositeHeldKeyVectorsGiveTheCorpusOutcome(t *testing.T) {
	for _, name := range []string{"composite-ed25519-key-only", "composite-key-mismatch-ed25519"} {
		t.Run(name, func(t *testing.T) {
			var vector struct {
				Cases []struct {
					InputFile string `json:"input_file"`
					Read      struct {
						HeldKeys [][]any `json:"held_keys"`
					} `json:"read"`
					Result []any `json:"result"`
				} `json:"cases"`
			}
			if err := json.Unmarshal(vectorBytes(t, name+".json"), &vector); err != nil {
				t.Fatal(err)
			}
			if len(vector.Cases) != 1 {
				t.Fatalf("got %d cases, want 1", len(vector.Cases))
			}
			c := vector.Cases[0]
			var keys []HeldKey
			for _, entry := range c.Read.HeldKeys {
				keys = append(keys, HeldKey{
					KeyID:     mustDigest(t, entry[0].(string)),
					Algorithm: uint64(entry[1].(float64)),
					PublicKey: mustHex(t, entry[2].(string)),
				})
			}
			wantStatus, wantReason := c.Result[0].(string), c.Result[1].(string)
			outcomes := frameSignatureOutcomes(t, c.InputFile, keys)
			if len(outcomes) != 1 || outcomes[0] != [2]string{wantStatus, wantReason} {
				t.Fatalf("got %v, want [%s %s]", outcomes, wantStatus, wantReason)
			}
		})
	}
}

func TestRetiredSignatureCodeIsMalformedInEveryRegistry(t *testing.T) {
	for _, version := range []string{"current", "newer"} {
		name := "registry__signature__code-one." + version + ".bin"
		data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P2", name))
		if err != nil {
			t.Fatal(err)
		}
		read := ReadWire(data, DefaultReadCapacity())
		frame := read.Segments[0].Items[1].Frame
		if frame.Malformed != UnregisteredValue || len(frame.Signatures) != 0 {
			t.Errorf("%s: malformed %s, signature count %d", name, frame.Malformed, len(frame.Signatures))
		}
	}
}
