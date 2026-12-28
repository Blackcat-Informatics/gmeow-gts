// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func spacedHex(t *testing.T, text string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// The sealed frame of P8 section 13.4: the key schedule of 13.1, the associated
// data of 13.3, the padded plaintext P and the ciphertext C.
func sealedExample(t *testing.T) (aead, nonce, associated, plaintext, ciphertext []byte) {
	t.Helper()
	aead = spacedHex(t, "da2d6ab179deb700f11d6eb37ce9d9d0edf01cd46ca20f81d16975092e93e73f")
	nonce = spacedHex(t, "8d39c97fe3fff6d6cb75694d")
	associated = spacedHex(t, `8558203cf2458070a868d293d9daf5266129e819988dd9d36f2f615c87e58a03
		b637355820111111111111111111111111111111111111111111111111111111
		11111111114666696c652d310001`)
	plaintext = spacedHex(t, `8609820103182c58206866ca18c1bb3dede76969e9116f7feb78cd87e31d0758
		c71b8f6e30499a34568101582c82818301815820fd333553fcd5a9a21f2f02d8
		975a121d076261ab21681b642bd99ce82fb597ab034361626300000000000000`)
	ciphertext = spacedHex(t, `4d8061d22b2b99f41f372d1b76b9ac35d78ed7a428de87ca60a3efd529463149
		2d6d8b77b6ffccaad9fb802cafd620537c482c99b53ca5178a7c1685f7f6d41f
		f09f38d67913b4c782b91320718c5d92d927069d6bee5b02e50569a0ebed3b4d
		6f9df0b7c28ecb19c1a99a1f6d2a754b`)
	return aead, nonce, associated, plaintext, ciphertext
}

// TestKeyScheduleOpensTheSealedExample protects the key schedule of P8 section 5
// and the cipher against the worked example of 13.1 and 13.4: the schedule
// gives K_aead and K_commit, and the ciphertext opens to P. A flipped byte of
// the ciphertext or of the associated data does not open.
func TestKeyScheduleOpensTheSealedExample(t *testing.T) {
	var segmentKey [32]byte
	for i := range segmentKey {
		segmentKey[i] = byte(i)
	}
	derivedAEAD, derivedCommit := keySchedule(segmentKey)
	aead, nonce, associated, plaintext, ciphertext := sealedExample(t)
	if !bytes.Equal(derivedAEAD, aead) {
		t.Fatalf("K_aead %x", derivedAEAD)
	}
	if want := "0369b8f733f62e5debdac14665f5faa8530d24e5de5abdac5e8c40db2e909c89"; hex.EncodeToString(derivedCommit) != want {
		t.Fatalf("K_commit %x", derivedCommit)
	}
	opened, err := gcmSIVOpen(aead, nonce, associated, ciphertext)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("the example does not open: %v", err)
	}
	flipped := bytes.Clone(ciphertext)
	flipped[7] ^= 1
	if _, err := gcmSIVOpen(aead, nonce, associated, flipped); err == nil {
		t.Fatal("a changed ciphertext opened")
	}
	changed := bytes.Clone(associated)
	changed[len(changed)-1] ^= 1
	if _, err := gcmSIVOpen(aead, nonce, changed, ciphertext); err == nil {
		t.Fatal("changed associated data opened")
	}
}

// TestPadmeLengths protects the padded lengths of P8 section 6.5.
func TestPadmeLengths(t *testing.T) {
	for n, want := range map[uint64]uint64{0: 0, 1: 1, 2: 2, 82: 88, 89: 96, 100: 104, 129: 144, 1000: 1024, 1 << 27: 1 << 27} {
		if got := padme(n); got != want {
			t.Errorf("padme(%d) = %d, want %d", n, got, want)
		}
	}
}

// A second suppress frame has exactly enough decoded credit if the first
// authenticated record failed its shape check before payload admission.
func TestSealedInnerAdmission(t *testing.T) {
	payload := payloadOf(entryTerm)
	plaintext := func(kind byte, content, storage []byte) []byte {
		item := append([]byte{0x86, kind}, content...)
		item = appendUint(item, uint64(len(payload)))
		digest := hash("gts2 payload", payload)
		item = appendBytes(item, digest[:])
		item = append(item, storage...)
		item = appendBytes(item, payload)
		return append(item, make([]byte, int(padme(uint64(len(item))))-len(item))...)
	}
	plain := []byte{0x81, 1}
	future := []byte{0x82, 3, 0}
	for _, test := range []struct {
		name             string
		reader, segment  uint64
		kind             byte
		content, storage []byte
		secondFolds      bool
	}{
		{"future storage", 2, 3, 7, contentOf(1), future, false},
		{"unregistered storage", 2, 2, 7, contentOf(1), future, true},
		{"malformed future storage", 2, 3, 7, contentOf(1), []byte{0x82, 3, 0xf6}, true},
		{"wrong stored_plain arity", 2, 3, 7, contentOf(1), []byte{0x82, 1, 0}, true},
		{"malformed pack content", 2, 2, 9, contentOf(1), plain, true},
		{"malformed member index content", 2, 2, 10, contentOf(1), plain, true},
		{"malformed snapshot content", 3, 3, 11, contentOf(1), plain, true},
		{"zero-length external required", 2, 2, 8, []byte{0x83, 0x82, 2, 0x40, 0, 0x81, 1}, plain, true},
		{"suppress count mismatch", 2, 2, 7, contentOf(2), plain, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			segment := suppressSegment(test.segment)
			capacity := DefaultReadCapacity()
			capacity.RegistryVersion = test.reader
			capacity.DecodedBytesPerRead = uint64(len(payload))
			budget := payloadBudget{capacity: capacity}
			if folded, stopped := segment.suppressOutcome(segment.Opener.openInner(plaintext(test.kind, test.content, test.storage), &budget), budget.capacity.RegistryVersion); folded || stopped {
				t.Fatalf("first inner fold = %v, stopped = %v", folded, stopped)
			}
			if folded, stopped := segment.suppressOutcome(segment.Opener.openInner(plaintext(7, contentOf(1), plain), &budget), budget.capacity.RegistryVersion); folded != test.secondFolds || stopped {
				t.Fatalf("second inner fold = %v, want %v, stopped = %v", folded, test.secondFolds, stopped)
			}
		})
	}
}

// TestSealedInnerDepth protects the nesting limit in the two roots inside a
// seal (P8 section 7.2, DEPTH): a typed failure decided before the first
// too-deep item stands, and with none the sealed frame is refused for depth.
func TestSealedInnerDepth(t *testing.T) {
	deep := append(bytes.Repeat([]byte{0x81}, 1100), 0)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	plaintext := func(kind byte, content, payload []byte) []byte {
		item := join([]byte{0x86, kind}, content)
		item = appendUint(item, uint64(len(payload)))
		digest := hash("gts2 payload", payload)
		item = appendBytes(item, digest[:])
		item = append(item, 0x81, 1)
		item = appendBytes(item, payload)
		return append(item, make([]byte, int(padme(uint64(len(item))))-len(item))...)
	}
	// A suppression of one statement whose first leaf nests past the limit
	// through triples, so no typed failure precedes the refusal.
	deepLeaf := join([]byte{0x81, 0x82, 1}, bytes.Repeat([]byte{0x82, 3, 0x83}, 600))
	for _, test := range []struct {
		name    string
		segment uint64
		kind    byte
		content []byte
		payload []byte
		want    FindingReason
	}{
		{"record: shallow failure", 2, 6, join([]byte{0x81}, deep), []byte{0x80}, ReasonWrongType},
		{"record: depth", 3, 12, deep, []byte{0x80}, ReasonNestingDepth},
		{"payload: shallow failure", 2, 6, []byte{0x81, 1}, join([]byte{0x81, 0x82, 0x82, 9}, deep), ReasonUnregisteredValue},
		{"payload: content value", 2, 9, []byte{0x82, 0, 0}, join([]byte{0x81}, deep), ReasonOutOfRange},
		{"payload: depth", 2, 7, []byte{0x81, 1}, deepLeaf, ReasonNestingDepth},
		{"member payload: shallow failure", 2, 10, []byte{0x82, 0, 0}, join([]byte{0x81}, deep), ReasonWrongLength},
	} {
		t.Run(test.name, func(t *testing.T) {
			segment := suppressSegment(test.segment)
			capacity := DefaultReadCapacity()
			capacity.RegistryVersion = 2
			fold := segmentFold{build: &resultBuild{registry: 2}, segment: &segment}
			out := fold.settleSealed(segment.Opener.openInner(plaintext(test.kind, test.content, test.payload), &payloadBudget{capacity: capacity}))
			if out.frame != nil {
				// The content phase judges the payload of the settled inner frame.
				if failure := fold.judgePayload(out.frame, out.frame.Payload.Decoded); failure == nil || reasonCode(failure.reason) != test.want {
					t.Fatalf("content failure = %+v, want %v", failure, test.want)
				}
				return
			}
			opaque, code := OpaqueMalformed, FindingMalformedValue
			if test.want == ReasonNestingDepth {
				opaque, code = OpaqueExceedsCapacity, FindingExceedsCapacity
			}
			if out.reason != opaque || out.finding.Code != code || out.finding.Reason != test.want {
				t.Fatalf("outcome = %v, finding %v %v", out.reason, out.finding.Code, out.finding.Reason)
			}
			if test.want == ReasonNestingDepth && (out.payload == nil || out.payload.State != Unchecked || *out.finding.Count != nestingLimit+1) {
				t.Fatalf("depth refusal payload = %+v, count = %v", out.payload, out.finding.Count)
			}
		})
	}
}

// TestSealedSuppressNeedsItsKey protects P8 section 7.2 as check 7 uses it: an
// inner suppress frame counts only when the sealed frame opens. With the right
// segment key the unsigned sealed frame of evidence-suppress-sealed gives one
// unauthenticated suppress frame; with no key, or a key that fails the AEAD, it
// gives none; a sealing input that lists a key twice is refused.
func TestSealedSuppressNeedsItsKey(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "PF-evidence", "evidence-suppress-sealed.bin"))
	if err != nil {
		t.Fatal(err)
	}
	var id [32]byte
	for i := range id {
		id[i] = 0x11
	}
	var key, other [32]byte
	for i := range key {
		key[i], other[i] = byte(i), byte(i+1)
	}
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 2
	read := func(sealing SealingInput) WireResult {
		return ReadWith(t.Context(), data, capacity, ReadInputs{Sealing: sealing})
	}
	count := func(sealing SealingInput) uint64 {
		t.Helper()
		findings, err := read(sealing).CheckEvidence()
		if err != nil {
			t.Fatal(err)
		}
		for _, finding := range findings {
			if finding.Check == EvidenceSuppressUnauthenticated {
				return *finding.Count
			}
		}
		return 0
	}
	if got := count(SealingInput{SegmentKeys: []SegmentKey{{KeyID: id, Key: key}}}); got != 1 {
		t.Errorf("with the key: %d unauthenticated suppress frames, want 1", got)
	}
	if got := count(SealingInput{}); got != 0 {
		t.Errorf("with no key: %d, want 0", got)
	}
	if got := count(SealingInput{SegmentKeys: []SegmentKey{{KeyID: id, Key: other}}}); got != 0 {
		t.Errorf("with a wrong key: %d, want 0", got)
	}
	// The seven outer frames declare exactly 188 decoded bytes. The
	// authenticated inner suppress payload also needs credit from that total.
	capacity.DecodedBytesPerRead = 188
	if got := count(SealingInput{SegmentKeys: []SegmentKey{{KeyID: id, Key: key}}}); got != 0 {
		t.Fatalf("inner suppress counted after the outer frames exhausted the decoded budget: %d", got)
	}
	capacity.DecodedBytesPerRead = DefaultReadCapacity().DecodedBytesPerRead
	duplicated := SealingInput{SegmentKeys: []SegmentKey{{KeyID: id, Key: key}, {KeyID: id, Key: key}}}
	capacity.CryptographicUnits = 39
	if out := read(duplicated); out.Stopped == nil || out.Stopped.Stage != StageKeyInput || out.Refused != nil {
		t.Fatalf("ordering debit did not take precedence over duplicate keys: %+v", out.Stopped)
	}
	capacity.CryptographicUnits = 40
	out := read(duplicated)
	var refused *SealingInputRefused
	if !errors.As(out.Refused, &refused) || refused.Index != 1 || out.Dispatch != "" {
		t.Fatalf("unexpected duplicate-key outcome: %+v", out.Refused)
	}
	if _, err := out.CheckEvidence(); err != out.Refused {
		t.Fatalf("evidence changed duplicate-key outcome: %v", err)
	}
	capacity.RegistryVersion = 1
	if out := read(duplicated); !errors.Is(out.Refused, ErrSealingRegistry) || out.Dispatch != "" {
		t.Fatalf("unexpected registry 1 outcome: %v", out.Refused)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	capacity.RegistryVersion = 2
	capacity.CryptographicUnits = 0
	if out := ReadWith(cancelled, data, capacity, ReadInputs{Sealing: duplicated}); out.Stopped == nil || out.Stopped.Kind != StoppedCancelled || out.Refused != nil || len(out.Segments) != 0 {
		t.Fatalf("cancelled read produced %v, %v", out.Stopped, out.Refused)
	}
}

// A rule on the values of the content record, and a value of a newer registry
// version there, stand before a depth refusal, for a clear frame and for a
// sealed one. The refusal stands where no rule of a part is judged: a broken
// link, and a frame after the fold of its segment stopped (P1 6.3a).
func TestDepthRefusalYieldsToTheContentRecordOnlyWhereContentIsJudged(t *testing.T) {
	outcome := func(t *testing.T, encoded []byte) []any {
		t.Helper()
		var result []any
		if err := cbor.Unmarshal(encoded, &result); err != nil {
			t.Fatal(err)
		}
		segment := result[6].([]any)[1].([]any)[0].([]any)
		return []any{segment[8], segment[16]}
	}
	vectors := filepath.Join("..", "..", "vectors", "v2")
	files, err := filepath.Glob(filepath.Join(vectors, "P1", "nesting-precedence-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no precedence case: %v", err)
	}
	files = append(files, filepath.Join(vectors, "P1", "nesting-payload.json"), filepath.Join(vectors, "P8", "p8-nesting-depth.json"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var document struct {
			Cases []evidenceVectorCase `json:"cases"`
		}
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		for _, c := range document.Cases {
			t.Run(strings.TrimSuffix(filepath.Base(file), ".json")+"/"+c.Label, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join(filepath.Dir(file), c.InputFile))
				if err != nil {
					t.Fatal(err)
				}
				stored, err := hex.DecodeString(c.ReadResult)
				if err != nil {
					t.Fatal(err)
				}
				want := outcome(t, stored)
				capacity := DefaultReadCapacity()
				capacity.RegistryVersion = c.Read.RegistryVersion
				for _, access := range []Access{AccessWhole, AccessForward} {
					capacity.Access = access
					result := readAs(t, data, capacity, ReadInputs{Sealing: c.sealingInput(t)})
					if got := outcome(t, result.Encode()); !reflect.DeepEqual(got, want) {
						t.Fatalf("access %v: segment outcome = %v, want %v", access, got, want)
					}
				}
			})
		}
	}
}

// P3 1.4 step 1, P1 6.3a "Shallow findings" and P1-40c, on frames that no corpus
// case holds.
func TestDepthRefusalKeepsItsPlaceBesideTheOtherRules(t *testing.T) {
	chain := strings.Repeat("81", 1023) + "00"
	shallowRows := "848180" + chain + "8080"
	deepRows := "8481828103" + chain + "8080"
	// One binding whose leaf is a triple nested 510 deep in its object.
	zeros := "5820" + strings.Repeat("00", 32)
	bindings := "8182" + strings.Repeat("820383820100820100", 510) + "820282" + zeros + "4162" + "8202" + zeros
	recipe := "845820" + strings.Repeat("00", 32) + "0582030001"
	frame := func(kind, flags, content, payload string) versionedFrame {
		return versionedFrame{kind: kind, flags: flags, content: content, storage: "8101", payload: payload}
	}
	quads := func(content, payload string) versionedFrame { return frame("02", "f5f4", content, payload) }
	type want struct {
		state    uint64
		findings []codeReason
	}
	check := func(t *testing.T, version byte, frames []versionedFrame, signed bool, wants map[int]want) {
		t.Helper()
		data := versionedHeader(version, 1, 0x81, 1)
		head := hash("gts2 header", data)
		for index, f := range frames {
			item, id := f.after(t, head)
			head = id
			if f.storage != "8101" {
				// A stored_reference stores no bytes of its own.
				stored := appendByteString(nil, unhex(t, f.payload))
				item = bytes.Replace(item, stored, []byte{0x40}, 1)
			}
			if signed && index == len(frames)-1 {
				// The signature list holds one malformed entry.
				item = append(item[:len(item)-1], 0x81, 0x80)
			}
			data = append(data, item...)
		}
		for _, access := range []Access{AccessWhole, AccessForward} {
			listed := readVersioned(t, data, access).File.Segments[0].Frames
			for index, w := range wants {
				var found []codeReason
				for _, finding := range listed[index].Findings {
					// The frames stand past the last commit, which each of them reports.
					if finding.Code != FindingUncommittedTail {
						found = append(found, codeReason{finding.Code, finding.Reason})
					}
				}
				if listed[index].Payload.Tag != w.state || !slices.Equal(found, w.findings) {
					t.Fatalf("access %v: frame %d = %+v %+v, want %+v", access, index, listed[index].Payload, found, w)
				}
			}
		}
	}
	for _, payload := range []string{"828180" + chain, "82818080"} {
		check(t, 3, []versionedFrame{frame("01", "f5f4", "8407818201010101", payload)}, false,
			map[int]want{0: {PayloadTagVerified, []codeReason{{FindingMalformedValue, reasonCode(inconsistentCounts)}}}})
	}
	malformedAndRefused := func(reason Reason) want {
		return want{PayloadTagUnchecked, []codeReason{{FindingMalformedValue, reasonCode(reason)}, {FindingExceedsCapacity, reasonCode(NestingDepth)}}}
	}
	check(t, 4, []versionedFrame{frame("02", "f4f4", "820101", deepRows)}, false,
		map[int]want{0: malformedAndRefused(ForbiddenCombination)})
	stop := quads("820901", "8481828101018182020181018101")
	check(t, 4, []versionedFrame{stop, quads("820101", shallowRows)}, true,
		map[int]want{1: malformedAndRefused(WrongLength)})
	target := frame("06", "f5f4", "8101", bindings)
	reference := target
	reference.storage = "820300"
	check(t, 3, []versionedFrame{target, reference}, false, map[int]want{
		0: {PayloadTagUnchecked, []codeReason{{FindingExceedsCapacity, reasonCode(NestingDepth)}}},
		1: {PayloadTagUnchecked, nil},
	})
	check(t, 3, []versionedFrame{frame("0a", "f5f4", recipe, "81"+chain)}, false,
		map[int]want{0: {PayloadTagVerified, []codeReason{{FindingMalformedValue, reasonCode(UnregisteredValue)}}}})
	one := func(reason Reason) want {
		return want{PayloadTagVerified, []codeReason{{FindingMalformedValue, reasonCode(reason)}}}
	}
	// A snapshot body is walked as one closed item: the empty map stands before the chain.
	check(t, 3, []versionedFrame{frame("13", "f4f4", "80", "820182a0"+chain)}, false,
		map[int]want{0: one(WrongType)})
	// A revision and a scheme above the supported one are values of the content record.
	name := "86008101820158 20" + strings.Repeat("00", 32) + "010901"
	name = strings.ReplaceAll(name, " ", "")
	newer := want{PayloadTagVerified, []codeReason{{FindingUnknownEnumerationValue, ReasonUnknownFrameType}}}
	check(t, 3, []versionedFrame{frame("1818", "f4f4", "8102", "81"+chain)}, false, map[int]want{0: one(OutOfRange)})
	check(t, 4, []versionedFrame{frame("1818", "f4f4", "8102", "81"+chain)}, false, map[int]want{0: newer})
	check(t, 3, []versionedFrame{frame("1819", "f4f4", name, "81"+chain)}, false, map[int]want{0: one(UnregisteredValue)})
	check(t, 4, []versionedFrame{frame("1819", "f4f4", name, "81"+chain)}, false, map[int]want{0: newer})
	// The descriptor of an executable is walked up to the chain.
	check(t, 3, []versionedFrame{frame("1818", "f4f4", "8101", "81"+chain)}, false, map[int]want{0: one(WrongLength)})
	check(t, 3, []versionedFrame{frame("1818", "f4f4", "8101", "8f"+chain)}, false, map[int]want{0: one(WrongType)})
	// The shape of a content record is a field rule for every type the reader holds.
	check(t, 3, []versionedFrame{frame("13", "f4f4", "8100", "8201"+chain)}, false, map[int]want{0: malformedAndRefused(WrongLength)})
	check(t, 3, []versionedFrame{frame("1818", "f4f4", "80", "81"+chain)}, false, map[int]want{0: malformedAndRefused(WrongLength)})
	// The flags of a keys frame are a field rule, so its refusal stands beside the finding.
	check(t, 3, []versionedFrame{frame("11", "f5f4", "820100", "81"+chain)}, false,
		map[int]want{0: malformedAndRefused(ForbiddenCombination)})
	// An index of a sealed segment, whose type run of a later version leaves nothing decided.
	keys := frame("11", "f5f4", "820100", "8281835820"+strings.Repeat("11", 32)+"014080")
	index := frame("0f", "f4f4", "82015820"+strings.Repeat("00", 32), "8681821863"+chain+"80808080")
	check(t, 4, []versionedFrame{keys, index}, false, map[int]want{1: one(ForbiddenCombination)})
	first := frame("0f", "f4f4", "82005820"+strings.Repeat("00", 32), index.payload)
	check(t, 4, []versionedFrame{first, keys}, false, map[int]want{0: one(ForbiddenCombination)})
}

// The inner record is judged in byte order up to its first item too deep. A storage
// tag that the reader does not hold ends no judgement (P8-32).
func TestInnerRecordIsJudgedInByteOrder(t *testing.T) {
	digest := "5820" + strings.Repeat("00", 32)
	deep := strings.Repeat("81", 1100) + "00"
	for _, test := range []struct {
		record  string
		segment uint64
		want    Reason
	}{
		{"8606821801818181" + deep, 3, WrongLength},
		{"8606810101" + digest + "8209" + "00" + deep, 4, WrongType},
	} {
		if _, failure := (Opener{Registry: test.segment}).parseInner(unhex(t, test.record), 3); failure == nil || failure.short || failure.reason != test.want {
			t.Fatalf("failure = %+v, want %q", failure, test.want)
		}
	}
}

// A link that a later frame heals makes the payload of the frame judged, so its
// typed failure stands before the refusal in both accesses (P7 3.8).
func TestHealedFrameIsJudgedBeforeItsDepthRefusal(t *testing.T) {
	chain := strings.Repeat("81", 1023) + "00"
	data := versionedHeader(3, 1, 0x81, 1)
	head := hash("gts2 header", data)
	first, id := versionedFrame{kind: "02", flags: "f5f4", content: "820101", storage: "8101", payload: "848180" + chain + "8080"}.after(t, head)
	broken := id
	broken[0] ^= 1
	first = bytes.Replace(first, id[:], broken[:], 1)
	second, _ := versionedFrame{kind: "02", flags: "f5f4", content: "820101", storage: "8101", payload: "8481828101018182020181018101"}.after(t, id)
	data = slices.Concat(data, first, second)
	want := []codeReason{{FindingHealedLink, 0}, {FindingMalformedValue, ReasonWrongLength}}
	for _, access := range []Access{AccessWhole, AccessForward} {
		frame := readVersioned(t, data, access).File.Segments[0].Frames[0]
		var found []codeReason
		for _, finding := range frame.Findings {
			if finding.Code != FindingUncommittedTail {
				found = append(found, codeReason{finding.Code, finding.Reason})
			}
		}
		if frame.Payload.Tag != PayloadTagVerified || !slices.Equal(found, want) {
			t.Fatalf("access %v: frame = %+v %+v, want verified %+v", access, frame.Payload, found, want)
		}
	}
}
