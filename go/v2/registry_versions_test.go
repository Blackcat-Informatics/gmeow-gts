// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
)

type codeReason struct {
	code   FindingCode
	reason FindingReason
}

// versionedFrame is the variable part of the one frame of a test file.
type versionedFrame struct{ kind, flags, content, storage, payload string }

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func versionedHeader(version, algorithm byte, canonical ...byte) []byte {
	return slices.Concat([]byte{0x87, 1, 2, version, algorithm, 0x81, 1}, canonical, []byte{0x81, 1})
}

// file is a header and the one frame, linked to it.
func (f versionedFrame) file(t *testing.T, version byte) []byte {
	t.Helper()
	header := versionedHeader(version, 1, 0x81, 1)
	frame, _ := f.after(t, hash("gts2 header", header))
	return append(header, frame...)
}

// after is the frame linked to predecessor, with its identifier.
func (f versionedFrame) after(t *testing.T, predecessor Digest) ([]byte, Digest) {
	t.Helper()
	payload := unhex(t, f.payload)
	payloadID := hash("gts2 payload", payload)
	identity := appendHead(unhex(t, f.kind+f.flags+f.content), 0, uint64(len(payload)))
	identity = appendByteString(identity, payloadID[:])
	id := frameID(predecessor, identity)
	frame := slices.Concat([]byte{0x8b, 2}, identity, unhex(t, f.storage))
	return append(appendByteString(appendByteString(frame, payload), id[:]), 0x80), id
}

// versionFindings lists the code and reason of each finding, those of the version and the tail aside.
func versionFindings(t *testing.T, result ReadResult) []codeReason {
	t.Helper()
	segment := result.File.Segments[0]
	listed := slices.Clone(segment.Findings)
	for _, frame := range segment.Frames {
		listed = append(listed, frame.Findings...)
	}
	var found []codeReason
	for _, finding := range listed {
		switch finding.Code {
		case FindingUnsupportedRegistryVersion, FindingUncommittedTail, FindingUnreferencedUnit:
		default:
			found = append(found, codeReason{finding.Code, finding.Reason})
		}
	}
	return found
}

func readVersioned(t *testing.T, data []byte, access Access) ReadResult {
	t.Helper()
	return readWithin(t, data, access, DefaultReadCapacity())
}

func readWithin(t *testing.T, data []byte, access Access, capacity ReadCapacity) ReadResult {
	t.Helper()
	capacity.Access, capacity.RegistryVersion = access, 3
	return readAs(t, data, capacity, ReadInputs{})
}

// readAs is the result of a read with the access that capacity states.
func readAs(t *testing.T, data []byte, capacity ReadCapacity, inputs ReadInputs) ReadResult {
	t.Helper()
	if capacity.Access == AccessWhole {
		result, _, err := ReadWhole(t.Context(), data, capacity, inputs)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	reader, history, err := NewForwardReader(t.Context(), capacity, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Feed(data, history); err != nil {
		t.Fatal(err)
	}
	point, err := reader.Point(true, history)
	if err != nil {
		t.Fatal(err)
	}
	return point.Result
}

// A value that the reader does not hold is unknown only in a segment above the reader's
// registry version, and is malformed in every other segment (P2-57 to P2-64).
func TestValueIsUnknownOnlyAboveTheVersionOfTheReader(t *testing.T) {
	unit, stored := hash("gts2 unit", []byte("a")), hash("gts2 stored", []byte{0x81, 2, 'a'})
	zero := hex.EncodeToString(make([]byte, 32))
	blob := versionedFrame{kind: "08", flags: "f5f4", content: "815820" + hex.EncodeToString(unit[:]), storage: "8101", payload: "61"}
	frame := func(edit func(*versionedFrame)) func(byte) []byte {
		f := blob
		edit(&f)
		return func(version byte) []byte { return f.file(t, version) }
	}
	extension := func(kind, flags, content, payload string) func(byte) []byte {
		return frame(func(f *versionedFrame) { *f = versionedFrame{kind, flags, content, "8101", payload} })
	}
	outOfRange := codeReason{FindingMalformedValue, ReasonOutOfRange}
	unregistered := codeReason{FindingMalformedValue, ReasonUnregisteredValue}
	forbidden := codeReason{FindingMalformedValue, ReasonForbiddenCombination}
	wrongLength := codeReason{FindingMalformedValue, ReasonWrongLength}
	unknownCodec := codeReason{FindingUnknownEnumerationValue, ReasonUnknownCodec}
	unknownType := codeReason{FindingUnknownEnumerationValue, ReasonUnknownFrameType}
	unknownKind := codeReason{FindingUnknownEnumerationValue, 84}
	critical, damaged := codeReason{code: FindingUnsupportedCritical}, codeReason{code: FindingParityDamaged}
	none := codeReason{}
	for _, c := range []struct {
		name  string
		build func(version byte) []byte
		want  [3]codeReason // At segment versions 2, 3 and 4.
	}{
		{"storage tag", frame(func(f *versionedFrame) { f.storage = "820400" }), [3]codeReason{unregistered, unregistered, unknownCodec}},
		{"malformed stored reference", frame(func(f *versionedFrame) { f.storage = "83030000" }), [3]codeReason{forbidden, wrongLength, wrongLength}},
		{"codec", frame(func(f *versionedFrame) { f.storage = "83020250" + hex.EncodeToString(stored[:16]) }), [3]codeReason{unregistered, unregistered, unknownCodec}},
		{"frame type", frame(func(f *versionedFrame) { f.kind, f.flags = "1863", "f4f4" }), [3]codeReason{unregistered, unregistered, unknownType}},
		{"critical frame type", frame(func(f *versionedFrame) { f.kind = "1863" }), [3]codeReason{unregistered, unregistered, critical}},
		{"snapshot frame with a storage tag", frame(func(f *versionedFrame) {
			*f = versionedFrame{"13", "f4f4", "80", "820400", "820283030180"}
		}), [3]codeReason{forbidden, unregistered, unknownCodec}},
		{"critical source index frame", frame(func(f *versionedFrame) { f.kind, f.content = "181a", "850101010001" }), [3]codeReason{forbidden, forbidden, forbidden}},
		{"hash algorithm", func(v byte) []byte { return versionedHeader(v, 7, 0x81, 1) }, [3]codeReason{unregistered, unregistered, none}},
		{"canonical form", func(v byte) []byte { return versionedHeader(v, 1, 0x82, 2, 7) }, [3]codeReason{unregistered, unregistered, none}},
		{"term order", frame(func(f *versionedFrame) { f.kind, f.content, f.payload = "01", "8400818201010901", "" }), [3]codeReason{unregistered, unregistered, critical}},
		{"item kind", func(v byte) []byte { return append(blob.file(t, v), 0x82, 9, 0) }, [3]codeReason{unregistered, unregistered, unknownKind}},
		{"parity geometry", frame(func(f *versionedFrame) {
			f.kind, f.flags, f.content = "10", "f4f5", "850200015820"+zero+"5820"+zero
		}), [3]codeReason{damaged, damaged, unknownType}},
		{"parity geometry with a longer identifier head", func(v byte) []byte {
			f := versionedFrame{"10", "f4f5", "850200015820" + zero + "5820" + zero, "8101", ""}
			data := f.file(t, v)
			at := len(data) - 35 // The head of the identifier, before its 32 bytes and the empty list.
			return slices.Concat(data[:at], []byte{0x59, 0}, data[at+1:])
		}, [3]codeReason{damaged, damaged, damaged}},
		{"flags before the content shape", extension("11", "f5f5", "80", ""), [3]codeReason{forbidden, forbidden, forbidden}},
		{"codec of a source index", frame(func(f *versionedFrame) {
			*f = versionedFrame{"181a", "f4f4", "850101010001", "83020250" + hex.EncodeToString(stored[:16]), "61"}
		}), [3]codeReason{forbidden, unregistered, forbidden}},
		{"role of a snapshot", extension("13", "f4f4", "80", "820480"), [3]codeReason{forbidden, unregistered, unregistered}},
		{"certification after the first header", extension("14", "f4f4", "80", "844080810180"), [3]codeReason{forbidden, forbidden, forbidden}},
		{"interval of a summary", extension("16", "f4f4", "820001", "80"), [3]codeReason{forbidden, outOfRange, outOfRange}},
		{"algorithm of a state page before its bank", extension("17", "f4f5", "86025820"+zero+"8282095820"+zero+"00090000", ""), [3]codeReason{forbidden, unregistered, unknownType}},
		{"revision of an executable", extension("1818", "f4f4", "8102", "80"), [3]codeReason{forbidden, outOfRange, unknownType}},
		{"scheme of a string index", extension("1819", "f4f4", "8600810182015820"+zero+"000901", "80"), [3]codeReason{forbidden, unregistered, unknownType}},
		{"family of a source index", extension("181a", "f4f4", "850901010001", "80"), [3]codeReason{forbidden, unregistered, unknownType}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for i, want := range c.want {
				var wanted []codeReason
				if want != none {
					wanted = []codeReason{want}
				}
				data := c.build(byte(i + 2))
				for _, access := range []Access{AccessWhole, AccessForward} {
					if got := versionFindings(t, readVersioned(t, bytes.Clone(data), access)); !slices.Equal(got, wanted) {
						t.Errorf("version %d, access %d: found %v, want %v", i+2, access, got, wanted)
					}
				}
			}
		})
	}
	// The payload of a type that the reader does not hold has no grammar and no depth (P1 6.3a).
	deep := hex.EncodeToString(bytes.Repeat([]byte{0x81}, nestingLimit)) + "80"
	data := extension("1819", "f4f4", "80", deep)(3)
	for reader := uint64(1); reader <= 2; reader++ {
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion = reader
		result, _, err := ReadWhole(t.Context(), data, capacity, ReadInputs{})
		if err != nil {
			t.Fatal(err)
		}
		if got := versionFindings(t, result); !slices.Equal(got, []codeReason{unknownType}) || result.File.Segments[0].Frames[0].Payload.Tag != PayloadTagVerified {
			t.Errorf("deep string index, reader %d: found %v", reader, got)
		}
	}
}

// The payload of a sealed frame is checked against its length and digest whatever form its
// storage names (P8 section 7.2, step 1). A failed check ends the procedure before the rule of
// P8-19 on the storage, and leaves a malformed_value of the envelope beside damaged_frame.
func TestSealedPayloadIsCheckedWhateverItsStorage(t *testing.T) {
	stored := hash("gts2 stored", []byte{0x81, 2, 'a'})
	unregistered := codeReason{FindingMalformedValue, ReasonUnregisteredValue}
	forbidden := codeReason{FindingMalformedValue, ReasonForbiddenCombination}
	for _, c := range []struct {
		name, storage string
		want          [4]codeReason // At segment versions 1 to 4. Version 1 does not hold the type.
		envelope      [4]bool       // Whether the envelope gives it, before the payload check.
	}{
		{"storage tag of a later version", "820400", [4]codeReason{forbidden, unregistered, unregistered, forbidden}, [4]bool{true, true, true, false}},
		{"storage tag of no version", "8100", [4]codeReason{forbidden, unregistered, unregistered, unregistered}, [4]bool{true, true, true, true}},
		{"codec of a later version", "83020250" + hex.EncodeToString(stored[:16]), [4]codeReason{forbidden, unregistered, unregistered, forbidden}, [4]bool{true, true, true, false}},
		{"stored reference", "820300", [4]codeReason{forbidden, forbidden, forbidden, forbidden}, [4]bool{true, true, false, false}},
	} {
		sealed := versionedFrame{"12", "f5f4", "8300005820" + hex.EncodeToString(make([]byte, 32)), c.storage, "61"}
		for i, want := range c.want {
			data := sealed.file(t, byte(i+1))
			changed := bytes.Clone(data)
			changed[len(changed)-36] ^= 1 // The payload, before the identifier and the empty list.
			for _, access := range []Access{AccessWhole, AccessForward} {
				result := readVersioned(t, bytes.Clone(data), access)
				if state := result.File.Segments[0].Frames[0].Payload.Tag; state != PayloadTagVerified {
					t.Errorf("%s, version %d, access %d: payload state %v", c.name, i+1, access, state)
				}
				if got := versionFindings(t, result)[0]; got != want {
					t.Errorf("%s, version %d, access %d: found %v, want %v", c.name, i+1, access, got, want)
				}
				result = readVersioned(t, bytes.Clone(changed), access)
				if state := result.File.Segments[0].Frames[0].Payload.Tag; state != PayloadTagDamaged {
					t.Errorf("%s, version %d, access %d: state of a changed payload %v", c.name, i+1, access, state)
				}
				found := versionFindings(t, result)
				if slices.Contains(found, want) != c.envelope[i] || !slices.Contains(found, codeReason{FindingDamagedFrame, ReasonPayloadDigest}) {
					t.Errorf("%s, version %d, access %d: found %v for a changed payload", c.name, i+1, access, found)
				}
			}
		}
	}
}

// A canonical header has registry version 3, and the claim of an earlier segment is compared
// with the constant 1 (P7 sections 4.2 and 4.6). A malformed_value that P8-28 gives the header is no
// difference: beside a header that does not differ, the difference stands at the frame (P7-41).
func TestCanonicalHeaderByVersion(t *testing.T) {
	for i, want := range []FindingReason{ReasonFrameSequence, ReasonHeader, ReasonFrameSequence, ReasonHeader} {
		result := readVersioned(t, versionedHeader(byte(i+1), 1, 0x82, 2, 1), AccessWhole)
		if got := versionFindings(t, result); !slices.Equal(got, []codeReason{{FindingCanonicalViolated, want}}) {
			t.Errorf("version %d: found %v, want canonical_violated with %v", i+1, got, want)
		}
		header := versionedHeader(byte(i+1), 1, 0x82, 2, 1)
		sealed, _ := versionedFrame{"12", "f5f4", "8300005820" + hex.EncodeToString(make([]byte, 32)), "8101", "61"}.after(t, hash("gts2 header", header))
		segment := readVersioned(t, append(header, sealed...), AccessWhole).File.Segments[0]
		violated := func(f Finding) bool { return f.Code == FindingCanonicalViolated && f.Reason == want }
		atFrame := want == ReasonFrameSequence
		if slices.ContainsFunc(segment.Findings, violated) == atFrame || slices.ContainsFunc(segment.Frames[0].Findings, violated) != atFrame {
			t.Errorf("version %d: sealed frame without a suite: segment %+v, frame %+v", i+1, segment.Findings, segment.Frames[0].Findings)
		}
	}
}

// The claim of an offsets or locator item is judged at the step ITEMS, before the unprotected
// tail, and the claims of an index frame after it (P7 section 3).
func TestClosingItemClaimsStandAtItems(t *testing.T) {
	tail := Finding{Code: FindingUnprotectedTail}
	for reason, first := range map[FindingReason]bool{ReasonIndexOffsets: true, ReasonIndexLocator: true, ReasonIndexRoot: false} {
		listed := mergeFindings(nil, []Finding{tail, {Code: FindingIndexClaimFailed, Reason: reason}})
		if got := listed[0].Code == FindingIndexClaimFailed; got != first {
			t.Errorf("reason %v stands first: %v, want %v", reason, got, first)
		}
	}
}

// Each finding of the content fold stands at the step that P7 section 3 gives it.
func TestContentFindingsStandAtTheirSteps(t *testing.T) {
	for _, c := range []struct {
		code   FindingCode
		reason FindingReason
		step   int
	}{
		{FindingDeclaredOrderViolated, 0, 11},
		{FindingUnknownEnumerationValue, ReasonUnknownFrameType, 11},
		{FindingDamagedFrame, ReasonPayloadDigest, 14},
		{FindingMissingDependency, ReasonChunk, 14},
		{findingSealScopeViolated, 0, 14},
		{FindingMissingDependency, ReasonValue, 16},
		{FindingForwardReference, 0, 16},
		{FindingPositionConstraint, 0, 16},
		{FindingIllFormedTerm, 0, 16},
		{FindingOpaqueTerm, 0, 16},
		{FindingConflictingDeclaration, 0, 16},
		{FindingMissingDependency, ReasonBlob, 17},
		{FindingLabellingRefused, ReasonRefusalSize, 18},
	} {
		if got := contentStepped(Finding{Code: c.code, Reason: c.reason}).step; got != c.step {
			t.Errorf("code %d, reason %d: step %d, want %d", c.code, c.reason, got, c.step)
		}
	}
	if own := ownFoldStepped([]Finding{{Code: FindingLabellingRefused}}); own[0].step != 15 {
		t.Errorf("labelling_refused of a segment: step %d, want 15", own[0].step)
	}
	for kind, first := range map[uint64]FindingCode{27: FindingUnknownEnumerationValue, summaryType: FindingChainBreak} {
		listed := joinFrameFindings(1, 3, kind, []stepFinding{{Finding{Code: FindingChainBreak}, 5}}, nil,
			[]Finding{{Code: FindingUnknownEnumerationValue, Reason: ReasonUnknownFrameType}})
		if listed[0].Code != first {
			t.Errorf("frame type %d: first finding %d, want %d", kind, listed[0].Code, first)
		}
	}
}

// A code below the lower bound of its enumeration is malformed in a segment of any
// version, where a code above the reader's last is unknown in a newer one (P2-62, P2-63).
func TestCodeOutsideItsEnumerationInANewerSegment(t *testing.T) {
	zero := "5820" + hex.EncodeToString(make([]byte, 32))
	index := func(option, algorithm, scheme, law string) versionedFrame {
		return versionedFrame{"1819", "f4f4", "8600" + option + "82" + algorithm + zero + "00" + scheme + law, "8101",
			"8400040158" + "18" + hex.EncodeToString(make([]byte, 24))}
	}
	page := func(algorithm, digest string) versionedFrame {
		return versionedFrame{"17", "f4f5", "8602" + zero + "8282" + algorithm + digest + "00000009", "8101", "000000000000000000"}
	}
	for name, build := range map[string]func(code string) versionedFrame{
		"string index option":    func(code string) versionedFrame { return index("81"+code, "01", "01", "01") },
		"string index algorithm": func(code string) versionedFrame { return index("8101", code, "01", "01") },
		"string index scheme":    func(code string) versionedFrame { return index("8101", "01", code, "01") },
		"string index law":       func(code string) versionedFrame { return index("8101", "01", "01", code) },
		"state page algorithm":   func(code string) versionedFrame { return page(code, zero) },
	} {
		for code, want := range map[string]codeReason{
			"00": {FindingMalformedValue, ReasonUnregisteredValue},
			"09": {FindingUnknownEnumerationValue, ReasonUnknownFrameType},
		} {
			for _, access := range []Access{AccessWhole, AccessForward} {
				if got := versionFindings(t, readVersioned(t, build(code).file(t, 4), access)); !slices.Equal(got, []codeReason{want}) {
					t.Errorf("%s %s, access %d: found %v, want %v", name, code, access, got, want)
				}
			}
		}
	}
	// The length of a digest is judged only for an algorithm that the reader holds (P1 3.2).
	long := page("09", "5840"+hex.EncodeToString(make([]byte, 64))).file(t, 4)
	for _, access := range []Access{AccessWhole, AccessForward} {
		result := readVersioned(t, long, access)
		want := []codeReason{{FindingUnknownEnumerationValue, ReasonUnknownFrameType}}
		if got := versionFindings(t, result); !slices.Equal(got, want) || result.File.Segments[0].Frames[0].Link != LinkStateLinked {
			t.Errorf("long digest, access %d: found %v with link %v, want %v linked", access, got, result.File.Segments[0].Frames[0].Link, want)
		}
	}
}

// Every reader judges the framing test as a reader of registry version 1 does (P1-100): a
// value that only this reader refuses starts no scan, and an opener that only this reader
// refuses keeps the link check of its frames for that test (P1 section 6.7, tests 2 and 3).
func TestFramingIsJudgedAsVersionOne(t *testing.T) {
	type opened struct {
		offset     int
		unreadable bool
	}
	blob := func(before []byte, predecessor Digest) ([]byte, Digest, int) {
		content := append([]byte{0x81, 0x58, 0x20}, make([]byte, 32)...)
		at := len(before)
		for range 2 { // The offset that the resync item states does not change its length here.
			payload := resyncItemAt(t, at)
			_, frame := plainFrame(predecessor, 8, content, payload)
			at = len(before) + bytes.Index(frame, payload)
		}
		id, frame := plainFrame(predecessor, 8, content, resyncItemAt(t, at))
		return append(frame, 0x80), id, at
	}
	for _, c := range []struct {
		name  string
		build func(version byte) ([]byte, []opened)
	}{
		{"hash algorithm after a blob", func(v byte) ([]byte, []opened) {
			header := versionedHeader(v, 1, 0x81, 1)
			frame, _, _ := blob(header, hash("gts2 header", header))
			data := slices.Concat(header, frame)
			return append(data, versionedHeader(v, 7, 0x81, 1)...), []opened{{0, false}, {len(data), true}}
		}},
		{"hash algorithm of a header that holds a resync item", func(v byte) ([]byte, []opened) {
			header := versionedHeader(v, 7, 0x81, 1)
			head := slices.Concat(header[:len(header)-2], []byte{0x82, 2, 0x82, 0x58})
			resync := resyncItemAt(t, len(head)+1)
			return append(slices.Concat(head, []byte{byte(len(resync))}, resync), 1), []opened{{0, true}}
		}},
		{"canonical form before a broken frame", func(v byte) ([]byte, []opened) {
			header := versionedHeader(v, 1, 0x82, 2, 7)
			frame, _, at := blob(header, Digest{})
			return append(header, frame...), []opened{{0, true}, {at, false}}
		}},
		{"canonical form before a healed frame", func(v byte) ([]byte, []opened) {
			header := versionedHeader(v, 1, 0x82, 2, 7)
			frame, id, _ := blob(header, hash("gts2 header", header))
			frame[len(frame)-2] ^= 1
			_, witness := plainFrame(id, snapshotType, []byte{0x80}, nil)
			return append(slices.Concat(header, frame, witness), 0x80), []opened{{0, true}}
		}},
		{"empty chunk after a blob", func(v byte) ([]byte, []opened) {
			header := versionedHeader(v, 1, 0x81, 1)
			frame, id, _ := blob(header, hash("gts2 header", header))
			chunk := versionedFrame{kind: "08", flags: "f5f4", content: "815820" + hex.EncodeToString(id[:]), storage: "8101"}
			next, _ := chunk.after(t, id)
			return slices.Concat(header, frame, next), []opened{{0, false}}
		}},
		{"stored reference and keys content after a blob", func(v byte) ([]byte, []opened) {
			header := versionedHeader(v, 1, 0x81, 1)
			frame, id, _ := blob(header, hash("gts2 header", header))
			reference := versionedFrame{kind: "08", flags: "f5f4", content: "815820" + hex.EncodeToString(id[:]), storage: "820300"}
			next, id := reference.after(t, id)
			keys := versionedFrame{kind: "11", flags: "f4f4", content: "80", storage: "8101"}
			last, _ := keys.after(t, id)
			return slices.Concat(header, frame, next, last), []opened{{0, false}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for version := byte(2); version <= 4; version++ {
				data, want := c.build(version)
				for i := range want {
					want[i].unreadable = want[i].unreadable && version <= 3
				}
				for _, access := range []Access{AccessWhole, AccessForward} {
					var got []opened
					for _, s := range readVersioned(t, bytes.Clone(data), access).File.Segments {
						refused := slices.ContainsFunc(s.Findings, func(f Finding) bool {
							return f.Code == FindingMalformedValue && f.Reason == ReasonUnregisteredValue
						})
						got = append(got, opened{int(s.Offset), refused})
					}
					if !slices.Equal(got, want) {
						t.Errorf("version %d, access %d: opened %v, want %v", version, access, got, want)
					}
				}
			}
		})
	}
}

// The admission of a summary or a source index checks its payload in field order against the
// ordinary frames before it (P5-23a, P5-23g).
func TestAdmissionOfCoveringIndexes(t *testing.T) {
	unit := hash("gts2 unit", []byte("a"))
	blob := versionedFrame{kind: "08", flags: "f5f4", content: "815820" + hex.EncodeToString(unit[:]), storage: "8101", payload: "61"}
	key := "5820" + hex.EncodeToString(make([]byte, 32))
	seed := "48" + hex.EncodeToString(make([]byte, 8))
	boolean := "7828" + hex.EncodeToString([]byte(xsdNamespace+"boolean"))
	for _, c := range []struct {
		name, kind, content, payload string
		want                         FindingReason
	}{
		{"membership", "16", "820001", "81830201840801" + seed + "4100", 0},
		{"bits of a membership", "16", "820001", "81830201840901" + seed + "4100", ReasonOutOfRange},
		{"filter of a membership", "16", "820001", "81830201840801" + seed + "420000", ReasonWrongLength},
		{"value range", "16", "820001", "818301018400" + boolean + "8201f48201f5", 0},
		{"decreasing value range", "16", "820001", "818301018400" + boolean + "8201f58201f4", ReasonOutOfRange},
		{"mixed value range", "16", "820001", "818301018400" + boolean + "8201f4820200", ReasonForbiddenCombination},
		{"interval after the summary", "16", "820501", "80", ReasonOutOfRange},
		{"no group", "181a", "850101010001", "80", 0},
		{"sparse group", "181a", "850101010001", "8185" + key + "0000f48101", 0},
		{"repeated ordinal", "181a", "850101010001", "8185" + key + "0000f48100", ReasonUnorderedOrRepeated},
		{"dense group", "181a", "850101010001", "8185" + key + "0000f541ff", 0},
		{"sparse group that a bitmap shortens", "181a", "850101010001", "8185" + key + "0000f48401010101", ReasonNotDeterministic},
		{"dense group that a list shortens", "181a", "850101010001", "8185" + key + "0000f54101", ReasonNotDeterministic},
		{"position outside the interval", "181a", "850101010001", "8185" + key + "0100f480", ReasonOutOfRange},
		{"key length of typed values", "181a", "850601010001", "8185" + key + "0000f480", ReasonWrongLength},
	} {
		t.Run(c.name, func(t *testing.T) {
			header := versionedHeader(3, 1, 0x81, 1)
			first, id := blob.after(t, hash("gts2 header", header))
			index := versionedFrame{c.kind, "f4f4", c.content, "8101", c.payload}
			second, id := index.after(t, id)
			// A second index over the same interval is admitted only when the first is not.
			third, _ := index.after(t, id)
			for _, access := range []Access{AccessWhole, AccessForward} {
				frames := readVersioned(t, slices.Concat(header, first, second, third), access).File.Segments[0].Frames
				for i, want := range []FindingReason{c.want, c.want} {
					if i == 1 && want == 0 {
						want = ReasonUnorderedOrRepeated
					}
					var got FindingReason
					for _, f := range frames[i+1].Findings {
						if f.Code == FindingMalformedValue {
							got = f.Reason
						}
					}
					fold := FoldRecord{Tag: FoldTagNotContent}
					if want != 0 {
						fold = FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueMalformed}
					}
					if got != want || frames[i+1].Fold != fold {
						t.Errorf("access %d, index %d: reason %d, fold %+v, want reason %d", access, i, got, frames[i+1].Fold, want)
					}
				}
			}
		})
	}
}

// The recovery at a lost item gives one result under both accesses.
func TestRecoveryIsEqualByAccess(t *testing.T) {
	header := versionedHeader(3, 1, 0x81, 1)
	opener := hash("gts2 header", header)
	chunk := versionedFrame{kind: "08", flags: "f5f4", content: "815820" + hex.EncodeToString(make([]byte, 32)), storage: "8101", payload: "61"}
	// holding is a linked frame whose payload is a resync item in its place.
	holding, place := chunk, 0
	for range 2 {
		holding.payload = hex.EncodeToString(resyncItemAt(t, place))
		frame, _ := holding.after(t, opener)
		place = len(header) + bytes.Index(frame, resyncPattern)
	}
	holding.payload = hex.EncodeToString(resyncItemAt(t, place))
	held, _ := holding.after(t, opener)
	// lost is a frame of wrong flags and a damaged identifier, which only its witness heals.
	flagged := chunk
	flagged.flags = "f4f4"
	lost, id := flagged.after(t, opener)
	lost[len(lost)-2] ^= 1
	witness, _ := chunk.after(t, id)
	resync := func(at int) []byte { return resyncItemAt(t, at) }
	parity := budgetFile(t, "../P1/parity-critical-newer.bin")
	tail := func(s SegmentResult) int {
		at := slices.IndexFunc(s.Findings, func(f Finding) bool { return f.Code == FindingUnprotectedTail })
		if at < 0 {
			return 0
		}
		return int(*s.Findings[at].Length)
	}
	protected := tail(readVersioned(t, parity, AccessWhole).File.Segments[0])
	for _, c := range []struct {
		name     string
		data     []byte
		items    uint64
		lengths  []int
		links    []LinkState
		findings []FindingCode
		region   int // The bytes of a region that ends at an accepted resync item.
	}{
		{"candidate in the item before a region", slices.Concat(header, held, []byte{0xff}), 0,
			[]int{place, len(header) + len(held) - place}, []LinkState{LinkStateLinked}, []FindingCode{FindingUndelimitableInput}, 0},
		{"failed frame that its witness heals", slices.Concat(header, lost, witness), 0,
			[]int{len(header) + len(lost) + len(witness)}, []LinkState{LinkStateHealed, LinkStateLinked}, nil, 0},
		{"region at the item limit", slices.Concat(header, []byte{0xff}, resync(len(header)+1)), 2,
			[]int{len(header)}, nil, []FindingCode{FindingUndelimitableInput}, 0},
		{"region before a candidate after parity", slices.Concat(parity, []byte{0xff}, resync(len(parity)+1)), 0,
			[]int{len(parity) + 1, len(resync(len(parity) + 1))}, nil, []FindingCode{FindingUndelimitableInput}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, access := range []Access{AccessWhole, AccessForward} {
				capacity := DefaultReadCapacity()
				if c.items != 0 {
					capacity.ItemsPerRead = c.items
				}
				file := readWithin(t, c.data, access, capacity).File
				var lengths []int
				for _, s := range file.Segments {
					lengths = append(lengths, int(s.Length))
				}
				var links []LinkState
				for _, f := range file.Segments[0].Frames {
					links = append(links, f.Link)
				}
				var findings []FindingCode
				for _, f := range file.Findings {
					findings = append(findings, f.Code)
				}
				if !slices.Equal(lengths, c.lengths) || !slices.Equal(findings, c.findings) || c.links != nil && !slices.Equal(links, c.links) {
					t.Errorf("access %d: lengths %v, links %v, findings %v", access, lengths, links, findings)
				}
				// The region adds its bytes to the stream of the segment (P5 section 6.3).
				if want := protected + c.region; c.region != 0 && tail(file.Segments[0]) != want {
					t.Errorf("access %d: unprotected tail of %d bytes, want %d", access, tail(file.Segments[0]), want)
				}
			}
		})
	}
}

// A suppress or sealed frame that is not folded counts by its type alone, whatever its other
// fields, the version of its segment and the outcome of the opener (P7 section 3.6, P8 section
// 7.2), over the items before the stop of a read.
func TestVisibilityCountsFramesByType(t *testing.T) {
	sealed := versionedFrame{"12", "f5f4", "8300005820" + hex.EncodeToString(make([]byte, 32)), "8101", "61"}
	illTyped, suppress := sealed, sealed
	illTyped.storage = "00"
	suppress.kind = "07"
	for _, c := range []struct {
		name   string
		header []byte
		frames []versionedFrame
		items  uint64
		want   Visibility
	}{
		{"version 1", versionedHeader(1, 1, 0x81, 1), []versionedFrame{sealed, suppress}, 9, Visibility{UnfoldedSuppress: 1, UnopenedSealed: 1}},
		{"unreadable opener", versionedHeader(3, 7, 0x81, 1), []versionedFrame{illTyped, suppress}, 9, Visibility{UnfoldedSuppress: 1, UnopenedSealed: 1}},
		{"links unavailable", versionedHeader(4, 7, 0x81, 1), []versionedFrame{illTyped, suppress}, 9, Visibility{UnfoldedSuppress: 1, UnopenedSealed: 1}},
		{"stop at the item limit", versionedHeader(3, 1, 0x81, 1), []versionedFrame{sealed, sealed}, 2, Visibility{UnopenedSealed: 1}},
	} {
		data, id := bytes.Clone(c.header), hash("gts2 header", c.header)
		for _, f := range c.frames {
			var frame []byte
			frame, id = f.after(t, id)
			data = append(data, frame...)
		}
		capacity := DefaultReadCapacity()
		capacity.ItemsPerRead = c.items
		for _, access := range []Access{AccessWhole, AccessForward} {
			if got := readWithin(t, bytes.Clone(data), access, capacity).File.Visible; got != c.want {
				t.Errorf("%s, access %d: visible %+v, want %+v", c.name, access, got, c.want)
			}
		}
	}
}

// A segment of any version that holds a sealed frame has no canonical field and no closing
// index (P8-28). An index with a malformed_value of its envelope keeps that one alone (P1-9).
func TestSealedSegmentHoldsNoIndexInEveryVersion(t *testing.T) {
	zero := "5820" + hex.EncodeToString(make([]byte, 32))
	sealed := versionedFrame{"12", "f5f4", "830000" + zero, "8101", "61"}
	for _, c := range []struct {
		name, content string
		want          FindingReason
	}{
		{"index", "8200" + zero, ReasonForbiddenCombination},
		{"index with a malformed content record", "80", ReasonWrongLength},
	} {
		index := versionedFrame{"0f", "f4f4", c.content, "8101", "80"}
		for version := byte(1); version <= 3; version++ {
			for at, frames := range [][]versionedFrame{{index, sealed}, {sealed, index}} {
				data := versionedHeader(version, 1, 0x82, 2, 1)
				id := hash("gts2 header", data)
				for _, f := range frames {
					var frame []byte
					frame, id = f.after(t, id)
					data = append(data, frame...)
				}
				for _, access := range []Access{AccessWhole, AccessForward} {
					segment := readVersioned(t, bytes.Clone(data), access).File.Segments[0]
					if !slices.ContainsFunc(segment.Findings, func(f Finding) bool {
						return f.Code == FindingMalformedValue && f.Reason == ReasonForbiddenCombination && *f.Position == 0
					}) || segment.Integrity != IntegrityDamaged {
						t.Errorf("%s, version %d, access %d: findings %v, integrity %v", c.name, version, access, segment.Findings, segment.Integrity)
					}
					var got []FindingReason
					for _, f := range segment.Frames[at].Findings {
						if f.Code == FindingMalformedValue {
							got = append(got, f.Reason)
						}
					}
					fold := FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueMalformed}
					if !slices.Equal(got, []FindingReason{c.want}) || segment.Frames[at].Fold != fold {
						t.Errorf("%s at %d, version %d, access %d: reasons %v, fold %+v", c.name, at+1, version, access, got, segment.Frames[at].Fold)
					}
				}
			}
		}
	}
}

// The commit after an admitted certification counts one and ends the segment (P11 section 1.1,
// step 4). A forward read judges its absence at the next opener or at the declared end.
func TestCertificationIsClosedByItsCommit(t *testing.T) {
	header := versionedHeader(3, 1, 0x81, 1)
	text := func(s string) []byte { return append(appendHead(nil, 3, uint64(len(s))), s...) }
	row := append([]byte{0x81, 0x82, 1}, appendByteString(nil, make([]byte, certificationDigest))...)
	statement := slices.Concat([]byte{0x8a}, text(certificationDomain), []byte{1, 1}, appendByteString(nil, make([]byte, 32)),
		text("a"), []byte{1, 0x81, 1, byte(len(header))}, row, row)
	payload := slices.Concat([]byte{0x84}, appendByteString(nil, statement), []byte{0x81, 0x40, 0x81, 1, 0x80})
	certification, id := versionedFrame{"14", "f4f4", "80", "8101", hex.EncodeToString(payload)}.after(t, hash("gts2 header", header))
	commit := func(count string) []byte {
		frame, _ := versionedFrame{"0e", "f4f4", "82" + count + "5820" + hex.EncodeToString(make([]byte, 32)), "8101", ""}.after(t, id)
		return frame
	}
	closed, admitted := commit("01"), FoldRecord{Tag: FoldTagNotContent}
	for _, c := range []struct {
		name  string
		after []byte
		holds bool
	}{
		{"closing commit", closed, true},
		{"closing commit before the next opener", slices.Concat(closed, header), true},
		{"commit of another count", commit("02"), false},
		{"item after the commit", slices.Concat(closed, closed), false},
		{"end of the segment", header, false},
		{"end of the input", nil, false},
	} {
		data := slices.Concat(header, header, certification, c.after)
		for _, access := range []Access{AccessWhole, AccessForward} {
			frame := readVersioned(t, bytes.Clone(data), access).File.Segments[1].Frames[0]
			want := admitted
			if !c.holds {
				want = FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueMalformed}
			}
			refused := slices.ContainsFunc(frame.Findings, func(f Finding) bool {
				return f.Code == FindingMalformedValue && f.Reason == ReasonForbiddenCombination
			})
			if frame.Fold != want || refused == c.holds {
				t.Errorf("%s, access %d: fold %+v, findings %v", c.name, access, frame.Fold, frame.Findings)
			}
		}
	}
	capacity := DefaultReadCapacity()
	capacity.Access, capacity.RegistryVersion = AccessForward, 3
	reader, history, err := NewForwardReader(t.Context(), capacity, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Feed(slices.Concat(header, header, certification), history); err != nil {
		t.Fatal(err)
	}
	if got := history.Latest().Result.File.Segments[1].Frames[0].Fold; got != admitted {
		t.Errorf("before the declared end: fold %+v, want %+v", got, admitted)
	}
}
