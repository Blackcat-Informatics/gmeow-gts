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
	capacity := DefaultReadCapacity()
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
