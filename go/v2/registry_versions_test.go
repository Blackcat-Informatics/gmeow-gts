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
	header, payload := versionedHeader(version, 1, 0x81, 1), unhex(t, f.payload)
	payloadID := hash("gts2 payload", payload)
	identity := appendHead(unhex(t, f.kind+f.flags+f.content), 0, uint64(len(payload)))
	identity = appendByteString(identity, payloadID[:])
	id := frameID(hash("gts2 header", header), identity)
	frame := slices.Concat([]byte{0x8b, 2}, identity, unhex(t, f.storage))
	return append(appendByteString(appendByteString(append(header, frame...), payload), id[:]), 0x80)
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
	if access == AccessWhole {
		result, _, err := ReadWhole(t.Context(), data, capacity, ReadInputs{})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	reader, history, err := NewForwardReader(t.Context(), capacity, ReadInputs{})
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
