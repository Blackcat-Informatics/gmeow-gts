// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

// TestSnapshotLocatorMatchesTheVectors reads every snapshot locator case whole and
// forward and compares the publication, the capacity findings of the closing root,
// the findings of the closing items and the file framing findings with the corpus
// (P1 section 2.6a, P10 section 5), and the earlier verified extents where the case
// lists them.
func TestSnapshotLocatorMatchesTheVectors(t *testing.T) {
	raw, err := readCorpus(SnapshotLocatorDescription)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []map[string]any
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	compared := []string{"publication", "root_capacity_findings", "closing_item_findings", "file_framing_findings", "earlier_verified_extents"}
	for _, c := range doc.Cases {
		label, _ := c["label"].(string)
		for _, access := range []string{"whole", "forward"} {
			t.Run(label+"/"+access, func(t *testing.T) {
				got, err := ObserveSnapshotLocator(context.Background(), readCorpus, label, access)
				if err != nil {
					t.Fatal(err)
				}
				for _, field := range compared {
					want, listed := c[field]
					if !listed && field == "earlier_verified_extents" {
						continue
					}
					if observed := asJSON(t, got[field]); !reflect.DeepEqual(observed, want) {
						t.Errorf("%s: got %v, want %v", field, observed, want)
					}
				}
			})
		}
	}
}

// TestSnapshotLocatorBeyondTheVectors judges closes that the corpus does not hold and
// requires the same finding at the locator from a whole and a forward read.
func TestSnapshotLocatorBeyondTheVectors(t *testing.T) {
	header := func(registry byte) []byte {
		return []byte{0x87, 1, 2, registry, 1, 0x81, 1, 0x81, 1, 0x81, 1}
	}
	// segment is a header, a root with a payload of zeros and its commit.
	segment := func(registry byte, payload int) []byte {
		out := header(registry)
		opener := hash("gts2 header", out)
		root, frame := plainFrame(opener, snapshotType, []byte{0x80}, make([]byte, payload))
		var r prefixRange
		r.push(opener)
		r.push(root)
		_, commit := plainFrame(root, commitType, r.commitContent(), nil)
		out = append(append(out, frame...), 0x80)
		return append(append(out, commit...), 0x80)
	}
	locator := func(distance int) []byte {
		return binary.BigEndian.AppendUint64([]byte{0x82, 6, 0x1b}, uint64(distance))
	}

	falseCommit := segment(3, 211)
	falseCommit[len(falseCommit)-3] ^= 1 // The stored identifier of the commit.
	short := []byte{0x82, 6, 0x19, 1, 0x52}
	type expected struct {
		code   FindingCode
		reason FindingReason
	}
	misplaced := &expected{FindingMalformedValue, ReasonUnorderedOrRepeated}
	forbidden := &expected{FindingMalformedValue, ReasonForbiddenCombination}
	for _, c := range []struct {
		name            string
		data            []byte
		registry        uint64
		decoded, stored uint64
		want            *expected
	}{
		{"malformed locator displaced by a later item", slices.Concat(segment(3, 1), short, locator(1)), 3, 1 << 20, 1 << 20, misplaced},
		{"root withheld", slices.Concat(segment(3, 211), locator(len(falseCommit))), 3, 50, 1 << 20, nil},
		{"root withheld and commit false", slices.Concat(falseCommit, locator(len(falseCommit))), 3, 50, 1 << 20, &expected{FindingIndexClaimFailed, ReasonSnapshotLocator}},
		{"distance longer than the kept prefix", slices.Concat(segment(3, 1), []byte{0x82, 6, 0x59, 0x20, 0}, make([]byte, 0x2000)), 3, 1 << 20, 0, &expected{FindingMalformedValue, ReasonWrongType}},
		{"header of registry 1", slices.Concat(segment(1, 1), locator(1)), 3, 1 << 20, 1 << 20, forbidden},
		{"header and reader of registry 1", slices.Concat(segment(1, 1), locator(1)), 1, 1 << 20, 1 << 20, &expected{FindingMalformedValue, ReasonUnregisteredValue}},
		{"header of registry 2", slices.Concat(segment(2, 1), locator(1)), 3, 1 << 20, 1 << 20, forbidden},
	} {
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion, capacity.DecodedBytesPerFrame, capacity.StoredBytesPerFrame = c.registry, c.decoded, c.stored
		for access, observe := range map[string]func(context.Context, []byte, ReadCapacity, int) (snapshotObservation, error){
			"whole": observeSnapshotWhole, "forward": observeSnapshotForward,
		} {
			t.Run(c.name+"/"+access, func(t *testing.T) {
				observed, err := observe(context.Background(), c.data, capacity, 0)
				if err != nil {
					t.Fatal(err)
				}
				var got *expected
				for _, f := range observed.result.File.Segments[0].Findings {
					if f.Position != nil && *f.Position == 3 {
						if got != nil {
							t.Fatalf("more than one finding at the locator: %v and %v", *got, f)
						}
						got = &expected{f.Code, f.Reason}
					}
				}
				if !reflect.DeepEqual(got, c.want) {
					t.Errorf("got %+v, want %+v", got, c.want)
				}
			})
		}
	}
}
