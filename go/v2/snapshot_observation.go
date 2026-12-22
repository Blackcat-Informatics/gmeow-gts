// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
)

// SnapshotLocatorDescription is the corpus path, relative to vectors/v2, of the
// P10 snapshot locator cases.
const SnapshotLocatorDescription = "P10/snapshot-publication/locator.json"

// snapshotLocatorDocument is the part of the locator description that a read uses.
type snapshotLocatorDocument struct {
	InputFile      string `json:"input_file"`
	PrefixLength   int    `json:"prefix_length"`
	SegmentOrdinal int    `json:"segment_ordinal"`
	Cases          []struct {
		Label                string `json:"label"`
		SuffixHex            string `json:"suffix_hex"`
		DecodedBytesPerFrame uint64 `json:"decoded_bytes_per_frame"`
	} `json:"cases"`
}

// forwardSnapshotChunk is the size of the pieces in which a forward observation
// feeds the input, so that the appended suffix arrives across item boundaries.
const forwardSnapshotChunk = 3

// ObserveSnapshotLocator reads one case of P10/snapshot-publication/locator.json,
// named by its label, with whole or forward access ("whole" or "forward") under
// registry version 3, and returns the compared fields: "publication", the hex pin
// of the publication that closes the input or nil; "root_capacity_findings", the
// exceeds_capacity findings of the frames of the named segment;
// "closing_item_findings", the findings of that segment that name a position;
// "file_framing_findings", the findings of the file; and
// "earlier_verified_extents", each item boundary before the end at which a read of
// that prefix verifies a publication of the named segment. Each finding is the
// hexadecimal deterministic P2 record.
//
// read returns a corpus file by its path relative to vectors/v2. It returns an
// error when a corpus file is missing or malformed, the label or access is unknown,
// or the read fails.
func ObserveSnapshotLocator(ctx context.Context, read func(string) ([]byte, error), label, access string) (map[string]any, error) {
	raw, err := read(SnapshotLocatorDescription)
	if err != nil {
		return nil, err
	}
	var doc snapshotLocatorDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", SnapshotLocatorDescription, err)
	}
	base, err := read(path.Join(path.Dir(SnapshotLocatorDescription), doc.InputFile))
	if err != nil {
		return nil, err
	}
	if doc.PrefixLength < 0 || doc.PrefixLength > len(base) {
		return nil, fmt.Errorf("%s: prefix length %d outside the input", SnapshotLocatorDescription, doc.PrefixLength)
	}
	for _, c := range doc.Cases {
		if c.Label != label {
			continue
		}
		suffix, err := hex.DecodeString(c.SuffixHex)
		if err != nil {
			return nil, fmt.Errorf("%s: case %s: %w", SnapshotLocatorDescription, label, err)
		}
		data := append(append(make([]byte, 0, doc.PrefixLength+len(suffix)), base[:doc.PrefixLength]...), suffix...)
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion = snapshotRegistry
		capacity.DecodedBytesPerFrame = c.DecodedBytesPerFrame
		var observed snapshotObservation
		switch access {
		case "whole":
			observed, err = observeSnapshotWhole(ctx, data, capacity, doc.SegmentOrdinal)
		case "forward":
			observed, err = observeSnapshotForward(ctx, data, capacity, doc.SegmentOrdinal)
		default:
			return nil, fmt.Errorf("unknown access %q", access)
		}
		if err != nil {
			return nil, err
		}
		return observed.fields(doc.SegmentOrdinal), nil
	}
	return nil, fmt.Errorf("%s: no case %q", SnapshotLocatorDescription, label)
}

type snapshotObservation struct {
	result  ReadResult
	size    uint64
	extents []int
}

func observeSnapshotWhole(ctx context.Context, data []byte, capacity ReadCapacity, ordinal int) (snapshotObservation, error) {
	result, _, err := ReadWhole(ctx, data, capacity, ReadInputs{})
	if err != nil {
		return snapshotObservation{}, err
	}
	observed := snapshotObservation{result: result, size: uint64(len(data)), extents: []int{}}
	if ordinal >= len(result.File.Segments) {
		return observed, nil
	}
	s := result.File.Segments[ordinal]
	// Each item boundary of the segment before the end of the input.
	for _, end := range segmentItemEnds(data, capacity, ordinal) {
		if end >= len(data) || end <= int(s.Offset) {
			continue
		}
		prefix, _, err := ReadWhole(ctx, data[:end], capacity, ReadInputs{})
		if err != nil {
			return snapshotObservation{}, err
		}
		if pin := closingPublication(prefix, uint64(end)); pin != nil {
			observed.extents = append(observed.extents, end)
		}
	}
	return observed, nil
}

// segmentItemEnds returns the end offset of each item of the segment ordinal of a wire walk.
func segmentItemEnds(data []byte, capacity ReadCapacity, ordinal int) []int {
	wire := ReadWire(data, capacity)
	if ordinal >= len(wire.Segments) {
		return nil
	}
	var ends []int
	for _, item := range wire.Segments[ordinal].Items {
		ends = append(ends, item.End)
	}
	return ends
}

func observeSnapshotForward(ctx context.Context, data []byte, capacity ReadCapacity, ordinal int) (snapshotObservation, error) {
	capacity.Access = AccessForward
	reader, history, err := NewForwardReader(ctx, capacity, ReadInputs{})
	if err != nil {
		return snapshotObservation{}, err
	}
	observed := snapshotObservation{size: uint64(len(data)), extents: []int{}}
	visit := func(h *ForwardHistory) {
		p := h.Latest()
		if p.At < uint64(len(data)) && len(p.Result.File.Segments) == ordinal+1 && closingPublication(p.Result, p.At) != nil {
			observed.extents = append(observed.extents, int(p.At))
		}
	}
	for rest := data; len(rest) > 0; {
		n, err := reader.FeedTo(rest[:min(forwardSnapshotChunk, len(rest))], history, visit)
		if err != nil {
			return snapshotObservation{}, err
		}
		rest = rest[n:]
	}
	point, err := reader.Point(true, history)
	if err != nil {
		return snapshotObservation{}, err
	}
	observed.result = point.Result
	return observed, nil
}

// closingPublication returns the publication pin of the last segment of a result
// when that segment ends at end.
func closingPublication(result ReadResult, end uint64) *Digest {
	segments := result.File.Segments
	if len(segments) == 0 {
		return nil
	}
	last := segments[len(segments)-1]
	if last.Offset+last.Length != end {
		return nil
	}
	return last.Publication
}

func (o snapshotObservation) fields(ordinal int) map[string]any {
	encode := func(findings []Finding) []string {
		out := make([]string, 0, len(findings))
		for _, f := range findings {
			out = append(out, hex.EncodeToString(f.Encode()))
		}
		return out
	}
	var root, closing []Finding
	if ordinal < len(o.result.File.Segments) {
		s := o.result.File.Segments[ordinal]
		for _, frame := range s.Frames {
			for _, f := range frame.Findings {
				if f.Code == FindingExceedsCapacity {
					root = append(root, f)
				}
			}
		}
		for _, f := range s.Findings {
			if f.Position != nil {
				closing = append(closing, f)
			}
		}
	}
	var publication any
	if pin := closingPublication(o.result, o.size); pin != nil {
		publication = hex.EncodeToString(pin[:])
	}
	return map[string]any{
		"publication":              publication,
		"root_capacity_findings":   encode(root),
		"closing_item_findings":    encode(closing),
		"file_framing_findings":    encode(o.result.File.Findings),
		"earlier_verified_extents": o.extents,
	}
}
