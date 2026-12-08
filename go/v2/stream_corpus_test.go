// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
)

// This file runs the corpus cases that record a read with the access forward: the
// read_result of the case, the stream points (`stream_points`), the read that fails
// (`failed_read_result`) and the read of the same input with the access whole
// (`whole_read_result`), and checks that the points do not depend on the chunks in
// which the bytes arrive (P7-58).

var opaqueReasonNames = map[OpaqueReason]string{
	OpaqueDamaged: "damaged", OpaqueMalformed: "malformed", OpaqueUnknownFrameType: "unknown_frame_type",
	OpaqueUnsupportedCritical: "unsupported_critical", OpaqueStopped: "stopped", OpaqueChainBreak: "chain_break",
	OpaqueExceedsCapacity: "exceeds_capacity", OpaqueUnknownCodec: "unknown_codec", OpaqueMissingKey: "missing_key",
}

var linkNames = map[LinkState]string{LinkStateLinked: "linked", LinkStateHealed: "healed", LinkStateBroken: "broken"}

// findingSummary is the form of a finding in `stream_points`: code, reason, position,
// count, offset and length.
func findingSummary(f Finding) []any {
	var reason, position, count, offset, length any
	if f.Reason != 0 {
		reason = f.Reason.String()
	}
	if f.Position != nil {
		position = *f.Position
	}
	if f.Count != nil {
		count = *f.Count
	}
	if f.Offset != nil {
		offset = *f.Offset
	}
	if f.Length != nil {
		length = *f.Length
	}
	return []any{f.Code.String(), reason, position, count, offset, length}
}

func findingSummaries(findings []Finding) []any {
	out := make([]any, 0, len(findings))
	for _, f := range findings {
		out = append(out, findingSummary(f))
	}
	return out
}

// pointSummary is the form of a stream point in `stream_points`, with the keys the
// recorded point has.
func pointSummary(p StreamPoint, keys map[string]json.RawMessage) map[string]any {
	out := map[string]any{"at": p.At, "end": p.End}
	listing := make([]any, 0, len(p.Listing))
	for _, item := range p.Listing {
		finality := []any{uint64(1)}
		if len(item.Open) != 0 {
			kinds := make([]any, 0, len(item.Open))
			for _, k := range item.Open {
				kinds = append(kinds, uint64(k))
			}
			finality = []any{uint64(2), kinds}
		}
		listing = append(listing, []any{uint64(item.Kind), item.Segment, item.Position, item.Index, uint64(item.Status), finality})
	}
	if _, ok := keys["listing"]; ok {
		out["listing"] = listing
	}
	if _, ok := keys["tag"]; ok {
		tag := "second_generation"
		if p.Result.File.Tag == FileTagFirstGeneration {
			tag = "first_generation"
		}
		out["tag"] = tag
	}
	if _, ok := keys["file_findings"]; ok {
		out["file_findings"] = findingSummaries(p.Result.File.Findings)
	}
	if _, ok := keys["segments"]; ok {
		segments := make([]any, 0, len(p.Result.File.Segments))
		for _, s := range p.Result.File.Segments {
			frames := make([]any, 0, len(s.Frames))
			for _, f := range s.Frames {
				fold := []any{"folded"}
				switch f.Fold.Tag {
				case FoldTagNotContent:
					fold = []any{"not_content"}
				case FoldTagOpaque:
					fold = []any{"opaque", opaqueReasonNames[f.Fold.Reason]}
				}
				frames = append(frames, map[string]any{
					"position": f.Position, "link": linkNames[f.Link], "fold": fold, "findings": findingSummaries(f.Findings),
				})
			}
			segments = append(segments, map[string]any{"ordinal": s.Ordinal, "findings": findingSummaries(s.Findings), "frames": frames})
		}
		out["segments"] = segments
	}
	return out
}

// normalized round-trips a value through JSON so that numbers compare equal.
func normalized(v any) any {
	data, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(data, &out)
	return out
}

// runStreamCase runs a case that records a read with the access forward.
func runStreamCase(t testing.TB, entry corpusEntry, c corpusCase, recorded *ReadResult, recordedBytes []byte, capacity ReadCapacity) corpusOutcome {
	fail := func(format string, args ...any) corpusOutcome {
		return corpusOutcome{Status: "fail", Reason: fmt.Sprintf(format, args...), Shape: "stream"}
	}
	var read corpusRead
	if c.has("read") {
		if err := c.decode("read", &read); err != nil {
			return fail("read: %v", err)
		}
	}
	inputs, err := read.readInputs(recorded)
	if err != nil {
		return fail("inputs: %v", err)
	}
	encoderWhy := read.encoderSkip(recorded)
	inputs.HoldsReferenceEncoder = inputs.HoldsReferenceEncoder && encoderWhy == ""
	data, why, err := corpusInput(t, entry, c)
	if err != nil {
		return fail("input: %v", err)
	}
	if why != "" {
		return corpusOutcome{Status: "skip", Reason: why}
	}
	// The result of a point is compared as the whole read compares its result: the
	// bytes that this package cannot produce stand in for the recorded ones.
	adapt := func(got ReadResult) ReadResult {
		if recorded != nil && recorded.File.Tag == FileTagFirstGeneration {
			got.File.FirstGeneration = recorded.File.FirstGeneration
		}
		if encoderWhy != "" && recorded != nil {
			graftStorage(&got, *recorded)
		}
		return got
	}
	failedRead := inputs.ReadFailure
	if c.has("failed_read_result") {
		// The read_result of the case is that of the bytes read without the failure.
		inputs.ReadFailure = nil
	}
	var points []map[string]json.RawMessage
	if c.has("stream_points") {
		if err := c.decode("stream_points", &points); err != nil {
			return fail("stream_points: %v", err)
		}
	}
	end := len(data)
	endFlag := true
	if len(points) != 0 {
		var at int
		_ = json.Unmarshal(points[len(points)-1]["at"], &at)
		_ = json.Unmarshal(points[len(points)-1]["end"], &endFlag)
		end = at
	}
	if recorded != nil {
		got, stop, err := StreamAt(data, end, endFlag, capacity, inputs)
		if stop != nil || err != nil {
			return fail("read_result: stopped=%v err=%v", stop, err)
		}
		result := adapt(got.Result)
		if enc := result.Encode(); !bytes.Equal(enc, recordedBytes) {
			if d := firstDifference(*recorded, result); d != nil {
				return corpusOutcome{Status: "fail", Reason: "read_result " + d.String(), Shape: d.shape()}
			}
			return fail("read_result: encoded bytes differ with equal records")
		}
	}
	known := make(map[string]bool)
	for _, key := range []string{"read_result", "failed_read_result", "whole_read_result"} {
		if raw, err := c.hexBytes(key); err == nil && raw != nil {
			sum := sha256.Sum256(raw)
			known[hex.EncodeToString(sum[:])] = true
		}
	}
	for _, keys := range points {
		var at int
		var flag bool
		_ = json.Unmarshal(keys["at"], &at)
		_ = json.Unmarshal(keys["end"], &flag)
		pointInputs := inputs
		if failedRead != nil && c.has("failed_read_result") && uint64(at) >= failedRead.Offset {
			pointInputs.ReadFailure = failedRead
		}
		point, stop, err := StreamAt(data, at, flag, capacity, pointInputs)
		if stop != nil || err != nil {
			return fail("point %d: stopped=%v err=%v", at, stop, err)
		}
		got := normalized(pointSummary(point, keys))
		want := make(map[string]any)
		for key, raw := range keys {
			if key == "result_sha256" {
				continue
			}
			var v any
			_ = json.Unmarshal(raw, &v)
			want[key] = v
		}
		if !reflect.DeepEqual(got, want) {
			return fail("point at %d end %v: %s", at, flag, summaryDifference(got.(map[string]any), want))
		}
		var digest string
		_ = json.Unmarshal(keys["result_sha256"], &digest)
		if digest != "" && known[digest] {
			sum := sha256.Sum256(adapt(point.Result).Encode())
			if hex.EncodeToString(sum[:]) != digest {
				return fail("point at %d end %v: result digest differs from the recorded result", at, flag)
			}
		}
	}
	if c.has("failed_read_result") && failedRead != nil {
		want, err := c.hexBytes("failed_read_result")
		if err != nil {
			return fail("failed_read_result: %v", err)
		}
		failedInputs := inputs
		failedInputs.ReadFailure = failedRead
		point, stop, err := StreamAt(data, int(failedRead.Offset), false, capacity, failedInputs)
		if stop != nil || err != nil {
			return fail("failed read: stopped=%v err=%v", stop, err)
		}
		if got := adapt(point.Result).Encode(); !bytes.Equal(got, want) {
			return fail("failed_read_result differs")
		}
	}
	if c.has("whole_read_result") {
		want, err := c.hexBytes("whole_read_result")
		if err != nil {
			return fail("whole_read_result: %v", err)
		}
		wholeCapacity := capacity
		wholeCapacity.Access = AccessWhole
		built, stop := BuildReadResult(ReadWith(data, wholeCapacity, inputs), wholeCapacity, inputs)
		if stop != nil {
			return fail("whole_read_result: stopped %v", stop)
		}
		if got := adapt(built).Encode(); !bytes.Equal(got, want) {
			return fail("whole_read_result differs")
		}
	}
	if len(data) <= 20000 && len(points) != 0 {
		if why := chunkingInvariance(data, capacity, inputs); why != "" {
			return fail("chunking: %s", why)
		}
	}
	if encoderWhy != "" {
		return corpusOutcome{Status: "skip", Reason: encoderWhy}
	}
	return corpusOutcome{Status: "pass"}
}

// summaryDifference names the first key of a point summary that differs.
func summaryDifference(got, want map[string]any) string {
	keys := make([]string, 0, len(want))
	for key := range want {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if !reflect.DeepEqual(got[key], want[key]) {
			g, _ := json.Marshal(got[key])
			w, _ := json.Marshal(want[key])
			at := 0
			for at < len(g) && at < len(w) && g[at] == w[at] {
				at++
			}
			return fmt.Sprintf("%s: differs at byte %d: got ...%.160s want ...%.160s", key, at, g[max(at-40, 0):], w[max(at-40, 0):])
		}
	}
	return "keys differ"
}

// chunkingInvariance feeds the input to a stream reader in one chunk and in chunks of
// 97 bytes and compares the stream points that they hand over (P7-58, P7-77).
func chunkingInvariance(data []byte, capacity ReadCapacity, inputs ReadInputs) string {
	feed := func(size int) []StreamPoint {
		reader := NewStreamReader(capacity, inputs)
		var out []StreamPoint
		for at := 0; at < len(data); at += size {
			points, stop, err := reader.Write(data[at:min(at+size, len(data))])
			out = append(out, points...)
			if stop != nil || err != nil {
				break
			}
		}
		return out
	}
	whole := feed(max(len(data), 1))
	chunked := feed(97)
	if len(whole) != len(chunked) {
		return fmt.Sprintf("%d points in one chunk, %d in chunks", len(whole), len(chunked))
	}
	for i := range whole {
		if whole[i].At != chunked[i].At || !bytes.Equal(whole[i].Result.Encode(), chunked[i].Result.Encode()) ||
			!reflect.DeepEqual(whole[i].Listing, chunked[i].Listing) {
			return fmt.Sprintf("point %d at %d differs", i, whole[i].At)
		}
	}
	return ""
}
