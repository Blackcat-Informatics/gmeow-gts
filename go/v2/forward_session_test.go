// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// TestForwardSignedBoundaries exercises the public chunk interface. A refused
// signature on a later commit preserves the earlier unit and all six listing
// fields even when the two frames arrived in the same reusable input buffer.
func TestForwardSignedBoundaries(t *testing.T) {
	var file struct{ Cases []json.RawMessage }
	if err := json.Unmarshal(budgetFile(t, "stream-budget-fragmentation.json"), &file); err != nil {
		t.Fatal(err)
	}
	for _, raw := range file.Cases {
		var c budgetVectorCase
		var stream struct {
			Read struct {
				Registry uint64 `json:"registry_version"`
			}
			Result struct {
				Sizes []int `json:"chunk_sizes"`
				Work  []struct {
					At    uint64
					Spent uint64 `json:"cryptographic_spent"`
				} `json:"work_at_boundaries"`
			}
			Points []struct {
				At      uint64
				End     bool
				Hash    string `json:"result_sha256"`
				Listing []json.RawMessage
			} `json:"stream_points"`
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &stream); err != nil {
			t.Fatal(err)
		}
		for _, size := range stream.Result.Sizes {
			t.Run(fmt.Sprintf("%s/chunk-%d", c.Label, size), func(t *testing.T) {
				data := budgetFile(t, c.InputFile)
				cap, _ := c.Capacity.capacity()
				cap.RegistryVersion = stream.Read.Registry
				in := c.inputs(t)
				reader, history, err := NewForwardReader(context.Background(), cap, in)
				if err != nil {
					t.Fatal(err)
				}
				for _, k := range in.HeldKeys {
					clear(k.PublicKey)
				}
				index := 0
				var remembered StreamPoint
				visit := func(h *ForwardHistory) {
					if index >= len(stream.Points) {
						t.Fatal("unexpected point")
					}
					p := h.Latest()
					want := stream.Points[index]
					if p.At != want.At || p.End != want.End || fmt.Sprintf("%x", sha256.Sum256(p.Result.Encode())) != want.Hash {
						t.Fatalf("point %d at %d, want %d, result %x", index, p.At, want.At, sha256.Sum256(p.Result.Encode()))
					}
					if len(p.Listing) != len(want.Listing) {
						t.Fatalf("at %d listing count %d, want %d", p.At, len(p.Listing), len(want.Listing))
					}
					for j, v := range p.Listing {
						var final []any
						if len(v.Open) == 0 {
							final = []any{1}
						} else {
							final = []any{2, v.Open}
						}
						fields := []any{v.Kind, v.Segment, v.Position, v.Index, v.Status, final}
						encoded, err := json.Marshal(fields)
						if err != nil {
							t.Fatal(err)
						}
						var compact bytes.Buffer
						if err = json.Compact(&compact, want.Listing[j]); err != nil {
							t.Fatal(err)
						}
						if string(encoded) != compact.String() {
							t.Fatalf("at %d record %d: %s, want %s", p.At, j, encoded, compact.String())
						}
					}
					if len(p.Listing) == 3 {
						remembered = p
						scratch := h.Latest()
						clear(scratch.Listing[2].Value.Unit.Bytes)
						*scratch.Result.File.Segments[0].HeaderIdentifier = Digest{}
					}
					index++
				}
				input := make([]byte, size)
				for at := 0; at < len(data) && err == nil; {
					n := copy(input, data[at:])
					var consumed int
					consumed, err = reader.FeedTo(input[:n], history, visit)
					if consumed != n {
						t.Fatalf("consumed %d of %d", consumed, n)
					}
					clear(input)
					at += n
				}
				if c.ReadStopped != "" {
					var stop *ReadStopped
					if !errors.As(err, &stop) || hex.EncodeToString(stop.Encode()) != c.ReadStopped {
						t.Fatalf("refusal: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				if index != len(stream.Points) {
					t.Fatalf("%d points, want %d", index, len(stream.Points))
				}
				if !slices.Equal(remembered.Listing[2].Value.Unit.Bytes, []byte("F1")) {
					t.Fatal("handed-over unit changed")
				}
				if n := len(stream.Result.Work); n == 0 || reader.Spent().Cryptographic != stream.Result.Work[n-1].Spent {
					t.Fatalf("work totals %+v", reader.Spent())
				}
			})
		}
	}
}

// A later witness changes the signed subject of the P6 healed-frame example.
// Each subject is charged at its first boundary, independent of snapshots.
func TestForwardPendingSignatureSubjects(t *testing.T) {
	v := recipientCases(t, "P6", "subject-healed-frame")[0]
	registry, in := readInputs(t, v.ReadResult)
	data := vectorBytes(t, v.InputFile)
	for _, credit := range []uint64{640, 708} {
		for _, size := range []int{1, len(data)} {
			t.Run(fmt.Sprintf("credit-%d/chunk-%d", credit, size), func(t *testing.T) {
				capacity := DefaultReadCapacity()
				capacity.Access, capacity.RegistryVersion, capacity.CryptographicUnits = AccessForward, registry, credit
				r, h, err := NewForwardReader(t.Context(), capacity, in)
				if err != nil {
					t.Fatal(err)
				}
				if r.Spent().Cryptographic != 572 {
					t.Fatal(r.Spent())
				}
				checkPending := func(p StreamPoint) {
					t.Helper()
					first := p.Result.File.Segments[0].Frames[0]
					if p.At != 3540 || len(p.Listing) != 0 || first.Link != LinkStateBroken || len(first.Signatures) != 1 {
						t.Fatalf("pending at %d, listing %d, link %d, signatures %d", p.At, len(p.Listing), first.Link, len(first.Signatures))
					}
					sig := first.Signatures[0]
					if sig.Status != SignatureStatusInvalid || sig.Authenticated || sig.CoverageFirst != 0 || sig.CoverageEnd != 0 {
						t.Fatalf("provisional signature %+v", sig)
					}
				}
				observe := func(history *ForwardHistory) {
					if p := history.Latest(); p.At == 3540 {
						checkPending(p)
						p.Result.File.Segments[0].Frames[0].Signatures[0].Status = SignatureStatusValid
						for _, end := range []bool{true, false} {
							p, err := r.Point(end, history)
							if err != nil {
								t.Fatal(err)
							}
							checkPending(p)
						}
						if r.Spent().Cryptographic != 640 {
							t.Fatal(r.Spent())
						}
					}
				}
				for offset := 0; offset < len(data) && err == nil; {
					length := min(size, len(data)-offset)
					var used int
					used, err = r.FeedTo(data[offset:offset+length], h, observe)
					offset += used
					if used != length {
						t.Fatalf("consumed %d of %d", used, length)
					}
				}
				if credit == 640 {
					var stop *ReadStopped
					if !errors.As(err, &stop) || stop.Stage != StageSignature {
						t.Fatalf("second verification stop: %v", err)
					}
					checkPending(h.Latest())
				} else {
					if err != nil {
						t.Fatal(err)
					}
					p := h.Latest()
					first := p.Result.File.Segments[0].Frames[0]
					if first.Link != LinkStateHealed || first.Signatures[0].Status != SignatureStatusValid || !first.Signatures[0].Authenticated || first.Signatures[0].CoverageEnd != 1 || len(p.Listing) == 0 {
						t.Fatalf("effective signature %+v, link %d, listing %d", first.Signatures, first.Link, len(p.Listing))
					}
				}
				if r.Spent().Cryptographic != credit {
					t.Fatal(r.Spent())
				}
			})
		}
	}
}

// A declared end can discover a resync opener within a still-incomplete byte
// string. Its extra verification belongs to the prefix until another byte
// completes the outer item and the live read observes the same signed frame.
func TestForwardDeclaredEndUsesIndependentCredit(t *testing.T) {
	var corpus struct{ Cases []budgetVectorCase }
	if err := json.Unmarshal(budgetFile(t, "read__budget__signature.json"), &corpus); err != nil {
		t.Fatal(err)
	}
	c := corpus.Cases[0]
	inputs := c.inputs(t)
	source := storedFrames(t, budgetFile(t, c.InputFile))
	records := source[len(source)-1].signatures
	w, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	headerEnd := len(w.data)
	w.data = append(w.data, 0x59, 0, 0)
	if err := w.Resync(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	data := slices.Concat(w.data[:len(w.data)-1], records)
	containerLength := len(data) - headerEnd - 3 + 1
	data[headerEnd+1], data[headerEnd+2] = byte(containerLength>>8), byte(containerLength)
	for _, credit := range []uint64{639, 640} {
		t.Run(fmt.Sprint(credit), func(t *testing.T) {
			capacity := DefaultReadCapacity()
			capacity.Access, capacity.CryptographicUnits = AccessForward, credit
			r, h, err := NewForwardReader(t.Context(), capacity, inputs)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Feed(data, h); err != nil {
				t.Fatal(err)
			}
			open, err := r.Point(false, h)
			if err != nil {
				t.Fatal(err)
			}
			if len(open.Result.File.Segments) != 1 || r.Spent().Cryptographic != 572 {
				t.Fatal(r.Spent())
			}
			checkRefusal := func(err error) {
				t.Helper()
				var stop *ReadStopped
				if !errors.As(err, &stop) || stop.Stage != StageSignature {
					t.Fatalf("signature refusal: %v", err)
				}
			}
			for range 2 {
				end, err := r.Point(true, h)
				if credit == 639 {
					checkRefusal(err)
				} else if err != nil || len(end.Result.File.Segments) != 2 || len(end.Result.File.Segments[1].Frames) != 1 || len(end.Result.File.Segments[1].Frames[0].Signatures) != 1 {
					t.Fatalf("declared end: %v", err)
				}
				again, err := r.Point(false, h)
				if err != nil || !bytes.Equal(again.Result.Encode(), open.Result.Encode()) || len(again.Listing) != len(open.Listing) || r.Spent().Cryptographic != 572 {
					t.Fatalf("live point after declared end: %v, spent %+v", err, r.Spent())
				}
			}
			_, err = r.Feed([]byte{0}, h)
			if credit == 639 {
				checkRefusal(err)
			} else if err != nil || r.Spent().Cryptographic != 640 || len(h.Latest().Result.File.Segments) != 2 {
				t.Fatalf("live continuation: %v, spent %+v", err, r.Spent())
			}
		})
	}
}
