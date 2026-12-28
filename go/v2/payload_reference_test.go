// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type payloadReferenceCase struct {
	Label      string           `json:"label"`
	InputFile  string           `json:"input_file"`
	Capacity   corpusCapacity   `json:"capacity"`
	Capacities []corpusCapacity `json:"capacities_read"`
	Read       struct {
		Registry uint64 `json:"registry_version"`
	} `json:"read"`
	Result struct {
		Segment    uint64          `json:"segment"`
		Item       *uint64         `json:"item"`
		Payload    json.RawMessage `json:"payload"`
		DecodedHex string          `json:"decoded_hex"`
		Finding    []any           `json:"finding"`
	} `json:"result"`
}

// TestPayloadReferenceCorpus drives the P1 section 3.1a cases: a reference resolves to
// the payload of an earlier direct frame of its own segment, charges its declared length
// and fails with reference_target, decoded_length or payload_digest otherwise. The
// parity and repair cases need the parity and repair operations of P5 and stay outside.
func TestPayloadReferenceCorpus(t *testing.T) {
	dir := filepath.Join("..", "..", "vectors", "v2", "P1")
	raw, err := os.ReadFile(filepath.Join(dir, "payload-reference.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Cases []payloadReferenceCase }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		if c.Label == "parity" || c.Label == "repair" {
			continue
		}
		t.Run(c.Label, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, c.InputFile))
			if err != nil {
				t.Fatal(err)
			}
			limits := c.Capacities
			if len(limits) == 0 {
				limits = []corpusCapacity{c.Capacity}
			}
			item := uint64(2)
			if c.Result.Item != nil {
				item = *c.Result.Item
			}
			for _, access := range limits {
				t.Run(access.Access, func(t *testing.T) {
					result := readAt(t, data, access, c.Read.Registry, ReadInputs{})
					segment := result.File.Segments[c.Result.Segment]
					frame := segment.Frames[slices.IndexFunc(segment.Frames, func(f FrameResult) bool { return f.Position == item })]
					var want any
					_ = json.Unmarshal(c.Result.Payload, &want)
					switch want := want.(type) {
					case string:
						tag := map[string]uint64{"verified": PayloadTagVerified, "damaged": PayloadTagDamaged}[want]
						if frame.Payload.Tag != tag {
							t.Errorf("payload %+v, want %s", frame.Payload, want)
						}
					case []any:
						if frame.Payload.Tag != PayloadTagUnchecked || frame.Payload.Reason != map[string]UncheckedReason{"unknown_codec": UncheckedUnknownCodec, "exceeds_capacity": UncheckedExceedsCapacity}[want[1].(string)] {
							t.Errorf("payload %+v, want %v", frame.Payload, want)
						}
					}
					if c.Result.Finding != nil {
						code, reason := stringIndexNames[c.Result.Finding[0].(string)], c.Result.Finding[1].(string)
						all := append(slices.Clone(frame.Findings), segment.Findings...)
						if !slices.ContainsFunc(all, func(f Finding) bool {
							return f.Position != nil && *f.Position == item && f.Code == code && f.Reason.String() == reason
						}) {
							t.Errorf("findings %+v lack %v", all, c.Result.Finding)
						}
					}
					if c.Result.DecodedHex != "" && access.Access == "whole" {
						capacity, _ := access.capacity()
						capacity.RegistryVersion = c.Read.Registry
						wire := ReadWith(context.Background(), data, capacity, ReadInputs{})
						decoded := wire.Segments[c.Result.Segment].Items[item].Frame.Payload.Decoded
						if hex.EncodeToString(decoded) != c.Result.DecodedHex {
							t.Errorf("decoded %x", decoded)
						}
					}
				})
			}
		})
	}
}
