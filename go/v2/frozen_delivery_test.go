// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
)

func TestFrozenDelivery(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("../../vectors/v2/P12/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var corpus struct {
		Cases []struct {
			Label  string
			Input  string `json:"input_file"`
			Suffix string `json:"suffix_file"`
			Digest string `json:"member_digest"`
			Size   uint64 `json:"member_size"`
			KeyID  string `json:"recipient_key_id"`
			Seed   string `json:"recipient_seed"`
		}
	}
	if err := json.Unmarshal(read("validation-delivery.json"), &corpus); err != nil || len(corpus.Cases) != 2 {
		t.Fatalf("delivery cases %d error %v", len(corpus.Cases), err)
	}
	for _, tc := range corpus.Cases {
		data := read(tc.Input)
		t.Run(tc.Label, func(t *testing.T) {
			_, req := frozenFixture(t)
			req.Capacity.RegistryVersion = 3
			switch tc.Label {
			case "independent-time":
				req.RequireIndependentTime = true
				plain := frozenCheck(t, data, req)
				certified := frozenCheck(t, slices.Concat(data, read(tc.Suffix)), req)
				if plain.Accepted || certified.Accepted || plain.IndependentTime != "absent" || certified.IndependentTime != "unsupported" || certified.Signature != "verified" || certified.Freshness != "stale" || plain.ClaimedAt == nil || certified.ClaimedAt == nil || !plain.ClaimedAt.Equal(*certified.ClaimedAt) {
					t.Fatalf("plain %+v certified %+v", plain, certified)
				}
			case "private-delivery":
				key := RecipientKey{Suite: XWingSuite}
				decodeKey(t, tc.KeyID, key.RecipientKeyID[:])
				decodeKey(t, tc.Seed, key.Seed[:])
				d := FrozenDelivery{Audience: req.Scope.Audience, Recipient: &key, Member: FrozenPin{Length: tc.Size}}
				decodeKey(t, tc.Digest, d.Member.Digest[:])
				req.Delivery = &d
				checkPrivateDelivery(t, data, req)
			default:
				t.Fatal(tc.Label)
			}
		})
	}
}

func checkPrivateDelivery(t *testing.T, data []byte, req FrozenRequest) {
	t.Helper()
	report, err := VerifyFrozen(t.Context(), data, req)
	if err != nil || len(report.Judgments) != 1 || !report.Judgments[0].Accepted || report.Judgments[0].Signature != "verified" || report.Spent.InputBytes != uint64(len(data))+req.Delivery.Member.Length {
		t.Fatalf("delivery %+v %v", report, err)
	}
	for _, name := range []string{"audience", "recipient", "inner-key", "unavailable", "member", "credits", "bytes", "items"} {
		t.Run(name, func(t *testing.T) {
			r, d := req, *req.Delivery
			r.Delivery = &d
			switch name {
			case "audience":
				d.Audience[0] ^= 1
			case "recipient":
				d.Recipient = nil
			case "inner-key":
				r.HeldKeys = nil
			case "unavailable":
				r.Missing = map[FrozenPin]string{r.Scope.Policy: "unavailable"}
			case "member":
				d.Member.Digest[0] ^= 1
			case "credits":
				r.Capacity.CryptographicUnits = report.WholeRead.Cryptographic - 1
			case "bytes":
				r.Limits.InputBytes = report.Spent.InputBytes - 1
			case "items":
				r.Capacity.ItemsPerRead = 5
			}
			switch name {
			case "member", "credits", "bytes", "items":
				got, err := VerifyFrozen(t.Context(), data, r)
				if err == nil || len(got.Judgments) != 0 {
					t.Fatalf("%+v %v", got, err)
				}
				var stop *ReadStopped
				var limit *FrozenCapacity
				if name == "credits" && !errors.As(err, &stop) || (name == "items" || name == "bytes") && !errors.As(err, &limit) {
					t.Fatal(err)
				}
			default:
				j := frozenCheck(t, data, r)
				if j.Accepted {
					t.Fatalf("unexpected acceptance %+v", j)
				}
				switch name {
				case "inner-key":
					if j.Signature != "unavailable" {
						t.Fatalf("%+v", j)
					}
				case "unavailable":
					if j.Signature != "verified" || j.Completeness != "unavailable" || !slices.Equal(j.Missing, []FrozenPin{r.Scope.Policy}) {
						t.Fatalf("%+v", j)
					}
				default:
					if j.Statement != nil || j.ClaimedAt != nil || j.Signature != "opaque" || j.Completeness != "opaque" || !slices.Equal(j.Missing, []FrozenPin{d.Member}) {
						t.Fatalf("%+v", j)
					}
				}
			}
		})
	}
}
