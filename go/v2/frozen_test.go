// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func frozenFixture(t *testing.T) ([]byte, FrozenRequest) {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile("../../vectors/v2/P12/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	digest := func(text string) (d Digest) { decodeKey(t, text, d[:]); return }
	key := read("validator.bin")
	signer := KeyIdentifier(CompositeAlgorithm, key)
	instance := Digest(bytes.Repeat([]byte{0x11}, 32))
	s := FrozenSubject{
		FrozenHead: FrozenHead{Instance: instance, Manifest: FrozenPin{digest("5c4dc3ad272fddddb2a1ee5b7efc62784ad5e3154478b5398af113061f14933a"), 249}},
		Release:    digest("18f9bc021991988bc5db94782041f378a45897c5d341ac5541d1b21fa6e2fcc6"),
		Definition: FrozenPin{digest("b2bb439761522f8e2e033179d3472b3739782c48df643a8b744dcfc85ee657df"), 180},
		Schema:     FrozenPin{digest("bca167653b21996ed89fc0516ff0cfac10471b51da13ac86678e22e74f1cbfcb"), 99},
		Layout:     FrozenPin{digest("4560934c8d5ef17caa3bac3c8f3f05d8fcd3cf7a8a1cc2c3e386ecc638ca1abc"), 20},
		Image:      FrozenPin{digest("d81d6dd27f528e5529bd31351f843c29cb2887733b14559e859d147d461f2b18"), 132},
	}
	updated := FrozenPin{digest("d3c7d298ba4d3d9b06b9ceca9a8d15573fc9862aa3ce01225bda97eb2c9ac49a"), 132}
	absent := encArray(encUint(1))
	manifest := encArray(encText("gts2 frozen state"), encUint(1), encBytes(s.Release[:]), s.Definition.encoding(), encBytes(instance[:]), encUint(0), s.Schema.encoding(), s.Layout.encoding(), encUint(1), updated.encoding(), absent, absent)
	scope := FrozenScope{Fields: []FrozenField{{2, 7, 1}}, Purpose: "accept cargo", Audience: Digest(bytes.Repeat([]byte{0x43}, 32)), Policy: FrozenPin{digest("7a54691e8d78d15f893bd0ba462bdf5e2529a78b3ea3d5b02b1094804318f263"), 20}, Version: "1"}
	grantScope := scope
	grantScope.Fields = slices.Clone(scope.Fields)
	now := time.Unix(60, 0)
	grant := FrozenGrant{signer, instance, 0, "validator", grantScope, now.Add(-time.Hour), now.Add(time.Hour)}
	return read("validation.gts"), FrozenRequest{
		Subject: s, Scope: scope, PolicyIRI: "urn:x:d", Grants: []FrozenGrant{grant}, EvaluatedAt: now,
		Current:  &FrozenHead{Instance: instance, Generation: 1, Manifest: FrozenPin{unitName(manifest), uint64(len(manifest))}},
		HeldKeys: []HeldKey{{signer, CompositeAlgorithm, key}}, TrustedKeys: []Digest{signer}, Capacity: DefaultReadCapacity(), Limits: DefaultFrozenLimits(),
	}
}

func frozenCheck(t *testing.T, data []byte, req FrozenRequest) FrozenJudgment {
	t.Helper()
	report, err := VerifyFrozen(t.Context(), data, req)
	if err != nil || len(report.Judgments) != 1 {
		t.Fatalf("report %+v err %v", report, err)
	}
	return report.Judgments[0]
}

func TestFrozenValidation(t *testing.T) {
	data, r := frozenFixture(t)
	j := frozenCheck(t, data, r)
	if !j.Accepted || j.Image != "verified" || j.Scope != "verified" || j.Signature != "verified" || j.Authority != "verified" || j.Outcome != "pass" || j.IndependentTime != "absent" || j.Freshness != "stale" || j.ClaimedAt == nil || j.ClaimedAt.Unix() != 0 || !j.EvaluatedAt.Equal(r.EvaluatedAt) {
		t.Fatalf("%+v", j)
	}
	for _, tc := range []struct {
		name      string
		change    func(*FrozenRequest)
		dimension func(FrozenJudgment) string
		want      string
	}{
		{"omitted-receipt", func(r *FrozenRequest) { r.RequiredEvidence = []FrozenPin{r.Subject.Schema} }, func(j FrozenJudgment) string { return j.Scope }, "invalid"},
		{"different-use", func(r *FrozenRequest) { r.Scope.Purpose = "release cargo" }, func(j FrozenJudgment) string { return j.Scope }, "invalid"},
		{"different-recipient", func(r *FrozenRequest) { r.Scope.Audience = Digest(bytes.Repeat([]byte{0x44}, 32)) }, func(j FrozenJudgment) string { return j.Scope }, "invalid"},
		{"grant", func(r *FrozenRequest) { r.Grants[0].Scope.Audience[0]++ }, func(j FrozenJudgment) string { return j.Authority }, "untrusted"},
		{"expired", func(r *FrozenRequest) { r.EvaluatedAt = r.Grants[0].Until }, func(j FrozenJudgment) string { return j.Authority }, "untrusted"},
		{"trust", func(r *FrozenRequest) { r.TrustedKeys = nil }, func(j FrozenJudgment) string { return j.Authority }, "untrusted"},
		{"wrong-field", func(r *FrozenRequest) { r.Scope.Fields[0].First++ }, func(j FrozenJudgment) string { return j.Scope }, "invalid"},
		{"wrong-policy", func(r *FrozenRequest) { r.Scope.Policy.Digest[0]++ }, func(j FrozenJudgment) string { return j.Scope }, "invalid"},
		{"epoch", func(r *FrozenRequest) { r.Subject.Epoch++ }, func(j FrozenJudgment) string { return j.Image }, "invalid"},
		{"schema", func(r *FrozenRequest) { r.Subject.Schema.Digest[0]++ }, func(j FrozenJudgment) string { return j.Image }, "invalid"},
		{"image", func(r *FrozenRequest) { r.Subject.Image.Digest[0]++ }, func(j FrozenJudgment) string { return j.Image }, "invalid"},
		{"stale", func(r *FrozenRequest) { r.RequireCurrent = true }, func(j FrozenJudgment) string { return j.Freshness }, "stale"},
		{"external", func(r *FrozenRequest) { r.Missing = map[FrozenPin]string{r.Scope.Policy: "unavailable"} }, func(j FrozenJudgment) string { return j.Completeness }, "unavailable"},
		{"partial-view", func(r *FrozenRequest) { r.Missing = map[FrozenPin]string{r.Scope.Policy: "opaque"} }, func(j FrozenJudgment) string { return j.Completeness }, "opaque"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, req := frozenFixture(t)
			tc.change(&req)
			result := frozenCheck(t, data, req)
			if result.Accepted || result.Signature != "verified" || tc.dimension(result) != tc.want {
				t.Fatalf("%+v", result)
			}
		})
	}
	r.Current = nil
	if j := frozenCheck(t, data, r); j.Freshness != "unknown" || !j.Accepted {
		t.Fatalf("historical %+v", j)
	}
	r.Current = &r.Subject.FrozenHead
	r.RequireCurrent = true
	if j := frozenCheck(t, data, r); j.Freshness != "current" || !j.Accepted {
		t.Fatalf("current %+v", j)
	}
	r.HeldKeys = nil
	if j := frozenCheck(t, data, r); j.Accepted || j.Signature != "unavailable" {
		t.Fatalf("%+v", j)
	}
}

func TestFrozenCapacity(t *testing.T) {
	data, r := frozenFixture(t)
	r.Limits.Elements = 63
	report, err := VerifyFrozen(t.Context(), data, r)
	var stop *FrozenCapacity
	if !errors.As(err, &stop) || stop.Resource != "elements" || stop.Requested != 64 || len(report.Judgments) != 0 {
		t.Fatalf("%+v %v", report, err)
	}
}

func TestFrozenCarrierChanges(t *testing.T) {
	data, r := frozenFixture(t)
	_, offset := storedFramesBeforeClosing(t, data)
	obs := storedFrames(t, data[offset:])
	key, err := NewDeterministicCompositeKey(slices.Concat(bytes.Repeat([]byte{0x53}, 32), bytes.Repeat([]byte{0x54}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewDeterministicCompositeKey(bytes.Repeat([]byte{0x55}, 64))
	if err != nil {
		t.Fatal(err)
	}
	write := func(payloads [][]byte, oldSignature bool) []byte {
		w, err := NewSegmentWriter(SegmentOptions{Lineage: &Lineage{r.Subject.Release[:], 1}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(9, obs[0].content, obs[0].payload); err != nil {
			t.Fatal(err)
		}
		for index, payload := range payloads {
			digest := unitName(payload)
			content := encArray(encBytes(digest[:]), encArray(encUint(1)))
			if oldSignature {
				_, err = w.append(9, content, payload, func(Digest) ([]byte, error) { return obs[1].signatures, nil })
			} else {
				signer := key
				if index > 0 {
					signer = other
				}
				_, err = w.AppendSignedWith(9, content, payload, signer)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, err = w.Commit(); err != nil {
			t.Fatal(err)
		}
		return slices.Concat(data[:offset], w.Bytes())
	}
	statement := obs[1].payload
	// The carrier segment of the file declares registry version 1, and the writer declares
	// registry version 3, so the bytes differ. The file is read as reader input and the written
	// carrier has its item layout (the check is of layout, not bytes).
	if j := frozenCheck(t, data, r); !j.Accepted {
		t.Fatalf("the corpus carrier is not accepted: %+v", j)
	}
	requireDerivedLayout(t, write([][]byte{statement}, false), data)
	altered := bytes.Replace(statement, []byte("accept cargo"), []byte("reject cargo"), 1)
	if j := frozenCheck(t, write([][]byte{altered}, true), r); j.Accepted || j.Signature != "invalid" {
		t.Fatalf("mutation %+v", j)
	}
	unsigned := frozenCheck(t, write(nil, false), r)
	if unsigned.Accepted || unsigned.Image != "verified" || unsigned.Signature != "absent" || unsigned.Outcome != "absent" || unsigned.ClaimedAt != nil {
		t.Fatalf("unsigned %+v", unsigned)
	}
	fields := indexFields(statement)
	var legacy [][]byte
	for i := range 16 {
		field := fields.next()
		if i == 1 {
			field = encUint(1)
		}
		if i != 5 && i != 6 {
			legacy = append(legacy, field)
		}
	}
	j := frozenCheck(t, write([][]byte{encArray(legacy...)}, false), r)
	if j.Accepted || j.Signature != "verified" || j.Authority != "unsupported" || j.Scope != "unsupported" {
		t.Fatalf("legacy %+v", j)
	}
	fail := bytes.Replace(statement, encText("pass"), encText("fail"), 1)
	id := KeyIdentifier(CompositeAlgorithm, other.PublicKey())
	fail = bytes.Replace(fail, r.TrustedKeys[0][:], id[:], 1)
	grant := r.Grants[0]
	grant.Signer = id
	r.Grants = append(r.Grants, grant)
	r.HeldKeys = append(r.HeldKeys, HeldKey{id, CompositeAlgorithm, other.PublicKey()})
	r.TrustedKeys = append(r.TrustedKeys, id)
	report, err := VerifyFrozen(t.Context(), write([][]byte{statement, fail}, false), r)
	if err != nil || len(report.Judgments) != 2 || !report.Judgments[0].Accepted || report.Judgments[1].Signature != "verified" || report.Judgments[1].Authority != "verified" || report.Judgments[1].Outcome != "fail" || report.Judgments[1].Accepted {
		t.Fatalf("conflict %+v %v", report, err)
	}
}
