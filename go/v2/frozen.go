// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// FrozenPin names the exact bytes of an algorithm 1 P4 object.
type FrozenPin struct {
	Digest Digest
	Length uint64
}

// FrozenHead is a host's independent witness of a state generation.
type FrozenHead struct {
	Instance          Digest
	Epoch, Generation uint64
	Manifest          FrozenPin
}

// FrozenSubject specifies the independently admitted observation and release.
type FrozenSubject struct {
	FrozenHead
	Release                           Digest
	Definition, Schema, Layout, Image FrozenPin
}

// FrozenField selects Count consecutive elements starting at First.
type FrozenField struct{ ID, First, Count uint64 }

// FrozenScope binds an exact field selection to a purpose, audience and policy.
// An empty Predicate denotes the absent option.
type FrozenScope struct {
	Fields             []FrozenField
	Predicate, Purpose string
	Audience           Digest
	Policy             FrozenPin
	Version            string
}

// FrozenGrant authorizes a single signer and scope during [From, Until).
type FrozenGrant struct {
	Signer, Instance Digest
	Epoch            uint64
	Role             string
	Scope            FrozenScope
	From, Until      time.Time
}

// FrozenLimits bounds the work above the independent P7 whole read.
// The direct carrier verifier performs no writes, recovery or cryptographic
// operations outside that read except recomputing P4 names.
type FrozenLimits struct {
	InputBytes, DecodedBytes, BytesHashed, Derivations, Pages, Fields, References, Elements uint64
}

// DefaultFrozenLimits returns the direct-view verification budget.
func DefaultFrozenLimits() FrozenLimits {
	return FrozenLimits{InputBytes: 1 << 30, DecodedBytes: 1 << 30, BytesHashed: 1 << 30, Derivations: 1 << 16, Pages: 4096, Fields: 4096, References: 1 << 16, Elements: 1 << 25}
}

// FrozenRequest supplies authority independently of the carrier. EvaluatedAt
// is the caller's trusted local instant. Missing identifies dependencies the
// caller cannot disclose or fetch, with value "opaque" or "unavailable".
type FrozenRequest struct {
	// RequiredEvidence is the independently required set, in encoded order.
	RequiredEvidence                       []FrozenPin
	Delivery                               *FrozenDelivery
	Subject                                FrozenSubject
	Scope                                  FrozenScope
	PolicyIRI                              string
	Grants                                 []FrozenGrant
	EvaluatedAt                            time.Time
	Current                                *FrozenHead
	RequireCurrent, RequireIndependentTime bool
	HeldKeys                               []HeldKey
	TrustedKeys                            []Digest
	Missing                                map[FrozenPin]string
	Capacity                               ReadCapacity
	Limits                                 FrozenLimits
}

// FrozenJudgment keeps the independent checks for one statement. The
// statement and claimed time are nil for an unsigned observation.
type FrozenJudgment struct {
	Statement       *FrozenPin  `json:"statement"`
	Image           string      `json:"image"`
	Scope           string      `json:"scope"`
	Signature       string      `json:"signature"`
	Authority       string      `json:"authority"`
	Outcome         string      `json:"outcome"`
	IndependentTime string      `json:"independent_time"`
	Freshness       string      `json:"freshness"`
	Completeness    string      `json:"completeness"`
	ClaimedAt       *time.Time  `json:"claimed_at"`
	EvaluatedAt     time.Time   `json:"evaluated_at"`
	Missing         []FrozenPin `json:"missing"`
	Accepted        bool        `json:"accepted"`
}

// FrozenReport includes every statement in carrier order, or one absent
// statement for an unsigned image. No judgment survives a capacity stop.
type FrozenReport struct {
	MeterRevision string
	Judgments     []FrozenJudgment
	Limits, Spent FrozenLimits
	WholeRead     WorkSpent
}

// FrozenCapacity reports the first operation debit that does not fit.
type FrozenCapacity struct {
	Resource  string
	Requested uint64
}

func (e *FrozenCapacity) Error() string {
	return fmt.Sprintf("capacity: %s requires %d", e.Resource, e.Requested)
}

type frozenView struct {
	req         FrozenRequest
	report      FrozenReport
	assets      map[FrozenPin]frozenAsset
	bindings    map[string]Digest
	names       map[Digest]bool
	releasePins map[Digest]FrozenPin
	certified   bool
	missing     map[FrozenPin]string
	complete    string
	fields      map[uint64]uint64
	stop        *FrozenCapacity
}

type frozenAsset struct {
	data    []byte
	offset  int
	release bool
}

func (v *frozenView) debit(resource string, used *uint64, limit, n uint64) bool {
	if v.stop != nil {
		return false
	}
	if n > limit-*used {
		v.stop = &FrozenCapacity{resource, *used + n}
		return false
	}
	*used += n
	return true
}

func (v *frozenView) count(resource string, count, max uint64) bool {
	if count > max && v.stop == nil {
		v.stop = &FrozenCapacity{resource, count}
	}
	return v.stop == nil
}

func (v *frozenView) block(reason string) {
	order := []string{"invalid", "opaque", "unavailable", "incomplete", "unsupported", "verified"}
	if slices.Index(order, reason) < slices.Index(order, v.complete) {
		v.complete = reason
	}
}

func (v *frozenView) asset(pin FrozenPin, release bool) (frozenAsset, bool) {
	if !v.debit("references", &v.report.Spent.References, v.req.Limits.References, 1) {
		return frozenAsset{}, false
	}
	if why, ok := v.req.Missing[pin]; ok {
		if why != "opaque" && why != "unavailable" {
			why = "invalid"
		}
		v.block(why)
		v.missing[pin] = why
		return frozenAsset{}, false
	}
	a, ok := v.assets[pin]
	if !ok {
		v.block("incomplete")
		v.missing[pin] = "incomplete"
		return frozenAsset{}, false
	}
	if release && (!a.release || !v.names[pin.Digest]) {
		v.block("invalid")
		return frozenAsset{}, false
	}
	return a, true
}

func (v *frozenView) pin(data []byte) FrozenPin {
	n := uint64(len(data))
	if !v.debit("decoded_bytes", &v.report.Spent.DecodedBytes, v.req.Limits.DecodedBytes, n) ||
		!v.debit("bytes_hashed", &v.report.Spent.BytesHashed, v.req.Limits.BytesHashed, n) ||
		!v.debit("derivations", &v.report.Spent.Derivations, v.req.Limits.Derivations, 1) {
		return FrozenPin{}
	}
	return FrozenPin{unitName(data), n}
}

func newFrozenView(req FrozenRequest) *frozenView {
	return &frozenView{
		req: req, report: FrozenReport{Limits: req.Limits, MeterRevision: "go-frozen-direct-1"},
		assets: map[FrozenPin]frozenAsset{}, releasePins: map[Digest]FrozenPin{},
		bindings: map[string]Digest{}, names: map[Digest]bool{},
		missing: map[FrozenPin]string{}, complete: "verified", fields: map[uint64]uint64{},
	}
}

// VerifyFrozen checks P12 section 7 observations in direct P4 blobs, optionally
// enclosed by one recipient-sealed P8 pack.
// The release is the final valid commit of the first segment. Suppression,
// migration, execution, transition and P10 or P11 dependencies are
// unsupported. A malformed carrier or read stop returns an error. An invalid
// claim is a judgment. Do not change inputs during verification.
func VerifyFrozen(ctx context.Context, data []byte, req FrozenRequest) (FrozenReport, error) {
	v := newFrozenView(req)
	if !v.debit("input_bytes", &v.report.Spent.InputBytes, req.Limits.InputBytes, uint64(len(data))) {
		return v.report, v.stop
	}
	if !v.count("required_evidence", uint64(len(req.RequiredEvidence)), 1024) {
		return v.report, v.stop
	}
	for i, p := range req.RequiredEvidence {
		if i > 0 && bytes.Compare(req.RequiredEvidence[i-1].encoding(), p.encoding()) >= 0 {
			return v.report, errors.New("required evidence must be a sorted set")
		}
	}
	work := newWork(ctx, req.Capacity)
	capacity := req.Capacity
	if delivery := req.Delivery; delivery != nil {
		v.report.MeterRevision = "go-frozen-private-1"
		member, err := v.openDelivery(ctx, data, delivery, &capacity, &work)
		v.report.WholeRead = work.spent
		if err != nil {
			return v.report, err
		}
		if member == nil {
			v.report.Judgments = []FrozenJudgment{{Image: "opaque", Scope: "opaque", Signature: "opaque", Authority: "opaque", Outcome: "opaque", IndependentTime: "absent", Freshness: "unknown", Completeness: "opaque", EvaluatedAt: req.EvaluatedAt, Missing: []FrozenPin{delivery.Member}}}
			return v.report, nil
		}
		data = member
		defer clear(member)
	}
	result, b, err := readWhole(ctx, data, capacity, ReadInputs{HeldKeys: req.HeldKeys, TrustedKeys: req.TrustedKeys}, &work, availableEncoder())
	v.report.WholeRead = work.spent
	if err != nil {
		return v.report, err
	}
	err = v.verify(result.File, b)
	if v.stop != nil {
		v.report.Judgments = nil
		return v.report, v.stop
	}
	if err != nil {
		v.report.Judgments = nil
	}
	return v.report, err
}

type frozenCarrier struct {
	pin     FrozenPin
	data    []byte
	offset  int
	signed  []SignatureOutcome
	covered bool
}

func (v *frozenView) collect(file FileResult, b *resultBuild) ([]frozenCarrier, bool, error) {
	if err := frozenReadStop(file.Findings); err != nil {
		return nil, false, err
	}
	if file.Tag != FileTagSecondGeneration || len(file.Segments) == 0 || len(file.Segments) != len(b.wire.Segments) || b.content == nil {
		return nil, false, errors.New("invalid frozen carrier")
	}
	if file.End != EndAtValidCommit && file.End != EndAtAuthenticatedCommit && file.End != EndNoCommit {
		v.block("invalid")
	}
	if !file.Visible.Complete || file.LeftOut != 0 {
		v.block("opaque")
	}
	var statements []frozenCarrier
	releaseOK := false
	for i, s := range b.wire.Segments {
		seg := file.Segments[i]
		if err := frozenReadStop(seg.Findings); err != nil {
			return nil, false, err
		}
		if seg.Integrity != IntegrityIntact {
			v.block("invalid")
		}
		last, ok := b.content.lastCommits[i]
		if !ok {
			last = -1
		}
		if last >= 0 && s.Items[last].Frame.Payload.State != Verified {
			last = -1
		}
		if i == 0 && last >= 0 {
			releaseOK = s.Items[last].Frame.EffectiveID != nil && *s.Items[last].Frame.EffectiveID == v.req.Subject.Release
			v.releaseBindings(b.content.segments[i], last, nil)
		}
		for _, r := range seg.Frames {
			if err := frozenReadStop(r.Findings); err != nil {
				return nil, false, err
			}
			f := s.Items[r.Position].Frame
			if f == nil {
				return nil, false, errors.New("missing carrier frame")
			}
			if i == 0 && int(r.Position) > last && f.Type != indexType {
				v.block("invalid")
			}
			switch f.Type {
			case 1, 6:
				if i > 0 {
					v.block("unsupported")
				}
				continue
			case 20:
				v.certified = true
				v.block("unsupported")
				continue
			case commitType, indexType:
				continue
			case 9:
			default:
				v.block("unsupported")
				continue
			}
			if f.Payload.State != Verified || f.EffectiveID == nil || f.Malformed != "" || f.Link != Linked && f.Link != Healed || r.Fold.Tag != FoldTagFolded {
				v.block("invalid")
				continue
			}
			payload := f.Payload.Decoded
			pin := v.pin(payload)
			if v.stop != nil {
				return nil, false, v.stop
			}
			fields, why := array(f.Content, 2)
			if why != "" || !bytes.Equal(fields.next(), encBytes(pin.Digest[:])) {
				v.block("invalid")
				continue
			}
			if _, exists := v.assets[pin]; !exists {
				release := i == 0 && int(r.Position) < last
				v.assets[pin] = frozenAsset{payload, int(r.Offset), release}
				if release {
					if old, ok := v.releasePins[pin.Digest]; ok && old != pin {
						v.block("invalid")
					}
					v.releasePins[pin.Digest] = pin
				}
			}
			if validationRecord(payload) {
				if !v.count("observations", uint64(len(statements)+1), 1024) {
					return nil, false, v.stop
				}
				statements = append(statements, frozenCarrier{pin, payload, int(r.Offset), r.Signatures, i > 0 && int(r.Position) < last && last <= int(seg.AnchoredFrames)})
			}
		}
	}
	return statements, releaseOK, nil
}

func (v *frozenView) verify(file FileResult, b *resultBuild) error {
	statements, releaseOK, err := v.collect(file, b)
	if err != nil {
		return err
	}
	manifest, found := v.asset(v.req.Subject.Manifest, false)
	image := "invalid"
	if !found {
		image = v.complete
	} else if releaseOK && !manifest.release {
		image = v.image(manifest)
	}
	if len(statements) == 0 {
		statements = append(statements, frozenCarrier{})
	}
	common, missing := v.complete, v.missing
	for _, s := range statements {
		v.complete, v.missing = common, maps.Clone(missing)
		j := v.judge(s, manifest, image)
		if v.stop != nil {
			return v.stop
		}
		for p := range v.missing {
			j.Missing = append(j.Missing, p)
		}
		slices.SortFunc(j.Missing, func(a, b FrozenPin) int { return bytes.Compare(a.encoding(), b.encoding()) })
		j.Completeness = v.complete
		j.Accepted = j.Image == "verified" && j.Signature == "verified" && j.Scope == "verified" &&
			j.Authority == "verified" && j.Outcome == "pass" && j.Completeness == "verified" &&
			j.Freshness != "invalid" && (!v.req.RequireCurrent || j.Freshness == "current") && !v.req.RequireIndependentTime
		v.report.Judgments = append(v.report.Judgments, j)
	}
	return nil
}

func (v *frozenView) releaseBindings(c *segmentContent, last int, frame func(string, Digest, int)) {
	if c == nil {
		v.block("invalid")
		return
	}
	iris := map[uint64]string{}
	for _, g := range c.graph {
		if terms := g.frame.terms; terms != nil {
			for i, t := range terms.terms {
				if t.kind == 1 {
					iris[terms.idBase+uint64(i)] = string(t.text)
				}
			}
		}
	}
	for _, f := range c.records {
		if f.location.position >= last {
			v.block("invalid")
			continue
		}
		for _, e := range f.entries {
			if !v.debit("references", &v.report.Spent.References, v.req.Limits.References, 1) {
				return
			}
			b := e.binding
			if e.suppression || len(b.term) != 1 || b.term[0].kind != leafTerm {
				v.block("unsupported")
				continue
			}
			iri := iris[b.term[0].id]
			if b.referent.kind == referentFrame && frame != nil {
				frame(iri, b.referent.digest, f.location.position)
				continue
			}
			if b.referent.kind != referentBlob || b.referent.algorithm != 1 {
				v.block("unsupported")
				continue
			}
			if prior, ok := v.bindings[iri]; len(iri) > 4096 || iri == "" || ok && prior != b.referent.digest {
				v.block("invalid")
				continue
			}
			v.bindings[iri] = b.referent.digest
			v.names[b.referent.digest] = true
		}
	}
}

func frozenReadStop(findings []Finding) error {
	for _, f := range findings {
		if f.Code == FindingExceedsCapacity {
			var count uint64
			if f.Count != nil {
				count = *f.Count
			}
			return &FrozenCapacity{f.Reason.String(), count}
		}
	}
	return nil
}
