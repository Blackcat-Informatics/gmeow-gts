// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
	"time"
)

func (p FrozenPin) encoding() []byte {
	return encArray(encArray(encUint(1), encBytes(p.Digest[:])), encUint(p.Length))
}

type frozenCursor struct {
	*foldCursor
	view *frozenView
}

func (v *frozenView) cursor(data []byte) *frozenCursor {
	c := &frozenCursor{newFoldCursor(data), v}
	c.check(v.count("record_bytes", uint64(len(data)), 1<<20), OutOfRange)
	return c
}

func (c *frozenCursor) bounded(max uint64) uint64 {
	n := c.list()
	if !c.view.count("entries", n, max) {
		c.reason = OutOfRange
		return 0
	}
	return n
}

func (c *frozenCursor) digest() (d Digest) { copy(d[:], c.bytesOf(32)); return d }
func (c *frozenCursor) pin() FrozenPin {
	c.record(2)
	c.record(2)
	c.code(1)
	return FrozenPin{c.digest(), c.uint()}
}
func (c *frozenCursor) label(max int) string {
	s := c.text()
	c.check(len(s) > 0 && len(s) <= max, WrongLength)
	return s
}

func validationRecord(data []byte) bool {
	c := newFoldCursor(data)
	c.list()
	return bytes.Equal(c.body(3), []byte("gts2 validation"))
}

func (v *frozenView) freshness() string {
	return v.req.Subject.FrozenHead.compare(v.req.Current)
}

// compare judges the head of an observation against an independently trusted
// head. Only an equal epoch and generation with an equal manifest is current.
func (s FrozenHead) compare(h *FrozenHead) string {
	switch {
	case h == nil:
		return "unknown"
	case h.Instance != s.Instance:
		return "invalid"
	case h.Epoch > s.Epoch || h.Epoch == s.Epoch && h.Generation > s.Generation:
		return "stale"
	case h.Epoch < s.Epoch || h.Generation < s.Generation:
		return "unknown"
	case h.Manifest != s.Manifest:
		return "invalid"
	default:
		return "current"
	}
}

func (s FrozenScope) matches(t FrozenScope) bool {
	return s.Purpose == t.Purpose && s.Audience == t.Audience && s.Predicate == t.Predicate && s.Policy == t.Policy && s.Version == t.Version && slices.Equal(s.Fields, t.Fields)
}

func (v *frozenView) authorized(key Digest, role string, scope FrozenScope) bool {
	if v.req.EvaluatedAt.IsZero() {
		return false
	}
	for _, g := range v.req.Grants {
		if g.Signer == key && g.Role == role && g.Instance == v.req.Subject.Instance && g.Epoch == v.req.Subject.Epoch &&
			g.Scope.matches(scope) && !v.req.EvaluatedAt.Before(g.From) && v.req.EvaluatedAt.Before(g.Until) {
			return true
		}
	}
	return false
}

func (v *frozenView) judge(s frozenCarrier, manifest frozenAsset, image string) FrozenJudgment {
	j := FrozenJudgment{Image: image, Freshness: v.freshness(), IndependentTime: "absent", EvaluatedAt: v.req.EvaluatedAt, Signature: "absent", Outcome: "absent", Scope: "absent", Authority: "absent"}
	if v.certified {
		j.IndependentTime = "unsupported"
	}
	if s.data == nil {
		return j
	}
	j.Statement = &s.pin
	j.Signature, j.Scope, j.Authority, j.Outcome = "invalid", "invalid", "invalid", "invalid"
	c := v.cursor(s.data)
	n := c.list()
	c.check(c.text() == "gts2 validation", WrongType)
	revision := c.uint()
	if revision != 1 && revision != 2 && c.reason == "" {
		j.Signature, j.Scope, j.Authority = "unsupported", "unsupported", "unsupported"
		return j
	}
	c.check(revision == 1 && n == 14 || revision == 2 && n == 16, WrongLength)
	subject := c.pin()
	var scope FrozenScope
	count := c.bounded(1024)
	c.check(count > 0, WrongLength)
	valid := true
	var prev FrozenField
	for range count {
		c.record(3)
		f := FrozenField{c.positive(), c.uint(), c.positive()}
		extent := v.fields[f.ID]
		if f.First >= extent || f.Count > extent-f.First || prev.ID > f.ID || prev.ID == f.ID && (f.First < prev.First || prev.Count > f.First-prev.First) {
			valid = false
		}
		scope.Fields = append(scope.Fields, f)
		prev = f
	}
	c.option(func() { scope.Predicate = c.label(4096) })
	if revision == 2 {
		scope.Purpose = c.label(255)
		scope.Audience = c.digest()
	}
	scope.Policy = c.pin()
	scope.Version = c.label(255)
	outcome := c.label(255)
	c.check(outcome == "pass" || outcome == "fail" || outcome == "indeterminate", UnregisteredValue)
	signer := c.digest()
	role := c.label(255)
	instant := readTypedValue(c.foldCursor, 1)
	c.check(instant.kind == 4, WrongType)
	var prevPin []byte
	var evidence []FrozenPin
	for range c.bounded(1024) {
		start := c.pos
		pin := c.pin()
		current := c.data[start:c.pos]
		c.check(bytes.Compare(prevPin, current) < 0, NotDeterministic)
		prevPin = current
		if c.reason == "" {
			evidence = append(evidence, pin)
			v.asset(pin, false)
		}
	}
	if !slices.Equal(v.req.RequiredEvidence, evidence) {
		valid = false
		for _, required := range v.req.RequiredEvidence {
			if !slices.Contains(evidence, required) {
				v.asset(required, false)
			}
		}
	}
	execution := c.option(c.skipRecord)
	transition := c.option(c.skipRecord)
	c.check(!transition || execution, ForbiddenCombination)
	if c.end() != "" {
		return j
	}
	claimed := time.Unix(instant.seconds, int64(instant.nanoseconds)).UTC()
	j.ClaimedAt = &claimed
	j.Outcome = outcome
	v.asset(scope.Policy, true)
	if policy, ok := v.bindings[v.req.PolicyIRI]; !ok || policy != scope.Policy.Digest {
		valid = false
	}
	if subject != v.req.Subject.Manifest || s.offset <= manifest.offset {
		valid = false
	}
	trusted := false
	if s.covered {
		for _, sig := range s.signed {
			if sig.Algorithm != CompositeAlgorithm || sig.KeyID != signer {
				continue
			}
			if sig.Status == SignatureStatusValid {
				j.Signature = "verified"
				trusted = sig.Authenticated
				break
			}
			if sig.Reason == ReasonKeyNotHeldCode {
				j.Signature = "unavailable"
			}
		}
	}
	if revision == 1 {
		j.Scope, j.Authority = "unsupported", "unsupported"
		return j
	}
	if execution || transition {
		j.Scope, j.Authority = "unsupported", "unsupported"
		v.block("unsupported")
		return j
	}
	if valid && scope.matches(v.req.Scope) {
		j.Scope = "verified"
	}
	switch j.Signature {
	case "verified":
		j.Authority = "untrusted"
		if trusted && v.authorized(signer, role, scope) {
			j.Authority = "verified"
		}
	case "unavailable":
		j.Authority = "unavailable"
	}
	return j
}

func (c *frozenCursor) skipRecord() {
	end, reason := itemEndWithin(c.data, c.pos, nestingLimit)
	if reason != "" {
		c.reason = reason
		return
	}
	c.pos = end
}
