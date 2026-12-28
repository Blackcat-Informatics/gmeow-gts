// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math"
	"math/bits"
	"slices"

	"github.com/zeebo/blake3"
)

// This file ports python/src/gts/v2/string_index.py: the P5 section 4.6 unit
// substring indexes, their R19 comparison and the P7 section 3.9b probe.

const (
	blake3Name         = 1
	binaryFuse16W11    = 1
	exclusionAttested  = 2
	minFilterSegment   = 4
	maxFilterSegment   = 262144
	keyWindow          = 16
	keyWindowGrams     = 11
	lastKnownFrameType = 26
)

// StringIndexStatus is the verdict of the R19 comparison of an index claim: of a string index
// (P5-23f), of a claim of a summary (P5-23c) or of a source index (P5-23h).
type StringIndexStatus string

// The verdicts of the comparison.
const (
	StringIndexVerified    StringIndexStatus = "verified"
	StringIndexUnverified  StringIndexStatus = "unverified"
	StringIndexContradicts StringIndexStatus = "contradicted"
)

func mix(x uint64, a, b, c uint, m, n uint64) uint64 {
	x = (x ^ x>>a) * m
	x = (x ^ x>>b) * n
	return x ^ x>>c
}

func rank(key uint64) uint64 {
	return mix(key, 30, 27, 31, 0xbf58476d1ce4e5b9, 0x94d049bb133111eb)
}

func gram(data []byte, start, size int) uint64 {
	var value uint64
	for _, b := range data[start : start+size] {
		value = value<<8 | uint64(b)
	}
	return uint64(size)<<48 | value
}

// UnitKeys returns the distinct P5-23e keys of data in ascending order: the
// overlapping three-byte grams and, for each complete 16-byte window, the least of
// its eleven six-byte grams by (rank, key).
func UnitKeys(data []byte) []uint64 {
	var keys []uint64
	for i := 0; i+3 <= len(data); i++ {
		keys = append(keys, gram(data, i, 3))
	}
	if len(data) >= keyWindow {
		sixes := make([][2]uint64, len(data)-5)
		for i := range sixes {
			key := gram(data, i, 6)
			sixes[i] = [2]uint64{rank(key), key}
		}
		for i := 0; i+keyWindow <= len(data); i++ {
			least := sixes[i]
			for _, candidate := range sixes[i+1 : i+keyWindowGrams] {
				if candidate[0] < least[0] || candidate[0] == least[0] && candidate[1] < least[1] {
					least = candidate
				}
			}
			keys = append(keys, least[1])
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// probeCount is the number of filter tests that a literal of length bytes needs.
func probeCount(length int) uint64 {
	return uint64(max(0, length-2) + max(0, length-15))
}

// unitFilter is a binary_fuse16_w11 filter over the keys of one unit.
type unitFilter struct {
	seed, length, count uint64
	fingerprints        []byte
}

func (f unitFilter) contains(key uint64) bool {
	h := mix(key+f.seed, 33, 33, 33, 0xff51afd7ed558ccd, 0xc4ceb9fe1a85ec53)
	i, _ := bits.Mul64(h, f.count*f.length)
	j := (i + f.length) ^ (h >> 18 & (f.length - 1))
	k := (i + 2*f.length) ^ (h & (f.length - 1))
	slot := func(n uint64) uint16 { return uint16(f.fingerprints[2*n]) | uint16(f.fingerprints[2*n+1])<<8 }
	return slot(i)^slot(j)^slot(k) == uint16(h^h>>32)
}

// checkStringIndexPayload checks the P5-23d grammar of a decoded payload. No count is
// trusted for an allocation: the fingerprints are a view of the payload.
func checkStringIndexPayload(payload []byte) (unitFilter, *contentFailure) {
	c := newFoldCursor(payload)
	c.record(4)
	var f unitFilter
	f.seed = c.uint()
	f.length = c.uint()
	c.check(f.length >= minFilterSegment && f.length <= maxFilterSegment && f.length&(f.length-1) == 0, OutOfRange)
	f.count = c.uint()
	c.check(f.count >= 1, OutOfRange)
	if c.reason == "" {
		c.check(f.count <= (1<<32-1)/f.length-2, OutOfRange)
	}
	f.fingerprints = c.body(2)
	if c.reason == "" {
		c.check(uint64(len(f.fingerprints)) == 2*(f.count+2)*f.length, WrongLength)
	}
	if failure := c.done(); failure != nil {
		return unitFilter{}, failure
	}
	return f, nil
}

func (p *cursor) stringIndexPayload() {
	p.record(4)
	p.uint()
	start := p.pos
	length := p.uint()
	if !p.stopped() && (length < minFilterSegment || length > maxFilterSegment || length&(length-1) != 0) {
		p.fail(OutOfRange, start)
	}
	start = p.pos
	count := p.uintIn(1, math.MaxUint64, OutOfRange)
	if !p.stopped() && count > (1<<32-1)/length-2 {
		p.fail(OutOfRange, start)
	}
	start = p.pos
	fingerprints := p.bytes(-1)
	if !p.stopped() && uint64(len(fingerprints)) != 2*(count+2)*length {
		p.fail(WrongLength, start)
	}
	p.end()
}

// stringIndexBinding is the content record of a string index: the occurrence it
// describes, the declared name and length of its unit and the scheme and law.
type stringIndexBinding struct {
	target uint64
	member *uint64
	name   BlobName
	length uint64
	law    uint64
}

// order is the P5-23d order of the binding: absent members precede present ones.
func (b stringIndexBinding) order() [2]uint64 {
	if b.member == nil {
		return [2]uint64{b.target, 0}
	}
	return [2]uint64{b.target, *b.member + 1}
}

func checkStringIndexRecord(content []byte, newer bool) (stringIndexBinding, *contentFailure) {
	c := newFoldCursor(content)
	var b stringIndexBinding
	c.record(6)
	b.target = c.uint()
	c.option(func() { member := c.uint(); b.member = &member })
	c.record(2)
	b.name.Algorithm = c.contentCode(blake3Name, newer)
	copy(b.name.Digest[:], c.bytesOf(32))
	b.length = c.uint()
	c.contentCode(binaryFuse16W11, newer)
	b.law = c.contentCode(exclusionAttested, newer)
	if failure := c.failure(); failure != nil {
		return stringIndexBinding{}, failure
	}
	return b, nil
}

// stringIndex is one admitted index with the verdict of its comparison.
type stringIndex struct {
	segment, position, ordinary int
	identifier                  Digest
	binding                     stringIndexBinding
	filter                      unitFilter
	status                      StringIndexStatus
}

type stringOccurrence struct {
	frameType uint64
	known     bool
	// doubt is true after a lost item, where the ordinary position of the frame is unknown.
	doubt bool
	unit  *blobContent
}

// stringIndexStore admits the string indexes of one segment and compares them as
// they arrive. Every ordinary occurrence is retained by reference as it arrives.
type stringIndexStore struct {
	segment     int
	ordinary    int
	last        *[2]uint64
	occurrences []stringOccurrence
	indexes     []*stringIndex
	// claims judges the summaries and the source indexes of the segment.
	claims *claimStore
}

func (s *stringIndexStore) observe(frameType uint64, known bool, unit *blobContent, doubt bool) {
	s.occurrences = append(s.occurrences, stringOccurrence{frameType, known, doubt, unit})
	s.ordinary++
}

// admit checks, orders and compares one index; doubt is true where a lost item precedes it. A
// failure is a content failure of the frame.
func (s *stringIndexStore) admit(position int, identifier Digest, content, payload []byte, newer, doubt bool) (*stringIndex, *contentFailure) {
	binding, failure := checkStringIndexRecord(content, newer)
	if failure != nil {
		return nil, failure
	}
	filter, failure := checkStringIndexPayload(payload)
	if failure != nil {
		return nil, failure
	}
	order := binding.order()
	if s.last != nil && (order[0] < s.last[0] || order[0] == s.last[0] && order[1] <= s.last[1]) {
		return nil, &contentFailure{reason: UnorderedOrRepeated}
	}
	s.last = &order
	index := &stringIndex{segment: s.segment, position: position, ordinary: s.ordinary, identifier: identifier,
		binding: binding, filter: filter, status: s.compare(binding, filter, doubt)}
	s.indexes = append(s.indexes, index)
	return index, nil
}

// compare judges a binding against the occurrence that it names (P5-23f). A lost item before the
// index can have held a target that is not below the number of the ordinary frames read, and
// leaves the position of each frame after it unknown (P3 section 2.8).
func (s *stringIndexStore) compare(b stringIndexBinding, filter unitFilter, doubt bool) StringIndexStatus {
	if b.target >= uint64(s.ordinary) {
		if doubt {
			return StringIndexUnverified
		}
		return StringIndexContradicts
	}
	occurrence := s.occurrences[b.target]
	switch kind := occurrence.frameType; {
	case occurrence.doubt || !occurrence.known:
		// The reader cannot tell what a type that it does not hold offers.
		return StringIndexUnverified
	case kind == chunkFrameType || kind == blobFrameType:
		if b.member != nil {
			return StringIndexContradicts
		}
	case kind != packFrameType || b.member == nil:
		return StringIndexContradicts
	}
	unit := occurrence.unit
	if unit == nil {
		return StringIndexUnverified
	}
	var member *foldPackMember
	switch {
	case unit.member != nil && b.member == nil:
		member = unit.member
	case unit.isPack && b.member != nil:
		if *b.member >= uint64(len(unit.pack)) {
			return StringIndexContradicts
		}
		member = &unit.pack[*b.member]
	default:
		return StringIndexUnverified
	}
	if member.kind != memberChunk && member.kind != memberBlob {
		return StringIndexContradicts
	}
	if unitDigest(member.body) != member.digest {
		return StringIndexUnverified
	}
	if b.name.Algorithm != blake3Name || b.name.Digest != member.digest || b.length != uint64(len(member.body)) {
		return StringIndexContradicts
	}
	for _, key := range UnitKeys(member.body) {
		if !filter.contains(key) {
			return StringIndexContradicts
		}
	}
	return StringIndexVerified
}

func unitDigest(body []byte) (digest Digest) {
	h := blake3.NewDeriveKey(unitContext)
	_, _ = h.Write(body)
	h.Sum(digest[:0])
	return digest
}

// StringDecision is the outcome of a P7 section 3.9b probe.
type StringDecision string

// The decisions of a probe.
const (
	StringExclude  StringDecision = "exclude"
	StringPossible StringDecision = "possible"
	StringUnknown  StringDecision = "unknown"
)

// probe decides one literal against an index (P7 section 3.9b rules 1 to 4). signer
// is the key identifier of the first qualifying signature. It returns the decision and
// whether the index identifier is reported.
func (index *stringIndex) probe(literal []byte, probeLimit, literalLimit uint64, signer *Digest) (StringDecision, bool) {
	count := uint64(len(literal))
	if index.status != StringIndexVerified || count < 3 || count > literalLimit || probeLimit < probeCount(len(literal)) {
		return StringUnknown, false
	}
	possible := true
	for _, key := range UnitKeys(literal) {
		if !index.filter.contains(key) {
			possible = false
			break
		}
	}
	switch {
	case possible:
		return StringPossible, true
	case index.binding.law == exclusionAttested && signer != nil:
		return StringExclude, true
	}
	return StringUnknown, true
}
