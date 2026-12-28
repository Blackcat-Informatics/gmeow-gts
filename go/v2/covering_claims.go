// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
)

// This file makes the R19 comparison of the summaries (P5-23c) and the source indexes
// (P5-23h) of a segment with the clear records that they cover, at the frame of each. It
// has the inputs that P7 section 3.8 lets a forward read keep: one record for each ordinary
// frame, the dictionary of the segment and one digest for each term.

// The source_index families of revision 1 (P5-23g).
const (
	familyBinding uint64 = iota + 1
	familyStatement
	familySuppression
	familyAdjacency
	familyDictionary
	familyTypedValue
)

const reifiesIRI = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies"

// sourceRecord is what an ordinary frame gave the segment, as it stood when the frame was
// decided. A frame that was not folded holds none of its records.
type sourceRecord struct {
	kind  uint64
	known bool // The type was read and its registry version is one that the reader holds.
	doubt bool // The frame stands where the dictionary of the segment is in doubt.
	// next bounds the term ids that the frame can name, and an id below hiddenBefore is
	// unreadable after a broken link (P3 section 2.8).
	next, hiddenBefore idBound
	// firstTerm is the id of the first definition of a terms frame and terms their number.
	defines          bool
	firstTerm, terms uint64
	rows             *decodedRows
	hasEntries       bool
	entries          []recordEntry
	blob             *blobContent
}

// contributes reports whether the frames of the type give the family an occurrence.
func (r *sourceRecord) contributes(family uint64) bool {
	switch family {
	case familyBinding:
		return r.kind == 6 || r.kind == 9 || r.kind == 10 || r.kind == externalFrameType || r.kind == packFrameType
	case familyStatement:
		return r.kind == uint64(rowReifierBinding) || r.kind == uint64(rowAnnotation)
	case familySuppression:
		return r.kind == suppressType
	case familyAdjacency:
		return r.kind >= uint64(rowQuad) && r.kind <= uint64(rowEmptyGraph)
	}
	return r.kind == 1
}

// indexClaim is the verdict on one claim of the frame at a position.
type indexClaim struct {
	position int
	reason   FindingReason
	status   StringIndexStatus
}

// claimStore holds the comparison inputs of one segment.
type claimStore struct {
	dictionary *termDictionary
	// digests is D of each term of the pool of the dictionary, as far as it was needed.
	digests []Digest
	texts   map[string]Digest
	records []sourceRecord
	// blocked is true after an ordinary frame that is sealed or of an unknown type, and after a
	// lost item: no claim is verified there.
	blocked bool
	claims  []indexClaim
}

func newClaimStore(dictionary *termDictionary) *claimStore {
	return &claimStore{dictionary: dictionary, texts: make(map[string]Digest)}
}

// define gives the dictionary of the store the terms of a frame. No value reference resolves
// in it, so a claim has one verdict under every access (P5-23c).
func (s *claimStore) define(frame graphFrame, inDoubt bool) {
	switch {
	case frame.terms != nil:
		s.dictionary.add(frame.terms, nil, inDoubt)
	case frame.hasReservation:
		s.dictionary.reserve(frame.reservation, frame.sealed)
	}
}

func (s *claimStore) observe(record sourceRecord) {
	if !record.known || record.kind == sealedType || record.doubt {
		s.blocked = true
	}
	s.records = append(s.records, record)
}

func (s *claimStore) judge(position int, reason FindingReason, unavailable, contradicted bool) StringIndexStatus {
	status := StringIndexVerified
	switch {
	case unavailable:
		status = StringIndexUnverified
	case contradicted:
		status = StringIndexContradicts
	}
	s.claims = append(s.claims, indexClaim{position, reason, status})
	return status
}

// termState is what the definition of a term gives a comparison.
type termState uint8

const (
	// termUnavailable is a term with no readable definition where it is named.
	termUnavailable termState = iota
	// termResidual is a term that depends on a definition by value reference (P5-23g).
	termResidual
	termReadable
)

// term finds the term that a record names by id, and its state there. A term that a sealed
// frame defines is unavailable, since no key is derived from sealed data (P5-23h).
func (s *claimStore) term(id uint64, at *sourceRecord) (int, termState) {
	if at.doubt || !at.next.above(id) {
		return 0, termUnavailable
	}
	run := s.dictionary.find(id)
	switch {
	case run == nil || run.sealed || at.hiddenBefore.above(id):
		return 0, termUnavailable
	case run.entries == nil:
		if run.kind == 5 || run.kind == 7 {
			return 0, termResidual
		}
		return 0, termUnavailable
	}
	e := &run.entries[id-run.start]
	switch {
	case e.sealed || at.hiddenBefore.above(e.firstSource):
		return 0, termUnavailable
	case e.byReference:
		return 0, termResidual
	case e.resolved < 0:
		return 0, termUnavailable
	}
	return e.resolved, termReadable
}

// digest is D of a term of the pool (P5-23b). The components of a triple stand before it.
func (s *claimStore) digest(ref int) Digest {
	pool := s.dictionary.pool
	for next := len(s.digests); next <= ref; next++ {
		var record []byte
		switch term := pool.term(next); term.kind {
		case termIRI:
			record = appendText([]byte{0x82, 1}, term.text)
		case termBlank:
			record = appendBytes([]byte{0x82, 0}, []byte(term.text))
		case termTriple:
			record = []byte{0x84, 3}
			for _, part := range term.parts {
				record = appendBytes(record, s.digests[part][:])
			}
		default:
			form := byte(1)
			if term.kind == termLanguageLiteral {
				form = 2 + term.direction
			}
			suffix, hashed := s.texts[term.aux]
			if !hashed {
				suffix = sha256.Sum256(appendText(nil, term.aux))
				s.texts[term.aux] = suffix
			}
			record = append(appendText([]byte{0x84, 2}, term.text), form)
			record = appendBytes(record, suffix[:])
		}
		s.digests = append(s.digests, sha256.Sum256(record))
	}
	return s.digests[ref]
}

// summaryClaims is the interval and the claims of an admitted summary.
type summaryClaims struct {
	first, count uint64
	bounds       *rangeClaim
	filter       *filterClaim
}

type rangeClaim struct {
	predicate uint64
	low, high typedValue
}

type filterClaim struct {
	hashes     uint64
	seed, bits []byte
}

// contains tests the bits that a digest selects (P5-23b).
func (f *filterClaim) contains(digest Digest) bool {
	message := make([]byte, 0, 1+8+len(digest))
	message = append(append(append(message, 0), f.seed...), digest[:]...)
	size := 8 * uint64(len(f.bits))
	for i := range f.hashes {
		message[0] = byte(i)
		hashed := sha256.Sum256(message)
		var bit uint64
		for at := 0; at < len(hashed); at += 8 {
			_, bit = bits.Div64(bit, binary.BigEndian.Uint64(hashed[at:]), size)
		}
		if f.bits[bit/8]&(1<<(bit%8)) == 0 {
			return false
		}
	}
	return true
}

// termIDs lists the terms that stand in a row, the graph last (P5-23b).
func (row sourceRow) termIDs(into []uint64) []uint64 {
	switch row.kind {
	case rowEmptyGraph:
		return append(into, row.a)
	case rowReifierBinding:
		into = append(into, row.a, row.b)
	default:
		into = append(into, row.a, row.b, row.c)
	}
	if row.hasGraph {
		into = append(into, row.graph)
	}
	return into
}

// compareSummary judges the claims of the summary at position and returns the reasons of those
// that the covered rows contradict, in the order of their kinds. at states what the summary
// itself can name.
func (s *claimStore) compareSummary(position int, claims summaryClaims, at *sourceRecord) []FindingReason {
	var failed []FindingReason
	covered := s.records[claims.first : claims.first+claims.count]
	if claims.bounds != nil {
		unavailable, contradicted := s.compareRange(claims.bounds, covered, at)
		if s.judge(position, ReasonSummaryRange, unavailable || s.blocked, contradicted) == StringIndexContradicts {
			failed = append(failed, ReasonSummaryRange)
		}
	}
	if claims.filter != nil {
		unavailable, contradicted := s.compareMembership(claims.filter, covered)
		if s.judge(position, ReasonSummaryMembership, unavailable || s.blocked, contradicted) == StringIndexContradicts {
			failed = append(failed, ReasonSummaryMembership)
		}
	}
	return failed
}

func (s *claimStore) compareRange(claim *rangeClaim, covered []sourceRecord, at *sourceRecord) (unavailable, contradicted bool) {
	ref, state := s.term(claim.predicate, at)
	if state != termReadable {
		return true, false
	}
	if s.dictionary.pool.term(ref).kind != termIRI {
		return false, true
	}
	predicate := s.digest(ref)
	var low, high *typedValue
	for i := range covered {
		record := &covered[i]
		if record.kind != uint64(rowQuad) {
			continue
		}
		if record.rows == nil {
			return true, false
		}
		for _, row := range record.rows.rows {
			ref, state := s.term(row.b, record)
			if state != termReadable {
				return true, false
			}
			if s.digest(ref) != predicate {
				continue
			}
			value, defined := s.inlineValue(row.c, record)
			switch {
			case !defined:
				return true, false
			case value == nil || value.kind != claim.low.kind:
				contradicted = true
				continue
			}
			if low == nil || compareTypedValues(*value, *low) < 0 {
				low = value
			}
			if high == nil || compareTypedValues(*value, *high) > 0 {
				high = value
			}
		}
	}
	if low == nil || compareTypedValues(*low, claim.low) != 0 || compareTypedValues(*high, claim.high) != 0 {
		contradicted = true
	}
	return false, contradicted
}

// inlineValue is the inline typed value that defines the object of a row, nil when another
// form does; defined is false when its definition is missing where the row names it. A
// definition by value reference is one of another form, whatever a rebuild gives (P5-23c).
func (s *claimStore) inlineValue(id uint64, at *sourceRecord) (value *typedValue, defined bool) {
	e := s.dictionary.entry(id)
	if e == nil || at.doubt || !at.next.above(id) || e.sealed || at.hiddenBefore.above(e.firstSource) {
		return nil, false
	}
	if e.wire.kind != 6 {
		return nil, true
	}
	return &e.wire.value, true
}

func (s *claimStore) compareMembership(claim *filterClaim, covered []sourceRecord) (unavailable, contradicted bool) {
	var ids [4]uint64
	for i := range covered {
		record := &covered[i]
		if record.kind < uint64(rowQuad) || record.kind > uint64(rowEmptyGraph) {
			continue
		}
		if record.rows == nil {
			return true, false
		}
		for _, row := range record.rows.rows {
			for _, id := range row.termIDs(ids[:0]) {
				ref, state := s.term(id, record)
				if state != termReadable {
					return true, false
				}
				contradicted = contradicted || !claim.contains(s.digest(ref))
			}
		}
	}
	return false, contradicted
}

// sourceClaims is the family and the interval of an admitted source index.
type sourceClaims struct {
	family, first, count uint64
}

// sourceOccurrence is the ordinal of a source record in the frame at an ordinary position.
type sourceOccurrence struct {
	position, ordinal uint64
}

// posting names an occurrence under a key. A key of family 6 ends in zero bytes.
type posting struct {
	key [sourceKeyBytes]byte
	sourceOccurrence
}

// sourceComparison collects the postings that the covered records give.
type sourceComparison struct {
	derived map[posting]struct{}
	// opaque holds the positions and undetermined the occurrences whose keys are unavailable.
	opaque       map[uint64]struct{}
	undetermined map[sourceOccurrence]struct{}
}

// compareSource judges the source index at position against the complete set of postings of the
// records that it covers, and reports whether they contradict it. A posting that is proved
// missing or extra suffices (P5-23h).
func (s *claimStore) compareSource(position int, claim sourceClaims, payload []byte) bool {
	c := sourceComparison{
		derived: make(map[posting]struct{}), opaque: make(map[uint64]struct{}),
		undetermined: make(map[sourceOccurrence]struct{}),
	}
	for at := claim.first; at < claim.first+claim.count; at++ {
		record := &s.records[at]
		if record.known && record.kind != sealedType && !record.contributes(claim.family) {
			continue
		}
		if !record.known || record.doubt || !s.derive(&c, claim.family, at, record) {
			c.opaque[at] = struct{}{}
		}
	}
	matched, extra := 0, false
	eachPosting(payload, func(p posting) bool {
		if _, found := c.derived[p]; found {
			matched++
			return true
		}
		_, opaque := c.opaque[p.position]
		_, undetermined := c.undetermined[p.sourceOccurrence]
		extra = !opaque && !undetermined
		return !extra
	})
	contradicted := extra || matched != len(c.derived)
	unavailable := s.blocked || len(c.opaque) != 0 || len(c.undetermined) != 0
	return s.judge(position, ReasonSourceIndex, unavailable && !contradicted, contradicted) == StringIndexContradicts
}

// eachPosting decodes the postings of an admitted payload as a stream until yield is false.
func eachPosting(payload []byte, yield func(posting) bool) {
	c := newFoldCursor(payload)
	for groups := c.list(); groups > 0; groups-- {
		c.record(5)
		var p posting
		copy(p.key[:], c.body(2))
		p.position, p.ordinal = c.uint(), c.uint()
		if !c.boolean() {
			if !yield(p) {
				return
			}
			for steps := c.list(); steps > 0; steps-- {
				p.ordinal += c.uint()
				if !yield(p) {
					return
				}
			}
			continue
		}
		base := p.ordinal
		for at, octet := range c.body(2) {
			for ; octet != 0; octet &= octet - 1 {
				p.ordinal = base + 8*uint64(at) + uint64(bits.TrailingZeros8(octet))
				if !yield(p) {
					return
				}
			}
		}
	}
}

// occurrenceKeys collects the keys of one occurrence from the terms that it needs. The
// residual rule decides before an unavailable term does, since it needs the form of one
// definition alone (P5-23h).
type occurrenceKeys struct {
	store                 *claimStore
	record                *sourceRecord
	residual, unavailable bool
}

func (o *occurrenceKeys) term(id uint64) Digest {
	ref, state := o.store.term(id, o.record)
	switch state {
	case termReadable:
		return o.store.digest(ref)
	case termResidual:
		o.residual = true
	default:
		o.unavailable = true
	}
	return Digest{}
}

// leaf is D of the term that a leaf names. A leaf of another segment, alone or in a triple, is
// residual.
func (o *occurrenceKeys) leaf(nodes leaf) Digest {
	if len(nodes) == 1 && nodes[0].kind == leafTerm {
		return o.term(nodes[0].id)
	}
	o.residual = true
	return Digest{}
}

// graph is the graph key G of a row: empty for the default graph.
func (o *occurrenceKeys) graph(row sourceRow) []byte {
	if !row.hasGraph {
		return nil
	}
	digest := o.term(row.graph)
	return digest[:]
}

// add records the keys of an occurrence. Each key is the encoding of its tuple.
func (c *sourceComparison) add(at sourceOccurrence, o *occurrenceKeys, keys ...[]byte) {
	switch {
	case o.residual:
		c.derived[posting{sha256.Sum256([]byte{0x80}), at}] = struct{}{}
	case o.unavailable:
		c.undetermined[at] = struct{}{}
	default:
		for _, key := range keys {
			c.derived[posting{sha256.Sum256(key), at}] = struct{}{}
		}
	}
}

// sourceKey encodes the tuple of a name and byte strings.
func sourceKey(name string, fields ...[]byte) []byte {
	key := appendText(arrayHead(uint64(len(fields))+1), name)
	for _, field := range fields {
		key = appendBytes(key, field)
	}
	return key
}

// partKeys are the keys of the immediate components of a resolved triple.
func (s *claimStore) partKeys(keys [][]byte, ref int) [][]byte {
	for i, part := range s.dictionary.pool.term(ref).parts {
		digest := s.digest(part)
		keys = append(keys, appendBytes(append(appendText([]byte{0x83}, "part"), byte(i)), digest[:]))
	}
	return keys
}

// derive gives the postings of the record at an ordinary position; it reports false when the
// frame was not folded.
func (s *claimStore) derive(c *sourceComparison, family, position uint64, record *sourceRecord) bool {
	switch {
	case record.kind == 1:
		if !record.defines {
			return false
		}
		for ordinal := range record.terms {
			s.deriveDefinition(c, family, sourceOccurrence{position, ordinal}, record.firstTerm+ordinal, record)
		}
	case record.kind <= uint64(rowEmptyGraph):
		if record.rows == nil {
			return false
		}
		for ordinal, row := range record.rows.rows {
			at := sourceOccurrence{position, uint64(ordinal)}
			o := occurrenceKeys{store: s, record: record}
			var keys [][]byte
			if family == familyStatement {
				keys = o.statement(row)
			} else {
				keys = o.adjacency(row)
			}
			c.add(at, &o, keys...)
		}
	case record.kind == 6 || record.kind == suppressType:
		if !record.hasEntries {
			return false
		}
		for ordinal, entry := range record.entries {
			o := occurrenceKeys{store: s, record: record}
			var keys [][]byte
			if entry.suppression {
				keys = [][]byte{append(appendText([]byte{0x82}, "hide"), o.selector(entry.entry)...)}
			} else {
				term := o.leaf(entry.binding.term)
				keys = [][]byte{sourceKey("term", term[:]), append(appendText([]byte{0x82}, "ref"), entry.binding.referent.record()...)}
			}
			c.add(sourceOccurrence{position, uint64(ordinal)}, &o, keys...)
		}
	default:
		if record.blob == nil {
			return false
		}
		s.deriveDeclarations(c, position, record.blob)
	}
	return true
}

func (s *claimStore) deriveDefinition(c *sourceComparison, family uint64, at sourceOccurrence, id uint64, record *sourceRecord) {
	wire := &s.dictionary.entry(id).wire
	if family == familyTypedValue {
		switch wire.kind {
		case 6:
			c.derived[posting{orderedKey(wire.value), at}] = struct{}{}
		case 7:
			c.derived[posting{sourceOccurrence: at}] = struct{}{}
		}
		return
	}
	// A definition names earlier terms of its segment, also those before a broken link.
	named := sourceRecord{next: record.next}
	o := occurrenceKeys{store: s, record: &named}
	term := o.term(id)
	keys := [][]byte{sourceKey("def", term[:])}
	if ref, state := s.term(id, &named); state == termReadable && wire.kind == 4 {
		keys = s.partKeys(keys, ref)
	}
	c.add(at, &o, keys...)
}

// orderedKey is the kind byte and the 16-byte body of a typed value (P5-23g).
func orderedKey(v typedValue) (key [sourceKeyBytes]byte) {
	key[0] = byte(v.kind)
	high, low := key[1:9], key[9:17]
	switch v.kind {
	case 1:
		low[7] = flagByte(v.boolean)
	case 2:
		binary.BigEndian.PutUint64(low, v.magnitude)
	case 3:
		// The value plus 2^64, where a negative value is -1-magnitude.
		if v.negative {
			binary.BigEndian.PutUint64(low, ^v.magnitude)
		} else {
			high[7] = 1
			binary.BigEndian.PutUint64(low, v.magnitude)
		}
	case 4:
		// The seconds plus 2^64 in 12 bytes, then the nanoseconds in four.
		if v.seconds >= 0 {
			key[4] = 1
		}
		binary.BigEndian.PutUint64(key[5:13], uint64(v.seconds))
		binary.BigEndian.PutUint32(key[13:17], uint32(v.nanoseconds))
	default:
		sum := sha256.Sum256(v.octets)
		copy(key[1:17], sum[:16])
	}
	return key
}

func (s *claimStore) deriveDeclarations(c *sourceComparison, position uint64, blob *blobContent) {
	declare := func(ordinal, algorithm uint64, digest Digest) {
		key := appendBytes(appendUint(append(appendText([]byte{0x82}, "decl"), 0x82), algorithm), digest[:])
		c.derived[posting{sha256.Sum256(key), sourceOccurrence{position, ordinal}}] = struct{}{}
	}
	members := blob.pack
	if blob.member != nil {
		members = []foldPackMember{*blob.member}
	}
	for ordinal, member := range members {
		if member.kind == memberBlob || member.kind == memberRecipe {
			declare(uint64(ordinal), blake3Name, member.digest)
		}
	}
	if blob.external != nil {
		declare(0, blob.external.name.algorithm, blob.external.name.digest)
	}
}

func (o *occurrenceKeys) statement(row sourceRow) [][]byte {
	graph, reifier, second := o.graph(row), o.term(row.a), o.term(row.b)
	keys := [][]byte{sourceKey("r", graph, reifier[:])}
	if row.kind == rowAnnotation {
		object := o.term(row.c)
		return append(keys, sourceKey("ap", second[:]), sourceKey("ao", object[:]))
	}
	keys = append(keys, sourceKey("target", second[:]))
	if ref, state := o.store.term(row.b, o.record); state == termReadable {
		if o.store.dictionary.pool.term(ref).kind != termTriple {
			o.unavailable = true
			return nil
		}
		keys = o.store.partKeys(keys, ref)
	}
	return keys
}

func (o *occurrenceKeys) adjacency(row sourceRow) [][]byte {
	if row.kind == rowEmptyGraph {
		graph := o.term(row.a)
		return [][]byte{sourceKey("empty", graph[:])}
	}
	graph, subject := o.graph(row), o.term(row.a)
	var predicate, object Digest
	if row.kind == rowReifierBinding {
		// The projection of a reifier binding (P3 section 10a).
		predicate, object = sha256.Sum256(appendText([]byte{0x82, 1}, reifiesIRI)), o.term(row.b)
	} else {
		predicate, object = o.term(row.b), o.term(row.c)
	}
	return [][]byte{
		sourceKey("out", graph, predicate[:], subject[:]),
		sourceKey("in", graph, predicate[:], object[:]),
		sourceKey("pred", graph, predicate[:]),
	}
}

// record is the encoded referent with its tag.
func (r referent) record() []byte {
	out := []byte{0x82, r.kind}
	if r.kind == referentBlob {
		return append(out, r.name()...)
	}
	return appendBytes(out, r.digest[:])
}

func (r referent) name() []byte {
	return appendBytes(appendUint([]byte{0x82}, r.algorithm), r.digest[:])
}

// selector is a suppression entry with each leaf replaced by D of its term (P5-23g).
func (o *occurrenceKeys) selector(entry suppressionEntry) []byte {
	out := []byte{0x82, byte(entry.kind)}
	switch entry.kind {
	case suppressBlob:
		return append(out, entry.blob.name()...)
	case suppressBinding:
		term := o.leaf(entry.binding.term)
		return append(appendBytes(append(out, 0x82), term[:]), entry.binding.referent.record()...)
	case suppressTerm, suppressReifier, suppressGraph:
	default:
		out = append(out, arrayHead(uint64(len(entry.leaves))+1)...)
	}
	for _, nodes := range entry.leaves {
		term := o.leaf(nodes)
		out = appendBytes(out, term[:])
	}
	switch entry.kind {
	case suppressTerm, suppressReifier, suppressGraph:
	default:
		if !entry.hasGraph {
			return append(out, 0x81, 1)
		}
		graph := o.leaf(entry.graph)
		out = appendBytes(append(out, 0x82, 2), graph[:])
	}
	return out
}
