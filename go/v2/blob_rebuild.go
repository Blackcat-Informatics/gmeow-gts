// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math"
	"math/bits"
)

// This file ports the rebuild of python/src/gts/v2/rebuild.py: the index of the
// verified units of a segment and the total rebuilt length charged across a read
// (P4 sections 3 and 6).

// rebuildKind is the state of a rebuild of one declaration.
type rebuildKind uint8

// The outcomes of the rebuild of a declaration.
const (
	rebuildVerified rebuildKind = iota
	rebuildIncomplete
	rebuildRefused
)

// rebuildOutcome is the outcome of the rebuild of a recipe or value. For
// rebuildIncomplete, reason is chunk, blob_length or blob_digest and laterMissing says
// whether a unit after the failing one is missing (a recipe's blob_length). For
// rebuildRefused, count is the attempted total. For rebuildVerified, parts are the
// units in order.
type rebuildOutcome struct {
	kind         rebuildKind
	reason       FindingReason
	laterMissing bool
	count        uint64
	parts        [][]byte
}

// bytes materializes the concatenation of the parts.
func (o rebuildOutcome) bytes() []byte { return bytes.Join(o.parts, nil) }

type verifiedUnit struct {
	position int
	data     []byte
}

// unitIndex holds the first verified unit per digest in one segment.
type unitIndex struct {
	units map[Digest]verifiedUnit
}

func newUnitIndex() *unitIndex { return &unitIndex{units: make(map[Digest]verifiedUnit)} }

// add checks one copy and indexes it when verified; a false result means the copy has
// the payload_digest finding of P4.
func (u *unitIndex) add(position int, digest Digest, data []byte) bool {
	if hash(unitContext, data) != digest {
		return false
	}
	if _, exists := u.units[digest]; !exists {
		u.units[digest] = verifiedUnit{position, data}
	}
	return true
}

// atOrBefore finds the first verified copy when it stands at or before position.
func (u *unitIndex) atOrBefore(position int, digest Digest) ([]byte, bool) {
	unit, ok := u.units[digest]
	if !ok || unit.position > position {
		return nil, false
	}
	return unit.data, true
}

// firstPosition is the position of the first verified copy.
func (u *unitIndex) firstPosition(digest Digest) (int, bool) {
	unit, ok := u.units[digest]
	return unit.position, ok
}

// rebuildBudget charges the declarations in file order across a read.
type rebuildBudget struct {
	limit    uint64
	total    uint64
	refusing bool
	// scope is the budget of the limits of an honoured hostile mark over the declarations
	// of the scope being read (P7 section 2.1); nil outside such a scope.
	scope *rebuildBudget
}

// charge adds a declaration of totalLength to the total; it reports the refusal and the
// total that states it.
func (b *rebuildBudget) charge(totalLength uint64) (total uint64, refused bool) {
	total, carry := bits.Add64(b.total, totalLength, 0)
	if carry != 0 {
		total = math.MaxUint64
	}
	if b.refusing || carry != 0 || total > b.limit {
		b.refusing = true
		return total, true
	}
	b.total = total
	return total, false
}

// rebuild charges a declaration with validated entries, then rebuilds it.
func (b *rebuildBudget) rebuild(index *unitIndex, position int, digest Digest, totalLength uint64, entries []unitEntry, recipe bool) rebuildOutcome {
	if charge, refused := b.charge(totalLength); refused {
		return rebuildOutcome{kind: rebuildRefused, count: charge}
	}
	if b.scope != nil {
		if charge, refused := b.scope.charge(totalLength); refused {
			return rebuildOutcome{kind: rebuildRefused, count: charge}
		}
	}
	parts := make([][]byte, 0, min(len(entries), rdfDecodeBatch))
	for ordinal, entry := range entries {
		unit, ok := index.atOrBefore(position, entry.digest)
		if !ok {
			return rebuildOutcome{kind: rebuildIncomplete, reason: ReasonChunk}
		}
		if uint64(len(unit)) != entry.length {
			missing := false
			if recipe {
				for _, following := range entries[ordinal+1:] {
					if _, present := index.atOrBefore(position, following.digest); !present {
						missing = true
						break
					}
				}
			}
			return rebuildOutcome{kind: rebuildIncomplete, reason: ReasonBlobLength, laterMissing: missing}
		}
		parts = append(parts, unit)
	}
	if hash(unitContext, parts...) != digest {
		return rebuildOutcome{kind: rebuildIncomplete, reason: ReasonBlobDigest}
	}
	return rebuildOutcome{kind: rebuildVerified, parts: parts}
}
