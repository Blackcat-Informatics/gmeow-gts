// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"errors"
	"slices"
)

// This file ports python/src/gts/v2/canonical_blobs.py: the canonical value packs, blob
// packs and external declarations of P4 (P7 section 4.3, steps 5 and 6).

const canonicalPackBytes = 1 << 24

// errBlobBytes reports a present blob whose bytes the fold does not hold or whose bytes
// disagree with its name: the canonical blob region cannot be formed.
var errBlobBytes = errors.New("the canonical blob region needs the verified bytes of every present blob")

// canonicalUnit is a unit of a blob: its digest and its bytes.
type canonicalUnit struct {
	digest Digest
	body   []byte
}

// canonicalMemberEntry is a pack member before it is written: its kind, the content of
// its directory entry and its body.
type canonicalMemberEntry struct {
	kind    packMemberKind
	content []byte
	digest  Digest
	body    []byte
}

// canonicalBlob is a blob of the plan: its entry, its units and its media options.
type canonicalBlob struct {
	entry blobEntry
	units []canonicalUnit
	media [][]byte
}

// unitsOf is the units of a byte string: its canonical chunks, each with its digest.
func unitsOf(data []byte) []canonicalUnit {
	chunks := chunksOf(data)
	units := make([]canonicalUnit, len(chunks))
	for index, chunk := range chunks {
		units[index] = canonicalUnit{hash(unitContext, chunk), chunk}
	}
	return units
}

// unitEntries is the body of a recipe or value member: its units as pairs of digest and
// length.
func unitEntries(units []canonicalUnit) []byte {
	pairs := make([][]byte, len(units))
	for index, unit := range units {
		pairs[index] = encArray(encBytes(unit.digest[:]), encUint(uint64(len(unit.body))))
	}
	return encArray(pairs...)
}

// packFrame is the pack frame of members.
func packFrame(members []canonicalMemberEntry) encodedFrame {
	var unitLength uint64
	directory := make([][]byte, len(members))
	var bodies []byte
	frame := encodedFrame{kind: packFrameType}
	for index, member := range members {
		if member.kind <= memberBlob {
			unitLength += uint64(len(member.body))
			frame.members = append(frame.members, canonicalMember{kind: member.kind, digest: member.digest})
		} else {
			frame.members = append(frame.members, canonicalMember{kind: member.kind})
		}
		directory[index] = encArray(encUint(uint64(member.kind)), member.content, encUint(uint64(len(member.body))))
		bodies = append(bodies, member.body...)
	}
	frame.content = encArray(encUint(uint64(len(members))), encUint(unitLength))
	frame.payload = encArray(encArray(directory...), encBytes(bodies))
	return frame
}

// packFrames packs members in order, starting a pack when the next body would take the
// bodies of a pack above the pack size.
func packFrames(members []canonicalMemberEntry) []encodedFrame {
	var out []encodedFrame
	var batch []canonicalMemberEntry
	used := 0
	for _, member := range members {
		length := len(member.body)
		if len(batch) != 0 && used+length > canonicalPackBytes {
			out = append(out, packFrame(batch))
			batch, used = nil, 0
		}
		batch = append(batch, member)
		used += length
	}
	if len(batch) != 0 {
		out = append(out, packFrame(batch))
	}
	return out
}

// canonicalValueFrames is the packs of the canonical value region: the values in
// ascending digest, each after the chunks that no earlier value holds.
func canonicalValueFrames(valueOctets [][]byte) []encodedFrame {
	type value struct {
		digest Digest
		data   []byte
	}
	seen := make(map[string]struct{}, len(valueOctets))
	var values []value
	for _, data := range valueOctets {
		if _, done := seen[string(data)]; !done {
			seen[string(data)] = struct{}{}
			values = append(values, value{hash(unitContext, data), data})
		}
	}
	slices.SortFunc(values, func(a, b value) int { return bytes.Compare(a.digest[:], b.digest[:]) })
	var members []canonicalMemberEntry
	emitted := make(map[Digest]struct{})
	for _, item := range values {
		units := unitsOf(item.data)
		for _, unit := range units {
			if _, done := emitted[unit.digest]; !done {
				emitted[unit.digest] = struct{}{}
				members = append(members, canonicalMemberEntry{
					memberChunk, encArray(encBytes(unit.digest[:])), unit.digest, unit.body,
				})
			}
		}
		content := encArray(encBytes(item.digest[:]), encUint(uint64(len(item.data))), encUint(uint64(len(units))))
		members = append(members, canonicalMemberEntry{memberValue, content, item.digest, unitEntries(units)})
	}
	return packFrames(members)
}

// planBlobs orders the blobs by the encoding of their names and gives each its units
// and media options. It reports an error for a present blob that has no verified bytes.
func planBlobs(blobs *blobSet, verified map[blobRef][]byte) ([]canonicalBlob, error) {
	entries := slices.Clone(blobs.entries)
	slices.SortFunc(entries, func(a, b blobEntry) int { return bytes.Compare(nameEncoding(a.name), nameEncoding(b.name)) })
	plans := make([]canonicalBlob, 0, len(entries))
	for _, entry := range entries {
		options := slices.Clone(entry.mediaTypes)
		slices.SortFunc(options, func(a, b string) int { return bytes.Compare(textEncoding(a), textEncoding(b)) })
		plan := canonicalBlob{entry: entry}
		for _, text := range options {
			plan.media = append(plan.media, encArray(encUint(2), encText(text)))
		}
		if len(plan.media) == 0 {
			plan.media = [][]byte{encArray(encUint(1))}
		}
		if entry.present() {
			data, held := verified[entry.name]
			if !held || uint64(len(data)) != entry.length || entry.name.algorithm != 1 || hash(unitContext, data) != entry.name.digest {
				return nil, errBlobBytes
			}
			plan.units = unitsOf(data)
			if len(plan.units) == 0 {
				plan.units = []canonicalUnit{{entry.name.digest, data}}
			}
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

// blobMembers lists the members of the blob packs: each unit once, as a blob when it
// is the only unit of a blob and as a chunk otherwise, and a recipe after the units of
// a blob of several.
func blobMembers(plans []canonicalBlob) []canonicalMemberEntry {
	single := make(map[Digest][]byte)
	for _, plan := range plans {
		if plan.entry.present() && len(plan.units) == 1 {
			single[plan.entry.name.digest] = plan.media[0]
		}
	}
	var members []canonicalMemberEntry
	emitted := make(map[Digest]struct{})
	for _, plan := range plans {
		if !plan.entry.present() {
			continue
		}
		for _, unit := range plan.units {
			if _, done := emitted[unit.digest]; done {
				continue
			}
			emitted[unit.digest] = struct{}{}
			if media, isBlob := single[unit.digest]; isBlob {
				members = append(members, canonicalMemberEntry{
					memberBlob, encArray(encBytes(unit.digest[:]), media), unit.digest, unit.body,
				})
			} else {
				members = append(members, canonicalMemberEntry{
					memberChunk, encArray(encBytes(unit.digest[:])), unit.digest, unit.body,
				})
			}
		}
		if len(plan.units) > 1 {
			name := plan.entry.name.digest
			content := encArray(encBytes(name[:]), encUint(plan.entry.length), plan.media[0], encUint(uint64(len(plan.units))))
			members = append(members, canonicalMemberEntry{memberRecipe, content, name, unitEntries(plan.units)})
		}
	}
	return members
}

// canonicalBlobFrames is the packs and the external declarations of the canonical blob
// region. verified holds the bytes of every blob that the fold holds.
func canonicalBlobFrames(blobs *blobSet, verified map[blobRef][]byte) ([]encodedFrame, error) {
	plans, err := planBlobs(blobs, verified)
	if err != nil {
		return nil, err
	}
	out := packFrames(blobMembers(plans))
	for _, plan := range plans {
		media := plan.media
		if plan.entry.present() {
			media = media[1:]
		}
		for _, option := range media {
			name := encArray(encUint(plan.entry.name.algorithm), encBytes(plan.entry.name.digest[:]))
			out = append(out, encodedFrame{
				kind: externalBlobFrameType, content: encArray(name, encUint(plan.entry.length), option),
			})
		}
	}
	return out, nil
}
