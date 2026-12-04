// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math/bits"
)

// This file ports the decoding of python/src/gts/v2/blobs.py (`decode_blob_content`),
// pack.py and the entry lists of rebuild.py: the blob frames of P4.

// externalFrameType is the frame type of the declaration of an external blob.
const externalFrameType = 12

// packMemberKind is the kind of a pack member (P4 section 4.1); the value 1 to 4 is
// also the frame type minus 7 of the frame that holds the member alone.
type packMemberKind uint8

// The kinds of pack member.
const (
	memberChunk packMemberKind = iota + 1
	memberBlob
	memberRecipe
	memberValue
)

// memberRecordSizes are the sizes of the member records: chunk, blob, value, recipe
// positions of the kinds 1 to 4 (`(1, 2, 4, 3)` of the reference).
var memberRecordSizes = [...]uint64{1, 2, 4, 3}

// unitEntry is an entry of a recipe or value: the unit and its length.
type unitEntry struct {
	digest Digest
	length uint64
}

// foldPackMember is a chunk, a blob, a recipe or a value: the member of a pack, or the
// frame of a chunk, blob, recipe or value.
type foldPackMember struct {
	kind        packMemberKind
	digest      Digest
	mediaType   string
	hasMedia    bool
	totalLength uint64
	body        []byte
	entries     []unitEntry
}

// externalBlob is the declaration of a blob that the file does not hold (frame 12).
type externalBlob struct {
	name      blobRef
	length    uint64
	mediaType string
	hasMedia  bool
}

// blobContent is the content of a blob frame: an external declaration, one member, or
// the members of a pack in directory order.
type blobContent struct {
	external *externalBlob
	member   *foldPackMember
	pack     []foldPackMember
	isPack   bool
}

// decodeUnitEntries validates the entry list of a recipe or value against its
// enclosing declaration (P4 section 3).
func decodeUnitEntries(payload []byte, recipe bool, entryCount, totalLength uint64) ([]unitEntry, *contentFailure) {
	if entryCount < 1 || (recipe && entryCount < 2) {
		return nil, &contentFailure{reason: OutOfRange}
	}
	c := newFoldCursor(payload)
	entries := foldColumn(c, func() unitEntry {
		c.record(2)
		var entry unitEntry
		copy(entry.digest[:], c.bytesOf(32))
		entry.length = c.uint()
		return entry
	})
	if failure := c.done(); failure != nil {
		return nil, failure
	}
	if uint64(len(entries)) != entryCount {
		return nil, &contentFailure{reason: inconsistentCounts}
	}
	var total uint64
	overflow := false
	for _, entry := range entries {
		if entry.length == 0 {
			return nil, &contentFailure{reason: OutOfRange}
		}
		var carry uint64
		total, carry = bits.Add64(total, entry.length, 0)
		overflow = overflow || carry != 0
	}
	if overflow {
		return nil, &contentFailure{reason: OutOfRange}
	}
	if total != totalLength {
		return nil, &contentFailure{reason: inconsistentCounts}
	}
	return entries, nil
}

type packDirectoryEntry struct {
	member     foldPackMember
	bodyLength uint64
	entryCount uint64
}

func readPackMember(c *foldCursor, registry uint64) packDirectoryEntry {
	size := c.list()
	c.check(size > 0, WrongLength)
	kind := packMemberKind(c.contentCode(4, registry))
	c.check(size == 3, WrongLength)
	if c.reason != "" {
		return packDirectoryEntry{}
	}
	c.record(memberRecordSizes[kind-1])
	entry := packDirectoryEntry{member: foldPackMember{kind: kind}}
	copy(entry.member.digest[:], c.bytesOf(32))
	declaration := kind >= memberRecipe
	if declaration {
		entry.member.totalLength = c.uint()
	}
	if kind == memberBlob || kind == memberRecipe {
		entry.member.hasMedia = c.option(func() { entry.member.mediaType = c.textValue() })
	}
	if declaration {
		entry.entryCount = c.uint()
	}
	entry.bodyLength = c.uint()
	if !declaration {
		entry.member.totalLength = entry.bodyLength
	}
	return entry
}

// decodePack validates the outer record and each member of a pack before returning
// it (P4 section 4). Member digests are checked separately so that a bad unit does
// not hide the other members.
func decodePack(payload []byte, memberCount, unitLength, registry uint64) ([]foldPackMember, *contentFailure) {
	if memberCount == 0 {
		return nil, &contentFailure{reason: OutOfRange}
	}
	c := newFoldCursor(payload)
	c.record(2)
	directory := foldColumn(c, func() packDirectoryEntry { return readPackMember(c, registry) })
	bodies := c.body(2)
	if failure := c.done(); failure != nil {
		return nil, failure
	}
	if uint64(len(directory)) != memberCount {
		return nil, &contentFailure{reason: inconsistentCounts}
	}
	var total, units uint64
	overflow := false
	for _, entry := range directory {
		var carry uint64
		total, carry = bits.Add64(total, entry.bodyLength, 0)
		overflow = overflow || carry != 0
		if entry.member.kind <= memberBlob {
			units, carry = bits.Add64(units, entry.bodyLength, 0)
			overflow = overflow || carry != 0
		}
	}
	if overflow || total != uint64(len(bodies)) || units != unitLength {
		return nil, &contentFailure{reason: inconsistentCounts}
	}
	members := make([]foldPackMember, 0, len(directory))
	offset := uint64(0)
	for _, entry := range directory {
		member := entry.member
		member.body = bodies[offset : offset+entry.bodyLength]
		offset += entry.bodyLength
		if member.kind == memberChunk && len(member.body) == 0 {
			return nil, &contentFailure{reason: OutOfRange}
		}
		if member.kind >= memberRecipe {
			entries, failure := decodeUnitEntries(member.body, member.kind == memberRecipe, entry.entryCount, member.totalLength)
			if failure != nil {
				return nil, failure
			}
			member.entries = entries
		}
		members = append(members, member)
	}
	return members, nil
}

// decodeBlobContent interprets the P4 content of a blob frame after the envelope,
// link and payload checks pass.
func decodeBlobContent(frameType uint64, content, decoded []byte, decodedLength, registry uint64) (*blobContent, *contentFailure) {
	c := newFoldCursor(content)
	switch frameType {
	case externalFrameType:
		c.record(3)
		c.record(2)
		external := &externalBlob{}
		external.name.algorithm = c.contentCode(1, registry)
		copy(external.name.digest[:], c.bytesOf(32))
		external.length = c.uint()
		external.hasMedia = c.option(func() { external.mediaType = c.textValue() })
		if failure := c.failure(); failure != nil {
			return nil, failure
		}
		return &blobContent{external: external}, nil
	case packFrameType:
		c.record(2)
		count := c.uint()
		unitLength := c.uint()
		if failure := c.failure(); failure != nil {
			return nil, failure
		}
		members, failure := decodePack(decoded, count, unitLength, registry)
		if failure != nil {
			return nil, failure
		}
		return &blobContent{pack: members, isPack: true}, nil
	}
	kind := packMemberKind(frameType - 7)
	c.record(memberRecordSizes[kind-1])
	member := foldPackMember{kind: kind, body: decoded}
	copy(member.digest[:], c.bytesOf(32))
	rebuild := kind >= memberRecipe
	if rebuild {
		member.totalLength = c.uint()
	} else {
		member.totalLength = decodedLength
	}
	if kind == memberBlob || kind == memberRecipe {
		member.hasMedia = c.option(func() { member.mediaType = c.textValue() })
	}
	if rebuild {
		count := c.uint()
		if failure := c.failure(); failure != nil {
			return nil, failure
		}
		entries, failure := decodeUnitEntries(decoded, kind == memberRecipe, count, member.totalLength)
		if failure != nil {
			return nil, failure
		}
		member.entries = entries
	}
	if failure := c.failure(); failure != nil {
		return nil, failure
	}
	return &blobContent{member: &member}, nil
}
