// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "math"

// entryDeclaration is what the content record of a recipe or value frame (P4
// section 3) holds about the list of entries in its payload.
type entryDeclaration struct {
	kind       uint64 // 10 for a recipe, 11 for a value
	length     uint64
	entryCount uint64
}

// entryContent reads the content record of a recipe or value frame.
func (p *probe) entryContent(frameType uint64) entryDeclaration {
	declaration := entryDeclaration{kind: frameType}
	if frameType == 10 {
		p.record(4)
	} else {
		p.record(3)
	}
	p.bytes(32)
	declaration.length = p.uint()
	if frameType == 10 {
		p.option(p.text)
	}
	declaration.entryCount = p.uint()
	return declaration
}

// entryList reads the payload of a recipe or value frame, or of a pack member
// that declares one: the list of [digest, length] entries and its agreement with the declaration (P4 section 3).
func (p *probe) entryList(declaration *entryDeclaration) {
	minimum := uint64(1)
	if declaration.kind == 10 {
		minimum = 2
	}
	if declaration.entryCount < minimum {
		p.fail(OutOfRange, 0)
	}
	var total uint64
	var overflow, zero bool
	count := p.each(func() {
		p.record(2)
		p.bytes(32)
		length := p.uint()
		zero = zero || length == 0
		if total > math.MaxUint64-length {
			overflow = true
		}
		total += length
	})
	p.end()
	switch {
	case count != declaration.entryCount:
		p.fail(inconsistentCounts, 0)
	case zero || overflow:
		p.fail(OutOfRange, 0)
	case total != declaration.length:
		p.fail(inconsistentCounts, 0)
	}
}

// packContent is the content record of a pack frame (P4 section 4).
type packContent struct {
	members    uint64
	unitLength uint64
}

func (p *probe) packContent() packContent {
	p.record(2)
	return packContent{members: p.uint(), unitLength: p.uint()}
}

// packMember is one directory entry of a pack.
type packMember struct {
	kind       uint64 // 1 chunk, 2 blob, 3 recipe, 4 value
	length     uint64 // the total length a declaration claims
	entryCount uint64
	bodyLength uint64
}

func (p *probe) packMember() packMember {
	start := p.pos
	size := p.array()
	if size == 0 {
		p.fail(WrongLength, start)
	}
	member := packMember{kind: p.code(4)}
	if size != 3 {
		p.fail(WrongLength, start)
	}
	p.record([...]uint64{1, 2, 4, 3}[member.kind-1])
	p.bytes(32)
	if member.kind >= 3 {
		member.length = p.uint()
	}
	if member.kind == 2 || member.kind == 3 {
		p.option(p.text)
	}
	if member.kind >= 3 {
		member.entryCount = p.uint()
	}
	member.bodyLength = p.uint()
	return member
}

// packPayload reads the payload of a pack frame: its directory, the bodies and
// the agreement of both with the content record, then the entry list of each
// recipe and value member.
func (p *probe) packPayload(content *packContent) {
	if content.members == 0 {
		p.fail(OutOfRange, 0)
	}
	p.record(2)
	var directory []packMember
	p.each(func() { directory = append(directory, p.packMember()) })
	bodies := p.bytes(-1)
	p.end()
	if uint64(len(directory)) != content.members {
		p.fail(inconsistentCounts, 0)
	}
	var total, units uint64
	overflow := false
	for _, member := range directory {
		if total > math.MaxUint64-member.bodyLength {
			overflow = true
		}
		total += member.bodyLength
		if member.kind <= 2 {
			units += member.bodyLength
		}
	}
	if overflow || total != uint64(len(bodies)) || units != content.unitLength {
		p.fail(inconsistentCounts, 0)
	}
	bodyStart := p.pos - len(bodies)
	offset := 0
	for _, member := range directory {
		end := offset + int(member.bodyLength)
		if member.kind == 1 && member.bodyLength == 0 {
			p.fail(OutOfRange, bodyStart+offset)
		}
		if member.kind >= 3 {
			kind := uint64(10)
			if member.kind == 4 {
				kind = 11
			}
			entries := probe{data: bodies[offset:end], version: p.version}
			declaration := entryDeclaration{kind: kind, length: member.length, entryCount: member.entryCount}
			if stop := entries.entryStop(&declaration); stop != nil {
				p.fail(stop.reason, bodyStart+offset+stop.offset)
			}
		}
		offset = end
	}
}

// entryStop runs entryList and returns its failure, if any.
func (p *probe) entryStop(declaration *entryDeclaration) (stop *probeStop) {
	defer func() {
		if recovered := recover(); recovered != nil {
			failure, ok := recovered.(probeStop)
			if !ok {
				panic(recovered)
			}
			stop = &failure
		}
	}()
	p.entryList(declaration)
	return nil
}
