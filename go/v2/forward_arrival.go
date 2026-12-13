// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// ArrivalKind is a value of arrival_kind (P2).
type ArrivalKind uint64

// The values of arrival_kind.
const (
	ArrivalTerm        ArrivalKind = 1
	ArrivalRow         ArrivalKind = 2
	ArrivalBinding     ArrivalKind = 3
	ArrivalEntry       ArrivalKind = 4
	ArrivalDeclaration ArrivalKind = 5
	ArrivalUnit        ArrivalKind = 6
	ArrivalIndexClaim  ArrivalKind = 7
	ArrivalFrame       ArrivalKind = 8
)

// ArrivalStatus is a value of arrival_status (P2).
type ArrivalStatus uint64

// The values of arrival_status.
const (
	ArrivalFolded      ArrivalStatus = 1
	ArrivalHeld        ArrivalStatus = 2
	ArrivalDropped     ArrivalStatus = 3
	ArrivalUnreadable  ArrivalStatus = 4
	ArrivalByReference ArrivalStatus = 5
	ArrivalUnverified  ArrivalStatus = 6
)

// OpenKind is a value of open_kind (P2): what a later item can still change.
type OpenKind uint64

// The values of open_kind.
const (
	OpenName       OpenKind = 1
	OpenReferent   OpenKind = 2
	OpenHiding     OpenKind = 3
	OpenCount      OpenKind = 4
	OpenEmptyGraph OpenKind = 5
	OpenBlobEntry  OpenKind = 6
)

// ArrivalItem describes an append-only P7 §3.8 listing entry. An empty Open
// means settled. Value carries the typed value handed over with the entry.
type ArrivalItem struct {
	Kind     ArrivalKind
	Segment  uint64
	Position uint64
	Index    uint64
	Status   ArrivalStatus
	Open     []OpenKind
	Value    ArrivalValue
}

// ArrivalValue carries the value selected by the entry kind.
type ArrivalValue struct {
	Binding     *BindingValue
	Entry       *EntryValue
	IndexClaim  *IndexClaimValue
	Term        *TermValue
	Row         *RowValue
	Frame       *Digest
	Declaration *DeclarationValue
	Unit        *UnitValue
}

// DeclarationValue is the declaration in a blob, recipe, value, external, or
// pack frame. MemberKind is present only for a member of a pack.
type DeclarationValue struct {
	FrameType  uint64
	MemberKind *uint64
	Algorithm  uint64
	Digest     Digest
	Length     uint64
	MediaType  *string
	Entries    []DeclaredUnit
}

// DeclaredUnit is a unit named by a recipe or value.
type DeclaredUnit struct {
	Digest Digest
	Length uint64
}

// UnitValue holds the verified unit transferred to the caller.
type UnitValue struct {
	Digest Digest
	Bytes  []byte
}

func (a ArrivalItem) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(6)...)
	for _, n := range [...]uint64{uint64(a.Kind), a.Segment, a.Position, a.Index, uint64(a.Status)} {
		out = appendUint(out, n)
	}
	if len(a.Open) == 0 {
		return appendUint(append(out, arrayHead(1)...), 1)
	}
	out = appendUint(append(out, arrayHead(2)...), 2)
	return appendList(out, a.Open, func(out []byte, k OpenKind) []byte { return appendUint(out, uint64(k)) })
}

// Encode returns the six-field listing record. The value travels alongside it.
func (a ArrivalItem) Encode() []byte { return a.appendRecord(nil) }

func (h frameHandover) blobArrivals(segment int) []ArrivalItem {
	frame := h.frame.item.Frame
	item := ArrivalItem{Kind: ArrivalFrame, Segment: uint64(segment), Position: uint64(h.frame.position), Status: ArrivalFolded}
	var out []ArrivalItem
	if frame.EffectiveID != nil && !frame.Transparent {
		id := *frame.EffectiveID
		item.Value.Frame = &id
		out = append(out, item)
	}
	out = append(out, h.checks.arrivals...)
	for _, at := range h.checks.content.blobs {
		content := at.content
		if content == nil {
			continue
		}
		kind := frame.Type
		if h.checks.sealed.frame != nil {
			kind = h.checks.sealed.frame.Type
		}
		if ext := content.external; ext != nil {
			declaration := &DeclarationValue{FrameType: kind, Algorithm: ext.name.algorithm, Digest: ext.name.digest, Length: ext.length}
			if ext.hasMedia {
				media := ext.mediaType
				declaration.MediaType = &media
			}
			item.Kind, item.Open, item.Value = ArrivalDeclaration, []OpenKind{OpenHiding, OpenBlobEntry}, ArrivalValue{Declaration: declaration}
			out = append(out, item)
		}
		if content.member != nil {
			out = appendBlobArrivals(out, item, kind, nil, *content.member)
		}
		for i, member := range content.pack {
			tag := uint64(member.kind)
			item.Index = uint64(i)
			out = appendBlobArrivals(out, item, kind, &tag, member)
		}
	}
	return out
}

func appendBlobArrivals(out []ArrivalItem, item ArrivalItem, kind uint64, memberKind *uint64, member foldPackMember) []ArrivalItem {
	if member.kind != memberChunk {
		digest := member.digest
		declaration := &DeclarationValue{FrameType: kind, MemberKind: memberKind, Algorithm: 1, Digest: digest, Length: member.totalLength}
		if member.kind == memberBlob {
			declaration.Length = uint64(len(member.body))
		}
		if member.hasMedia {
			media := member.mediaType
			declaration.MediaType = &media
		}
		for _, entry := range member.entries {
			declaration.Entries = append(declaration.Entries, DeclaredUnit{entry.digest, entry.length})
		}
		item.Kind, item.Open, item.Value = ArrivalDeclaration, nil, ArrivalValue{Declaration: declaration}
		if member.kind != memberValue {
			item.Open = []OpenKind{OpenHiding, OpenBlobEntry}
		}
		out = append(out, item)
	}
	if (member.kind == memberBlob || member.kind == memberChunk) && hash(unitContext, member.body) == member.digest {
		item.Kind, item.Open, item.Value = ArrivalUnit, nil, ArrivalValue{Unit: &UnitValue{member.digest, member.body}}
		out = append(out, item)
	}
	return out
}
