// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// IndexClaimValue is the P5 claim handed over by the forward reader. The
// listing's Index selects the applicable field.
type IndexClaimValue struct {
	TypeRuns      []FrameTypeRun
	Directory     []IndexGraph
	Statistics    *IndexStatistics
	ContentDigest *Digest
	Members       []IndexPackMember
}

// FrameTypeRun counts a run of one frame type.
type FrameTypeRun struct{ FrameType, Count uint64 }

// IndexGraph lists the row ranges of one graph. Graph is absent for the
// default graph. An unknown graph option retains its declared encoding.
type IndexGraph struct {
	Graph   *uint64
	Unknown []byte
	Ranges  []IndexRowRange
}

// IndexRowRange identifies consecutive rows of one frame type in the directory.
type IndexRowRange struct{ FrameType, FirstFrame, FirstRow, Count uint64 }

// IndexStatistics holds the counts and predicate frequencies claimed by an index.
type IndexStatistics struct {
	Lines, Records, BlankNodes uint64
	Predicates                 []IndexPredicate
}

// IndexPredicate names a predicate dictionary id and its occurrence count.
type IndexPredicate struct{ ID, Occurrences uint64 }

// IndexPackMember names a digest and its pack position and member number.
type IndexPackMember struct {
	Digest           Digest
	Position, Member uint64
}

func indexFields(encoded []byte) itemValues {
	h, _ := readHead(encoded, 0)
	return itemValues{remaining: encoded[h.end:]}
}
func indexUint(v *itemValues) uint64 { n, _ := uintValue(v.next()); return n }

func readForwardIndex(payload []byte, structural bool, segment, position int) ([]ArrivalItem, Digest) {
	fields := indexFields(payload)
	var out []ArrivalItem
	add := func(code uint64, claim *IndexClaimValue) {
		out = append(out, ArrivalItem{Kind: ArrivalIndexClaim, Segment: uint64(segment), Position: uint64(position), Index: code, Status: ArrivalUnverified, Value: ArrivalValue{IndexClaim: claim}})
	}
	runs := indexFields(fields.next())
	types := new(IndexClaimValue)
	for len(runs.remaining) != 0 {
		pair := indexFields(runs.next())
		types.TypeRuns = append(types.TypeRuns, FrameTypeRun{indexUint(&pair), indexUint(&pair)})
	}
	add(2, types)
	directory := indexFields(fields.next())
	graphs := new(IndexClaimValue)
	for len(directory.remaining) != 0 {
		pair := indexFields(directory.next())
		raw := pair.next()
		opt := indexFields(raw)
		g := IndexGraph{}
		switch indexUint(&opt) {
		case 1:
		case 2:
			g.Graph = uintPointer(indexUint(&opt))
		default:
			g.Unknown = slices.Clone(raw)
		}
		ranges := indexFields(pair.next())
		for len(ranges.remaining) != 0 {
			v := indexFields(ranges.next())
			g.Ranges = append(g.Ranges, IndexRowRange{indexUint(&v), indexUint(&v), indexUint(&v), indexUint(&v)})
		}
		graphs.Directory = append(graphs.Directory, g)
	}
	add(3, graphs)
	if !structural {
		counts := indexFields(fields.next())
		stats := &IndexStatistics{Lines: indexUint(&counts), Records: indexUint(&counts), BlankNodes: indexUint(&counts)}
		pairs := indexFields(counts.next())
		for len(pairs.remaining) != 0 {
			v := indexFields(pairs.next())
			stats.Predicates = append(stats.Predicates, IndexPredicate{indexUint(&v), indexUint(&v)})
		}
		add(4, &IndexClaimValue{Statistics: stats})
	}
	root, _ := byteValue(fields.next(), 32)
	if !structural {
		content, _ := option(fields.next())
		digest := new(IndexClaimValue)
		if content != nil {
			data, _ := byteValue(content, 32)
			h := Digest(data)
			digest.ContentDigest = &h
		}
		add(6, digest)
	}
	entries := indexFields(fields.next())
	members := new(IndexClaimValue)
	for len(entries.remaining) != 0 {
		item := indexFields(entries.next())
		raw, _ := byteValue(item.next(), 32)
		members.Members = append(members.Members, IndexPackMember{Digest(raw), indexUint(&item), indexUint(&item)})
	}
	add(7, members)
	return out, Digest(root)
}

func cloneIndexClaim(c *IndexClaimValue) *IndexClaimValue {
	v := cloneOption(c)
	if v == nil {
		return nil
	}
	v.TypeRuns = slices.Clone(v.TypeRuns)
	v.Directory = slices.Clone(v.Directory)
	for i := range v.Directory {
		g := &v.Directory[i]
		g.Graph = cloneOption(g.Graph)
		g.Unknown = slices.Clone(g.Unknown)
		g.Ranges = slices.Clone(g.Ranges)
	}
	v.Members = slices.Clone(v.Members)
	v.ContentDigest = cloneOption(v.ContentDigest)
	v.Statistics = cloneOption(v.Statistics)
	if v.Statistics != nil {
		v.Statistics.Predicates = slices.Clone(v.Statistics.Predicates)
	}
	return v
}
