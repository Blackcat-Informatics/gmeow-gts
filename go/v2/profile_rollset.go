// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// rollsetChecks is the number of checks of the profile rollset (PF-rollset, section 1).
const rollsetChecks = 6

// rollsetNamespace is the namespace of the vocabulary of PF-rollset (section 2).
const rollsetNamespace = "https://w3id.org/gts/pf/rollset#"

// rollsetBinds are the identities that an entry may bind (PF-rollset section 2).
var rollsetBinds = []string{"content", "head", "bytes"}

// rollsetGraph is the default-graph statements and the typed values of a fold, read by
// term identifier. Statements in a named graph and statements that a suppress frame hides
// are not in it (PF-rollset section 2).
type rollsetGraph struct {
	pool   *termPool
	values map[int]typedValue
	out    map[int]map[int][]int
}

// rollset returns the IRI of the vocabulary term name.
func rollset(name string) string { return rollsetNamespace + name }

func newRollsetGraph(fold *contentFold) *rollsetGraph {
	g := &rollsetGraph{
		pool: fold.graph.pool, values: typedValueOf(fold.graph.values),
		out: make(map[int]map[int][]int),
	}
	for _, row := range fold.graph.lines.lines {
		if _, hidden := fold.records.hiddenLines[row]; hidden || row.kind != rowQuad || row.hasGraph {
			continue
		}
		if g.out[row.a] == nil {
			g.out[row.a] = make(map[int][]int)
		}
		g.out[row.a][row.b] = append(g.out[row.a][row.b], row.c)
	}
	return g
}

// termOf returns the identifier of the IRI text, and false when the fold does not hold it.
func (g *rollsetGraph) termOf(text string) (int, bool) {
	return g.pool.lookup(poolTerm{kind: termIRI, text: text})
}

// objects lists the objects of the statements of node with the predicate iri.
func (g *rollsetGraph) objects(node int, iri string) []int {
	id, ok := g.termOf(iri)
	if !ok {
		return nil
	}
	return g.out[node][id]
}

// value returns the typed value that the term stands for, when it is of the kind.
func (g *rollsetGraph) value(term int, kind uint64) (typedValue, bool) {
	v, ok := g.values[term]
	return v, ok && v.kind == kind
}

// one returns the value of the only statement of the vocabulary predicate name of node,
// when that value is of the kind.
func (g *rollsetGraph) one(node int, name string, kind uint64) (typedValue, bool) {
	found := g.objects(node, rollset(name))
	if len(found) != 1 {
		return typedValue{}, false
	}
	return g.value(found[0], kind)
}

// single returns the object of the only statement of the vocabulary predicate name of node
// when that object is an IRI.
func (g *rollsetGraph) single(node int, name string) (int, bool) {
	found := g.objects(node, rollset(name))
	if len(found) != 1 || g.pool.term(found[0]).kind != termIRI {
		return 0, false
	}
	return found[0], true
}

// nodesOf lists the IRI and blank nodes that have rdf:type of the vocabulary class name, in
// ascending identifier order.
func (g *rollsetGraph) nodesOf(name string) []int {
	typeID, ok := g.termOf(rdfNamespace + "type")
	class, classOK := g.termOf(rollset(name))
	if !ok || !classOK {
		return nil
	}
	var nodes []int
	for node, predicates := range g.out {
		if kind := g.pool.term(node).kind; (kind == termIRI || kind == termBlank) && slices.Contains(predicates[typeID], class) {
			nodes = append(nodes, node)
		}
	}
	slices.Sort(nodes)
	return nodes
}

// datatype returns the datatype IRI of a literal term, and false for a term that is not a
// literal (PF-rollset section 3, check 6).
func (g *rollsetGraph) datatype(term int) (string, bool) {
	t := g.pool.term(term)
	switch t.kind {
	case termTypedLiteral:
		return t.aux, true
	case termLanguageLiteral:
		return langStringDatatype(t.direction), true
	}
	return "", false
}

// binds returns the name of the identity that the member node binds, or "" when it states
// no single one of the three.
func (g *rollsetGraph) binds(node int) string {
	found := g.objects(node, rollset("binds"))
	if len(found) != 1 || g.pool.term(found[0]).kind != termIRI {
		return ""
	}
	for _, name := range rollsetBinds {
		if g.pool.term(found[0]).text == rollset(name) {
			return name
		}
	}
	return ""
}

// rollsetMember is check 2 for one member: the member is the object of a statement of the
// catalogue, and it states exactly one value of each statement in its form (PF-rollset
// section 3). It returns the member's ordinal.
func (g *rollsetGraph) rollsetMember(member int, attached []int) (uint64, bool) {
	if !slices.Contains(attached, member) {
		return 0, false
	}
	ordinal, ok := g.one(member, "ordinal", valueUnsigned)
	if !ok {
		return 0, false
	}
	if _, ok := g.one(member, "entryCount", valueUnsigned); !ok {
		return 0, false
	}
	for _, name := range []string{"head", "fileDigest"} {
		if _, ok := g.one(member, name, filesOctets); !ok {
			return 0, false
		}
	}
	for _, name := range []string{"orderMin", "orderMax"} {
		found := g.objects(member, rollset(name))
		if len(found) != 1 {
			return 0, false
		}
		if _, ok := g.datatype(found[0]); !ok {
			return 0, false
		}
	}
	return ordinal.magnitude, g.binds(member) != ""
}

// rollsetFailures runs checks 1 to upto of the profile rollset and returns the number of
// judged nodes whose first failing check is each check (PF-rollset section 3). Check 1
// judges the file as one node and stops the judgement when it fails.
func (g *rollsetGraph) rollsetFailures(upto uint64) [rollsetChecks]uint64 {
	var counts [rollsetChecks]uint64
	catalogue, orderDatatype, ok := g.catalogue()
	if !ok {
		counts[0] = 1
		return counts
	}
	members := g.nodesOf("Member")
	memberSet := make(map[int]bool, len(members))
	for _, member := range members {
		memberSet[member] = true
	}
	attached := g.objects(catalogue, rollset("member"))
	ordinals := make(map[int]uint64)
	seen := make(map[uint64]int)
	for _, member := range members {
		if ordinal, ok := g.rollsetMember(member, attached); ok {
			ordinals[member] = ordinal
			seen[ordinal]++
		}
	}
	for _, member := range members {
		if check := uint64(g.firstFailure(member, ordinals, seen, memberSet, orderDatatype)); check != 0 && check <= upto {
			counts[check-1]++
		}
	}
	return counts
}

// catalogue is check 1: the file has exactly one node of type rs:Catalogue, which states
// exactly one rs:orderPredicate and exactly one rs:orderDatatype, each an IRI. It returns
// the catalogue node and the text of its orderDatatype.
func (g *rollsetGraph) catalogue() (int, string, bool) {
	nodes := g.nodesOf("Catalogue")
	if len(nodes) != 1 {
		return 0, "", false
	}
	if _, ok := g.single(nodes[0], "orderPredicate"); !ok {
		return 0, "", false
	}
	datatype, ok := g.single(nodes[0], "orderDatatype")
	if !ok {
		return 0, "", false
	}
	return nodes[0], g.pool.term(datatype).text, true
}

// firstFailure returns the first of checks 2 to 6 that the member fails, or 0 when it passes
// them all (PF-rollset section 3). ordinals holds the members that pass check 2.
func (g *rollsetGraph) firstFailure(member int, ordinals map[int]uint64, seen map[uint64]int, memberSet map[int]bool, orderDatatype string) int {
	k, ok := ordinals[member]
	if !ok {
		return 2
	}
	if k < 1 || k > uint64(len(memberSet)) || seen[k] != 1 {
		return 3
	}
	predecessor := g.objects(member, rollset("predecessor"))
	if k == 1 {
		if len(predecessor) != 0 {
			return 4
		}
	} else if len(predecessor) != 1 || !g.isOrdinal(memberSet, predecessor[0], k-1) {
		return 4
	}
	digest := g.objects(member, rollset("contentDigest"))
	if g.binds(member) == "content" {
		if len(digest) != 1 {
			return 5
		}
		if _, ok := g.value(digest[0], filesOctets); !ok {
			return 5
		}
	} else if len(digest) != 0 {
		return 5
	}
	for _, name := range []string{"orderMin", "orderMax"} {
		datatype, ok := g.datatype(g.objects(member, rollset(name))[0])
		if !ok || datatype != orderDatatype {
			return 6
		}
	}
	return 0
}

// isOrdinal reports whether node is a member that states exactly one ordinal of the value.
func (g *rollsetGraph) isOrdinal(memberSet map[int]bool, node int, ordinal uint64) bool {
	if !memberSet[node] {
		return false
	}
	found, ok := g.one(node, "ordinal", valueUnsigned)
	return ok && found.magnitude == ordinal
}

// checkRollsetProfile runs the checks 1 to upto of the profile rollset (PF-rollset, section
// 3) over the fold of the whole file. Each failing check is one finding at the last segment
// that declares the profile.
func (b *resultBuild) checkRollsetProfile(upto uint64) []profileFound {
	declaring := b.declaringSegments(ProfileRollset)
	if b.content == nil || b.content.file == nil || len(declaring) == 0 {
		return nil
	}
	var out []profileFound
	for i, count := range newRollsetGraph(b.content.file).rollsetFailures(upto) {
		if count != 0 {
			out = append(out, profileFound{declaring[len(declaring)-1], profileViolation(ProfileRollset, uint64(i+1), nil, &count)})
		}
	}
	return out
}
