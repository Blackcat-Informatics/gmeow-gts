// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"slices"
)

// containerChecks is the number of checks of the profile container (PF-container, section 1).
const containerChecks = 17

// The checks that the profile runs apart from the ordinary run over the whole file.
const (
	containerCanonicalClaim uint64 = 14
	containerLateChecks     uint64 = 15
)

// containerNamespace is the namespace of the vocabulary of PF-container (section 3).
const containerNamespace = "https://w3id.org/gts/pf/container#"

// valueBoolean is the kind of typed value that a truth literal has (P3 section 1.5).
const valueBoolean uint64 = 1

// containerAny is no upper bound on the number of statements of a property.
const containerAny = int(^uint(0) >> 1)

// containerRange is the range of the objects of a property (PF-container 3.3 and 3.4).
type containerRange uint8

const (
	rangeIRI containerRange = iota
	rangeNode
	rangeExport
	rangeKind
	rangeTime
	rangeTruth
	rangeCount
	rangeOctets
)

// containerProperty is a property as the checks judge it: its term (absentTerm when the fold
// holds none), the least and the greatest number of its statements on one subject and the
// range of its objects.
type containerProperty struct {
	predicate, least, most int
	objects                containerRange
}

// containerArchive is what the checks read of the file: the default graph, the visible lines
// and bindings, the exports and the observations.
type containerArchive struct {
	*rollsetGraph
	fold         *contentFold
	exports      []int
	exportSet    map[int]struct{}
	observations []int
	observeSet   map[int]struct{}
	lines        []lineRow
	bindings     map[int][]referent

	previousExport, root, export, resource, kind, lastModified, mediaType, entityTag int
	graphName, status, auxiliaryFor, relationType, contains, parent                  int
	kinds                                                                            [5]int
	exportProperties                                                                 []containerProperty
	observationProperties                                                            []containerProperty
}

// containerIRI returns the term of the vocabulary IRI name, or absentTerm.
func (g *rollsetGraph) containerIRI(name string) int {
	if id, ok := g.termOf(containerNamespace + name); ok {
		return id
	}
	return absentTerm
}

func newContainerArchive(fold *contentFold) *containerArchive {
	a := &containerArchive{rollsetGraph: newRollsetGraph(fold), fold: fold, bindings: make(map[int][]referent)}
	a.exportSet, a.observeSet = make(map[int]struct{}), make(map[int]struct{})
	typeID, hasType := a.termOf(rdfNamespace + "type")
	for _, class := range [...]struct {
		name string
		set  map[int]struct{}
		list *[]int
	}{{"Export", a.exportSet, &a.exports}, {"Observation", a.observeSet, &a.observations}} {
		classID := a.containerIRI(class.name)
		if !hasType || classID == absentTerm {
			continue
		}
		for node, predicates := range a.out {
			if slices.Contains(predicates[typeID], classID) {
				class.set[node] = struct{}{}
				*class.list = append(*class.list, node)
			}
		}
		slices.Sort(*class.list)
	}
	for _, row := range fold.graph.lines.lines {
		if _, hidden := fold.records.hiddenLines[row]; !hidden {
			a.lines = append(a.lines, row)
		}
	}
	for _, binding := range fold.records.bindings {
		if _, hidden := fold.records.hiddenBindings[binding]; !hidden && !binding.term.ground {
			a.bindings[binding.term.index] = append(a.bindings[binding.term.index], binding.referent)
		}
	}
	term := a.containerIRI
	a.previousExport, a.root, a.export, a.resource, a.kind = term("previousExport"), term("root"), term("export"), term("resource"), term("kind")
	a.lastModified, a.mediaType, a.entityTag = term("lastModified"), term("mediaType"), term("entityTag")
	a.graphName, a.status, a.auxiliaryFor = term("graph"), term("status"), term("auxiliaryFor")
	a.relationType, a.contains, a.parent = term("relationType"), term("contains"), term("parent")
	a.kinds = [5]int{term("RdfResource"), term("NonRdfResource"), term("ContainerResource"), term("Unreadable"), term("Absent")}
	a.exportProperties = []containerProperty{
		{a.previousExport, 0, 1, rangeExport},
		{a.root, 1, 1, rangeIRI},
		{term("retrievedBy"), 1, 1, rangeIRI},
		{term("exportedAt"), 1, 1, rangeTime},
		{term("complete"), 1, 1, rangeTruth},
	}
	// relationType is judged beside auxiliaryFor; its number is not fixed alone.
	a.observationProperties = []containerProperty{
		{a.export, 1, 1, rangeExport},
		{a.resource, 1, 1, rangeIRI},
		{term("retrievedIri"), 0, 1, rangeIRI},
		{a.kind, 1, 1, rangeKind},
		{term("retrievedAt"), 1, 1, rangeTime},
		{a.lastModified, 0, 1, rangeTime},
		{a.mediaType, 0, 1, rangeOctets},
		{a.entityTag, 0, 1, rangeOctets},
		{a.graphName, 0, 1, rangeNode},
		{a.status, 0, 1, rangeCount},
		{a.auxiliaryFor, 0, 1, rangeIRI},
		{a.contains, 0, containerAny, rangeIRI},
		{a.parent, 0, 1, rangeIRI},
		{term("managedPredicate"), 0, containerAny, rangeIRI},
	}
	return a
}

// objectsOf lists the objects of the statements of node with the predicate, none for an
// absent predicate.
func (a *containerArchive) objectsOf(node, predicate int) []int {
	if predicate == absentTerm {
		return nil
	}
	return a.out[node][predicate]
}

// one returns the object of the only statement of the predicate, or absentTerm.
func (a *containerArchive) one(node, predicate int) int {
	if found := a.objectsOf(node, predicate); len(found) == 1 {
		return found[0]
	}
	return absentTerm
}

func (a *containerArchive) kindOf(id int) termKind { return a.pool.term(id).kind }

// inRange reports whether object is in the range (PF-container 3.2 to 3.4): the forms of a
// literal are judged by the pairs of VALUES and never by a lexical form (PF-container-11).
func (a *containerArchive) inRange(object int, objects containerRange) bool {
	iri := a.kindOf(object) == termIRI
	value := a.values[object]
	_, typed := a.values[object]
	switch objects {
	case rangeIRI:
		return iri
	case rangeNode:
		return iri || a.kindOf(object) == termBlank
	case rangeExport:
		_, isExport := a.exportSet[object]
		return iri && isExport
	case rangeKind:
		return slices.Contains(a.kinds[:], object)
	case rangeTime:
		return typed && value.kind == valueTime
	case rangeTruth:
		return typed && value.kind == valueBoolean
	case rangeCount:
		return typed && value.kind == valueUnsigned
	default:
		return typed && value.kind == filesOctets && len(value.octets) > 0
	}
}

// holds reports whether the statements of subject with each property are in the number and the
// range that the property states.
func (a *containerArchive) holds(subject int, properties []containerProperty) bool {
	for _, property := range properties {
		objects := a.objectsOf(subject, property.predicate)
		if len(objects) < property.least || len(objects) > property.most {
			return false
		}
		for _, object := range objects {
			if !a.inRange(object, property.objects) {
				return false
			}
		}
	}
	return true
}

// observationsOf lists the observations of the export: the terms O with the visible statement
// (O, c:export, X).
func (a *containerArchive) observationsOf(export int) []int {
	var found []int
	if a.export == absentTerm {
		return nil
	}
	for subject, predicates := range a.out {
		if slices.Contains(predicates[a.export], export) {
			found = append(found, subject)
		}
	}
	slices.Sort(found)
	return found
}

// exportState is check 2: the exports that have not exactly one visible binding, or whose
// binding is not a state referent.
func (a *containerArchive) exportState() uint64 {
	var failed uint64
	for _, export := range a.exports {
		if bound := a.bindings[export]; len(bound) != 1 || bound[0].kind != referentState {
			failed++
		}
	}
	return failed
}

// chain is check 3: the place of each export in chain order when the exports form one chain, or
// nil. One first export lacks c:previousExport, no export is the c:previousExport of more than
// one export, and following c:previousExport from each export reaches the first export.
func (a *containerArchive) chain() map[int]int {
	first := absentTerm
	for _, export := range a.exports {
		if len(a.objectsOf(export, a.previousExport)) == 0 {
			if first != absentTerm {
				return nil
			}
			first = export
		}
	}
	if first == absentTerm {
		return nil
	}
	named := make(map[int]int)
	for _, export := range a.exports {
		for _, earlier := range a.objectsOf(export, a.previousExport) {
			named[earlier]++
			if named[earlier] > 1 {
				return nil
			}
		}
	}
	places := make(map[int]int, len(a.exports))
	for _, export := range a.exports {
		walked := []int{export}
		for at := export; at != first; {
			earlier := a.objectsOf(at, a.previousExport)
			if len(earlier) != 1 || !a.isExport(earlier[0]) || slices.Contains(walked, earlier[0]) {
				return nil
			}
			walked = append(walked, earlier[0])
			at = earlier[0]
		}
		places[export] = len(walked) - 1
	}
	return places
}

func (a *containerArchive) isExport(id int) bool {
	_, ok := a.exportSet[id]
	return ok
}

// exportFailures is check 4: the exports that are not an IRI, or that state a property of 3.3
// in another number than 3.3 states or with an object outside its range.
func (a *containerArchive) exportFailures() uint64 {
	var failed uint64
	for _, export := range a.exports {
		if a.kindOf(export) != termIRI || !a.holds(export, a.exportProperties) {
			failed++
		}
	}
	return failed
}

// hasAny reports whether the subject states one of the predicates.
func (a *containerArchive) hasAny(subject int, predicates []containerProperty, extra int) bool {
	for _, property := range predicates {
		if len(a.objectsOf(subject, property.predicate)) != 0 {
			return true
		}
	}
	return len(a.objectsOf(subject, extra)) != 0
}

// observationFailures is check 5: the subjects that are an observation stating a property of 3.4
// in another number than 3.4 states or with an object outside its range, or that state a
// property of 3.3 or 3.4 without being of its class.
func (a *containerArchive) observationFailures() uint64 {
	var failed uint64
	for subject := range a.out {
		_, observation := a.observeSet[subject]
		bad := false
		if observation {
			auxiliary := a.objectsOf(subject, a.auxiliaryFor)
			relation := a.objectsOf(subject, a.relationType)
			bad = !a.holds(subject, a.observationProperties) || len(relation) != btoi(len(auxiliary) != 0) ||
				slices.ContainsFunc(relation, func(object int) bool { return !a.inRange(object, rangeOctets) })
		} else if a.hasAny(subject, a.observationProperties, a.relationType) {
			bad = true
		}
		if !bad && !a.isExport(subject) && a.hasAny(subject, a.exportProperties, absentTerm) {
			bad = true
		}
		if bad {
			failed++
		}
	}
	return failed
}

func btoi(value bool) int {
	if value {
		return 1
	}
	return 0
}

// observationDuplicate is check 6: the observations whose c:resource objects and c:export
// objects are those of another observation.
func (a *containerArchive) observationDuplicate() uint64 {
	type pair struct{ resources, exports string }
	encode := func(ids []int) string {
		sorted := slices.Clone(ids)
		slices.Sort(sorted)
		sorted = slices.Compact(sorted)
		out := make([]byte, 0, 8*len(sorted))
		for _, id := range sorted {
			out = append(out, byte(id), byte(id>>8), byte(id>>16), byte(id>>24), byte(id>>32), byte(id>>40), byte(id>>48), byte(id>>56))
		}
		return string(out)
	}
	byPair := make(map[pair][]int)
	for _, observation := range a.observations {
		resources, exports := a.objectsOf(observation, a.resource), a.objectsOf(observation, a.export)
		if len(resources) != 0 && len(exports) != 0 {
			key := pair{encode(resources), encode(exports)}
			byPair[key] = append(byPair[key], observation)
		}
	}
	var duplicated uint64
	for _, observations := range byPair {
		if len(observations) > 1 {
			duplicated += uint64(len(observations))
		}
	}
	return duplicated
}

// kindContent is check 7: the observations with one kind, one of the five, whose content
// differs from the row of its kind in 3.5.
func (a *containerArchive) kindContent() uint64 {
	var failed uint64
	for _, observation := range a.observations {
		kind := a.one(observation, a.kind)
		if kind == absentTerm || !slices.Contains(a.kinds[:], kind) {
			continue
		}
		count := func(predicate int) int { return len(a.objectsOf(observation, predicate)) }
		bound := a.bindings[observation]
		blob := len(bound) == 1 && bound[0].kind == referentBlob
		var holds bool
		switch kind {
		case a.kinds[0]:
			holds = count(a.graphName) == 1 && len(bound) == 0 && count(a.status) == 0 && count(a.contains) == 0
		case a.kinds[1]:
			holds = count(a.graphName) == 0 && blob && count(a.status) == 0 && count(a.contains) == 0 && count(a.mediaType) > 0
		case a.kinds[2]:
			holds = count(a.graphName) <= 1 && len(bound) == 0 && count(a.status) == 0
		case a.kinds[3]:
			holds = count(a.graphName) == 0 && len(bound) == 0 && count(a.status) <= 1 && count(a.contains) == 0
		default:
			holds = count(a.graphName) == 0 && len(bound) == 0 && count(a.status) == 0 && count(a.contains) == 0 &&
				count(a.mediaType) == 0 && count(a.entityTag) == 0 && count(a.lastModified) == 0
		}
		if !holds {
			failed++
		}
	}
	return failed
}

// graphNames lists the c:graph objects of the observations, each with the observations that
// name it.
func (a *containerArchive) graphNames() map[int][]int {
	names := make(map[int][]int)
	for _, observation := range a.observations {
		for _, name := range a.objectsOf(observation, a.graphName) {
			if !slices.Contains(names[name], observation) {
				names[name] = append(names[name], observation)
			}
		}
	}
	return names
}

// graphShared is check 8: the observations whose c:graph object is the c:graph object of
// another observation.
func (a *containerArchive) graphShared() uint64 {
	shared := make(map[int]struct{})
	for _, observations := range a.graphNames() {
		if len(observations) > 1 {
			for _, observation := range observations {
				shared[observation] = struct{}{}
			}
		}
	}
	return uint64(len(shared))
}

// lineGraph returns the name of the graph that carries the line: the graph slot of a row, and
// the name of an empty graph.
func lineGraph(row lineRow) (int, bool) {
	if row.kind == rowEmptyGraph {
		return row.a, true
	}
	return row.graph, row.hasGraph
}

// graphOrphan is check 9: the named graphs of the visible dataset that are the c:graph of no
// observation.
func (a *containerArchive) graphOrphan() uint64 {
	named := a.graphNames()
	orphans := make(map[int]struct{})
	for _, row := range a.lines {
		if name, ok := lineGraph(row); ok {
			if _, isNamed := named[name]; !isNamed {
				orphans[name] = struct{}{}
			}
		}
	}
	return uint64(len(orphans))
}

// slots lists the terms that the line names, the graph slot included.
func (row lineRow) slots() []int {
	var terms []int
	switch row.kind {
	case rowQuad, rowAnnotation:
		terms = []int{row.a, row.b, row.c}
	case rowReifierBinding:
		terms = []int{row.a, row.b}
	default:
		return []int{row.a}
	}
	if row.hasGraph {
		terms = append(terms, row.graph)
	}
	return terms
}

// blanks adds the blank nodes that occur in slot, at any depth of a triple term.
func (a *containerArchive) blanks(slot int, found map[int]struct{}) {
	pending := []int{slot}
	for len(pending) > 0 {
		term := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch pooled := a.pool.term(term); pooled.kind {
		case termBlank:
			found[term] = struct{}{}
		case termTriple:
			pending = append(pending, pooled.parts[:]...)
		}
	}
}

// blankShared is check 10: the blank nodes that occur in a line of a graph named by an
// observation and in a line that is not of that graph, other than the default-graph line
// (O, c:graph, b) by which an observation names the graph b.
func (a *containerArchive) blankShared() uint64 {
	named := a.graphNames()
	type place struct {
		name  int
		named bool
	}
	graphs := make(map[int]map[place]struct{})
	for _, row := range a.lines {
		found := make(map[int]struct{})
		for _, slot := range row.slots() {
			a.blanks(slot, found)
		}
		excepted := absentTerm
		if _, observation := a.observeSet[row.a]; row.kind == rowQuad && !row.hasGraph && row.b == a.graphName && observation &&
			a.kindOf(row.c) == termBlank {
			excepted = row.c
		}
		name, ok := lineGraph(row)
		for blank := range found {
			if blank == excepted {
				continue
			}
			if graphs[blank] == nil {
				graphs[blank] = make(map[place]struct{})
			}
			graphs[blank][place{name, ok}] = struct{}{}
		}
	}
	var shared uint64
	for _, places := range graphs {
		if len(places) < 2 {
			continue
		}
		for held := range places {
			if _, isNamed := named[held.name]; held.named && isNamed {
				shared++
				break
			}
		}
	}
	return shared
}

// current is checks 11 to 13 when the current state is defined (PF-container section 2, THE
// CURRENT STATE): the number of current observations of live resources that fail each.
func (a *containerArchive) current(chain map[int]int) [3]uint64 {
	type held struct{ place, observation int }
	byResource := make(map[int]held)
	for _, observation := range a.observations {
		resource := a.one(observation, a.resource)
		place, inChain := chain[a.one(observation, a.export)]
		if resource == absentTerm || !inChain {
			continue
		}
		if current, ok := byResource[resource]; !ok || place > current.place {
			byResource[resource] = held{place, observation}
		}
	}
	live := func(resource int) bool {
		current, ok := byResource[resource]
		return ok && a.one(current.observation, a.kind) != a.kinds[4]
	}
	objects := func(resource, predicate int) []int {
		if current, ok := byResource[resource]; ok {
			return a.objectsOf(current.observation, predicate)
		}
		return nil
	}
	var lives []int
	for resource := range byResource {
		if live(resource) {
			lives = append(lives, resource)
		}
	}
	slices.Sort(lives)
	var danglingAuxiliary, danglingContainment, outside uint64
	for _, resource := range lives {
		if slices.ContainsFunc(objects(resource, a.auxiliaryFor), func(named int) bool { return !live(named) }) {
			danglingAuxiliary++
		}
		if slices.ContainsFunc(objects(resource, a.contains), func(member int) bool { _, ok := byResource[member]; return !ok }) {
			danglingContainment++
		}
	}
	// The reachable resources: the roots of the latest export, closed under containment, and
	// under c:parent and c:auxiliaryFor from a live resource.
	latest, latestPlace := absentTerm, -1
	for export, place := range chain {
		if place > latestPlace {
			latest, latestPlace = export, place
		}
	}
	reachable := make(map[int]struct{})
	if latest != absentTerm {
		for _, root := range a.objectsOf(latest, a.root) {
			reachable[root] = struct{}{}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, resource := range lives {
			if _, done := reachable[resource]; done {
				continue
			}
			reached := false
			for holder := range reachable {
				if slices.Contains(objects(holder, a.contains), resource) {
					reached = true
					break
				}
			}
			for _, predicate := range [...]int{a.parent, a.auxiliaryFor} {
				for _, named := range objects(resource, predicate) {
					if _, ok := reachable[named]; ok {
						reached = true
					}
				}
			}
			if reached {
				reachable[resource] = struct{}{}
				changed = true
			}
		}
	}
	for _, resource := range lives {
		if _, ok := reachable[resource]; !ok {
			outside++
		}
	}
	return [3]uint64{danglingAuxiliary, danglingContainment, outside}
}

// containerState is the fold of a graph state (P3 section 7.2) as checks 15 to 17 compare with
// it: its lines and bindings, hidden or visible, and its terms by value.
type containerState struct {
	fold       *contentFold
	lines      map[lineRow]struct{}
	translated map[int]int
}

func newContainerState(fold *contentFold) *containerState {
	lines := make(map[lineRow]struct{}, len(fold.graph.lines.lines))
	for _, row := range fold.graph.lines.lines {
		row.count = 0
		lines[row] = struct{}{}
	}
	return &containerState{fold: fold, lines: lines, translated: make(map[int]int)}
}

// translate returns the identifier in the state of the term of the fold of the file, compared as
// a typed value: a blank node is the node of the same pair of segment ordinal and label
// (PF-container-13). It returns absentTerm when the state holds no such term.
func (s *containerState) translate(file *termPool, id int) int {
	if held, ok := s.translated[id]; ok {
		return held
	}
	term := file.term(id)
	result := absentTerm
	if term.kind == termTriple {
		for index, part := range term.parts {
			if term.parts[index] = s.translate(file, part); term.parts[index] == absentTerm {
				s.translated[id] = absentTerm
				return absentTerm
			}
		}
	}
	if local, ok := s.fold.graph.pool.lookup(term); ok {
		result = local
	}
	s.translated[id] = result
	return result
}

// holdsLine reports whether the line of the fold of the file is a line of the fold of the state.
func (s *containerState) holdsLine(file *termPool, row lineRow) bool {
	local := lineRow{kind: row.kind, hasGraph: row.hasGraph}
	slots := [...]struct {
		from int
		to   *int
	}{{row.a, &local.a}, {row.b, &local.b}, {row.c, &local.c}, {row.graph, &local.graph}}
	use := [...]bool{true, row.kind != rowEmptyGraph, row.kind == rowQuad || row.kind == rowAnnotation, row.hasGraph && row.kind != rowEmptyGraph}
	for index, slot := range slots {
		if !use[index] {
			continue
		}
		if *slot.to = s.translate(file, slot.from); *slot.to == absentTerm {
			return false
		}
	}
	_, ok := s.lines[local]
	return ok
}

// late judges checks 15 to 17: for each export whose state referent resolves, the observations
// of the export whose lines (15), graph lines (16) or blob binding (17) are not of the fold of
// the state (PF-container-13).
func (a *containerArchive) late(states map[Digest]*contentFold) [3]uint64 {
	held := make(map[Digest]*containerState)
	var failed [3]map[int]struct{}
	for index := range failed {
		failed[index] = make(map[int]struct{})
	}
	file := a.pool
	for _, export := range a.exports {
		for _, bound := range a.bindings[export] {
			fold := states[bound.digest]
			if bound.kind != referentState || fold == nil {
				continue
			}
			state := held[bound.digest]
			if state == nil {
				state = newContainerState(fold)
				held[bound.digest] = state
			}
			for _, observation := range a.observationsOf(export) {
				if a.observationLate(observation, state) {
					failed[0][observation] = struct{}{}
				}
				if a.graphLate(observation, state) {
					failed[1][observation] = struct{}{}
				}
				if a.blobLate(observation, state, file) {
					failed[2][observation] = struct{}{}
				}
			}
		}
	}
	return [3]uint64{uint64(len(failed[0])), uint64(len(failed[1])), uint64(len(failed[2]))}
}

// tripleSubject returns the subject of the triple term, or absentTerm.
func (a *containerArchive) tripleSubject(triple int) int {
	if term := a.pool.term(triple); term.kind == termTriple {
		return term.parts[0]
	}
	return absentTerm
}

// observationLate is check 15 of the observation: a line of its content (PF-container section
// 2, (a)) that is not a line of the fold of the state.
func (a *containerArchive) observationLate(observation int, state *containerState) bool {
	reifiers := make(map[int]struct{})
	for _, row := range a.lines {
		if row.kind == rowReifierBinding && !row.hasGraph && a.tripleSubject(row.b) == observation {
			reifiers[row.a] = struct{}{}
		}
	}
	for _, row := range a.lines {
		part := false
		switch row.kind {
		case rowQuad:
			part = !row.hasGraph && row.a == observation
		case rowReifierBinding:
			part = !row.hasGraph && a.tripleSubject(row.b) == observation
		case rowAnnotation:
			_, part = reifiers[row.a]
			part = part && !row.hasGraph
		}
		if part && !state.holdsLine(a.pool, row) {
			return true
		}
	}
	return false
}

// graphLate is check 16 of the observation: a visible line that carries the name of its graph,
// or the empty_graph line of that name, that is not a line of the fold of the state.
func (a *containerArchive) graphLate(observation int, state *containerState) bool {
	names := a.objectsOf(observation, a.graphName)
	for _, row := range a.lines {
		if name, ok := lineGraph(row); ok && slices.Contains(names, name) && !state.holdsLine(a.pool, row) {
			return true
		}
	}
	return false
}

// sameEntry reports whether two entries of a blob set are equal in every field (P4 section 5).
func sameEntry(left, right blobEntry) bool {
	return left.present() == right.present() && left.length == right.length && slices.Equal(left.mediaTypes, right.mediaTypes)
}

func blobEntryOf(fold *contentFold, name blobRef) (blobEntry, bool) {
	at := slices.IndexFunc(fold.blobs.entries, func(entry blobEntry) bool { return entry.name == name })
	if at < 0 {
		return blobEntry{}, false
	}
	return fold.blobs.entries[at], true
}

// blobLate is check 17 of the observation: a visible binding of it to a blob N that is not a
// binding of the fold of the state, or whose entry is not in the blob set of the state, differs
// there from the entry of the file, or is present and INCOMPLETE there (P4 section 6).
func (a *containerArchive) blobLate(observation int, state *containerState, file *termPool) bool {
	local := state.translate(file, observation)
	for _, bound := range a.bindings[observation] {
		if bound.kind != referentBlob {
			continue
		}
		name := blobRef{bound.algorithm, bound.digest}
		stateEntry, held := blobEntryOf(state.fold, name)
		if !held {
			return true
		}
		inState := local != absentTerm && slices.ContainsFunc(state.fold.records.bindings, func(binding resolvedBinding) bool {
			return !binding.term.ground && binding.term.index == local && binding.referent == bound
		})
		fileEntry, inFile := blobEntryOf(a.fold, name)
		if !inState || !inFile || !sameEntry(stateEntry, fileEntry) || stateEntry.present() && stateEntry.state == blobIncomplete {
			return true
		}
	}
	return false
}

// suppressFrames is check 1: the items of the file that pass the envelope test with frame type
// suppress and the inner frames of that type opened from a sealed frame (P8, "The inner frame"),
// in the segments whose opener is readable.
func (b *resultBuild) suppressFrames() uint64 {
	var count uint64
	for index, segment := range b.wire.Segments {
		if segment.headerOutcome() != openerReadable {
			continue
		}
		for position, item := range segment.Items {
			if position > 0 && item.Frame != nil && envelopeHolds(item.Frame) && item.Frame.Type == suppressType {
				count++
			}
		}
		for _, inner := range b.openedSealed(index).inner {
			if inner != nil && inner.Type == suppressType {
				count++
			}
		}
	}
	return count
}

// checkContainerProfile runs the checks 1 to upto of the profile container (PF-container,
// section 6): check 14 for each segment that declares it, and the others once over the fold of
// the whole file, at the last segment that declares it, each with the number of items that its
// condition names.
func (b *resultBuild) checkContainerProfile(upto uint64) []profileFound {
	declaring := b.declaringSegments(ProfileContainer)
	if len(declaring) == 0 {
		return nil
	}
	var out []profileFound
	if upto >= containerCanonicalClaim {
		for _, index := range declaring {
			if b.wire.Segments[index].Opener.Canonical != 0 {
				out = append(out, profileFound{index, profileViolation(ProfileContainer, containerCanonicalClaim, nil, nil)})
			}
		}
	}
	if b.content == nil || b.content.file == nil {
		return out
	}
	archive := newContainerArchive(b.content.file)
	chain := archive.chain()
	exportFailures, observationFailures, duplicates := archive.exportFailures(), archive.observationFailures(), archive.observationDuplicate()
	var current [3]uint64
	if chain != nil && exportFailures == 0 && observationFailures == 0 && duplicates == 0 {
		current = archive.current(chain)
	}
	var late [3]uint64
	if upto >= containerLateChecks {
		states := make(map[Digest]*contentFold, len(b.content.states))
		for _, state := range b.content.states {
			states[state.identifier] = state.fold
		}
		late = archive.late(states)
	}
	reporting := declaring[len(declaring)-1]
	for check := uint64(1); check <= min(upto, containerChecks); check++ {
		var failed uint64
		switch check {
		case 1:
			failed = b.suppressFrames()
		case 2:
			failed = archive.exportState()
		case 3:
			if chain == nil {
				failed = uint64(max(len(archive.exports), 1))
			}
		case 4:
			failed = exportFailures
		case 5:
			failed = observationFailures
		case 6:
			failed = duplicates
		case 7:
			failed = archive.kindContent()
		case 8:
			failed = archive.graphShared()
		case 9:
			failed = archive.graphOrphan()
		case 10:
			failed = archive.blankShared()
		case 11:
			failed = current[0]
		case 12:
			failed = current[1]
		case 13:
			failed = current[2]
		case containerCanonicalClaim:
			continue
		case 15:
			failed = late[0]
		case 16:
			failed = late[1]
		case 17:
			failed = late[2]
		default:
			panic("gts: container check outside the counts of its checks")
		}
		if failed > 0 {
			out = append(out, profileFound{reporting, profileViolation(ProfileContainer, check, nil, &failed)})
		}
	}
	return out
}
