// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"slices"
)

// The checks of the profile container (PF-container, section 1).
const (
	containerSuppressFrame uint64 = 1 + iota
	containerExportState
	containerExportChain
	containerExportProperties
	containerObservationProperties
	containerObservationDuplicate
	containerKindContent
	containerGraphShared
	containerGraphOrphan
	containerBlankShared
	containerDanglingAuxiliary
	containerDanglingContainment
	containerOutsideRoot
	containerCanonicalClaim
	containerObservationLate
	containerGraphLate
	containerBlobLate
)

const containerNamespace = "https://w3id.org/gts/pf/container#"

var (
	containerKinds = []string{"RdfResource", "NonRdfResource", "ContainerResource", "Unreadable", "Absent"}
	containerNames = []string{
		"Export", "Observation", "previousExport", "root", "retrievedBy", "exportedAt", "complete", "export",
		"resource", "retrievedIri", "kind", "retrievedAt", "lastModified", "mediaType", "entityTag", "graph",
		"status", "auxiliaryFor", "relationType", "contains", "parent", "managedPredicate",
	}
	// containerExportProps and containerObservationProps are the properties of
	// PF-container sections 3.3 and 3.4.
	containerExportProps = []string{"previousExport", "root", "retrievedBy", "exportedAt", "complete"}
	containerObsProps    = []string{
		"export", "resource", "retrievedIri", "kind", "retrievedAt", "lastModified", "mediaType", "entityTag",
		"graph", "status", "auxiliaryFor", "relationType", "contains", "parent", "managedPredicate",
	}
)

// containerFold is the visible dataset of the fold read as a container archive
// (PF-container, section 2).
type containerFold struct {
	*datasetView
	build *resultBuild
	id    map[string]int
	typ   int
	// exports and observations are the terms of the classes, ascending.
	exports      []int
	observations []int
	isExport     map[int]bool
	isObs        map[int]bool
	// current is the current observation of each resource when checks 3 to 6 hold;
	// chain is the place of each export in chain order.
	chain   map[int]int
	current map[int]int
}

func (c *containerFold) term(name string) int {
	if id, ok := c.id[name]; ok {
		return id
	}
	return -1
}

func (c *containerFold) iriText(term int) string { return c.pool.term(term).text }

func newContainerFold(b *resultBuild, view *datasetView) *containerFold {
	c := &containerFold{
		datasetView: view, build: b, id: view.iris(containerNamespace, slices.Concat(containerKinds, containerNames)...),
		typ: view.iri(rdfNamespace + "type"), isExport: make(map[int]bool), isObs: make(map[int]bool),
	}
	if c.typ >= 0 {
		if class := c.term("Export"); class >= 0 {
			c.exports = view.subjectsOf(c.typ, class)
		}
		if class := c.term("Observation"); class >= 0 {
			c.observations = view.subjectsOf(c.typ, class)
		}
	}
	for _, e := range c.exports {
		c.isExport[e] = true
	}
	for _, o := range c.observations {
		c.isObs[o] = true
	}
	return c
}

// checkContainer runs the checks 1 to upto of the profile container. Checks 1 to 13 and
// 15 to 17 judge the visible dataset of the fold of the file once, and are reported in
// the last segment that declares the profile; check 14 is judged for each declaring
// segment and reported in it (PF-container, section 6).
func (b *resultBuild) checkContainer(upto uint64) []profileFound {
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
	report := declaring[len(declaring)-1]
	add := func(check uint64, count int) {
		if check <= upto && count > 0 {
			out = append(out, profileFound{report, profileViolation(ProfileContainer, check, nil, uintPointer(uint64(count)))})
		}
	}
	add(containerSuppressFrame, b.suppressItems())
	view := b.fileView()
	if view == nil {
		return out
	}
	c := newContainerFold(b, view)
	add(containerExportState, c.exportState())
	chainBroken := c.exportChain()
	add(containerExportChain, chainBroken)
	add(containerExportProperties, c.exportProperties())
	propertiesBroken := c.observationProperties()
	add(containerObservationProperties, propertiesBroken)
	duplicates := c.observationDuplicate()
	add(containerObservationDuplicate, duplicates)
	add(containerKindContent, c.kindContent())
	add(containerGraphShared, c.graphShared())
	add(containerGraphOrphan, c.graphOrphan())
	add(containerBlankShared, c.blankShared())
	if chainBroken == 0 && propertiesBroken == 0 && duplicates == 0 {
		c.buildCurrent()
		add(containerDanglingAuxiliary, c.danglingAuxiliary())
		add(containerDanglingContainment, c.danglingContainment())
		add(containerOutsideRoot, c.outsideRoot())
	}
	late := c.lateContent()
	add(containerObservationLate, late[0])
	add(containerGraphLate, late[1])
	add(containerBlobLate, late[2])
	return out
}

// suppressItems is check 1: the items of the file that pass the envelope test with the
// frame type suppress, and the inner frames of that type that a sealed frame opened to.
func (b *resultBuild) suppressItems() int {
	count := 0
	for index, s := range b.wire.Segments {
		opened := b.openedSealed(index)
		for position, item := range s.Items {
			frame := item.Frame
			if frame == nil || !envelopeHolds(frame) {
				continue
			}
			if frame.Type == suppressFrameType {
				count++
			} else if inner := opened.inner[position]; inner != nil && inner.Type == suppressFrameType {
				count++
			}
		}
	}
	return count
}

// exportState is check 2: an export that has not exactly one visible binding, or whose
// binding is not a state referent.
func (c *containerFold) exportState() int {
	count := 0
	for _, e := range c.exports {
		if bindings := c.bindingsOf(e); len(bindings) != 1 || bindings[0].referent.kind != referentState {
			count++
		}
	}
	return count
}

// exportChain is check 3: the exports do not form one chain. It counts the exports, or
// 1 when there is none.
func (c *containerFold) exportChain() int {
	previous := c.term("previousExport")
	var firsts []int
	named := make(map[int]int)
	for _, e := range c.exports {
		prev := c.objects(e, previous)
		if len(prev) == 0 {
			firsts = append(firsts, e)
		}
		for _, p := range slices.Compact(slices.Sorted(slices.Values(prev))) {
			named[p]++
		}
	}
	broken := len(firsts) != 1
	for _, n := range named {
		broken = broken || n > 1
	}
	c.chain = make(map[int]int)
	for _, e := range c.exports {
		place, cur := 0, e
		seen := map[int]bool{e: true}
		for {
			prev := c.objects(cur, previous)
			if len(prev) == 0 {
				break
			}
			if len(prev) > 1 || !c.isExport[prev[0]] || seen[prev[0]] {
				broken = true
				break
			}
			cur = prev[0]
			seen[cur] = true
			place++
		}
		c.chain[e] = place
	}
	switch {
	case len(c.exports) == 0:
		return 1
	case broken:
		return len(c.exports)
	}
	return 0
}

// exportProperties is check 4: an export that is not an IRI, or has a property of
// 3.3 in another number than it states, or with an object outside its range.
func (c *containerFold) exportProperties() int {
	count := 0
	for _, e := range c.exports {
		bad := c.kindOf(e) != termIRI
		for _, name := range containerExportProps {
			objects := c.objects(e, c.term(name))
			want := 1
			if name == "previousExport" && len(objects) <= 1 {
				want = len(objects)
			}
			bad = bad || len(objects) != want
			for _, o := range objects {
				switch name {
				case "previousExport":
					bad = bad || !c.isExport[o] || c.kindOf(o) != termIRI
				case "root", "retrievedBy":
					bad = bad || c.kindOf(o) != termIRI
				case "exportedAt":
					bad = bad || !c.isTime(o)
				case "complete":
					_, ok := c.isTruth(o)
					bad = bad || !ok
				}
			}
		}
		if bad {
			count++
		}
	}
	return count
}

// observationRange reports whether the object of the observation property is in its
// range (PF-container, section 3.4).
func (c *containerFold) observationRange(name string, o int) bool {
	nonEmpty := func() bool { octets, ok := c.octets(o); return ok && len(octets) > 0 }
	switch name {
	case "export":
		return c.isExport[o] && c.kindOf(o) == termIRI
	case "resource", "retrievedIri", "auxiliaryFor", "contains", "parent", "managedPredicate":
		return c.kindOf(o) == termIRI
	case "kind":
		return slices.ContainsFunc(containerKinds, func(kind string) bool { return c.term(kind) == o })
	case "retrievedAt", "lastModified":
		return c.isTime(o)
	case "mediaType", "entityTag", "relationType":
		return nonEmpty()
	case "graph":
		return c.isNode(o)
	case "status":
		return c.isCount(o)
	}
	return false
}

// observationProperties is check 5: an observation with a property of 3.4 in another
// number than it states or with an object outside its range, or a property of 3.3 or
// 3.4 on a term that is not of its class.
func (c *containerFold) observationProperties() int {
	subjects := make(map[int]bool)
	for _, o := range c.observations {
		for _, name := range containerObsProps {
			objects := c.objects(o, c.term(name))
			var number bool
			switch name {
			case "export", "resource", "kind", "retrievedAt":
				number = len(objects) == 1
			case "relationType":
				number = len(objects) == len(c.objects(o, c.term("auxiliaryFor")))
				number = number && len(objects) <= 1
			case "contains", "managedPredicate":
				number = true
			default:
				number = len(objects) <= 1
			}
			if !number {
				subjects[o] = true
			}
			for _, object := range objects {
				if !c.observationRange(name, object) {
					subjects[o] = true
				}
			}
		}
	}
	for _, name := range containerExportProps {
		for _, s := range c.byPredicate[c.term(name)] {
			if !c.isExport[s.subject] {
				subjects[s.subject] = true
			}
		}
	}
	for _, name := range containerObsProps {
		for _, s := range c.byPredicate[c.term(name)] {
			if !c.isObs[s.subject] {
				subjects[s.subject] = true
			}
		}
	}
	return len(subjects)
}

// observationDuplicate is check 6: two observations with equal resource and equal
// export. It counts the observations that share such a pair; an observation with more
// or fewer than one of either has no pair and is judged by check 5.
func (c *containerFold) observationDuplicate() int {
	type pair struct{ resource, export int }
	holders := make(map[pair]map[int]bool)
	for _, o := range c.observations {
		resources, exports := c.objects(o, c.term("resource")), c.objects(o, c.term("export"))
		if len(resources) != 1 || len(exports) != 1 {
			continue
		}
		key := pair{resources[0], exports[0]}
		if holders[key] == nil {
			holders[key] = make(map[int]bool)
		}
		holders[key][o] = true
	}
	shared := make(map[int]bool)
	for _, who := range holders {
		if len(who) > 1 {
			for o := range who {
				shared[o] = true
			}
		}
	}
	return len(shared)
}

// kindName is the kind of an observation that has exactly one kind statement whose
// object is one of the five kind IRIs.
func (c *containerFold) kindName(o int) (string, bool) {
	kinds := c.objects(o, c.term("kind"))
	if len(kinds) != 1 {
		return "", false
	}
	for _, name := range containerKinds {
		if c.term(name) == kinds[0] {
			return name, true
		}
	}
	return "", false
}

// kindContent is check 7: an observation with one kind whose content differs from the
// row of its kind (PF-container, section 3.5).
func (c *containerFold) kindContent() int {
	count := 0
	for _, o := range c.observations {
		kind, ok := c.kindName(o)
		if !ok {
			continue
		}
		n := func(name string) int { return len(c.objects(o, c.term(name))) }
		var blobs, others int
		for _, binding := range c.bindingsOf(o) {
			if binding.referent.kind == referentBlob {
				blobs++
			} else {
				others++
			}
		}
		bad := others > 0
		switch kind {
		case "RdfResource":
			bad = bad || n("graph") != 1 || blobs != 0 || n("status") != 0 || n("contains") != 0
		case "NonRdfResource":
			bad = bad || n("graph") != 0 || blobs != 1 || n("status") != 0 || n("contains") != 0 || n("mediaType") == 0
		case "ContainerResource":
			bad = bad || n("graph") > 1 || blobs != 0 || n("status") != 0
		case "Unreadable":
			bad = bad || n("graph") != 0 || blobs != 0 || n("status") > 1 || n("contains") != 0
		case "Absent":
			bad = bad || n("graph") != 0 || blobs != 0 || n("status") != 0 || n("contains") != 0 ||
				n("mediaType") != 0 || n("entityTag") != 0 || n("lastModified") != 0
		}
		if bad {
			count++
		}
	}
	return count
}

// graphObjects maps each graph that an observation names with c:graph to the number of
// such observations.
func (c *containerFold) graphObjects() map[int]int {
	out := make(map[int]int)
	for _, o := range c.observations {
		for _, g := range slices.Compact(slices.Sorted(slices.Values(c.objects(o, c.term("graph"))))) {
			out[g]++
		}
	}
	return out
}

// graphShared is check 8: an observation whose graph object is the graph object of
// another observation.
func (c *containerFold) graphShared() int {
	named := c.graphObjects()
	count := 0
	for _, o := range c.observations {
		if slices.ContainsFunc(c.objects(o, c.term("graph")), func(g int) bool { return named[g] > 1 }) {
			count++
		}
	}
	return count
}

// lineGraph is the name of the graph that the visible line carries.
func lineGraph(line lineRow) (int, bool) {
	if line.kind == rowEmptyGraph {
		return line.a, true
	}
	return line.graph, line.hasGraph
}

// graphOrphan is check 9: a named graph of the visible dataset that is the c:graph of no
// observation.
func (c *containerFold) graphOrphan() int {
	named := c.graphObjects()
	graphs := make(map[int]bool)
	for _, line := range c.lines {
		if g, ok := lineGraph(line); ok {
			graphs[g] = true
		}
	}
	count := 0
	for g := range graphs {
		if named[g] == 0 {
			count++
		}
	}
	return count
}

// blanks adds the blank nodes that the term holds, at any depth of a triple term.
func (c *containerFold) blanks(term int, into map[int]bool) {
	t := c.pool.term(term)
	switch t.kind {
	case termBlank:
		into[term] = true
	case termTriple:
		for _, part := range t.parts {
			c.blanks(part, into)
		}
	}
}

// lineBlanks are the blank nodes of a line, in any slot.
func (c *containerFold) lineBlanks(line lineRow) map[int]bool {
	out := make(map[int]bool)
	slots := []int{line.a}
	switch line.kind {
	case rowQuad, rowAnnotation:
		slots = append(slots, line.b, line.c)
	case rowReifierBinding:
		slots = append(slots, line.b)
	}
	if line.hasGraph {
		slots = append(slots, line.graph)
	}
	for _, slot := range slots {
		c.blanks(slot, out)
	}
	return out
}

// blankShared is check 10: a blank node that occurs in a line of a graph that an
// observation names and also in a line that is not of that graph, other than a
// default-graph line (O, c:graph, b) by which an observation names the graph when b is
// its name.
func (c *containerFold) blankShared() int {
	named := c.graphObjects()
	type placed struct {
		line   lineRow
		blanks map[int]bool
	}
	lines := make([]placed, len(c.lines))
	inside := make(map[int]map[int]bool)
	for index, line := range c.lines {
		lines[index] = placed{line, c.lineBlanks(line)}
		if g, ok := lineGraph(line); ok && named[g] > 0 {
			for b := range lines[index].blanks {
				if inside[b] == nil {
					inside[b] = make(map[int]bool)
				}
				inside[b][g] = true
			}
		}
	}
	shared := make(map[int]bool)
	for _, p := range lines {
		g, ok := lineGraph(p.line)
		for b := range p.blanks {
			switch {
			case len(inside[b]) == 0:
			case ok && inside[b][g]:
				shared[b] = shared[b] || len(inside[b]) > 1
			case p.line.kind == rowQuad && !p.line.hasGraph && p.line.b == c.term("graph") && p.line.c == b &&
				c.isObs[p.line.a] && inside[b][b]:
			default:
				shared[b] = true
			}
		}
	}
	count := 0
	for _, bad := range shared {
		if bad {
			count++
		}
	}
	return count
}

// buildCurrent decides the current observation of every resource (PF-container, section
// 2, THE CURRENT STATE): the observation whose export has the greatest place in chain
// order.
func (c *containerFold) buildCurrent() {
	c.current = make(map[int]int)
	place := make(map[int]int)
	for _, o := range c.observations {
		resources, exports := c.objects(o, c.term("resource")), c.objects(o, c.term("export"))
		if len(resources) != 1 || len(exports) != 1 {
			continue
		}
		r := resources[0]
		if at, ok := place[r]; !ok || c.chain[exports[0]] > at {
			place[r], c.current[r] = c.chain[exports[0]], o
		}
	}
}

// live reports whether the resource has a current observation whose kind is not Absent.
func (c *containerFold) live(resource int) bool {
	o, ok := c.current[resource]
	if !ok {
		return false
	}
	kind := c.objects(o, c.term("kind"))
	return len(kind) != 1 || kind[0] != c.term("Absent")
}

// liveResources lists the resources that are live, ascending.
func (c *containerFold) liveResources() []int {
	var out []int
	for r := range c.current {
		if c.live(r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

// danglingAuxiliary is check 11: a current observation of a live resource whose
// auxiliaryFor names a resource that is not live.
func (c *containerFold) danglingAuxiliary() int {
	count := 0
	for _, r := range c.liveResources() {
		if slices.ContainsFunc(c.objects(c.current[r], c.term("auxiliaryFor")), func(t int) bool { return !c.live(t) }) {
			count++
		}
	}
	return count
}

// danglingContainment is check 12: a current observation of a live resource whose
// contains names an IRI that is the resource of no current observation.
func (c *containerFold) danglingContainment() int {
	count := 0
	for _, r := range c.liveResources() {
		if slices.ContainsFunc(c.objects(c.current[r], c.term("contains")), func(m int) bool { _, ok := c.current[m]; return !ok }) {
			count++
		}
	}
	return count
}

// outsideRoot is check 13: a current observation of a live resource that is not
// reachable from the roots of the latest export.
func (c *containerFold) outsideRoot() int {
	reached := make(map[int]bool)
	var latest = -1
	named := make(map[int]bool)
	for _, e := range c.exports {
		for _, p := range c.objects(e, c.term("previousExport")) {
			named[p] = true
		}
	}
	for _, e := range c.exports {
		if !named[e] {
			latest = e
		}
	}
	if latest >= 0 {
		for _, root := range c.objects(latest, c.term("root")) {
			reached[root] = true
		}
	}
	live := c.liveResources()
	for changed := true; changed; {
		changed = false
		for _, r := range live {
			if reached[r] {
				continue
			}
			own := c.current[r]
			hit := slices.ContainsFunc(c.objects(own, c.term("parent")), func(p int) bool { return reached[p] }) ||
				slices.ContainsFunc(c.objects(own, c.term("auxiliaryFor")), func(p int) bool { return reached[p] })
			for s := range reached {
				if o, ok := c.current[s]; ok && c.has(o, c.term("contains"), r) {
					hit = true
				}
			}
			if hit {
				reached[r], changed = true, true
			}
		}
	}
	count := 0
	for _, r := range live {
		if !reached[r] {
			count++
		}
	}
	return count
}

// translate is the identifier in the pool of the state of a term of the pool of the file,
// compared by value: a blank node of one scope is the node of the same segment and label
// in the other.
func translate(term int, from, to *termPool) (int, bool) {
	t := from.term(term)
	if t.kind == termTriple {
		for i, part := range t.parts {
			mapped, ok := translate(part, from, to)
			if !ok {
				return 0, false
			}
			t.parts[i] = mapped
		}
	}
	return to.lookup(t)
}

// stateOf is the fold of the graph state that the export names, when its state referent
// resolves.
func (c *containerFold) stateOf(export int) *contentFold {
	bindings := c.bindingsOf(export)
	if len(bindings) != 1 || bindings[0].referent.kind != referentState {
		return nil
	}
	for _, state := range c.build.content().states {
		if state.identifier == bindings[0].referent.digest {
			return state.fold
		}
	}
	return nil
}

// lateContent runs checks 15 to 17 (PF-container, section 6): the numbers of
// observations with content that the fold of the state of their export does not hold.
func (c *containerFold) lateContent() [3]int {
	var count [3]int
	for _, o := range c.observations {
		for _, e := range c.objects(o, c.term("export")) {
			state := c.stateOf(e)
			if state == nil || !c.isExport[e] {
				continue
			}
			lateLines, lateGraph, lateBlob := c.lateOf(o, state)
			for i, late := range [...]bool{lateLines, lateGraph, lateBlob} {
				if late {
					count[i]++
				}
			}
		}
	}
	return count
}

// inState reports whether the line of the file is a line of the fold of the state.
func (c *containerFold) inState(line lineRow, state *contentFold) bool {
	mapped := lineRow{kind: line.kind, hasGraph: line.hasGraph, count: line.count}
	slots := []struct {
		from int
		to   *int
	}{{line.a, &mapped.a}}
	switch line.kind {
	case rowQuad, rowAnnotation:
		slots = append(slots, struct {
			from int
			to   *int
		}{line.b, &mapped.b}, struct {
			from int
			to   *int
		}{line.c, &mapped.c})
	case rowReifierBinding:
		slots = append(slots, struct {
			from int
			to   *int
		}{line.b, &mapped.b})
	}
	if line.hasGraph {
		slots = append(slots, struct {
			from int
			to   *int
		}{line.graph, &mapped.graph})
	}
	for _, slot := range slots {
		id, ok := translate(slot.from, c.pool, state.graph.pool)
		if !ok {
			return false
		}
		*slot.to = id
	}
	_, held := state.graph.lines.set[mapped]
	return held
}

// lateOf judges the observation against the state of its export: whether a line of its
// content, of its graph, or its blob binding is not in the fold of the state.
func (c *containerFold) lateOf(o int, state *contentFold) (lines, graph, blob bool) {
	reifiers := make(map[int]bool)
	for _, line := range c.lines {
		if line.hasGraph {
			continue
		}
		switch line.kind {
		case rowQuad:
			if line.a == o && !c.inState(line, state) {
				lines = true
			}
		case rowReifierBinding:
			if c.pool.term(line.b).kind == termTriple && c.pool.term(line.b).parts[0] == o {
				reifiers[line.a] = true
				lines = lines || !c.inState(line, state)
			}
		}
	}
	for _, line := range c.lines {
		if line.kind == rowAnnotation && !line.hasGraph && reifiers[line.a] && !c.inState(line, state) {
			lines = true
		}
	}
	for _, g := range c.objects(o, c.term("graph")) {
		for _, line := range c.lines {
			if named, ok := lineGraph(line); ok && named == g && !c.inState(line, state) {
				graph = true
			}
		}
	}
	for _, binding := range c.bindingsOf(o) {
		if binding.referent.kind != referentBlob {
			continue
		}
		name := blobRef{binding.referent.algorithm, binding.referent.digest}
		if c.lateBlob(binding, name, state) {
			blob = true
		}
	}
	return lines, graph, blob
}

// lateBlob is the condition of check 17 for a visible blob binding of an observation.
func (c *containerFold) lateBlob(binding resolvedBinding, name blobRef, state *contentFold) bool {
	term, ok := translate(binding.term.index, c.pool, state.graph.pool)
	if !ok || !slices.Contains(state.records.bindings, resolvedBinding{term: leafRef{index: term}, referent: binding.referent}) {
		return true
	}
	find := func(set *blobSet) (blobEntry, bool) {
		at := slices.IndexFunc(set.entries, func(e blobEntry) bool { return e.name == name })
		if at < 0 {
			return blobEntry{}, false
		}
		return set.entries[at], true
	}
	inState, held := find(state.blobs)
	if !held {
		return true
	}
	inFile, _ := find(c.fold.blobs)
	if inState.length != inFile.length || inState.state != inFile.state || !slices.Equal(inState.mediaTypes, inFile.mediaTypes) {
		return true
	}
	return inState.present() && inState.state == blobIncomplete
}
