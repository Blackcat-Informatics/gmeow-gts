// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// filesChecks is the number of checks of the profile files.
const filesChecks = 11

const (
	filesNamespace = "https://w3id.org/gts/pf/files#"
)

// The kinds of typed value that the profile reads (P3 section 2.3).
const (
	valueUnsigned uint64 = 2
	valueTime     uint64 = 4
	filesOctets   uint64 = 5
)

var filesKinds = []string{
	"RegularFile", "Directory", "SymbolicLink", "HardLink",
	"Fifo", "CharacterDevice", "BlockDevice", "Socket",
}

var filesPermissions = []string{
	"OwnerRead", "OwnerWrite", "OwnerExecute", "GroupRead", "GroupWrite", "GroupExecute",
	"OtherRead", "OtherWrite", "OtherExecute", "SetUserId", "SetGroupId", "Sticky",
}

// filesRanges maps each property of section 2.4 to the range it allows.
var filesRanges = map[string]string{
	"path": "list", "kind": "kind", "permission": "permission", "modified": "time",
	"ownerId": "count", "groupId": "count", "ownerName": "name", "groupName": "name",
	"deviceMajor": "count", "deviceMinor": "count", "linkTarget": "name",
	"hardLinkOf": "node", "extendedAttribute": "node", "attributeName": "name",
	"attributeValue": "octets", "archiveRecord": "node", "recordKey": "key", "recordValue": "octets",
}

var (
	filesFunctional = []string{"modified", "ownerId", "groupId", "ownerName", "groupName"}
	filesExactlyOne = []string{
		"deviceMajor", "deviceMinor", "linkTarget", "hardLinkOf",
		"attributeName", "attributeValue", "recordKey", "recordValue",
	}
	filesRequired = map[string][]string{
		"CharacterDevice": {"deviceMajor", "deviceMinor"},
		"BlockDevice":     {"deviceMajor", "deviceMinor"},
		"SymbolicLink":    {"linkTarget"},
		"HardLink":        {"hardLinkOf"},
	}
	filesKindOfProperty = map[string][]string{
		"deviceMajor": {"CharacterDevice", "BlockDevice"},
		"deviceMinor": {"CharacterDevice", "BlockDevice"},
		"linkTarget":  {"SymbolicLink"},
		"hardLinkOf":  {"HardLink"},
	}
)

// absentTerm is the identifier of a vocabulary term that the fold does not contain.
const absentTerm = -1

// filesTree is the default-graph statements, typed values and bindings of a fold,
// read by term identifier.
type filesTree struct {
	pool          *termPool
	values        map[int]typedValue
	out           map[int]map[int][]int
	into          map[int]int
	bindings      map[int]int
	blobBindings  map[int]int
	propertyID    map[string]int
	kindID        map[string]int
	permissionIDs map[int]struct{}
	nilID         int
	firstID       int
	restID        int
	entries       []int
	entrySet      map[int]struct{}
}

func (t *filesTree) iri(text string) int {
	if id, ok := t.pool.lookup(poolTerm{kind: termIRI, text: text}); ok {
		return id
	}
	return absentTerm
}

func newFilesTree(fold *contentFold) *filesTree {
	t := &filesTree{
		pool: fold.graph.pool, values: typedValueOf(fold.graph.values),
		out: make(map[int]map[int][]int), into: make(map[int]int),
		bindings: make(map[int]int), blobBindings: make(map[int]int),
		propertyID: make(map[string]int), kindID: make(map[string]int),
		permissionIDs: make(map[int]struct{}), entrySet: make(map[int]struct{}),
	}
	for _, row := range fold.graph.lines.lines {
		if _, hidden := fold.records.hiddenLines[row]; hidden || row.kind != rowQuad || row.hasGraph {
			continue
		}
		if t.out[row.a] == nil {
			t.out[row.a] = make(map[int][]int)
		}
		t.out[row.a][row.b] = append(t.out[row.a][row.b], row.c)
		t.into[row.c]++
	}
	for _, binding := range fold.records.bindings {
		if _, hidden := fold.records.hiddenBindings[binding]; hidden || binding.term.ground {
			continue
		}
		t.bindings[binding.term.index]++
		if binding.referent.kind == referentBlob {
			t.blobBindings[binding.term.index]++
		}
	}
	for name := range filesRanges {
		t.propertyID[name] = t.iri(filesNamespace + name)
	}
	t.nilID, t.firstID, t.restID = t.iri(rdfNamespace+"nil"), t.iri(rdfNamespace+"first"), t.iri(rdfNamespace+"rest")
	for _, name := range filesKinds {
		t.kindID[name] = t.iri(filesNamespace + name)
	}
	for _, name := range filesPermissions {
		if id := t.iri(filesNamespace + name); id != absentTerm {
			t.permissionIDs[id] = struct{}{}
		}
	}
	typeID, entryID := t.iri(rdfNamespace+"type"), t.iri(filesNamespace+"Entry")
	if typeID != absentTerm && entryID != absentTerm {
		for node, predicates := range t.out {
			if kind := t.pool.term(node).kind; (kind == termIRI || kind == termBlank) && slices.Contains(predicates[typeID], entryID) {
				t.entries = append(t.entries, node)
				t.entrySet[node] = struct{}{}
			}
		}
	}
	slices.Sort(t.entries)
	return t
}

// objects lists the objects of the statements of node with the property name.
func (t *filesTree) objects(node int, name string) []int {
	id := t.propertyID[name]
	if id == absentTerm {
		return nil
	}
	return t.out[node][id]
}

// value returns the value of a typed value of the given kind that the term stands for.
func (t *filesTree) value(term int, kind uint64) (typedValue, bool) {
	v, ok := t.values[term]
	return v, ok && v.kind == kind
}

// kindName returns the kind of node if it has exactly one f:kind of the eight, else "".
func (t *filesTree) kindName(node int) string {
	found := t.objects(node, "kind")
	if len(found) != 1 {
		return ""
	}
	path := t.objects(node, "path")
	if len(path) == 1 && path[0] == t.nilID && found[0] != t.kindID["Directory"] {
		return ""
	}
	for _, name := range filesKinds {
		if id := t.kindID[name]; id != absentTerm && id == found[0] {
			return name
		}
	}
	return ""
}

// path returns the member term identifiers of the well-formed path of an entry.
func (t *filesTree) path(node int) ([]int, bool) {
	found := t.objects(node, "path")
	if len(found) != 1 {
		return nil, false
	}
	return t.members(found[0])
}

// members is section 2.3: the members of the list at head, none for rdf:nil. Each node
// is a blank node with one rdf:first and one rdf:rest, occurs once and is the object of
// exactly one statement: the one that led here.
func (t *filesTree) members(head int) ([]int, bool) {
	if head == t.nilID {
		return nil, true
	}
	var members []int
	seen := make(map[int]struct{})
	for node := head; node != t.nilID; {
		_, repeated := seen[node]
		if repeated || t.pool.term(node).kind != termBlank || t.into[node] != 1 || t.firstID == absentTerm || t.restID == absentTerm {
			return nil, false
		}
		seen[node] = struct{}{}
		first, rest := t.out[node][t.firstID], t.out[node][t.restID]
		if len(first) != 1 || len(rest) != 1 {
			return nil, false
		}
		members = append(members, first[0])
		node = rest[0]
	}
	return members, true
}

func (t *filesTree) validComponent(term int) bool {
	v, ok := t.value(term, filesOctets)
	return ok && len(v.octets) > 0 && !bytes.Equal(v.octets, []byte(".")) && !bytes.Equal(v.octets, []byte(".."))
}

// checkFilesProfile reports one finding per failed check at the last declaration.
func (b *resultBuild) checkFilesProfile(upto uint64) []profileFound {
	declaring := b.declaringSegments(ProfileFiles)
	if b.content == nil || b.content.file == nil || len(declaring) == 0 {
		return nil
	}
	tree := newFilesTree(b.content.file)
	var out []profileFound
	for i, count := range tree.failures(upto) {
		if count != 0 {
			out = append(out, profileFound{declaring[len(declaring)-1], profileViolation(ProfileFiles, uint64(i+1), nil, &count)})
		}
	}
	return out
}

// Intern each prefix by its parent and its component. VALUES gives every
// octets literal a unique term ID, even when a component contains slashes.
func (t *filesTree) paths(upto uint64, counts *[filesChecks]uint64) {
	prefixes := make(map[[2]int]int)
	directories := make(map[int]bool)
	uses := make(map[int]uint64)
	var paths [][]int
	for _, node := range t.entries {
		parts, ok := t.path(node)
		if !ok {
			counts[0]++
			continue
		}
		if upto < 2 {
			continue
		}
		if slices.ContainsFunc(parts, func(id int) bool { return !t.validComponent(id) }) {
			counts[1]++
			continue
		}
		if upto < 3 {
			continue
		}
		path := []int{0}
		parent := 0
		for _, id := range parts {
			edge := [2]int{parent, id}
			if prefixes[edge] == 0 {
				prefixes[edge] = len(prefixes) + 1
			}
			parent = prefixes[edge]
			path = append(path, parent)
		}
		uses[parent]++
		if t.kindName(node) == "Directory" {
			directories[parent] = true
		}
		paths = append(paths, path)
	}
	for _, count := range uses {
		if count > 1 {
			counts[2] += count
		}
	}
	if upto < 4 {
		return
	}
	for _, path := range paths {
		for i := 1; i < len(path)-1; i++ {
			if !directories[path[i]] {
				counts[3]++
				break
			}
		}
	}
}

func (t *filesTree) failures(upto uint64) [filesChecks]uint64 {
	var counts [filesChecks]uint64
	t.paths(upto, &counts)
	if upto < 5 {
		return counts
	}
	for _, node := range t.entries {
		kind := t.kindName(node)
		if kind == "" {
			counts[4]++
		}
		if upto >= 6 && kind != "" {
			if kind == "RegularFile" {
				if t.bindings[node] != 1 || t.blobBindings[node] != 1 {
					counts[5]++
				}
			} else if t.bindings[node] != 0 {
				counts[5]++
			}
		}
		if upto >= 10 && kind == "HardLink" {
			for _, target := range t.objects(node, "hardLinkOf") {
				if _, exists := t.entrySet[target]; !exists || t.kindName(target) != "RegularFile" {
					counts[9]++
					break
				}
			}
		}
		if upto >= 11 && (t.duplicateRecord(node, "extendedAttribute", "attributeName") || t.duplicateRecord(node, "archiveRecord", "recordKey")) {
			counts[10]++
		}
	}
	if upto >= 7 {
		t.properties(upto, &counts)
	}
	return counts
}

// Count each failing subject once per check, including records without outgoing statements.
func (t *filesTree) properties(upto uint64, counts *[filesChecks]uint64) {
	cardinality, domain, invalid := map[int]bool{}, map[int]bool{}, map[int]bool{}
	attributes, archives := map[int]bool{}, map[int]bool{}
	for subject := range t.out {
		for _, pair := range []struct {
			link, first, second string
			records             map[int]bool
		}{
			{"extendedAttribute", "attributeName", "attributeValue", attributes},
			{"archiveRecord", "recordKey", "recordValue", archives},
		} {
			for _, record := range t.objects(subject, pair.link) {
				if pair.records[record] {
					domain[record] = true
				}
				pair.records[record] = true
				if len(t.objects(record, pair.first)) == 0 || len(t.objects(record, pair.second)) == 0 {
					cardinality[record] = true
				}
			}
		}
	}
	for subject := range t.out {
		_, entry := t.entrySet[subject]
		kind := t.kindName(subject)
		if entry {
			for _, name := range filesRequired[kind] {
				if len(t.objects(subject, name)) == 0 {
					cardinality[subject] = true
				}
			}
		}
		for name, form := range filesRanges {
			objects := t.objects(subject, name)
			if len(objects) == 0 {
				continue
			}
			if len(objects) > 1 && (slices.Contains(filesFunctional, name) || slices.Contains(filesExactlyOne, name)) {
				cardinality[subject] = true
			}
			if upto >= 8 {
				switch name {
				case "attributeName", "attributeValue":
					if !attributes[subject] {
						domain[subject] = true
					}
				case "recordKey", "recordValue":
					if !archives[subject] {
						domain[subject] = true
					}
				default:
					allowed, specific := filesKindOfProperty[name]
					if !entry || (specific && !slices.Contains(allowed, kind)) {
						domain[subject] = true
					}
				}
			}
			if upto >= 9 {
				for _, obj := range objects {
					if !t.inRange(obj, form) {
						invalid[subject] = true
						break
					}
				}
			}
		}
	}
	counts[6] = uint64(len(cardinality))
	if upto >= 8 {
		counts[7] = uint64(len(domain))
	}
	counts[8] = uint64(len(invalid))
}

func (t *filesTree) inRange(id int, form string) bool {
	term := t.pool.term(id)
	switch form {
	case "list":
		return term.kind == termBlank || id == t.nilID
	case "kind":
		for _, value := range t.kindID {
			if value == id {
				return true
			}
		}
	case "permission":
		_, ok := t.permissionIDs[id]
		return ok
	case "time":
		return t.values[id].kind == valueTime
	case "count":
		return t.values[id].kind == valueUnsigned
	case "name", "octets":
		v, ok := t.value(id, filesOctets)
		return ok && (form == "octets" || len(v.octets) > 0)
	case "key":
		return term.kind == termTypedLiteral && term.aux == xsdString && term.text != ""
	case "node":
		return term.kind == termIRI || term.kind == termBlank
	}
	return false
}

func (t *filesTree) duplicateRecord(node int, link, name string) bool {
	seen := make(map[int]int)
	for _, record := range t.objects(node, link) {
		for _, key := range t.objects(record, name) {
			if prior, ok := seen[key]; ok && prior != record {
				return true
			}
			seen[key] = record
		}
	}
	return false
}
