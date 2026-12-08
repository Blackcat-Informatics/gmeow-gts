// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// The checks of the profile files (PF-files, section 1).
const (
	filesEntryPath uint64 = 1 + iota
	filesComponent
	filesDuplicatePath
	filesMissingParent
	filesKind
	filesContentBinding
	filesPropertyCardinality
	filesPropertyDomain
	filesValue
	filesHardLink
	filesRecord
)

const filesNamespace = "https://w3id.org/gts/pf/files#"

var (
	filesKinds = []string{
		"RegularFile", "Directory", "SymbolicLink", "HardLink", "Fifo", "CharacterDevice", "BlockDevice", "Socket",
	}
	filesPermissions = []string{
		"OwnerRead", "OwnerWrite", "OwnerExecute", "GroupRead", "GroupWrite", "GroupExecute",
		"OtherRead", "OtherWrite", "OtherExecute", "SetUserId", "SetGroupId", "Sticky",
	}
	filesProperties = []string{
		"path", "kind", "permission", "modified", "ownerId", "groupId", "ownerName", "groupName",
		"deviceMajor", "deviceMinor", "linkTarget", "hardLinkOf", "extendedAttribute", "attributeName",
		"attributeValue", "archiveRecord", "recordKey", "recordValue",
	}
)

// filesFold is the visible dataset of the fold read as a file tree (PF-files, section
// 2): the identifiers of the vocabulary and the entries.
type filesFold struct {
	*datasetView
	id      map[string]int
	first   int
	rest    int
	rdfNil  int
	entries []int
	isEntry map[int]bool
	// kinds names the kind of an entry that has exactly one kind statement whose object
	// is one of the eight kind IRIs.
	kinds map[int]string
	// paths holds the path of an entry that has exactly one path statement whose object
	// is the empty path or the head of a well-formed list; valid says every component
	// of it is valid.
	paths map[int]treePath
}

// treePath is a path: the members of its list in chain order.
type treePath struct {
	members []int
	valid   bool
}

func (p treePath) equal(q treePath) bool { return slices.Equal(p.members, q.members) }

// term is the identifier of the vocabulary term of the name, or -1 when the fold holds none.
func (f *filesFold) term(name string) int {
	if id, ok := f.id[name]; ok {
		return id
	}
	return -1
}

func newFilesFold(view *datasetView) *filesFold {
	f := &filesFold{datasetView: view, id: view.iris(filesNamespace, slices.Concat(filesKinds, filesPermissions, filesProperties, []string{"Entry"})...),
		isEntry: make(map[int]bool), kinds: make(map[int]string), paths: make(map[int]treePath)}
	f.first, f.rest, f.rdfNil = view.iri(rdfNamespace+"first"), view.iri(rdfNamespace+"rest"), view.iri(rdfNamespace+"nil")
	entry, typeID := f.term("Entry"), view.iri(rdfNamespace+"type")
	if entry >= 0 && typeID >= 0 {
		for _, subject := range view.subjectsOf(typeID, entry) {
			if view.isNode(subject) {
				f.entries = append(f.entries, subject)
				f.isEntry[subject] = true
			}
		}
	}
	for _, e := range f.entries {
		if kinds := view.objects(e, f.term("kind")); len(kinds) == 1 {
			for _, name := range filesKinds {
				if id := f.term(name); id >= 0 && id == kinds[0] {
					f.kinds[e] = name
				}
			}
		}
		if paths := view.objects(e, f.term("path")); len(paths) == 1 {
			if members, ok := f.list(paths[0]); ok {
				path := treePath{members: members, valid: true}
				for _, member := range members {
					path.valid = path.valid && f.validComponent(member)
				}
				f.paths[e] = path
			}
		}
	}
	return f
}

// list reads a path: the empty path is a well-formed list of no members, and a list is
// well formed by the three rules of PF-files section 2.3.
func (f *filesFold) list(head int) ([]int, bool) {
	if head == f.rdfNil {
		return nil, true
	}
	var members []int
	seen := make(map[int]bool)
	for node := head; node != f.rdfNil; {
		if f.kindOf(node) != termBlank || seen[node] || len(f.byObject[node]) != 1 {
			return nil, false
		}
		seen[node] = true
		first, rest := f.objects(node, f.first), f.objects(node, f.rest)
		if len(first) != 1 || len(rest) != 1 {
			return nil, false
		}
		members = append(members, first[0])
		node = rest[0]
	}
	return members, true
}

// validComponent reports whether the member is a valid component: an octets literal
// whose octets are not empty, not one dot and not two dots.
func (f *filesFold) validComponent(member int) bool {
	octets, ok := f.octets(member)
	return ok && len(octets) > 0 && !bytes.Equal(octets, []byte{'.'}) && !bytes.Equal(octets, []byte{'.', '.'})
}

// validPath reports whether the entry has a valid path.
func (f *filesFold) validPath(entry int) bool {
	path, ok := f.paths[entry]
	return ok && path.valid
}

// root reports whether the entry is a root entry: its path is the empty path.
func (f *filesFold) root(entry int) bool {
	path, ok := f.paths[entry]
	return ok && len(path.members) == 0
}

// kindIs reports whether the entry has a valid kind, and the name of it.
func (f *filesFold) kindIs(entry int, name string) bool { return f.kinds[entry] == name }

// checkFiles runs the checks 1 to upto of the profile files over the visible dataset of
// the fold of the file and reports each that fails once, in the last segment that
// declares the profile (PF-files, section 5).
func (b *resultBuild) checkFiles(upto uint64) []profileFound {
	view := b.fileView()
	declaring := b.declaringSegments(ProfileFiles)
	if view == nil || len(declaring) == 0 {
		return nil
	}
	f := newFilesFold(view)
	checks := [...]func() int{
		filesEntryPath - 1:           f.entryPath,
		filesComponent - 1:           f.component,
		filesDuplicatePath - 1:       f.duplicatePath,
		filesMissingParent - 1:       f.missingParent,
		filesKind - 1:                f.kind,
		filesContentBinding - 1:      f.contentBinding,
		filesPropertyCardinality - 1: f.propertyCardinality,
		filesPropertyDomain - 1:      f.propertyDomain,
		filesValue - 1:               f.value,
		filesHardLink - 1:            f.hardLink,
		filesRecord - 1:              f.record,
	}
	var out []profileFound
	for check := uint64(1); check <= min(upto, uint64(len(checks))); check++ {
		if count := checks[check-1](); count > 0 {
			out = append(out, profileFound{declaring[len(declaring)-1], profileViolation(ProfileFiles, check, nil, uintPointer(uint64(count)))})
		}
	}
	return out
}

// entryPath is check 1: an entry that has not exactly one path statement, or whose path
// object is neither the empty path nor the head of a well-formed list.
func (f *filesFold) entryPath() int {
	count := 0
	for _, e := range f.entries {
		if _, ok := f.paths[e]; !ok {
			count++
		}
	}
	return count
}

// component is check 2: an entry with a well-formed path one of whose members is not a
// valid component.
func (f *filesFold) component() int {
	count := 0
	for _, e := range f.entries {
		if path, ok := f.paths[e]; ok && !path.valid {
			count++
		}
	}
	return count
}

// duplicatePath is check 3: an entry with a valid path that equals the path of another
// entry.
func (f *filesFold) duplicatePath() int {
	count := 0
	for _, e := range f.entries {
		if !f.validPath(e) {
			continue
		}
		if slices.ContainsFunc(f.entries, func(other int) bool {
			return other != e && f.validPath(other) && f.paths[other].equal(f.paths[e])
		}) {
			count++
		}
	}
	return count
}

// missingParent is check 4: an entry with a valid path some proper prefix of which, other
// than the empty path, is the path of no entry of kind Directory.
func (f *filesFold) missingParent() int {
	count := 0
	for _, e := range f.entries {
		if !f.validPath(e) {
			continue
		}
		members := f.paths[e].members
		for length := 1; length < len(members); length++ {
			prefix := treePath{members: members[:length]}
			if !slices.ContainsFunc(f.entries, func(d int) bool {
				return f.kindIs(d, "Directory") && f.validPath(d) && f.paths[d].equal(prefix)
			}) {
				count++
				break
			}
		}
	}
	return count
}

// kind is check 5: an entry that has not exactly one kind statement, or whose kind
// object is not one of the eight kind IRIs, or a root entry whose kind is not Directory.
func (f *filesFold) kind() int {
	count := 0
	for _, e := range f.entries {
		name, ok := f.kinds[e]
		if !ok || f.root(e) && name != "Directory" {
			count++
		}
	}
	return count
}

// validKind reports whether the entry passes check 5.
func (f *filesFold) validKind(e int) bool {
	name, ok := f.kinds[e]
	return ok && (!f.root(e) || name == "Directory")
}

// contentBinding is check 6: a regular file that has not exactly one visible binding or
// whose referent is not a blob, or an entry of another kind that has a binding.
func (f *filesFold) contentBinding() int {
	count := 0
	for _, e := range f.entries {
		if !f.validKind(e) {
			continue
		}
		bindings := f.bindingsOf(e)
		if f.kindIs(e, "RegularFile") {
			if len(bindings) != 1 || bindings[0].referent.kind != referentBlob {
				count++
			}
		} else if len(bindings) > 0 {
			count++
		}
	}
	return count
}

// functional lists the properties of which one subject has at most one statement, and
// of which 2.4 allows exactly one, but for path and kind.
var filesFunctional = []string{
	"modified", "ownerId", "groupId", "ownerName", "groupName", "deviceMajor", "deviceMinor", "linkTarget",
	"hardLinkOf", "attributeName", "attributeValue", "recordKey", "recordValue",
}

// records are the attribute records and the archive records: the objects of the
// extendedAttribute and archiveRecord statements, with the number of such statements
// that name each.
func (f *filesFold) records(property string) map[int]int {
	out := make(map[int]int)
	for _, s := range f.byPredicate[f.term(property)] {
		out[s.object]++
	}
	return out
}

// propertyCardinality is check 7: a subject with more than one statement of a functional
// property, an entry with a valid kind that lacks a property that its kind requires, or
// a record that lacks its name or key or its value.
func (f *filesFold) propertyCardinality() int {
	subjects := make(map[int]bool)
	for _, name := range filesFunctional {
		perSubject := make(map[int]int)
		for _, s := range f.byPredicate[f.term(name)] {
			if perSubject[s.subject]++; perSubject[s.subject] > 1 {
				subjects[s.subject] = true
			}
		}
	}
	has := func(e int, name string) bool { return len(f.objects(e, f.term(name))) > 0 }
	for _, e := range f.entries {
		if !f.validKind(e) {
			continue
		}
		switch f.kinds[e] {
		case "CharacterDevice", "BlockDevice":
			if !has(e, "deviceMajor") || !has(e, "deviceMinor") {
				subjects[e] = true
			}
		case "SymbolicLink":
			if !has(e, "linkTarget") {
				subjects[e] = true
			}
		case "HardLink":
			if !has(e, "hardLinkOf") {
				subjects[e] = true
			}
		}
	}
	for record := range f.records("extendedAttribute") {
		if !has(record, "attributeName") || !has(record, "attributeValue") {
			subjects[record] = true
		}
	}
	for record := range f.records("archiveRecord") {
		if !has(record, "recordKey") || !has(record, "recordValue") {
			subjects[record] = true
		}
	}
	return len(subjects)
}

// propertyDomain is check 8: a statement of a property of the vocabulary whose subject
// is not of the property's domain, or a term that is the object of more than one
// extendedAttribute or archiveRecord statement.
func (f *filesFold) propertyDomain() int {
	attributes, archives := f.records("extendedAttribute"), f.records("archiveRecord")
	subjects := make(map[int]bool)
	for _, name := range filesProperties {
		predicate := f.term(name)
		for _, s := range f.byPredicate[predicate] {
			var inDomain bool
			switch name {
			case "deviceMajor", "deviceMinor":
				inDomain = f.validKind(s.subject) && (f.kindIs(s.subject, "CharacterDevice") || f.kindIs(s.subject, "BlockDevice"))
			case "linkTarget":
				inDomain = f.validKind(s.subject) && f.kindIs(s.subject, "SymbolicLink")
			case "hardLinkOf":
				inDomain = f.validKind(s.subject) && f.kindIs(s.subject, "HardLink")
			case "attributeName", "attributeValue":
				inDomain = attributes[s.subject] > 0
			case "recordKey", "recordValue":
				inDomain = archives[s.subject] > 0
			default:
				inDomain = f.isEntry[s.subject]
			}
			if !inDomain {
				subjects[s.subject] = true
			}
		}
	}
	for record, n := range attributes {
		if n > 1 {
			subjects[record] = true
		}
	}
	for record, n := range archives {
		if n > 1 {
			subjects[record] = true
		}
	}
	return len(subjects)
}

// value is check 9: a statement of a property of the vocabulary whose object is not of
// its range.
func (f *filesFold) value() int {
	oneOf := func(term int, names []string) bool {
		return slices.ContainsFunc(names, func(name string) bool { id := f.term(name); return id >= 0 && id == term })
	}
	nonEmptyOctets := func(term int) bool { octets, ok := f.octets(term); return ok && len(octets) > 0 }
	anyOctets := func(term int) bool { _, ok := f.octets(term); return ok }
	subjects := make(map[int]bool)
	for _, name := range filesProperties {
		var holds func(int) bool
		switch name {
		case "path":
			holds = func(o int) bool { return f.kindOf(o) == termBlank || o == f.rdfNil }
		case "kind":
			holds = func(o int) bool { return oneOf(o, filesKinds) }
		case "permission":
			holds = func(o int) bool { return oneOf(o, filesPermissions) }
		case "modified":
			holds = f.isTime
		case "ownerId", "groupId", "deviceMajor", "deviceMinor":
			holds = f.isCount
		case "ownerName", "groupName", "linkTarget", "attributeName":
			holds = nonEmptyOctets
		case "attributeValue", "recordValue":
			holds = anyOctets
		case "hardLinkOf", "extendedAttribute", "archiveRecord":
			holds = f.isNode
		case "recordKey":
			holds = func(o int) bool { return f.isText(o) && len(f.pool.term(o).text) > 0 }
		}
		for _, s := range f.byPredicate[f.term(name)] {
			if !holds(s.object) {
				subjects[s.subject] = true
			}
		}
	}
	return len(subjects)
}

// hardLink is check 10: an entry of kind HardLink whose hardLinkOf object is not an
// entry of kind RegularFile.
func (f *filesFold) hardLink() int {
	count := 0
	for _, e := range f.entries {
		if !f.validKind(e) || !f.kindIs(e, "HardLink") {
			continue
		}
		if slices.ContainsFunc(f.objects(e, f.term("hardLinkOf")), func(target int) bool {
			return !f.isEntry[target] || !f.validKind(target) || !f.kindIs(target, "RegularFile")
		}) {
			count++
		}
	}
	return count
}

// record is check 11: an entry two of whose attribute records have equal attributeName
// objects, or two of whose archive records have equal recordKey objects.
func (f *filesFold) record() int {
	duplicate := func(e int, list, name string) bool {
		seen := make(map[int]bool)
		for _, record := range f.objects(e, f.term(list)) {
			for _, key := range f.objects(record, f.term(name)) {
				if seen[key] {
					return true
				}
				seen[key] = true
			}
		}
		return false
	}
	count := 0
	for _, e := range f.entries {
		if duplicate(e, "extendedAttribute", "attributeName") || duplicate(e, "archiveRecord", "recordKey") {
			count++
		}
	}
	return count
}
