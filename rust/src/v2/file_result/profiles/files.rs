// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of PF-files (section 5) over the default graph and the bindings of the visible
//! dataset of the fold of the whole file.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::{
    graph::{Graph, Value},
    Whole,
};
use crate::v2::rdf::Term;

/// The number of checks that PF-files defines.
pub(super) const CHECKS: u64 = 11;

/// The namespace of the vocabulary (PF-files section 2).
const NAMESPACE: &str = "https://w3id.org/gts/pf/files#";
const RDF_NIL: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#nil";
const RDF_FIRST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#first";
const RDF_REST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#rest";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
/// The `value_kind` code of `time` (P3 1.5).
const TIME: u8 = 4;

/// The eight kinds of an entry (PF-files 2.1), in the order of the vocabulary.
const KINDS: [&str; 8] = [
    "RegularFile",
    "Directory",
    "SymbolicLink",
    "HardLink",
    "Fifo",
    "CharacterDevice",
    "BlockDevice",
    "Socket",
];
const REGULAR_FILE: usize = 0;
const DIRECTORY: usize = 1;
const HARD_LINK: usize = 3;
const CHARACTER_DEVICE: usize = 5;
const BLOCK_DEVICE: usize = 6;
const SYMBOLIC_LINK: usize = 2;

/// The permission individuals (PF-files 2.1).
const PERMISSIONS: [&str; 12] = [
    "OwnerRead",
    "OwnerWrite",
    "OwnerExecute",
    "GroupRead",
    "GroupWrite",
    "GroupExecute",
    "OtherRead",
    "OtherWrite",
    "OtherExecute",
    "SetUserId",
    "SetGroupId",
    "Sticky",
];

/// The range of a property (PF-files 2.4).
#[derive(Clone, Copy, Eq, PartialEq)]
enum Range {
    List,
    Kind,
    Permission,
    Time,
    Count,
    Name,
    Node,
    Octets,
    Key,
}

/// Each property of 2.4 with its range.
const PROPERTIES: [(&str, Range); 18] = [
    ("path", Range::List),
    ("kind", Range::Kind),
    ("permission", Range::Permission),
    ("modified", Range::Time),
    ("ownerId", Range::Count),
    ("groupId", Range::Count),
    ("ownerName", Range::Name),
    ("groupName", Range::Name),
    ("deviceMajor", Range::Count),
    ("deviceMinor", Range::Count),
    ("linkTarget", Range::Name),
    ("hardLinkOf", Range::Node),
    ("extendedAttribute", Range::Node),
    ("attributeName", Range::Name),
    ("attributeValue", Range::Octets),
    ("archiveRecord", Range::Node),
    ("recordKey", Range::Key),
    ("recordValue", Range::Octets),
];
const PATH: usize = 0;
const KIND: usize = 1;
const DEVICE_MAJOR: usize = 8;
const DEVICE_MINOR: usize = 9;
const LINK_TARGET: usize = 10;
const HARD_LINK_OF: usize = 11;
const EXTENDED_ATTRIBUTE: usize = 12;
const ATTRIBUTE_NAME: usize = 13;
const ATTRIBUTE_VALUE: usize = 14;
const ARCHIVE_RECORD: usize = 15;
const RECORD_KEY: usize = 16;
const RECORD_VALUE: usize = 17;
/// The properties whose domain is the entries.
const ENTRY_PROPERTIES: [usize; 10] = [
    PATH,
    KIND,
    2,
    3,
    4,
    5,
    6,
    7,
    EXTENDED_ATTRIBUTE,
    ARCHIVE_RECORD,
];
/// The functional properties and those of which 2.4 allows exactly one, `f:path` and `f:kind`
/// excepted.
const AT_MOST_ONE: [usize; 13] = [
    3,
    4,
    5,
    6,
    7,
    DEVICE_MAJOR,
    DEVICE_MINOR,
    LINK_TARGET,
    HARD_LINK_OF,
    ATTRIBUTE_NAME,
    ATTRIBUTE_VALUE,
    RECORD_KEY,
    RECORD_VALUE,
];

/// The properties that 2.4 requires of an entry of a kind, and the kinds of the domain of each
/// kind-specific property.
fn required(kind: usize) -> &'static [usize] {
    match kind {
        CHARACTER_DEVICE | BLOCK_DEVICE => &[DEVICE_MAJOR, DEVICE_MINOR],
        SYMBOLIC_LINK => &[LINK_TARGET],
        HARD_LINK => &[HARD_LINK_OF],
        _ => &[],
    }
}

fn kinds_of(property: usize) -> Option<&'static [usize]> {
    match property {
        DEVICE_MAJOR | DEVICE_MINOR => Some(&[CHARACTER_DEVICE, BLOCK_DEVICE]),
        LINK_TARGET => Some(&[SYMBOLIC_LINK]),
        HARD_LINK_OF => Some(&[HARD_LINK]),
        _ => None,
    }
}

/// The default graph, the bindings and the vocabulary of the visible dataset, by term index.
struct Tree<'g, 'p> {
    graph: &'g Graph<'p>,
    /// The number of visible statements of the default graph whose object is each term.
    into: HashMap<usize, u64>,
    /// The number of visible bindings of each term, and of those whose referent is a blob.
    bindings: HashMap<usize, u64>,
    blob_bindings: HashMap<usize, u64>,
    properties: [Option<usize>; 18],
    kinds: [Option<usize>; 8],
    permissions: HashSet<usize>,
    nil: Option<usize>,
    first: Option<usize>,
    rest: Option<usize>,
    entries: Vec<usize>,
    entry_set: HashSet<usize>,
}

impl<'g, 'p> Tree<'g, 'p> {
    fn new(graph: &'g Graph<'p>) -> Self {
        let term = |name: &str| graph.iri(&format!("{NAMESPACE}{name}"));
        let mut into: HashMap<usize, u64> = HashMap::new();
        for (_, _, object) in graph.statements() {
            *into.entry(object).or_default() += 1;
        }
        let mut counted: HashMap<usize, u64> = HashMap::new();
        let mut blob_bindings: HashMap<usize, u64> = HashMap::new();
        for &(bound, blob) in graph.bindings() {
            *counted.entry(bound).or_default() += 1;
            if blob.is_some() {
                *blob_bindings.entry(bound).or_default() += 1;
            }
        }
        let entries = graph.nodes_of(term("Entry"));
        Self {
            graph,
            into,
            bindings: counted,
            blob_bindings,
            properties: PROPERTIES.map(|(name, _)| term(name)),
            kinds: KINDS.map(term),
            permissions: PERMISSIONS.iter().filter_map(|name| term(name)).collect(),
            nil: graph.iri(RDF_NIL),
            first: graph.iri(RDF_FIRST),
            rest: graph.iri(RDF_REST),
            entry_set: entries.iter().copied().collect(),
            entries,
        }
    }

    fn objects(&self, node: usize, property: usize) -> &[usize] {
        self.graph.objects(node, self.properties[property])
    }

    /// The kind of `node` when it states exactly one `f:kind` of the eight, and a root entry is a
    /// directory.
    fn kind(&self, node: usize) -> Option<usize> {
        let &[found] = self.objects(node, KIND) else {
            return None;
        };
        if self.is_root(node) && Some(found) != self.kinds[DIRECTORY] {
            return None;
        }
        self.kinds.iter().position(|&kind| kind == Some(found))
    }

    /// Whether the one `f:path` of `node` is `rdf:nil`, the path of the root.
    fn is_root(&self, node: usize) -> bool {
        self.nil
            .is_some_and(|nil| self.objects(node, PATH) == [nil])
    }

    /// The members of the well-formed path of `node` (PF-files 2.3).
    fn path(&self, node: usize) -> Option<Vec<usize>> {
        match self.objects(node, PATH) {
            &[head] => self.members(head),
            _ => None,
        }
    }

    /// The members of the list at `head`, none for `rdf:nil`: each node a blank node with one
    /// `rdf:first` and one `rdf:rest` that occurs once and is the object of exactly one statement.
    fn members(&self, head: usize) -> Option<Vec<usize>> {
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        let mut node = head;
        while Some(node) != self.nil {
            if !seen.insert(node)
                || !matches!(self.graph.term(node), Some(Term::Blank { .. }))
                || self.into.get(&node) != Some(&1)
                || self.first.is_none()
                || self.rest.is_none()
            {
                return None;
            }
            let (&[first], &[rest]) = (
                self.graph.objects(node, self.first),
                self.graph.objects(node, self.rest),
            ) else {
                return None;
            };
            members.push(first);
            node = rest;
        }
        Some(members)
    }

    /// The bytes of a valid component: an `octets` value other than the empty, `.` and `..`.
    fn component(&self, member: usize) -> Option<Vec<u8>> {
        match self.graph.value(member) {
            Some(Value::Octets(bytes)) if !matches!(bytes.as_slice(), b"" | b"." | b"..") => {
                Some(bytes)
            }
            _ => None,
        }
    }

    /// The valid path of each entry that has one: well formed, every component valid.
    fn paths(&self) -> Vec<(usize, Vec<Vec<u8>>)> {
        self.entries
            .iter()
            .filter_map(|&node| {
                let path = self.path(node)?;
                let components = path
                    .iter()
                    .map(|&member| self.component(member))
                    .collect::<Option<Vec<_>>>()?;
                Some((node, components))
            })
            .collect()
    }

    /// The subjects of the default graph.
    fn subjects(&self) -> impl Iterator<Item = usize> + '_ {
        self.graph.subjects()
    }

    /// The objects of `property` over every subject.
    fn records(&self, property: usize) -> HashSet<usize> {
        self.subjects()
            .flat_map(|node| self.objects(node, property).iter().copied())
            .collect()
    }

    fn in_range(&self, range: Range, object: usize) -> bool {
        let term = self.graph.term(object);
        match range {
            Range::List => matches!(term, Some(Term::Blank { .. })) || Some(object) == self.nil,
            Range::Kind => self.kinds.contains(&Some(object)),
            Range::Permission => self.permissions.contains(&object),
            Range::Time => matches!(self.graph.value(object), Some(Value::Other(TIME))),
            Range::Count => matches!(self.graph.value(object), Some(Value::Uint(_))),
            Range::Name => {
                matches!(self.graph.value(object), Some(Value::Octets(bytes)) if !bytes.is_empty())
            }
            Range::Octets => matches!(self.graph.value(object), Some(Value::Octets(_))),
            Range::Key => match term {
                Some(Term::Literal { lexical, datatype }) => {
                    self.graph.iri_text(*datatype) == Some(XSD_STRING) && !lexical.is_empty()
                }
                _ => false,
            },
            Range::Node => matches!(term, Some(Term::Iri(_) | Term::Blank { .. })),
        }
    }
}

/// The checks `1` to `checks` of PF-files, as each failing check and the number of subjects that
/// fail it, in ascending order of check.
pub(super) fn violations(whole: &Whole<'_>, checks: u64) -> Vec<(u64, u64)> {
    let tree = Tree::new(&whole.graph);
    let judges: [fn(&Tree<'_, '_>) -> usize; 11] = [
        entry_path,
        component,
        duplicate_path,
        missing_parent,
        kind,
        content_binding,
        cardinality,
        domain,
        value,
        hard_link,
        record,
    ];
    (1..)
        .zip(judges)
        .take_while(|&(number, _)| number <= checks)
        .filter_map(|(number, judge)| {
            let failed = u64::try_from(judge(&tree)).unwrap_or(u64::MAX);
            (failed > 0).then_some((number, failed))
        })
        .collect()
}

/// Check 1: an entry without exactly one `f:path`, or whose path is not well formed.
fn entry_path(tree: &Tree<'_, '_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| tree.path(node).is_none())
        .count()
}

/// Check 2: an entry with a well-formed path one of whose members is not a valid component.
fn component(tree: &Tree<'_, '_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            tree.path(node)
                .is_some_and(|path| path.iter().any(|&member| tree.component(member).is_none()))
        })
        .count()
}

/// Check 3: an entry with a valid path equal to the path of another entry.
fn duplicate_path(tree: &Tree<'_, '_>) -> usize {
    let paths = tree.paths();
    let mut seen: HashMap<&[Vec<u8>], usize> = HashMap::new();
    for (_, path) in &paths {
        *seen.entry(path.as_slice()).or_default() += 1;
    }
    paths
        .iter()
        .filter(|(_, path)| seen.get(path.as_slice()).is_some_and(|&found| found > 1))
        .count()
}

/// Check 4: an entry with a valid path some proper non-empty prefix of which is the path of no
/// directory entry. The directory paths form a trie keyed by parent prefix and component.
fn missing_parent(tree: &Tree<'_, '_>) -> usize {
    let paths = tree.paths();
    let mut prefixes: HashMap<(usize, &[u8]), usize> = HashMap::new();
    let mut directories: BTreeSet<usize> = BTreeSet::new();
    for (node, path) in &paths {
        if tree.kind(*node) != Some(DIRECTORY) {
            continue;
        }
        let mut prefix = 0;
        for component in path {
            let next = prefixes.len() + 1;
            prefix = *prefixes
                .entry((prefix, component.as_slice()))
                .or_insert(next);
        }
        directories.insert(prefix);
    }
    paths
        .iter()
        .filter(|(_, path)| {
            let mut prefix = 0;
            for component in path.iter().take(path.len().saturating_sub(1)) {
                match prefixes.get(&(prefix, component.as_slice())) {
                    Some(&found) if directories.contains(&found) => prefix = found,
                    _ => return true,
                }
            }
            false
        })
        .count()
}

/// Check 5: an entry without exactly one of the eight kinds, or a root entry that is no directory.
fn kind(tree: &Tree<'_, '_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            let kind = tree.kind(node);
            kind.is_none() || (tree.is_root(node) && kind != Some(DIRECTORY))
        })
        .count()
}

/// Check 6: a regular file without exactly one visible binding to a blob, or an entry of another
/// valid kind with a visible binding.
fn content_binding(tree: &Tree<'_, '_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            let bound = tree.bindings.get(&node).copied().unwrap_or_default();
            match tree.kind(node) {
                Some(REGULAR_FILE) => {
                    bound != 1 || tree.blob_bindings.get(&node).copied().unwrap_or_default() != 1
                }
                Some(_) => bound > 0,
                None => false,
            }
        })
        .count()
}

/// Check 7: a subject with more than one statement of a property of which at most one is
/// allowed, an entry of a valid kind that lacks a property its kind requires, or a record that
/// lacks its name or key or its value.
fn cardinality(tree: &Tree<'_, '_>) -> usize {
    let mut failing: HashSet<usize> = tree
        .subjects()
        .filter(|&node| {
            AT_MOST_ONE
                .iter()
                .any(|&property| tree.objects(node, property).len() > 1)
        })
        .collect();
    for &node in &tree.entries {
        if let Some(kind) = tree.kind(node) {
            if required(kind)
                .iter()
                .any(|&property| tree.objects(node, property).is_empty())
            {
                failing.insert(node);
            }
        }
    }
    for (link, own) in [
        (EXTENDED_ATTRIBUTE, [ATTRIBUTE_NAME, ATTRIBUTE_VALUE]),
        (ARCHIVE_RECORD, [RECORD_KEY, RECORD_VALUE]),
    ] {
        for record in tree.records(link) {
            if own
                .iter()
                .any(|&property| tree.objects(record, property).is_empty())
            {
                failing.insert(record);
            }
        }
    }
    failing.len()
}

/// Check 8: a statement of a property on a subject outside its domain, or a record that is the
/// object of more than one statement of its link.
fn domain(tree: &Tree<'_, '_>) -> usize {
    let attributes = tree.records(EXTENDED_ATTRIBUTE);
    let archives = tree.records(ARCHIVE_RECORD);
    let mut failing: HashSet<usize> = tree
        .subjects()
        .filter(|&node| {
            (0..PROPERTIES.len()).any(|property| {
                if tree.objects(node, property).is_empty() {
                    return false;
                }
                let holds = if ENTRY_PROPERTIES.contains(&property) {
                    tree.entry_set.contains(&node)
                } else if let Some(kinds) = kinds_of(property) {
                    tree.entry_set.contains(&node)
                        && tree.kind(node).is_some_and(|kind| kinds.contains(&kind))
                } else if matches!(property, ATTRIBUTE_NAME | ATTRIBUTE_VALUE) {
                    attributes.contains(&node)
                } else if matches!(property, RECORD_KEY | RECORD_VALUE) {
                    archives.contains(&node)
                } else {
                    true
                };
                !holds
            })
        })
        .collect();
    for link in [EXTENDED_ATTRIBUTE, ARCHIVE_RECORD] {
        let mut counted: HashMap<usize, u64> = HashMap::new();
        for node in tree.subjects() {
            for &record in tree.objects(node, link) {
                *counted.entry(record).or_default() += 1;
            }
        }
        failing.extend(
            counted
                .into_iter()
                .filter(|&(_, found)| found > 1)
                .map(|(record, _)| record),
        );
    }
    failing.len()
}

/// Check 9: a subject with a statement of a property whose object is not of its range.
fn value(tree: &Tree<'_, '_>) -> usize {
    tree.subjects()
        .filter(|&node| {
            PROPERTIES
                .iter()
                .enumerate()
                .any(|(property, &(_, range))| {
                    tree.objects(node, property)
                        .iter()
                        .any(|&object| !tree.in_range(range, object))
                })
        })
        .count()
}

/// Check 10: a hard link whose `f:hardLinkOf` object is not an entry of kind `RegularFile`.
fn hard_link(tree: &Tree<'_, '_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            tree.kind(node) == Some(HARD_LINK)
                && tree.objects(node, HARD_LINK_OF).iter().any(|&target| {
                    !tree.entry_set.contains(&target) || tree.kind(target) != Some(REGULAR_FILE)
                })
        })
        .count()
}

/// Check 11: an entry two of whose attribute records have equal names, or two of whose archive
/// records have equal keys.
fn record(tree: &Tree<'_, '_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            [
                (EXTENDED_ATTRIBUTE, ATTRIBUTE_NAME),
                (ARCHIVE_RECORD, RECORD_KEY),
            ]
            .into_iter()
            .any(|(link, name)| {
                let mut seen: HashMap<usize, u64> = HashMap::new();
                for &record in tree.objects(node, link) {
                    let names: HashSet<usize> =
                        tree.objects(record, name).iter().copied().collect();
                    for named in names {
                        *seen.entry(named).or_default() += 1;
                    }
                }
                seen.values().any(|&found| found > 1)
            })
        })
        .count()
}
