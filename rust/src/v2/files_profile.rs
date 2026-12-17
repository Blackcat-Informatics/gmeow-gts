// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The eleven checks of PF-files over the default graph of a projection (PF-files section 5).
//!
//! The checks judge the statements of the default graph, the bindings and the terms written as
//! typed values. Each failing check is one finding with the number of subjects it counts.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::rdf::{RdfProjection, Term};

/// The code of the profile `files` (P2, the profile table).
pub const PROFILE: u64 = 5;
/// The number of checks of the profile.
pub const CHECKS: u64 = 11;

const F: &str = "https://w3id.org/gts/pf/files#";
const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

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
/// The properties of section 2.4 with the range of each.
const RANGES: [(&str, Range); 18] = [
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
const ENTRY_PROPERTIES: [&str; 10] = [
    "path",
    "kind",
    "permission",
    "modified",
    "ownerId",
    "groupId",
    "ownerName",
    "groupName",
    "extendedAttribute",
    "archiveRecord",
];
const AT_MOST_ONE: [&str; 13] = [
    "modified",
    "ownerId",
    "groupId",
    "ownerName",
    "groupName",
    "deviceMajor",
    "deviceMinor",
    "linkTarget",
    "hardLinkOf",
    "attributeName",
    "attributeValue",
    "recordKey",
    "recordValue",
];
/// The kinds an entry property that only some kinds carry is on, and the properties each kind needs.
const DEVICE: [&str; 2] = ["CharacterDevice", "BlockDevice"];

#[derive(Clone, Copy)]
enum Range {
    List,
    Kind,
    Permission,
    Time,
    Count,
    Name,
    Octets,
    Key,
    Node,
}

type Path = Vec<Vec<u8>>;

struct Tree<'p> {
    projection: &'p RdfProjection,
    iris: HashMap<&'p str, usize>,
    out: BTreeMap<usize, BTreeMap<usize, Vec<usize>>>,
    into: HashMap<usize, usize>,
    bindings: HashMap<usize, (usize, usize)>,
    entries: Vec<usize>,
    entry_set: BTreeSet<usize>,
}

impl<'p> Tree<'p> {
    fn new(projection: &'p RdfProjection) -> Self {
        let mut iris = HashMap::new();
        for (index, term) in projection.terms().iter().enumerate() {
            if let Term::Iri(text) = term {
                iris.insert(&**text, index);
            }
        }
        let mut out: BTreeMap<usize, BTreeMap<usize, Vec<usize>>> = BTreeMap::new();
        let mut into: HashMap<usize, usize> = HashMap::new();
        for &(subject, predicate, object, graph) in projection.quads() {
            if graph.is_none() {
                out.entry(subject)
                    .or_default()
                    .entry(predicate)
                    .or_default()
                    .push(object);
                *into.entry(object).or_default() += 1;
            }
        }
        let mut bindings: HashMap<usize, (usize, usize)> = HashMap::new();
        for binding in projection.bindings() {
            let counts = bindings.entry(binding.term).or_default();
            counts.0 += 1;
            counts.1 += usize::from(binding.blob);
        }
        let mut tree = Self {
            projection,
            iris,
            out,
            into,
            bindings,
            entries: Vec::new(),
            entry_set: BTreeSet::new(),
        };
        let entry = tree.iri(&format!("{F}Entry"));
        let kind = tree.iri(&format!("{RDF}type"));
        if let (Some(entry), Some(kind)) = (entry, kind) {
            tree.entries = tree
                .out
                .iter()
                .filter(|(&node, predicates)| {
                    predicates
                        .get(&kind)
                        .is_some_and(|found| found.contains(&entry))
                        && matches!(
                            projection.terms().get(node),
                            Some(Term::Iri(_) | Term::Blank { .. })
                        )
                })
                .map(|(&node, _)| node)
                .collect();
            tree.entry_set = tree.entries.iter().copied().collect();
        }
        tree
    }

    fn iri(&self, text: &str) -> Option<usize> {
        self.iris.get(text).copied()
    }

    fn term(&self, index: usize) -> &Term {
        &self.projection.terms()[index]
    }

    fn objects(&self, node: usize, property: &str) -> &[usize] {
        self.iri(&format!("{F}{property}"))
            .and_then(|predicate| self.out.get(&node)?.get(&predicate))
            .map_or(&[], Vec::as_slice)
    }

    fn objects_of(&self, node: usize, predicate: &str) -> &[usize] {
        self.iri(predicate)
            .and_then(|predicate| self.out.get(&node)?.get(&predicate))
            .map_or(&[], Vec::as_slice)
    }

    /// The datatype IRI of a literal written as a typed value, else `None`.
    fn value_datatype(&self, index: usize) -> Option<&str> {
        let Term::Literal { datatype, .. } = self.term(index) else {
            return None;
        };
        let Term::Iri(text) = self.term(*datatype) else {
            return None;
        };
        self.projection
            .value_terms()
            .contains(&index)
            .then_some(&**text)
    }

    fn octets(&self, index: usize) -> Option<Vec<u8>> {
        if self.value_datatype(index) != Some(&format!("{XSD}hexBinary")) {
            return None;
        }
        let Term::Literal { lexical, .. } = self.term(index) else {
            return None;
        };
        let digits = lexical.as_bytes();
        digits
            .chunks(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).ok()?;
                u8::from_str_radix(text, 16).ok()
            })
            .collect()
    }

    fn kind_name(&self, node: usize) -> Option<&'static str> {
        let [found] = self.objects(node, "kind") else {
            return None;
        };
        KINDS
            .into_iter()
            .find(|name| self.iri(&format!("{F}{name}")) == Some(*found))
    }

    /// The members of the well-formed list at `head`, `Some(vec![])` for `rdf:nil` (PF-files 2.3).
    fn members(&self, head: usize) -> Option<Vec<usize>> {
        let nil = self.iri(&format!("{RDF}nil"));
        if Some(head) == nil {
            return Some(Vec::new());
        }
        let (first, rest) = (format!("{RDF}first"), format!("{RDF}rest"));
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        let mut node = head;
        while Some(node) != nil {
            if !seen.insert(node)
                || !matches!(self.term(node), Term::Blank { .. })
                || self.into.get(&node) != Some(&1)
            {
                return None;
            }
            let ([first], [rest]) = (self.objects_of(node, &first), self.objects_of(node, &rest))
            else {
                return None;
            };
            members.push(*first);
            node = *rest;
        }
        Some(members)
    }

    fn path(&self, node: usize) -> Option<Vec<usize>> {
        let [head] = self.objects(node, "path") else {
            return None;
        };
        self.members(*head)
    }

    fn valid_path(&self, node: usize) -> Option<Path> {
        self.path(node)?
            .into_iter()
            .map(|member| {
                self.octets(member)
                    .filter(|bytes| !matches!(&bytes[..], [] | [b'.'] | [b'.', b'.']))
            })
            .collect()
    }

    fn paths(&self) -> Vec<(usize, Path)> {
        self.entries
            .iter()
            .filter_map(|&node| Some((node, self.valid_path(node)?)))
            .collect()
    }

    fn records(&self, property: &str) -> BTreeSet<usize> {
        self.out
            .keys()
            .flat_map(|&node| self.objects(node, property).iter().copied())
            .collect()
    }

    fn in_range(&self, range: Range, object: usize) -> bool {
        match range {
            Range::List => {
                matches!(self.term(object), Term::Blank { .. })
                    || self.iri(&format!("{RDF}nil")) == Some(object)
            }
            Range::Kind => KINDS
                .iter()
                .any(|name| self.iri(&format!("{F}{name}")) == Some(object)),
            Range::Permission => PERMISSIONS
                .iter()
                .any(|name| self.iri(&format!("{F}{name}")) == Some(object)),
            Range::Time => self.value_datatype(object) == Some(&format!("{XSD}dateTime")),
            Range::Count => {
                self.value_datatype(object) == Some(&format!("{XSD}nonNegativeInteger"))
            }
            Range::Name => self.octets(object).is_some_and(|bytes| !bytes.is_empty()),
            Range::Octets => self.octets(object).is_some(),
            Range::Key => match self.term(object) {
                Term::Literal { lexical, datatype } => {
                    !lexical.is_empty()
                        && matches!(self.term(*datatype), Term::Iri(text) if **text == format!("{XSD}string"))
                }
                _ => false,
            },
            Range::Node => matches!(self.term(object), Term::Iri(_) | Term::Blank { .. }),
        }
    }
}

/// The failing checks among the first `checks`, each with the number of subjects it counts, in
/// ascending order of check (PF-files 5 and PF-files-10).
#[must_use]
pub fn violations(projection: &RdfProjection, checks: u64) -> Vec<(u64, u64)> {
    let tree = Tree::new(projection);
    let judges: [fn(&Tree<'_>) -> usize; 11] = [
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
    (1..=checks)
        .zip(judges)
        .filter_map(|(number, judge)| {
            let count = judge(&tree);
            (count > 0).then(|| (number, count as u64))
        })
        .collect()
}

/// Check 1: not exactly one path statement, or a path that is not well formed.
fn entry_path(tree: &Tree<'_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| tree.path(node).is_none())
        .count()
}

/// Check 2: a well-formed path with a member that is not a valid component.
fn component(tree: &Tree<'_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| tree.path(node).is_some() && tree.valid_path(node).is_none())
        .count()
}

/// Check 3: a valid path equal to the path of another entry.
fn duplicate_path(tree: &Tree<'_>) -> usize {
    let paths = tree.paths();
    paths
        .iter()
        .filter(|(_, path)| paths.iter().filter(|(_, other)| other == path).count() > 1)
        .count()
}

/// Check 4: a proper non-empty prefix that is the path of no directory entry.
fn missing_parent(tree: &Tree<'_>) -> usize {
    let paths = tree.paths();
    let directories: BTreeSet<&Path> = paths
        .iter()
        .filter(|(node, _)| tree.kind_name(*node) == Some("Directory"))
        .map(|(_, path)| path)
        .collect();
    paths
        .iter()
        .filter(|(_, path)| {
            (1..path.len()).any(|length| !directories.contains(&path[..length].to_vec()))
        })
        .count()
}

/// Check 5: not exactly one of the eight kinds, or a root that is no directory.
fn kind(tree: &Tree<'_>) -> usize {
    let nil = tree.iri(&format!("{RDF}nil"));
    tree.entries
        .iter()
        .filter(|&&node| {
            let kind = tree.kind_name(node);
            let root = matches!(tree.objects(node, "path"), [head] if Some(*head) == nil);
            kind.is_none() || (root && kind != Some("Directory"))
        })
        .count()
}

/// Check 6: a regular file without one blob binding, or another kind with a binding.
fn content_binding(tree: &Tree<'_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            let (all, blobs) = tree.bindings.get(&node).copied().unwrap_or((0, 0));
            match tree.kind_name(node) {
                Some("RegularFile") => all != 1 || blobs != 1,
                Some(_) => all > 0,
                None => false,
            }
        })
        .count()
}

/// Check 7: a repeated single-valued property, or a property that a kind needs and lacks.
fn cardinality(tree: &Tree<'_>) -> usize {
    let mut failing: BTreeSet<usize> = tree
        .out
        .keys()
        .copied()
        .filter(|&node| {
            AT_MOST_ONE
                .iter()
                .any(|property| tree.objects(node, property).len() > 1)
        })
        .collect();
    for &node in &tree.entries {
        let needs: &[&str] = match tree.kind_name(node) {
            Some("CharacterDevice" | "BlockDevice") => &["deviceMajor", "deviceMinor"],
            Some("SymbolicLink") => &["linkTarget"],
            Some("HardLink") => &["hardLinkOf"],
            _ => &[],
        };
        if needs
            .iter()
            .any(|property| tree.objects(node, property).is_empty())
        {
            failing.insert(node);
        }
    }
    for (link, own) in [
        ("extendedAttribute", ["attributeName", "attributeValue"]),
        ("archiveRecord", ["recordKey", "recordValue"]),
    ] {
        for record in tree.records(link) {
            if own
                .iter()
                .any(|property| tree.objects(record, property).is_empty())
            {
                failing.insert(record);
            }
        }
    }
    failing.len()
}

/// Check 8: a property statement on a subject outside the property's domain.
fn domain(tree: &Tree<'_>) -> usize {
    let attributes = tree.records("extendedAttribute");
    let archives = tree.records("archiveRecord");
    let mut failing = BTreeSet::new();
    for &node in tree.out.keys() {
        for (property, _) in RANGES {
            if tree.objects(node, property).is_empty() {
                continue;
            }
            let ok = if ENTRY_PROPERTIES.contains(&property) {
                tree.entry_set.contains(&node)
            } else {
                match property {
                    "deviceMajor" | "deviceMinor" => {
                        tree.entry_set.contains(&node)
                            && tree.kind_name(node).is_some_and(|k| DEVICE.contains(&k))
                    }
                    "linkTarget" => {
                        tree.entry_set.contains(&node)
                            && tree.kind_name(node) == Some("SymbolicLink")
                    }
                    "hardLinkOf" => {
                        tree.entry_set.contains(&node) && tree.kind_name(node) == Some("HardLink")
                    }
                    "attributeName" | "attributeValue" => attributes.contains(&node),
                    "recordKey" | "recordValue" => archives.contains(&node),
                    _ => true,
                }
            };
            if !ok {
                failing.insert(node);
            }
        }
    }
    for link in ["extendedAttribute", "archiveRecord"] {
        let mut owners: HashMap<usize, usize> = HashMap::new();
        for &node in tree.out.keys() {
            for &record in tree.objects(node, link) {
                *owners.entry(record).or_default() += 1;
            }
        }
        failing.extend(owners.into_iter().filter(|&(_, n)| n > 1).map(|(r, _)| r));
    }
    failing.len()
}

/// Check 9: a property statement whose object is not of the property's range.
fn value(tree: &Tree<'_>) -> usize {
    tree.out
        .keys()
        .filter(|&&node| {
            RANGES.iter().any(|&(property, range)| {
                tree.objects(node, property)
                    .iter()
                    .any(|&object| !tree.in_range(range, object))
            })
        })
        .count()
}

/// Check 10: a hard link whose single target is not a regular-file entry.
fn hard_link(tree: &Tree<'_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            tree.kind_name(node) == Some("HardLink")
                && matches!(
                    tree.objects(node, "hardLinkOf"),
                    [target] if !(tree.entry_set.contains(target)
                        && tree.kind_name(*target) == Some("RegularFile"))
                )
        })
        .count()
}

/// Check 11: two attribute records of one name or two archive records of one key.
fn record(tree: &Tree<'_>) -> usize {
    tree.entries
        .iter()
        .filter(|&&node| {
            [
                ("extendedAttribute", "attributeName"),
                ("archiveRecord", "recordKey"),
            ]
            .iter()
            .any(|&(link, name)| {
                let mut seen: HashMap<usize, usize> = HashMap::new();
                for &record in tree.objects(node, link) {
                    let names: BTreeSet<usize> =
                        tree.objects(record, name).iter().copied().collect();
                    for name in names {
                        *seen.entry(name).or_default() += 1;
                    }
                }
                seen.values().any(|&n| n > 1)
            })
        })
        .count()
}
