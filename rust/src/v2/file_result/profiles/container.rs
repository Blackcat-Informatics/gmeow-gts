// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of PF-container (section 6) over the file, the visible dataset of the fold of the
//! whole file, and the graph states that its exports name (P3 7.2).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::{
    graph::{Graph, Value, RDF_TYPE},
    Whole,
};
use crate::v2::{
    file_result::{enveloped_type, forward::StatePlace, ResultError, SUPPRESS},
    fold::fold_projection,
    rdf::{BlobName, DeclaredBlob, Line, RdfProjection, Term},
    reader::{WireRead, WireSegment},
    sealing::SealedOutcome,
    sparse::Referent,
};

/// The number of checks that PF-container defines.
pub(super) const CHECKS: u64 = 17;
/// Check `14`, `container_canonical_claim`, the one check that runs for each segment that
/// declares the profile.
pub(super) const CANONICAL_CLAIM: u64 = 14;

/// The namespace of the vocabulary (PF-container section 3).
const NAMESPACE: &str = "https://w3id.org/gts/pf/container#";
/// The `value_kind` codes `bool` and `time` (P3 1.5).
const BOOL: u8 = 1;
const TIME: u8 = 4;
/// The first of checks `15` to `17`, which judge the content of an observation against the graph
/// state of its export.
const LATE_CHECKS: u64 = 15;
/// No upper bound on the number of statements of a property.
const ANY: usize = usize::MAX;

/// The range of the objects of a property (PF-container 3.3 and 3.4).
#[derive(Clone, Copy)]
enum Range {
    /// An IRI.
    Iri,
    /// An IRI or a blank node.
    Node,
    /// An export, which is an IRI.
    Export,
    /// One of the five kind IRIs.
    Kind,
    /// A time literal.
    Time,
    /// A truth literal.
    Truth,
    /// A count literal.
    Count,
    /// An octets literal whose octets are not empty.
    Octets,
}

/// A property of the vocabulary as the checks judge it: its term, the least and the greatest
/// number of its statements on one subject, and the range of its objects.
type Property = (Option<usize>, usize, usize, Range);

/// The IRIs of the vocabulary, as term indices of the fold.
struct Vocabulary {
    previous_export: Option<usize>,
    root: Option<usize>,
    export_properties: [Property; 5],
    export: Option<usize>,
    resource: Option<usize>,
    kind: Option<usize>,
    last_modified: Option<usize>,
    media_type: Option<usize>,
    entity_tag: Option<usize>,
    graph: Option<usize>,
    status: Option<usize>,
    auxiliary_for: Option<usize>,
    relation_type: Option<usize>,
    contains: Option<usize>,
    parent: Option<usize>,
    observation_properties: [Property; 14],
    rdf_resource: Option<usize>,
    non_rdf_resource: Option<usize>,
    container_resource: Option<usize>,
    unreadable: Option<usize>,
    absent: Option<usize>,
}

impl Vocabulary {
    fn new(graph: &Graph<'_>) -> Self {
        let term = |name: &str| graph.iri(&format!("{NAMESPACE}{name}"));
        let previous_export = term("previousExport");
        let root = term("root");
        let export = term("export");
        let resource = term("resource");
        let kind = term("kind");
        let last_modified = term("lastModified");
        let media_type = term("mediaType");
        let entity_tag = term("entityTag");
        let graph_name = term("graph");
        let status = term("status");
        let auxiliary_for = term("auxiliaryFor");
        let relation_type = term("relationType");
        let contains = term("contains");
        let parent = term("parent");
        Self {
            previous_export,
            root,
            export_properties: [
                (previous_export, 0, 1, Range::Export),
                (root, 1, 1, Range::Iri),
                (term("retrievedBy"), 1, 1, Range::Iri),
                (term("exportedAt"), 1, 1, Range::Time),
                (term("complete"), 1, 1, Range::Truth),
            ],
            export,
            resource,
            kind,
            last_modified,
            media_type,
            entity_tag,
            graph: graph_name,
            status,
            auxiliary_for,
            relation_type,
            contains,
            parent,
            // `relationType` is judged beside `auxiliaryFor`; its number is not fixed alone.
            observation_properties: [
                (export, 1, 1, Range::Export),
                (resource, 1, 1, Range::Iri),
                (term("retrievedIri"), 0, 1, Range::Iri),
                (kind, 1, 1, Range::Kind),
                (term("retrievedAt"), 1, 1, Range::Time),
                (last_modified, 0, 1, Range::Time),
                (media_type, 0, 1, Range::Octets),
                (entity_tag, 0, 1, Range::Octets),
                (graph_name, 0, 1, Range::Node),
                (status, 0, 1, Range::Count),
                (auxiliary_for, 0, 1, Range::Iri),
                (contains, 0, ANY, Range::Iri),
                (parent, 0, 1, Range::Iri),
                (term("managedPredicate"), 0, ANY, Range::Iri),
            ],
            rdf_resource: term("RdfResource"),
            non_rdf_resource: term("NonRdfResource"),
            container_resource: term("ContainerResource"),
            unreadable: term("Unreadable"),
            absent: term("Absent"),
        }
    }

    /// The five kind IRIs.
    fn kinds(&self) -> [Option<usize>; 5] {
        [
            self.rdf_resource,
            self.non_rdf_resource,
            self.container_resource,
            self.unreadable,
            self.absent,
        ]
    }

    /// The predicates of 3.3, the export properties.
    fn export_predicates(&self) -> impl Iterator<Item = usize> + '_ {
        self.export_properties
            .iter()
            .filter_map(|&(predicate, ..)| predicate)
    }

    /// The predicates of 3.4, the observation properties, `relationType` included.
    fn observation_predicates(&self) -> impl Iterator<Item = usize> + '_ {
        self.observation_properties
            .iter()
            .filter_map(|&(predicate, ..)| predicate)
            .chain(self.relation_type)
    }
}

/// What the checks read of the file: the default graph, the visible lines and bindings, the
/// exports and the observations.
struct Archive<'g, 'p> {
    graph: &'g Graph<'p>,
    projection: &'p RdfProjection,
    vocabulary: Vocabulary,
    /// The terms `X` with `(X, rdf:type, c:Export)`, in ascending term index.
    exports: BTreeSet<usize>,
    /// The terms `O` with `(O, rdf:type, c:Observation)`, in ascending term index.
    observations: BTreeSet<usize>,
    /// The lines of the visible dataset.
    lines: BTreeSet<Line>,
    /// The visible bindings of each term.
    bindings: HashMap<usize, Vec<Referent>>,
}

/// The checks `1` to `checks` of PF-container that run once for the file, check `14` aside, as
/// each failing check and the count of its finding, in ascending order of check.
///
/// # Errors
///
/// Returns [`ResultError::Unsupported`] when the fold of a graph state that an export names is not
/// formed.
pub(super) fn violations(whole: &Whole<'_>, checks: u64) -> Result<Vec<(u64, u64)>, ResultError> {
    let graph = &whole.graph;
    let vocabulary = Vocabulary::new(graph);
    let of_class = |name: &str| -> BTreeSet<usize> {
        let (Some(class), Some(kind)) = (
            graph.iri(&format!("{NAMESPACE}{name}")),
            graph.iri(RDF_TYPE),
        ) else {
            return BTreeSet::new();
        };
        graph
            .statements()
            .filter(|&(_, predicate, object)| predicate == kind && object == class)
            .map(|(subject, ..)| subject)
            .collect()
    };
    let mut bindings: HashMap<usize, Vec<Referent>> = HashMap::new();
    for (term, referent) in whole.projection.visible_referents() {
        bindings.entry(term).or_default().push(referent);
    }
    let archive = Archive {
        graph,
        projection: whole.projection,
        exports: of_class("Export"),
        observations: of_class("Observation"),
        vocabulary,
        lines: whole.projection.visible_lines(),
        bindings,
    };
    let chain = archive.chain();
    let current_defined = chain.is_some()
        && archive.export_properties() == 0
        && archive.observation_properties() == 0
        && archive.observation_duplicate() == 0;
    let current = match (&chain, current_defined) {
        (Some(chain), true) => archive.current(chain),
        _ => [0; 3],
    };
    let late = if checks >= LATE_CHECKS {
        archive.late(whole)?
    } else {
        [0; 3]
    };
    let mut found = Vec::new();
    for check in (1..=checks.min(CHECKS)).filter(|&check| check != CANONICAL_CLAIM) {
        let failed = match check {
            1 => suppress_frames(whole.read),
            2 => archive.export_state(),
            3 => match chain {
                Some(_) => 0,
                None => u64::try_from(archive.exports.len().max(1)).unwrap_or(u64::MAX),
            },
            4 => archive.export_properties(),
            5 => archive.observation_properties(),
            6 => archive.observation_duplicate(),
            7 => archive.kind_content(),
            8 => archive.graph_shared(),
            9 => archive.graph_orphan(),
            10 => archive.blank_shared(),
            11..=13 => current[usize::try_from(check - 11).unwrap_or(0)],
            _ => late[usize::try_from(check - LATE_CHECKS).unwrap_or(0)],
        };
        if failed > 0 {
            found.push((check, failed));
        }
    }
    Ok(found)
}

/// The number of `n`.
fn number(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Check `1`: the items of the file that pass the envelope test with `frame_type` `suppress`, and
/// the inner frames of that type opened from a sealed frame (P8, "The inner frame"). The checks
/// judge the file as its fold reads it (P7, "The fold of the whole file"), so the items counted
/// are those of the segments whose opener is readable; the items that a reader only delimits
/// after an opener that is not readable stand in the visibility state alone.
fn suppress_frames(read: &WireRead<'_>) -> u64 {
    let readable = || {
        read.segments
            .iter()
            .filter(|segment| segment.opener.state().1.is_some())
    };
    let items = readable()
        .flat_map(|segment| segment.items.iter().skip(1))
        .filter(|item| {
            read.input
                .get(item.offset..item.end)
                .is_some_and(|bytes| enveloped_type(bytes) == Some(SUPPRESS))
        })
        .count();
    let inner = readable()
        .flat_map(|segment| &segment.frames)
        .filter(|frame| {
            matches!(&frame.sealed, Some(SealedOutcome::Opened(inner))
                if inner.frame_type == Some(SUPPRESS))
        })
        .count();
    number(items + inner)
}

impl Archive<'_, '_> {
    /// Whether `object` is in `range` (PF-container 3.2 to 3.4): the forms of a literal are judged
    /// by the pairs of VALUES and never by a lexical form (PF-container-11).
    fn in_range(&self, object: usize, range: Range) -> bool {
        let graph = self.graph;
        let iri = matches!(graph.term(object), Some(Term::Iri(_)));
        match range {
            Range::Iri => iri,
            Range::Node => matches!(graph.term(object), Some(Term::Iri(_) | Term::Blank { .. })),
            Range::Export => iri && self.exports.contains(&object),
            Range::Kind => self.vocabulary.kinds().contains(&Some(object)),
            Range::Time => graph.value(object) == Some(Value::Other(TIME)),
            Range::Truth => graph.value(object) == Some(Value::Other(BOOL)),
            Range::Count => matches!(graph.value(object), Some(Value::Uint(_))),
            Range::Octets => {
                matches!(graph.value(object), Some(Value::Octets(bytes)) if !bytes.is_empty())
            }
        }
    }

    /// Whether the statements of `subject` with each property of `properties` are in the number
    /// and the range that the property states.
    fn holds(&self, subject: usize, properties: &[Property]) -> bool {
        properties.iter().all(|&(predicate, least, most, range)| {
            let objects = self.graph.objects(subject, predicate);
            (least..=most).contains(&objects.len())
                && objects.iter().all(|&object| self.in_range(object, range))
        })
    }

    /// The one object of `subject` with `predicate`, when there is exactly one.
    fn one(&self, subject: usize, predicate: Option<usize>) -> Option<usize> {
        match self.graph.objects(subject, predicate) {
            &[object] => Some(object),
            _ => None,
        }
    }

    /// The observations of the export `export`: the terms `O` with the visible statement
    /// `(O, c:export, X)` (PF-container section 2).
    fn observations_of(&self, export: usize) -> BTreeSet<usize> {
        self.graph
            .statements()
            .filter(|&(_, predicate, object)| {
                Some(predicate) == self.vocabulary.export && object == export
            })
            .map(|(subject, ..)| subject)
            .collect()
    }

    /// Check `2`: the exports that have not exactly one visible binding, or whose binding is not
    /// a `state` referent.
    fn export_state(&self) -> u64 {
        number(
            self.exports
                .iter()
                .filter(|export| {
                    !matches!(
                        self.bindings.get(export).map(Vec::as_slice),
                        Some(&[Referent::State(_)])
                    )
                })
                .count(),
        )
    }

    /// Check `3`: the place of each export in chain order, when the exports form one chain: one
    /// first export lacks `c:previousExport`, no export is the `c:previousExport` of more than one
    /// export, and following `c:previousExport` from each export reaches the first export.
    fn chain(&self) -> Option<BTreeMap<usize, usize>> {
        let previous = |export: usize| self.graph.objects(export, self.vocabulary.previous_export);
        let mut first = self
            .exports
            .iter()
            .filter(|&&export| previous(export).is_empty());
        let (Some(&first), None) = (first.next(), first.next()) else {
            return None;
        };
        let mut named: HashMap<usize, usize> = HashMap::new();
        for &export in &self.exports {
            for &earlier in previous(export) {
                *named.entry(earlier).or_default() += 1;
            }
        }
        if named.values().any(|&times| times > 1) {
            return None;
        }
        let mut places = BTreeMap::new();
        for &export in &self.exports {
            let mut walked = vec![export];
            let mut at = export;
            while at != first {
                match previous(at) {
                    &[earlier] if self.exports.contains(&earlier) && !walked.contains(&earlier) => {
                        walked.push(earlier);
                        at = earlier;
                    }
                    _ => return None,
                }
            }
            places.insert(export, walked.len() - 1);
        }
        Some(places)
    }

    /// Check `4`: the exports that are not an IRI, or that state a property of 3.3 in another
    /// number than 3.3 states or with an object outside its range.
    fn export_properties(&self) -> u64 {
        let properties = &self.vocabulary.export_properties;
        number(
            self.exports
                .iter()
                .filter(|&&export| {
                    !matches!(self.graph.term(export), Some(Term::Iri(_)))
                        || !self.holds(export, properties)
                })
                .count(),
        )
    }

    /// Check `5`: the subjects that are an observation stating a property of 3.4 in another number
    /// than 3.4 states or with an object outside its range, or that state a property of 3.3 or
    /// 3.4 without being of its class.
    fn observation_properties(&self) -> u64 {
        let vocabulary = &self.vocabulary;
        let has = |subject: usize, mut predicates: Box<dyn Iterator<Item = usize> + '_>| {
            predicates.any(|predicate| !self.graph.objects(subject, Some(predicate)).is_empty())
        };
        number(
            self.graph
                .subjects()
                .filter(|&subject| {
                    let observation = self.observations.contains(&subject);
                    let failed_observation = observation && {
                        let auxiliary = self.graph.objects(subject, vocabulary.auxiliary_for);
                        let relation = self.graph.objects(subject, vocabulary.relation_type);
                        !self.holds(subject, &vocabulary.observation_properties)
                            || relation.len() != usize::from(!auxiliary.is_empty())
                            || !relation
                                .iter()
                                .all(|&object| self.in_range(object, Range::Octets))
                    };
                    failed_observation
                        || (!observation
                            && has(subject, Box::new(vocabulary.observation_predicates())))
                        || (!self.exports.contains(&subject)
                            && has(subject, Box::new(vocabulary.export_predicates())))
                })
                .count(),
        )
    }

    /// Check `6`: the observations whose `c:resource` objects and `c:export` objects are those of
    /// another observation.
    fn observation_duplicate(&self) -> u64 {
        let vocabulary = &self.vocabulary;
        let mut by_pair: HashMap<(BTreeSet<usize>, BTreeSet<usize>), Vec<usize>> = HashMap::new();
        for &observation in &self.observations {
            let objects = |predicate| -> BTreeSet<usize> {
                self.graph
                    .objects(observation, predicate)
                    .iter()
                    .copied()
                    .collect()
            };
            let (resources, exports) = (objects(vocabulary.resource), objects(vocabulary.export));
            if !resources.is_empty() && !exports.is_empty() {
                by_pair
                    .entry((resources, exports))
                    .or_default()
                    .push(observation);
            }
        }
        let duplicated: HashSet<usize> = by_pair
            .into_values()
            .filter(|observations| observations.len() > 1)
            .flatten()
            .collect();
        number(duplicated.len())
    }

    /// Check `7`: the observations with one kind, one of the five, whose content differs from the
    /// row of its kind in 3.5.
    fn kind_content(&self) -> u64 {
        let vocabulary = &self.vocabulary;
        number(
            self.observations
                .iter()
                .filter(|&&observation| {
                    let Some(kind) = self
                        .one(observation, vocabulary.kind)
                        .filter(|kind| vocabulary.kinds().contains(&Some(*kind)))
                    else {
                        return false;
                    };
                    let count = |predicate| self.graph.objects(observation, predicate).len();
                    let bindings = self
                        .bindings
                        .get(&observation)
                        .map_or(&[][..], Vec::as_slice);
                    let blob = matches!(bindings, &[Referent::Blob(..)]);
                    let kind = Some(kind);
                    let holds = if kind == vocabulary.rdf_resource {
                        count(vocabulary.graph) == 1
                            && bindings.is_empty()
                            && count(vocabulary.status) == 0
                            && count(vocabulary.contains) == 0
                    } else if kind == vocabulary.non_rdf_resource {
                        count(vocabulary.graph) == 0
                            && blob
                            && count(vocabulary.status) == 0
                            && count(vocabulary.contains) == 0
                            && count(vocabulary.media_type) > 0
                    } else if kind == vocabulary.container_resource {
                        count(vocabulary.graph) <= 1
                            && bindings.is_empty()
                            && count(vocabulary.status) == 0
                    } else if kind == vocabulary.unreadable {
                        count(vocabulary.graph) == 0
                            && bindings.is_empty()
                            && count(vocabulary.status) <= 1
                            && count(vocabulary.contains) == 0
                    } else {
                        count(vocabulary.graph) == 0
                            && bindings.is_empty()
                            && count(vocabulary.status) == 0
                            && count(vocabulary.contains) == 0
                            && count(vocabulary.media_type) == 0
                            && count(vocabulary.entity_tag) == 0
                            && count(vocabulary.last_modified) == 0
                    };
                    !holds
                })
                .count(),
        )
    }

    /// The `c:graph` objects of the observations, each with the observations that name it.
    fn graph_names(&self) -> BTreeMap<usize, BTreeSet<usize>> {
        let mut names: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &observation in &self.observations {
            for &name in self.graph.objects(observation, self.vocabulary.graph) {
                names.entry(name).or_default().insert(observation);
            }
        }
        names
    }

    /// Check `8`: the observations whose `c:graph` object is the `c:graph` object of another
    /// observation.
    fn graph_shared(&self) -> u64 {
        let shared: BTreeSet<usize> = self
            .graph_names()
            .into_values()
            .filter(|observations| observations.len() > 1)
            .flatten()
            .collect();
        number(shared.len())
    }

    /// Check `9`: the named graphs of the visible dataset (P3 9.4) that are the `c:graph` of no
    /// observation.
    fn graph_orphan(&self) -> u64 {
        let named = self.graph_names();
        let graphs: BTreeSet<usize> = self.lines.iter().filter_map(|line| line.graph()).collect();
        number(
            graphs
                .iter()
                .filter(|graph| !named.contains_key(graph))
                .count(),
        )
    }

    /// The blank nodes that occur in `slot`, at any depth of a triple term.
    fn blanks(&self, slot: usize, found: &mut BTreeSet<usize>) {
        let mut pending = vec![slot];
        while let Some(term) = pending.pop() {
            match self.graph.term(term) {
                Some(Term::Blank { .. }) => {
                    found.insert(term);
                }
                Some(Term::Triple((subject, predicate, object))) => {
                    pending.extend([*subject, *predicate, *object]);
                }
                _ => {}
            }
        }
    }

    /// Check `10`: the blank nodes that occur in a line of a graph named by an observation and in
    /// a line that is not of that graph, other than the default-graph line `(O, c:graph, b)` by
    /// which an observation names the graph `b`.
    fn blank_shared(&self) -> u64 {
        let named = self.graph_names();
        let naming = |line: &Line| match *line {
            Line::Quad {
                subject,
                predicate,
                object,
                graph: None,
            } => (Some(predicate) == self.vocabulary.graph
                && self.observations.contains(&subject)
                && matches!(self.graph.term(object), Some(Term::Blank { .. })))
            .then_some(object),
            _ => None,
        };
        // The graphs of the lines in which each blank node occurs.
        let mut graphs: BTreeMap<usize, BTreeSet<Option<usize>>> = BTreeMap::new();
        for line in &self.lines {
            let mut found = BTreeSet::new();
            for slot in line.slots().into_iter().flatten() {
                self.blanks(slot, &mut found);
            }
            let excepted = naming(line);
            for blank in found {
                if excepted != Some(blank) {
                    graphs.entry(blank).or_default().insert(line.graph());
                }
            }
        }
        number(
            graphs
                .values()
                .filter(|graphs| {
                    graphs.len() > 1
                        && graphs
                            .iter()
                            .any(|graph| graph.is_some_and(|graph| named.contains_key(&graph)))
                })
                .count(),
        )
    }

    /// Checks `11` to `13`, when the current state is defined (PF-container section 2, THE
    /// CURRENT STATE): the number of current observations of live resources that fail each.
    fn current(&self, chain: &BTreeMap<usize, usize>) -> [u64; 3] {
        let vocabulary = &self.vocabulary;
        // The current observation of each resource: the one whose export has the greatest place.
        let mut current: HashMap<usize, (usize, usize)> = HashMap::new();
        for &observation in &self.observations {
            let (Some(resource), Some(place)) = (
                self.one(observation, vocabulary.resource),
                self.one(observation, vocabulary.export)
                    .and_then(|export| chain.get(&export).copied()),
            ) else {
                continue;
            };
            let held = current.entry(resource).or_insert((place, observation));
            if place > held.0 {
                *held = (place, observation);
            }
        }
        let current: HashMap<usize, usize> = current
            .into_iter()
            .map(|(resource, (_, observation))| (resource, observation))
            .collect();
        let live = |resource: &usize| {
            current.get(resource).is_some_and(|&observation| {
                self.one(observation, vocabulary.kind) != vocabulary.absent
            })
        };
        let objects = |resource: &usize, predicate| {
            current.get(resource).map_or(&[][..], |&observation| {
                self.graph.objects(observation, predicate)
            })
        };
        let lives: BTreeSet<usize> = current.keys().copied().filter(live).collect();
        let dangling_auxiliary = lives
            .iter()
            .filter(|resource| {
                objects(resource, vocabulary.auxiliary_for)
                    .iter()
                    .any(|named| !live(named))
            })
            .count();
        let dangling_containment = lives
            .iter()
            .filter(|resource| {
                objects(resource, vocabulary.contains)
                    .iter()
                    .any(|member| !current.contains_key(member))
            })
            .count();
        // The reachable resources: the roots of the latest export, closed under containment, and
        // under `c:parent` and `c:auxiliaryFor` from a live resource.
        let latest = chain
            .iter()
            .max_by_key(|&(_, place)| *place)
            .map(|(&export, _)| export);
        let mut reachable: BTreeSet<usize> = latest
            .map_or(&[][..], |export| {
                self.graph.objects(export, vocabulary.root)
            })
            .iter()
            .copied()
            .collect();
        loop {
            let added: Vec<usize> = lives
                .iter()
                .filter(|resource| !reachable.contains(resource))
                .filter(|resource| {
                    reachable
                        .iter()
                        .any(|holder| objects(holder, vocabulary.contains).contains(resource))
                        || [vocabulary.parent, vocabulary.auxiliary_for]
                            .into_iter()
                            .any(|predicate| {
                                objects(resource, predicate)
                                    .iter()
                                    .any(|named| reachable.contains(named))
                            })
                })
                .copied()
                .collect();
            if added.is_empty() {
                break;
            }
            reachable.extend(added);
        }
        let outside = lives
            .iter()
            .filter(|resource| !reachable.contains(resource))
            .count();
        [
            number(dangling_auxiliary),
            number(dangling_containment),
            number(outside),
        ]
    }

    /// Checks `15` to `17`: for each export whose `state` referent resolves, the observations of
    /// the export whose lines (`15`), graph lines (`16`) or blob binding (`17`) are not of the
    /// fold of the state (PF-container-13).
    fn late(&self, whole: &Whole<'_>) -> Result<[u64; 3], ResultError> {
        let mut states: HashMap<StatePlace, State> = HashMap::new();
        let mut failed: [BTreeSet<usize>; 3] = Default::default();
        for &export in &self.exports {
            for referent in self.bindings.get(&export).into_iter().flatten() {
                let Referent::State(identifier) = referent else {
                    continue;
                };
                let Some(place) = whole.totals.state(identifier) else {
                    continue;
                };
                let state = match states.entry(place) {
                    std::collections::hash_map::Entry::Occupied(held) => held.into_mut(),
                    std::collections::hash_map::Entry::Vacant(free) => {
                        free.insert(State::new(whole.read, place)?)
                    }
                };
                for observation in self.observations_of(export) {
                    if self.observation_late(observation, state) {
                        failed[0].insert(observation);
                    }
                    if self.graph_late(observation, state) {
                        failed[1].insert(observation);
                    }
                    if self.blob_late(whole, observation, state) {
                        failed[2].insert(observation);
                    }
                }
            }
        }
        Ok(failed.map(|observations| number(observations.len())))
    }

    /// Check `15` of `observation`: a line of its content (PF-container section 2, (a)) that is
    /// not a line of the fold of the state.
    fn observation_late(&self, observation: usize, state: &State) -> bool {
        let subject_of = |triple: usize| match self.graph.term(triple) {
            Some(Term::Triple((subject, ..))) => Some(*subject),
            _ => None,
        };
        let reifiers: BTreeSet<usize> = self
            .lines
            .iter()
            .filter_map(|line| match *line {
                Line::ReifierBinding {
                    reifier,
                    triple,
                    graph: None,
                } if subject_of(triple) == Some(observation) => Some(reifier),
                _ => None,
            })
            .collect();
        self.lines
            .iter()
            .filter(|line| match **line {
                Line::Quad {
                    subject,
                    graph: None,
                    ..
                } => subject == observation,
                Line::ReifierBinding {
                    triple,
                    graph: None,
                    ..
                } => subject_of(triple) == Some(observation),
                Line::Annotation {
                    reifier,
                    graph: None,
                    ..
                } => reifiers.contains(&reifier),
                _ => false,
            })
            .any(|line| !state.holds_line(self.projection, *line))
    }

    /// Check `16` of `observation`: a visible line that carries the name of its graph, or the
    /// `empty_graph` line of that name, that is not a line of the fold of the state.
    fn graph_late(&self, observation: usize, state: &State) -> bool {
        let names = self.graph.objects(observation, self.vocabulary.graph);
        self.lines
            .iter()
            .filter(|line| line.graph().is_some_and(|graph| names.contains(&graph)))
            .any(|line| !state.holds_line(self.projection, *line))
    }

    /// Check `17` of `observation`: a visible binding of it to a blob `N` that is not a binding of
    /// the fold of the state, or whose entry is not in the blob set of the state, differs there
    /// from the entry of the file, or is `present` and INCOMPLETE there (P4 6).
    fn blob_late(&self, whole: &Whole<'_>, observation: usize, state: &State) -> bool {
        let names = self
            .bindings
            .get(&observation)
            .into_iter()
            .flatten()
            .filter_map(|referent| match *referent {
                Referent::Blob(algorithm, digest) => Some((algorithm, digest)),
                Referent::Frame(_) | Referent::State(_) => None,
            });
        let local = state.translate(self.projection, observation);
        names.into_iter().any(|name: BlobName| {
            let bound = local.is_some_and(|local| {
                state
                    .projection
                    .bindings()
                    .contains(&(local, Referent::Blob(name.0, name.1)))
            });
            let Some(entry) = state.projection.blobs().get(&name) else {
                return true;
            };
            !bound
                || whole
                    .projection
                    .blobs()
                    .get(&name)
                    .is_none_or(|file| !same_entry(entry, file))
                || (entry.present && incomplete(whole, entry, name))
        })
    }
}

/// Whether two entries of a blob set are equal in every field (P4 5).
fn same_entry(left: &DeclaredBlob, right: &DeclaredBlob) -> bool {
    left.present == right.present
        && left.length == right.length
        && left.media_types == right.media_types
}

/// Whether the blob `name` is INCOMPLETE in a state whose blob set holds `entry`: no declaration
/// of it in the state is verified, and none is refused by the total rebuilt length of the read or
/// not run (P4 6.3). A declaration in the state is served only by the units of its own segment
/// that stand before it, which stand before the commit, so its outcome in the state is its rebuild
/// state in the read (P3 7.2, THE UNITS OF A STATE).
fn incomplete(whole: &Whole<'_>, entry: &DeclaredBlob, name: BlobName) -> bool {
    let decided: Vec<_> = entry
        .places()
        .filter_map(|(segment, position)| {
            whole
                .totals
                .declared
                .get(&(segment, position, name.1))
                .copied()
        })
        .collect();
    !decided
        .iter()
        .any(|rebuild| rebuild.verified || rebuild.unchecked)
}

/// The fold of a graph state (P3 7.2) as checks `15` to `17` compare with it: its lines and
/// bindings, hidden or visible, and its terms by value.
struct State {
    projection: RdfProjection,
    lines: BTreeSet<Line>,
    terms: HashMap<Term, usize>,
}

impl State {
    /// The state that the commit at `place` names: the fold of every segment of its run before
    /// the segment of the commit, whole, and of that segment up to and including the commit, each
    /// segment with its ordinal in the file (P3-63).
    fn new(read: &WireRead<'_>, place: StatePlace) -> Result<Self, ResultError> {
        let mut run: Vec<(usize, WireSegment<'_>)> = (place.first..=place.segment)
            .filter_map(|ordinal| Some((ordinal, read.segments.get(ordinal)?.clone())))
            .collect();
        if let Some((_, last)) = run.last_mut() {
            last.frames.retain(|frame| frame.position <= place.position);
        }
        let projection = fold_projection(
            run.iter().map(|(ordinal, segment)| (*ordinal, segment)),
            read.reader_registry,
        )
        .map_err(|_error| {
            ResultError::Unsupported("a profile check over a graph state whose fold is not formed")
        })?;
        let terms = projection
            .terms()
            .iter()
            .enumerate()
            .map(|(index, term)| (term.clone(), index))
            .collect();
        Ok(Self {
            lines: projection.lines(),
            terms,
            projection,
        })
    }

    /// The index in the state of the term at `index` of the fold of the file, compared as a typed
    /// value; a blank node is the node of the same pair of segment ordinal and label (PF-container-13).
    fn translate(&self, file: &RdfProjection, index: usize) -> Option<usize> {
        let local = match file.terms().get(index)? {
            Term::Literal { lexical, datatype } => Term::Literal {
                lexical: lexical.clone(),
                datatype: self.translate(file, *datatype)?,
            },
            Term::Triple((subject, predicate, object)) => Term::Triple((
                self.translate(file, *subject)?,
                self.translate(file, *predicate)?,
                self.translate(file, *object)?,
            )),
            term => term.clone(),
        };
        self.terms.get(&local).copied()
    }

    /// Whether the line `line` of the fold of the file is a line of the fold of the state.
    fn holds_line(&self, file: &RdfProjection, line: Line) -> bool {
        let slot = |index: usize| self.translate(file, index);
        let graph = |name: Option<usize>| match name {
            Some(name) => slot(name).map(Some),
            None => Some(None),
        };
        let local = match line {
            Line::Quad {
                subject,
                predicate,
                object,
                graph: name,
            } => (|| {
                Some(Line::Quad {
                    subject: slot(subject)?,
                    predicate: slot(predicate)?,
                    object: slot(object)?,
                    graph: graph(name)?,
                })
            })(),
            Line::ReifierBinding {
                reifier,
                triple,
                graph: name,
            } => (|| {
                Some(Line::ReifierBinding {
                    reifier: slot(reifier)?,
                    triple: slot(triple)?,
                    graph: graph(name)?,
                })
            })(),
            Line::Annotation {
                reifier,
                predicate,
                object,
                graph: name,
            } => (|| {
                Some(Line::Annotation {
                    reifier: slot(reifier)?,
                    predicate: slot(predicate)?,
                    object: slot(object)?,
                    graph: graph(name)?,
                })
            })(),
            Line::EmptyGraph { graph: name } => slot(name).map(|graph| Line::EmptyGraph { graph }),
        };
        local.is_some_and(|local| self.lines.contains(&local))
    }
}
