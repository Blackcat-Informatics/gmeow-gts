// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of PF-rollset (section 3) over the default graph of the visible dataset of the fold
//! of the whole file.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::{
    graph::{Graph, Value, OCTETS, UINT},
    Whole,
};

/// The number of checks that PF-rollset defines.
pub(super) const CHECKS: u64 = 6;

/// The namespace of the vocabulary (PF-rollset section 2).
const NAMESPACE: &str = "https://w3id.org/gts/pf/rollset#";

/// The IRIs of the vocabulary that the checks read, as term indices of the fold.
struct Vocabulary {
    order_predicate: Option<usize>,
    order_datatype: Option<usize>,
    member: Option<usize>,
    ordinal: Option<usize>,
    predecessor: Option<usize>,
    head: Option<usize>,
    file_digest: Option<usize>,
    entry_count: Option<usize>,
    order_min: Option<usize>,
    order_max: Option<usize>,
    binds: Option<usize>,
    content_digest: Option<usize>,
    content: Option<usize>,
    bytes: Option<usize>,
}

impl Vocabulary {
    fn new(graph: &Graph<'_>) -> Self {
        let term = |name: &str| graph.iri(&format!("{NAMESPACE}{name}"));
        Self {
            order_predicate: term("orderPredicate"),
            order_datatype: term("orderDatatype"),
            member: term("member"),
            ordinal: term("ordinal"),
            predecessor: term("predecessor"),
            head: term("head"),
            file_digest: term("fileDigest"),
            entry_count: term("entryCount"),
            order_min: term("orderMin"),
            order_max: term("orderMax"),
            binds: term("binds"),
            content_digest: term("contentDigest"),
            content: term("content"),
            bytes: term("bytes"),
        }
    }
}

/// The checks `1` to `checks` of PF-rollset, as each failing check and the number of judged nodes
/// for which it is the first failing check, in ascending order of check. Check `1` judges the file
/// as one node and, when it fails, no other check is judged; checks `2` to `6` judge each node of
/// type `rs:Member` and stop at its first failing check.
pub(super) fn violations(whole: &Whole<'_>, checks: u64) -> Vec<(u64, u64)> {
    let graph = &whole.graph;
    if checks == 0 {
        return Vec::new();
    }
    let vocabulary = Vocabulary::new(graph);
    let Some((catalogue, order_datatype)) = catalogue(graph, &vocabulary) else {
        return vec![(1, 1)];
    };
    let members = graph.nodes_of(graph.iri(&format!("{NAMESPACE}Member")));
    let attached: HashSet<usize> = graph
        .objects(catalogue, vocabulary.member)
        .iter()
        .copied()
        .collect();
    let ordinals: HashMap<usize, u64> = members
        .iter()
        .filter(|&&member| attached.contains(&member) && has_forms(graph, &vocabulary, member))
        .filter_map(|&member| Some((member, uint(graph, member, vocabulary.ordinal)?)))
        .collect();
    let mut seen: HashMap<u64, u64> = HashMap::new();
    for ordinal in ordinals.values() {
        *seen.entry(*ordinal).or_default() += 1;
    }
    let judged = Judged {
        graph,
        vocabulary: &vocabulary,
        ordinals: &ordinals,
        seen: &seen,
        members: &members.iter().copied().collect(),
        order_datatype,
    };
    let mut failed: BTreeMap<u64, u64> = BTreeMap::new();
    for &member in &members {
        if let Some(check) = judged
            .first_failure(member)
            .filter(|&check| check <= checks)
        {
            *failed.entry(check).or_default() += 1;
        }
    }
    failed.into_iter().collect()
}

/// Check `1`: the one node of type `rs:Catalogue` and the IRI of its `rs:orderDatatype`, when the
/// node states exactly one `rs:orderPredicate` and one `rs:orderDatatype`, each an IRI.
fn catalogue<'p>(graph: &Graph<'p>, vocabulary: &Vocabulary) -> Option<(usize, &'p str)> {
    let &[node] = graph
        .nodes_of(graph.iri(&format!("{NAMESPACE}Catalogue")))
        .as_slice()
    else {
        return None;
    };
    let one_iri = |predicate| match graph.objects(node, predicate) {
        &[object] => graph.iri_text(object),
        _ => None,
    };
    one_iri(vocabulary.order_predicate)?;
    Some((node, one_iri(vocabulary.order_datatype)?))
}

/// The `uint` of the one statement of `node` with `predicate`.
fn uint(graph: &Graph<'_>, node: usize, predicate: Option<usize>) -> Option<u64> {
    match graph.one(node, predicate)? {
        Value::Uint(value) => Some(value),
        _ => None,
    }
}

/// Whether the one statement of `node` with `predicate` has a value of the kind `kind`.
fn one_of(graph: &Graph<'_>, node: usize, predicate: Option<usize>, kind: u8) -> bool {
    matches!(
        (graph.one(node, predicate), kind),
        (Some(Value::Uint(_)), UINT) | (Some(Value::Octets(_)), OCTETS)
    )
}

/// The value of `rs:binds` of `member`: the one object, when it is `rs:content`, `rs:head` or
/// `rs:bytes`.
fn binds(graph: &Graph<'_>, vocabulary: &Vocabulary, member: usize) -> Option<usize> {
    match graph.objects(member, vocabulary.binds) {
        &[object]
            if [vocabulary.content, vocabulary.head, vocabulary.bytes].contains(&Some(object)) =>
        {
            Some(object)
        }
        _ => None,
    }
}

/// Check `2` of a member that the catalogue names: exactly one value of each statement, of the
/// kind or the form that section 2 gives it.
fn has_forms(graph: &Graph<'_>, vocabulary: &Vocabulary, member: usize) -> bool {
    one_of(graph, member, vocabulary.ordinal, UINT)
        && one_of(graph, member, vocabulary.entry_count, UINT)
        && one_of(graph, member, vocabulary.head, OCTETS)
        && one_of(graph, member, vocabulary.file_digest, OCTETS)
        && [vocabulary.order_min, vocabulary.order_max]
            .into_iter()
            .all(|predicate| match graph.objects(member, predicate) {
                &[object] => graph.datatype(object).is_some(),
                _ => false,
            })
        && binds(graph, vocabulary, member).is_some()
}

/// What checks `3` to `6` compare a member with.
struct Judged<'g, 'p> {
    graph: &'g Graph<'p>,
    vocabulary: &'g Vocabulary,
    /// The ordinal of each member that passes check `2`.
    ordinals: &'g HashMap<usize, u64>,
    /// The number of members that pass check `2` with each ordinal.
    seen: &'g HashMap<u64, u64>,
    /// The nodes of type `rs:Member`.
    members: &'g HashSet<usize>,
    /// The IRI that `rs:orderDatatype` states.
    order_datatype: &'p str,
}

impl Judged<'_, '_> {
    /// The first of checks `2` to `6` that `member` fails.
    fn first_failure(&self, member: usize) -> Option<u64> {
        let (graph, vocabulary) = (self.graph, self.vocabulary);
        let Some(&ordinal) = self.ordinals.get(&member) else {
            return Some(2);
        };
        let total = u64::try_from(self.members.len()).unwrap_or(u64::MAX);
        if !(1..=total).contains(&ordinal) || self.seen.get(&ordinal) != Some(&1) {
            return Some(3);
        }
        let predecessor = graph.objects(member, vocabulary.predecessor);
        let predecessor_holds = if ordinal == 1 {
            predecessor.is_empty()
        } else {
            matches!(predecessor, &[node] if self.members.contains(&node)
                && uint(graph, node, vocabulary.ordinal) == Some(ordinal - 1))
        };
        if !predecessor_holds {
            return Some(4);
        }
        let digest = graph.objects(member, vocabulary.content_digest);
        let digest_holds = if binds(graph, vocabulary, member) == vocabulary.content {
            matches!(digest, &[object] if matches!(graph.value(object), Some(Value::Octets(_))))
        } else {
            digest.is_empty()
        };
        if !digest_holds {
            return Some(5);
        }
        let typed = [vocabulary.order_min, vocabulary.order_max]
            .into_iter()
            .all(|predicate| {
                graph
                    .objects(member, predicate)
                    .first()
                    .and_then(|&object| graph.datatype(object))
                    == Some(self.order_datatype)
            });
        (!typed).then_some(6)
    }
}
