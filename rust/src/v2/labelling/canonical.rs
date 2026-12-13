// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The shared values of a labelling: component identities and their order, the canonical map,
//! and the canonical line sequence with its digest (L1 7.3, 7.6, 7.8, 7.9 and 7.15).

use std::collections::BTreeMap;

use super::{call::Call, input::Input, statistics::ComponentDimensions};

/// The context of a component identity (L1 7.15).
const COMPONENT_CONTEXT: &str = "nested-refinement-labelling 1 component";
/// The context of the digest of the canonical line sequence (L1 7.15).
const LINES_CONTEXT: &str = "nested-refinement-labelling 1 lines";

/// The canonical position of one blank node (L1 7.9 and 7.8): its position, the identity of its
/// top component, its local position inside the component and its copy index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalNode {
    /// The final position of the node (L1 6.5).
    pub position: u64,
    /// The 32-byte component identity (L1 7.8).
    pub component: [u8; 32],
    /// The position of the node minus the offset of its component.
    pub local_position: u64,
    /// The number of top components before this one with the same identity (L1 7.8).
    pub copy_index: u64,
}

/// A top component with its certificate and identity (L1 7.8).
#[derive(Debug)]
pub(crate) struct Certified {
    pub(crate) identity: [u8; 32],
    pub(crate) call: Call,
    pub(crate) dimensions: ComponentDimensions,
    pub(crate) start_units: u128,
}

/// The component identity: the context-keyed hash of the certificate encoding (L1 7.8).
pub(crate) fn identity(call: &Call) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(COMPONENT_CONTEXT);
    call.encode_into(&mut hasher);
    *hasher.finalize().as_bytes()
}

/// Order the top components by identity, then by smallest source identifier (L1 7.3, M2).
pub(crate) fn order(mut components: Vec<Certified>) -> Vec<Certified> {
    components.sort_by(|left, right| {
        left.identity
            .cmp(&right.identity)
            .then(left.call.smallest.cmp(&right.call.smallest))
    });
    components
}

/// The canonical map (L1 7.9): positions in the order of the ordered components, each component's
/// nodes in path order. The copy index ranks equal identities in that order.
pub(crate) fn canonical_map(ordered: &[Certified]) -> Vec<Option<CanonicalNode>> {
    let mut nodes: Vec<Option<CanonicalNode>> = Vec::new();
    let mut next_position = 0_u64;
    let mut copy_index = 0_u64;
    let mut previous: Option<[u8; 32]> = None;
    for component in ordered {
        if previous != Some(component.identity) {
            copy_index = 0;
            previous = Some(component.identity);
        }
        for (local, node) in component.call.ordered_nodes().into_iter().enumerate() {
            let slot = node;
            if nodes.len() <= slot {
                nodes.resize(slot + 1, None);
            }
            nodes[slot] = Some(CanonicalNode {
                position: next_position,
                component: component.identity,
                local_position: local as u64,
                copy_index,
            });
            next_position += 1;
        }
        copy_index += 1;
    }
    nodes
}

/// The canonical line sequence (L1 7.6): the encodings of every line with each blank leaf fixed
/// to its position, sorted, and the digest of the sequence.
pub(crate) fn positioned_sequence(
    input: &Input,
    positions: &[Option<u64>],
) -> (Vec<Vec<u8>>, [u8; 32]) {
    let mut encodings: Vec<Vec<u8>> = (0..input.lines())
        .map(|line| input.mask(line, &|node| positions.get(node).copied().flatten()))
        .collect();
    encodings.sort();
    let mut hasher = blake3::Hasher::new_derive_key(LINES_CONTEXT);
    hasher.update(&(encodings.len() as u64).to_be_bytes());
    for encoding in &encodings {
        hasher.update(encoding);
    }
    (encodings, *hasher.finalize().as_bytes())
}

/// The map of an input's blank nodes to their positions, by source identifier.
pub(crate) fn by_source(
    input: &Input,
    nodes: &[Option<CanonicalNode>],
) -> BTreeMap<Vec<u8>, CanonicalNode> {
    input
        .node_ids()
        .filter_map(|node| {
            nodes
                .get(node)
                .cloned()
                .flatten()
                .map(|canonical| (input.source(node).to_vec(), canonical))
        })
        .collect()
}
