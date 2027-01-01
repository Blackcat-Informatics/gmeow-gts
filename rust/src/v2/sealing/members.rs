// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The layout, the claims and the runs of the sealed member index of one segment (P8 8.3: P8-44,
//! P8-45 and P8-62).
//!
//! A sealed member index is a sealed frame of inner type `sealed_members`. Its layout is judged from
//! the frames of the segment in order, and its claims and the runs of its packs once the packs of the
//! segment are opened: a pack counts its members only when its inner frame passes the rules of step
//! 10.

use std::collections::{BTreeMap, HashMap};

use super::{
    inner::{InnerDetail, MemberIndex},
    open::{sealed_key_index, SealedOutcome, SEALED},
};
use crate::v2::{attachments::PACK, reader::WireFrame};

/// `Nr`, the count constant of the entry frames (P7, "The constants").
const RUN_MEMBERS: u64 = 1 << 20;

/// The outcome of the member indexes of one segment.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct Judgement {
    /// The position of each member index that P8-62 refuses.
    pub(super) broken: Vec<usize>,
    /// The position of each `index_claim_failed` with the reason `sealed_members` (P8-44, P8-45),
    /// in the order they are found.
    pub(super) claims: Vec<usize>,
}

/// What the judgement needs of one frame of the segment.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent fact of P8-62 about the frame"
)]
struct View<'f> {
    position: usize,
    /// `None` for a frame without an effective identifier.
    ordinal: Option<u64>,
    transparent: bool,
    sealed: bool,
    /// The `key_index` of a sealed frame, judged on its envelope alone.
    key_index: Option<u64>,
    /// Whether the sealed frame opened to an inner frame, whatever step 10 or the depth of its
    /// payload then decides (P8-62, RESOLVED; 6.7).
    resolved: bool,
    /// Whether the sealed frame is a resolved pack, whether or not its members are counted.
    is_pack: bool,
    /// The members of a pack that the fold counts, by member index.
    units: Option<BTreeMap<u64, [u8; 32]>>,
    /// Whether the sealed frame is a resolved member index, whatever P8-43 gave.
    is_index: bool,
    /// A resolved member index that passed P8-43.
    index: Option<&'f MemberIndex>,
}

fn view<'f>(frame: &'f WireFrame<'_>, ordinal: Option<u64>) -> View<'f> {
    let mut view = View {
        position: frame.position,
        ordinal,
        transparent: frame.transparent,
        sealed: frame.frame_type == Some(SEALED),
        key_index: sealed_key_index(frame),
        resolved: false,
        is_pack: false,
        units: None,
        is_index: false,
        index: None,
    };
    if let Some(SealedOutcome::Opened(inner)) = &frame.sealed {
        view.resolved = true;
        view.is_pack = inner.frame_type == Some(PACK);
        match &inner.detail {
            InnerDetail::Pack(pack) => {
                if inner.unfolded.is_none() {
                    view.units = Some(
                        pack.units
                            .iter()
                            .map(|unit| (unit.member, unit.digest))
                            .collect(),
                    );
                }
            }
            InnerDetail::Members(index) => {
                view.is_index = true;
                view.index = index.as_ref();
            }
            InnerDetail::Plain => {}
        }
    }
    if let Some(unread) = &frame.unread {
        view.resolved = true;
        view.is_pack = unread.frame_type == Some(PACK);
    }
    view
}

/// The run state of one key index: A, U and S of P8-62, its packs and its admitted indexes.
#[derive(Default)]
struct KeyState {
    /// `A`: the ordinal of the last member index that P8-62 admitted, `0` when there is none.
    admitted: u64,
    /// `U`: the ordinal of the last unresolved sealed frame after `A`.
    unresolved: Option<u64>,
    /// `S`: a pack after `A` has members that are not counted.
    uncounted: bool,
    /// Whether any sealed frame under the key is unresolved.
    has_unresolved: bool,
    /// The positions, in the view list, of the resolved packs under the key.
    packs: Vec<usize>,
    /// The positions, in the view list, of the admitted member indexes.
    indexes: Vec<usize>,
}

/// Judge the member indexes of one segment whose frames are `frames`, in segment order.
///
/// The layout of each member index is judged first (P8-62), then, for each key index whose sealed
/// frames all resolved, the runs of its packs (P8-45) and its claims (P8-44).
pub(super) fn judge(frames: &[WireFrame<'_>]) -> Judgement {
    let mut ordinal = 0_u64;
    let views: Vec<View<'_>> = frames
        .iter()
        .map(|frame| {
            let this = (!frame.transparent && frame.link.effective_identifier.is_some())
                .then_some(ordinal);
            if this.is_some() {
                ordinal += 1;
            }
            view(frame, this)
        })
        .collect();
    judge_views(&views)
}

/// Judge the member indexes of one segment from what the judgement needs of its frames.
fn judge_views(views: &[View<'_>]) -> Judgement {
    let mut judgement = Judgement::default();
    let mut keys: BTreeMap<u64, KeyState> = BTreeMap::new();
    let mut unattributed: Option<u64> = None;
    let mut neighbour: Option<&View<'_>> = None;
    for (at, frame) in views.iter().enumerate() {
        if frame.transparent {
            continue;
        }
        let (true, Some(ordinal)) = (frame.sealed, frame.ordinal) else {
            neighbour = Some(frame);
            continue;
        };
        let Some(key) = frame.key_index else {
            unattributed = Some(ordinal);
            neighbour = Some(frame);
            continue;
        };
        let state = keys.entry(key).or_default();
        if !frame.resolved {
            state.unresolved = Some(ordinal);
            state.has_unresolved = true;
        } else if frame.is_pack {
            state.packs.push(at);
            if frame.units.is_none() && ordinal > state.admitted {
                state.uncounted = true;
            }
        } else if frame.index.is_some() {
            judge_layout(views, at, neighbour, unattributed, state, &mut judgement);
        }
        neighbour = Some(frame);
    }
    for (key, state) in &keys {
        if state.has_unresolved {
            continue;
        }
        judge_runs(*key, views, state, &mut judgement);
        judge_claims(views, state, &mut judgement);
    }
    judgement
}

/// Whether `neighbour` is a frame that a member index of key index `key` may follow (P8-62).
fn neighbour_allows(neighbour: Option<&View<'_>>, key: u64) -> bool {
    let Some(neighbour) = neighbour else {
        return false;
    };
    // A frame with no effective identifier has no ordinal and is no pack, no unresolved and no
    // unattributed sealed frame.
    if !neighbour.sealed || neighbour.ordinal.is_none() {
        return false;
    }
    match neighbour.key_index {
        None => true,
        Some(other) if other == key => neighbour.is_pack || !neighbour.resolved,
        Some(_) => false,
    }
}

/// Apply P8-62 to the member index at `views[at]`, updating the state of its key when it is
/// admitted.
fn judge_layout(
    views: &[View<'_>],
    at: usize,
    neighbour: Option<&View<'_>>,
    unattributed: Option<u64>,
    state: &mut KeyState,
    judgement: &mut Judgement,
) {
    let frame = &views[at];
    let (Some(member), Some(ordinal), Some(key)) = (frame.index, frame.ordinal, frame.key_index)
    else {
        return;
    };
    let first = member.first;
    let admitted = state.admitted;
    // `C`: the later of `U` and of `L` when `L` is above `A`, or none when neither is present.
    let candidate = state
        .unresolved
        .max(unattributed.filter(|later| *later > admitted));
    let threshold = candidate.unwrap_or(admitted);
    let counted: Vec<&BTreeMap<u64, [u8; 32]>> = state
        .packs
        .iter()
        .filter_map(|pack| {
            let pack = &views[*pack];
            pack.units
                .as_ref()
                .filter(|_| pack.ordinal.is_some_and(|value| value > threshold))
        })
        .collect();
    let packs = counted.len().min(2);
    let members = counted
        .iter()
        .map(|units| u64::try_from(units.len()).unwrap_or(u64::MAX))
        .fold(0_u64, u64::saturating_add)
        .min(RUN_MEMBERS + 1);
    let breaks = (first > 0 && neighbour.is_some_and(|before| before.ordinal == Some(first)))
        || (candidate.is_none() && first != admitted)
        || candidate.is_some_and(|later| first < admitted || first > later)
        || !neighbour_allows(neighbour, key)
        || (packs >= 2 && members > RUN_MEMBERS)
        || (candidate.is_none() && !state.uncounted && packs == 0);
    if breaks {
        judgement.broken.push(frame.position);
        return;
    }
    state.admitted = ordinal;
    state.unresolved = None;
    state.uncounted = false;
    state.indexes.push(at);
}

/// Form the runs of P8-45 and report each run whose last pack no member index of the key directly
/// follows. Only the packs whose members are counted form runs.
fn judge_runs(key: u64, views: &[View<'_>], state: &KeyState, judgement: &mut Judgement) {
    let packs: Vec<usize> = state
        .packs
        .iter()
        .copied()
        .filter(|pack| views[*pack].units.is_some())
        .collect();
    let weight = |pack: usize| {
        views[pack]
            .units
            .as_ref()
            .map_or(0, |units| u64::try_from(units.len()).unwrap_or(u64::MAX))
    };
    let mut lasts = Vec::new();
    let mut start = 0;
    while start < packs.len() {
        let mut total = 0_u64;
        let mut end = start;
        while end < packs.len() {
            let next = weight(packs[end]);
            if end > start && total.saturating_add(next) > RUN_MEMBERS {
                break;
            }
            total = total.saturating_add(next);
            end += 1;
        }
        lasts.push(packs[end - 1]);
        start = end;
    }
    let ordinary: Vec<usize> = (0..views.len())
        .filter(|at| !views[*at].transparent)
        .collect();
    for last in lasts {
        let after = ordinary
            .iter()
            .position(|at| *at == last)
            .and_then(|place| ordinary.get(place + 1))
            .map(|at| &views[*at]);
        if !after.is_some_and(|next| next.is_index && next.key_index == Some(key)) {
            judgement.claims.push(views[last].position);
        }
    }
}

/// Compare the admitted chain of member indexes of a key with its packs (P8-44).
fn judge_claims(views: &[View<'_>], state: &KeyState, judgement: &mut Judgement) {
    let by_ordinal: HashMap<u64, usize> = state
        .indexes
        .iter()
        .filter_map(|at| views[*at].ordinal.map(|ordinal| (ordinal, *at)))
        .collect();
    let Some(mut current) = state
        .indexes
        .iter()
        .copied()
        .max_by_key(|at| views[*at].ordinal)
    else {
        return;
    };
    loop {
        let frame = &views[current];
        let (Some(index), Some(ordinal)) = (frame.index, frame.ordinal) else {
            return;
        };
        let covered: Vec<&View<'_>> = state
            .packs
            .iter()
            .map(|pack| &views[*pack])
            .filter(|pack| {
                pack.units.is_some()
                    && pack
                        .ordinal
                        .is_some_and(|value| index.first <= value && value < ordinal)
            })
            .collect();
        for entry in &index.entries {
            let bears_out = covered.iter().any(|pack| {
                pack.ordinal == Some(entry.ordinal)
                    && pack
                        .units
                        .as_ref()
                        .and_then(|units| units.get(&entry.member))
                        == Some(&entry.digest)
            });
            if !bears_out {
                judgement.claims.push(frame.position);
            }
        }
        for pack in &covered {
            for member in pack.units.iter().flat_map(BTreeMap::keys) {
                let listed = index
                    .entries
                    .iter()
                    .any(|entry| Some(entry.ordinal) == pack.ordinal && entry.member == *member);
                if !listed {
                    judgement.claims.push(frame.position);
                }
            }
        }
        if index.first == 0 {
            return;
        }
        let Some(previous) = by_ordinal.get(&index.first) else {
            judgement.claims.push(frame.position);
            return;
        };
        current = *previous;
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{judge_views, MemberIndex, View};

    /// The member index of a trace frame that satisfies P8-43, with no entry.
    fn index(frame: &Value) -> Option<MemberIndex> {
        let (first, ordinal) = (frame["first"].as_u64()?, frame["o"].as_u64()?);
        let admissible = frame["count_ok"] == true && frame["order_ok"] == true && first < ordinal;
        admissible.then(|| MemberIndex {
            first,
            entries: Vec::new(),
        })
    }

    /// The view of a trace frame, whose position is its ordinal.
    fn view<'f>(frame: &Value, index: Option<&'f MemberIndex>) -> View<'f> {
        let ordinal = frame["o"].as_u64().expect("an ordinal");
        let transparent = frame["transparent"] == true;
        let kind = frame["inner"].as_str().unwrap_or_default();
        let counted = frame["members"].as_u64().filter(|_| kind == "pack");
        View {
            position: usize::try_from(ordinal).expect("a position"),
            ordinal: (!transparent).then_some(ordinal),
            transparent,
            sealed: frame["outer"] == "sealed",
            key_index: frame["key"].as_str().map(|key| u64::from(key != "K")),
            resolved: ["pack", "other", "sealed_members"].contains(&kind),
            is_pack: kind == "pack",
            units: counted.map(|count| (0..count).map(|member| (member, [0; 32])).collect()),
            is_index: kind == "sealed_members",
            index,
        }
    }

    /// INVARIANT: the layout of a member index is decided by the candidate window, the neighbour and
    /// the cut (P8-62). Each trace is one file, whose state is emptied at an opener.
    #[test]
    fn the_layout_traces_of_a_member_index_are_judged_as_recorded() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vectors/v2/proposals/sealed-member-partial-reads/cases.json"
        );
        let text = std::fs::read_to_string(path).expect("the traces");
        let traces: Value = serde_json::from_str(&text).expect("a JSON document");
        for trace in traces["cases"].as_array().expect("the cases") {
            let (mut broken, mut admitted) = (Vec::new(), Vec::new());
            let frames = trace["frames"].as_array().expect("the frames");
            for segment in frames.split(|frame| frame.get("opener").is_some()) {
                let indexes: Vec<_> = segment.iter().map(index).collect();
                let views: Vec<_> = segment
                    .iter()
                    .zip(&indexes)
                    .map(|(frame, index)| view(frame, index.as_ref()))
                    .collect();
                let found = judge_views(&views).broken;
                let indexes = views.iter().filter(|view| view.index.is_some());
                admitted.extend(
                    indexes
                        .map(|view| view.position)
                        .filter(|at| !found.contains(at)),
                );
                broken.extend(found);
            }
            let expected = &trace["expect"];
            let refused: Vec<_> = expected["findings"]
                .as_array()
                .expect("the findings")
                .iter()
                .filter(|finding| finding["reason"] == "unordered_or_repeated")
                .map(|finding| finding["ordinal"].clone())
                .collect();
            assert_eq!(
                Value::from(broken),
                Value::from(refused),
                "{}",
                trace["name"]
            );
            assert_eq!(
                Value::from(admitted),
                expected["admitted"],
                "{}",
                trace["name"]
            );
        }
    }
}
