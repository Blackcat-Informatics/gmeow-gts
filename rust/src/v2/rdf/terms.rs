// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::{
    collections::{HashMap, HashSet},
    str,
    sync::Arc,
};

use super::{
    rebuild::Rebuild,
    values::{InlineValues, ValueKey, OCTETS},
    ValueIssue,
};
use super::{Direction, FrameIssue, Projector, Term};
use crate::model::Triple3;
use crate::v2::attachments::Reference;
use crate::v2::{
    Decoder, HeaderError,
    MalformedReason::{
        ForbiddenCombination, InconsistentCounts, NotDeterministic, OutOfRange, UnregisteredValue,
        WrongLength, WrongType,
    },
};

fn read_list<'a, T>(
    cursor: &mut Decoder<'a>,
    mut read: impl FnMut(&mut Decoder<'a>) -> Result<T, HeaderError>,
) -> Result<Vec<T>, HeaderError> {
    let count = cursor.head(4)?;
    (0..count).map(|_| read(cursor)).collect()
}

struct FrontCoded<'a> {
    prefixes: Vec<u64>,
    lengths: Vec<u64>,
    suffixes: &'a [u8],
    formed: Vec<(usize, Vec<u8>)>,
}

impl<'a> FrontCoded<'a> {
    fn read(cursor: &mut Decoder<'a>) -> Result<Self, HeaderError> {
        Ok(Self {
            prefixes: read_list(cursor, Decoder::uint)?,
            lengths: read_list(cursor, Decoder::uint)?,
            suffixes: cursor.byte_string(None)?,
            formed: Vec::new(),
        })
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "the conversion error carries no detail, so the typed error replaces it"
    )]
    fn form(&mut self, restart: u64) -> Result<(), HeaderError> {
        let length = self
            .lengths
            .iter()
            .try_fold(0_u64, |total, &length| total.checked_add(length));
        if length != Some(self.suffixes.len() as u64) {
            return Err(HeaderError {
                reason: InconsistentCounts,
                offset: 0,
            });
        }
        let mut suffixes = self.suffixes;
        for (index, (&prefix, &length)) in self.prefixes.iter().zip(&self.lengths).enumerate() {
            let error = |reason| HeaderError {
                reason,
                offset: self.suffixes.len() - suffixes.len(),
            };
            let is_restart = (index as u64).is_multiple_of(restart);
            let previous = self.formed.last().map_or(&[][..], |(_, bytes)| bytes);
            if index != 0 && prefix > previous.len() as u64 {
                return Err(error(OutOfRange));
            }
            if is_restart && prefix != 0 {
                return Err(error(ForbiddenCombination));
            }
            let prefix = usize::try_from(prefix).map_err(|_| error(OutOfRange))?;
            let head = previous.get(..prefix).ok_or_else(|| error(OutOfRange))?;
            let length = usize::try_from(length).map_err(|_| error(InconsistentCounts))?;
            let (tail, rest) = suffixes
                .split_at_checked(length)
                .ok_or_else(|| error(InconsistentCounts))?;
            if !is_restart
                && previous
                    .get(prefix)
                    .zip(tail.first())
                    .is_some_and(|(a, b)| a == b)
            {
                return Err(error(NotDeterministic));
            }
            let mut bytes = Vec::with_capacity(prefix + length);
            bytes.extend_from_slice(head);
            bytes.extend_from_slice(tail);
            self.formed.push((error(WrongType).offset, bytes));
            suffixes = rest;
        }
        Ok(())
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "HeaderError is Copy and carries only a reason and offset; the Utf8Error detail has no field to occupy"
    )]
    fn texts(self) -> impl Iterator<Item = Result<Arc<str>, HeaderError>> {
        self.formed.into_iter().map(|(offset, bytes)| {
            str::from_utf8(&bytes)
                .map(Arc::from)
                .map_err(|_| HeaderError {
                    reason: WrongType,
                    offset,
                })
        })
    }
}

enum LiteralForm {
    Typed(u64),
    Language(u64, Option<Direction>),
}

enum LiteralStyle {
    Typed(usize),
    Language(Arc<str>, Option<Direction>),
}

impl LiteralStyle {
    fn term(self, lexical: Arc<str>) -> Term {
        match self {
            Self::Typed(datatype) => Term::Literal { lexical, datatype },
            Self::Language(language, direction) => Term::Language {
                lexical,
                language,
                direction,
            },
        }
    }
}

struct LiteralColumns {
    forms: Vec<u64>,
    datatypes: Vec<u64>,
    languages: Vec<u64>,
}

impl LiteralColumns {
    fn read(cursor: &mut Decoder<'_>) -> Result<Self, HeaderError> {
        Ok(Self {
            forms: read_list(cursor, |cursor| cursor.code(4))?,
            datatypes: read_list(cursor, Decoder::uint)?,
            languages: read_list(cursor, Decoder::uint)?,
        })
    }

    fn count_matches(&self, count: u64) -> bool {
        let typed = self.forms.iter().filter(|&&form| form == 1).count();
        self.forms.len() as u64 == count
            && self.datatypes.len() == typed
            && self.languages.len() == self.forms.len() - typed
    }
}

enum Block<'a> {
    Iri(FrontCoded<'a>),
    Literal(FrontCoded<'a>, LiteralColumns),
    Blank(Vec<&'a [u8]>),
    Triple([Vec<u64>; 3]),
    Inline(InlineValues<'a>),
    Reference(ReferenceColumns),
}

/// The form of a reference term: a `literal_ref` term carries the form of its literal, which
/// may be absent, and a `literal_value_ref` term is octets.
enum ReferenceForm {
    Literal(Option<LiteralForm>),
    Octets,
}

struct ReferenceColumns {
    digests: Vec<[u8; 32]>,
    lengths: Vec<u64>,
    forms: Option<LiteralColumns>,
}

impl<'a> Block<'a> {
    fn read(cursor: &mut Decoder<'a>) -> Result<(u64, Self), FrameIssue> {
        let length_error = cursor.error(WrongLength);
        let actual_arity = cursor.head(4)?;
        if actual_arity == 0 {
            return Err(length_error.into());
        }
        let tag = cursor.code(7)?;
        let arity = match tag {
            1 | 4 => 4,
            2 => 7,
            3 | 6 => 2,
            5 => 6,
            7 => 3,
            kind => return Err(FrameIssue::UnsupportedTermKind(kind)),
        };
        if actual_arity != arity {
            return Err(length_error.into());
        }
        let block = match tag {
            1 => Self::Iri(FrontCoded::read(cursor)?),
            2 => Self::Literal(FrontCoded::read(cursor)?, LiteralColumns::read(cursor)?),
            3 => Self::Blank(read_list(cursor, |cursor| cursor.byte_string(None))?),
            6 => Self::Inline(InlineValues::read(cursor)?),
            5 | 7 => Self::Reference(ReferenceColumns {
                digests: read_list(cursor, |cursor| cursor.fixed::<32>().copied())?,
                lengths: read_list(cursor, Decoder::uint)?,
                forms: (tag == 5)
                    .then(|| LiteralColumns::read(cursor))
                    .transpose()?,
            }),
            _ => Self::Triple([
                read_list(cursor, Decoder::uint)?,
                read_list(cursor, Decoder::uint)?,
                read_list(cursor, Decoder::uint)?,
            ]),
        };
        Ok((tag, block))
    }

    fn prefixes(&self) -> &[u64] {
        match self {
            Self::Iri(texts) | Self::Literal(texts, _) => &texts.prefixes,
            _ => &[],
        }
    }

    fn count_matches(&self, count: u64) -> bool {
        let same = |length: usize| length as u64 == count;
        let front =
            |codes: &FrontCoded<'_>| same(codes.prefixes.len()) && same(codes.lengths.len());
        match self {
            Self::Iri(codes) => front(codes),
            Self::Literal(codes, forms) => front(codes) && forms.count_matches(count),
            Self::Blank(labels) => same(labels.len()),
            Self::Triple(columns) => columns.iter().all(|column| same(column.len())),
            Self::Inline(values) => values.count_matches(count),
            Self::Reference(references) => {
                same(references.digests.len())
                    && same(references.lengths.len())
                    && references
                        .forms
                        .as_ref()
                        .is_none_or(|forms| forms.count_matches(count))
            }
        }
    }
}

fn literal_forms(columns: LiteralColumns) -> impl Iterator<Item = Option<LiteralForm>> {
    let mut datatypes = columns.datatypes.into_iter();
    let mut languages = columns.languages.into_iter();
    columns.forms.into_iter().map(move |form| {
        if form == 1 {
            datatypes.next().map(LiteralForm::Typed)
        } else {
            let direction = match form {
                3 => Some(Direction::Ltr),
                4 => Some(Direction::Rtl),
                _ => None,
            };
            languages
                .next()
                .map(|id| LiteralForm::Language(id, direction))
        }
    })
}

struct Languages {
    entries: Vec<Arc<str>>,
}

impl Languages {
    fn read(cursor: &mut Decoder<'_>) -> Result<Self, HeaderError> {
        Ok(Self {
            entries: read_list(cursor, Decoder::text)?
                .into_iter()
                .map(Arc::from)
                .collect(),
        })
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "the conversion error carries no detail, so the typed error replaces it"
    )]
    fn get(&self, id: u64, cursor: &Decoder<'_>) -> Result<Arc<str>, HeaderError> {
        let index = usize::try_from(id).map_err(|_| cursor.error(OutOfRange))?;
        let text = self
            .entries
            .get(index)
            .ok_or_else(|| cursor.error(OutOfRange))?;
        Ok(Arc::clone(text))
    }

    fn check(&self, blocks: &[(u64, Block<'_>)], cursor: &Decoder<'_>) -> Result<(), HeaderError> {
        let indexes = || {
            blocks
                .iter()
                .filter_map(|(_, block)| match block {
                    Block::Literal(_, forms) => Some(forms),
                    Block::Reference(references) => references.forms.as_ref(),
                    _ => None,
                })
                .flat_map(|forms| forms.languages.iter().copied())
        };
        if indexes().any(|id| id >= self.entries.len() as u64) {
            return Err(cursor.error(OutOfRange));
        }
        let mut used = 0_u64;
        for id in indexes() {
            if id > used {
                return Err(cursor.error(NotDeterministic));
            }
            if id == used {
                used += 1;
            }
        }
        if used != self.entries.len() as u64
            || self.entries.iter().collect::<HashSet<_>>().len() != self.entries.len()
        {
            return Err(cursor.error(NotDeterministic));
        }
        Ok(())
    }
}

/// The ids that `terms` frames reserve without defining a term: the ids of a frame that is not
/// decoded whose `runs` field is well formed (P3 2.1). They follow the ids of the terms held, in the
/// order of the frames, and every one of them is an unreadable term (P3 2.8, item 6).
#[derive(Debug, Default)]
pub(in crate::v2) struct Gaps {
    /// The first id and the number of ids of each reservation, in ascending order of the first id.
    ranges: Vec<(u128, u128)>,
}

/// Where an id stands in the dictionary of a segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::v2) enum Located {
    /// The id is reserved without a term.
    Reserved,
    /// The id is the entry with this index among the terms held.
    Entry(usize),
}

impl Gaps {
    /// The number of ids that are reserved without a term.
    pub(in crate::v2) fn total(&self) -> u128 {
        self.ranges.iter().map(|&(_, length)| length).sum()
    }

    /// Reserve the `length` ids from the id `first`, which must be the next id.
    pub(in crate::v2) fn reserve(&mut self, first: u128, length: u128) {
        if length > 0 {
            self.ranges.push((first, length));
        }
    }

    /// Where the id `id` stands.
    pub(in crate::v2) fn locate(&self, id: u64) -> Located {
        let id = u128::from(id);
        let mut before = 0;
        for &(first, length) in &self.ranges {
            if id < first {
                break;
            }
            if id < first + length {
                return Located::Reserved;
            }
            before += length;
        }
        Located::Entry(usize::try_from(id - before).unwrap_or(usize::MAX))
    }
}

/// The `runs` field of a `terms` content record, judged as P3-5 and P3-113 order the checks: the
/// empty list first, then each run in list order (its kind, then its kind against the run before it,
/// then its count), then the ids that the list reserves from `expected_base`.
fn read_runs(
    fields: &mut Decoder<'_>,
    expected_base: impl Into<u128>,
) -> Result<Vec<(u64, u64)>, HeaderError> {
    let length = fields.head(4)?;
    if length == 0 {
        return Err(fields.error(OutOfRange));
    }
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut total = expected_base.into();
    for _ in 0..length {
        fields.record(2)?;
        let kind = fields.code(7)?;
        if runs.last().is_some_and(|&(previous, _)| previous == kind) {
            return Err(fields.error(NotDeterministic));
        }
        let count = fields.positive()?;
        total += u128::from(count);
        runs.push((kind, count));
    }
    if total > 1_u128 << 64 {
        return Err(fields.error(OutOfRange));
    }
    Ok(runs)
}

/// The runs and the `restart_group` of the `terms` content record `content`, judged in the order of
/// its fields against the expected base `expected_base` (P3 1.4, step 1): `id_base`, `runs`,
/// `order` and `restart_group`. Every failure of the record stands before one of the payload.
///
/// # Errors
///
/// Returns the first failure of the record.
pub(in crate::v2) fn terms_content(
    content: &[u8],
    expected_base: u128,
) -> Result<(Vec<(u64, u64)>, u64), HeaderError> {
    let mut fields = Decoder::new(content, 0);
    fields.record(4)?;
    if u128::from(fields.uint()?) != expected_base {
        return Err(fields.error(InconsistentCounts));
    }
    let runs = read_runs(&mut fields, expected_base)?;
    fields.code(2)?;
    let restart = fields.positive()?;
    fields.end()?;
    Ok((runs, restart))
}

/// The number of ids that the `terms` frame with the content record `content` reserves when its
/// expected base is `expected_base`, or `None` when its `runs` field is not well formed (P3-5 and
/// P3-113). The count is that of the runs, whether or not the frame is decoded or folded, and
/// whatever its `id_base` holds: `id_base` decides no id (P3 2.1 and P3-6). In a segment of a
/// `newer` registry version than the reader's, a run of a `term_kind` that the reader does not know
/// is well formed (P3-5).
pub(in crate::v2) fn reserved_ids(
    content: &[u8],
    expected_base: u128,
    newer: bool,
) -> Option<u128> {
    let runs = reserved_runs(content, expected_base, newer)?;
    Some(runs.iter().map(|&(_, count)| u128::from(count)).sum())
}

/// The runs, each a kind and a count, of the ids that [`reserved_ids`] counts.
pub(in crate::v2) fn reserved_runs(
    content: &[u8],
    expected_base: u128,
    newer: bool,
) -> Option<Vec<(u64, u64)>> {
    let last = if newer { u64::MAX } else { 7 };
    let mut fields = Decoder::new(content, 0);
    fields.record(4).ok()?;
    fields.closed_item().ok()?;
    let runs = fields
        .list(|cursor| {
            cursor.record(2)?;
            Ok((cursor.code(last)?, cursor.uint()?))
        })
        .ok()?;
    if runs.is_empty()
        || runs.windows(2).any(|pair| pair[0].0 == pair[1].0)
        || runs.iter().any(|&(_, count)| count == 0)
    {
        return None;
    }
    let total: u128 = runs.iter().map(|&(_, count)| u128::from(count)).sum();
    (expected_base + total <= 1_u128 << 64).then_some(runs)
}

#[derive(Clone, Copy)]
struct Definition {
    /// The term of the projection, or `None` for an unreadable term (P3 2.8).
    rdf: Option<usize>,
    written: usize,
}

/// What an id names at a frame of a segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Named {
    /// No earlier `terms` frame reserves the id.
    Undefined,
    /// The id names an unreadable term.
    Unreadable,
    /// The id names the term of the projection with this index.
    Term(usize),
}

#[derive(Hash, PartialEq, Eq)]
struct WrittenKey {
    kind: u64,
    rdf: usize,
    components: Option<[usize; 3]>,
    value: Option<usize>,
}

#[derive(Default)]
pub(super) struct Dictionary {
    entries: Vec<Definition>,
    /// The ids that frames that are not decoded reserve.
    gaps: Gaps,
    written: HashMap<WrittenKey, usize>,
    /// The wire identifiers of the triple terms of the segment.
    triple_ids: HashSet<u64>,
    /// The object identifier of each triple term of the segment, in definition order.
    triple_objects: Vec<u64>,
    /// The terms of the runs of kind `literal_value` and `literal_value_ref` of the segment.
    value_terms: u64,
    /// The segment is of a later registry version than the reader's ([`reserved_ids`]).
    newer: bool,
}

impl Dictionary {
    /// The empty dictionary of a segment, `newer` when its registry version is above the reader's.
    pub(super) fn new(newer: bool) -> Self {
        Self {
            newer,
            ..Self::default()
        }
    }

    fn push(&mut self, kind: u64, rdf: usize, components: Option<[usize; 3]>) {
        self.push_key(WrittenKey {
            kind,
            rdf,
            components,
            value: None,
        });
    }

    fn push_key(&mut self, key: WrittenKey) {
        let next = self.written.len();
        let rdf = key.rdf;
        // The runs of kind `literal_value` (6) and `literal_value_ref` (7) count toward the size of
        // a fold (P3, THE SIZE OF THE LABELLED SET); a `literal_ref` (5) run does not.
        if matches!(key.kind, 6 | 7) {
            self.value_terms += 1;
        }
        let written = *self.written.entry(key).or_insert(next);
        self.entries.push(Definition {
            rdf: Some(rdf),
            written,
        });
    }

    /// Record the next wire identifier as an unreadable term of kind `kind`, which no other term is
    /// written like.
    fn push_unreadable(&mut self, kind: u64) {
        if matches!(kind, 6 | 7) {
            self.value_terms += 1;
        }
        let written = self.written.len();
        self.written.insert(
            WrittenKey {
                kind,
                rdf: usize::MAX - self.entries.len(),
                components: None,
                value: None,
            },
            written,
        );
        self.entries.push(Definition { rdf: None, written });
    }

    /// What the id `id` names.
    pub(super) fn named(&self, id: u64) -> Named {
        match self.get(id) {
            None => Named::Undefined,
            Some(Definition { rdf: None, .. }) => Named::Unreadable,
            Some(Definition { rdf: Some(rdf), .. }) => Named::Term(rdf),
        }
    }

    /// Record the next wire identifier as a triple term whose object is `object`.
    fn note_triple(&mut self, object: u64) {
        self.triple_ids
            .insert(u64::try_from(self.next()).unwrap_or(u64::MAX));
        self.triple_objects.push(object);
    }

    /// The terms of the runs of kind `literal_value` and `literal_value_ref` of the segment.
    pub(super) fn value_terms(&self) -> u64 {
        self.value_terms
    }

    /// Reserve the ids of a `terms` frame that is not read when its `runs` field is well formed
    /// (P3 2.1); a frame of another type reserves nothing.
    pub(super) fn reserve_unread(&mut self, kind: u64, content: &[u8]) {
        if let (1, Some(length)) = (kind, reserved_ids(content, self.next(), self.newer)) {
            self.reserve_ids(length);
        }
    }

    /// Reserve the ids of a `terms` frame whose envelope is malformed from its raw `content`
    /// element, when its `runs` field is well formed (P3 2.1 and P3-6).
    pub(super) fn reserve_malformed(&mut self, frame: &crate::v2::reader::WireFrame<'_>) {
        if let (Some(kind), Some(content)) = (frame.frame_type, frame.malformed_content) {
            self.reserve_unread(kind, content);
        }
    }

    /// Reserve the ids of the inner `terms` frame of a sealed frame that is not read (P8 6.7).
    pub(super) fn reserve_inner(&mut self, frame: &crate::v2::reader::WireFrame<'_>) {
        if let Some(unread) = &frame.unread {
            self.reserve_unread(unread.frame_type.unwrap_or_default(), &unread.content);
        }
    }

    /// Whether the id names a triple term of the segment.
    pub(super) fn names_triple(&self, id: u64) -> bool {
        self.triple_ids.contains(&id)
    }

    /// The triple terms of the segment whose object is itself a triple term of the segment.
    pub(super) fn nested_objects(&self) -> u64 {
        self.triple_objects
            .iter()
            .filter(|object| self.triple_ids.contains(object))
            .count() as u64
    }

    /// The first id that no term of the dictionary and no reservation has: the expected base of the
    /// next `terms` frame (P3 2.1).
    pub(super) fn next(&self) -> u128 {
        self.entries.len() as u128 + self.gaps.total()
    }

    /// The number of terms that the dictionary defines, which is the extent of the ids that a
    /// broken link makes unreadable.
    pub(super) fn defined(&self) -> usize {
        self.entries.len()
    }

    /// Make the first `count` defined terms unreadable, as the rule after a broken link does
    /// (P3 2.8, THE DICTIONARY AFTER A BROKEN LINK).
    pub(super) fn hide_defined(&mut self, count: usize) {
        for entry in self.entries.iter_mut().take(count) {
            entry.rdf = None;
        }
    }

    /// Reserve the ids of a `terms` frame that is not folded and is not decoded.
    pub(super) fn reserve_ids(&mut self, length: u128) {
        self.gaps.reserve(self.next(), length);
    }

    fn get(&self, id: u64) -> Option<Definition> {
        match self.gaps.locate(id) {
            Located::Reserved => Some(Definition {
                rdf: None,
                written: usize::MAX - usize::try_from(id).unwrap_or(0),
            }),
            Located::Entry(index) => self.entries.get(index).copied(),
        }
    }

    pub(super) fn written(&self, id: u64) -> Result<usize, u64> {
        self.get(id).map(|term| term.written).ok_or(id)
    }
}

pub(super) fn resolve(
    dictionary: &Dictionary,
    id: u64,
    cursor: &Decoder<'_>,
) -> Result<usize, HeaderError> {
    dictionary
        .get(id)
        .and_then(|term| term.rdf)
        .ok_or_else(|| cursor.error(OutOfRange))
}

impl Projector {
    pub(super) fn read_terms(
        &mut self,
        dictionary: &mut Dictionary,
        segment: usize,
        content: &[u8],
        bytes: &[u8],
        rebuild: &mut Rebuild<'_>,
    ) -> Result<(), FrameIssue> {
        let (runs, restart) = terms_content(content, dictionary.next())?;

        let mut cursor = Decoder::new(bytes, 0);
        cursor.record(2)?;
        let count = cursor.head(4)?;
        let mut blocks = (0..count)
            .map(|_| Block::read(&mut cursor))
            .collect::<Result<Vec<_>, _>>()?;
        let languages = Languages::read(&mut cursor)?;
        cursor.end()?;
        if blocks.len() != runs.len()
            || blocks
                .iter()
                .zip(&runs)
                .any(|((_, block), &(_, count))| !block.count_matches(count))
        {
            return Err(cursor.error(InconsistentCounts).into());
        }
        if blocks
            .iter()
            .zip(&runs)
            .any(|((tag, _), (kind, _))| tag != kind)
        {
            return Err(cursor.error(ForbiddenCombination).into());
        }
        let formed = blocks
            .iter()
            .flat_map(|(_, block)| block.prefixes())
            .try_fold(self.formed_bytes, |total, &prefix| {
                total
                    .checked_add(prefix)
                    .filter(|&next| next <= self.formed_limit)
            });
        let Some(formed) = formed else {
            if !self.lenient {
                return Err(FrameIssue::FormedCapacity);
            }
            // A frame above the total is not folded, and its ids are unreadable terms (P3 2.3).
            self.projection.formed_refused = true;
            for (kind, count) in runs {
                for _ in 0..count {
                    dictionary.push_unreadable(kind);
                }
            }
            return Ok(());
        };
        self.formed_bytes = formed;
        for (_, block) in &mut blocks {
            if let Block::Iri(texts) | Block::Literal(texts, _) = block {
                texts.form(restart)?;
            }
        }
        languages.check(&blocks, &cursor)?;
        for (_, block) in &blocks {
            if let Block::Inline(values) = block {
                values.project().try_for_each(|value| value.map(drop))?;
            }
        }

        self.push_blocks(dictionary, segment, &languages, &cursor, rebuild, blocks)?;
        Ok(())
    }

    /// Intern the terms of each decoded block, in frame order, into `dictionary`. A term that the
    /// rules of P3 2.8 leave unreadable keeps its id (P3 2.8); a projection that is not lenient
    /// refuses the frame instead.
    fn push_blocks(
        &mut self,
        dictionary: &mut Dictionary,
        segment: usize,
        languages: &Languages,
        cursor: &Decoder<'_>,
        rebuild: &mut Rebuild<'_>,
        blocks: Vec<(u64, Block<'_>)>,
    ) -> Result<(), FrameIssue> {
        for (kind, block) in blocks {
            match block {
                Block::Iri(texts) => {
                    for text in texts.texts() {
                        if let Some(text) = self.readable(dictionary, kind, text)? {
                            dictionary.push(kind, self.intern(Term::Iri(text)), None);
                        }
                    }
                }
                Block::Literal(texts, forms) => {
                    for (lexical, form) in texts.texts().zip(literal_forms(forms)) {
                        let judged = lexical.and_then(|lexical| {
                            let style = self.literal_style(dictionary, languages, cursor, form)?;
                            Ok((lexical, style))
                        });
                        if let Some((lexical, style)) = self.readable(dictionary, kind, judged)? {
                            dictionary.push(kind, self.intern(style.term(lexical)), None);
                        }
                    }
                }
                Block::Blank(labels) => {
                    for label in labels {
                        dictionary.push(
                            kind,
                            self.intern(Term::Blank {
                                segment,
                                label: Arc::from(label),
                            }),
                            None,
                        );
                    }
                }
                Block::Triple([subjects, predicates, objects]) => {
                    for ((subject, predicate), object) in
                        subjects.into_iter().zip(predicates).zip(objects)
                    {
                        dictionary.note_triple(object);
                        let judged = self.triple(dictionary, cursor, [subject, predicate, object]);
                        if let Some((triple, components)) =
                            self.readable(dictionary, kind, judged)?
                        {
                            dictionary.push(
                                kind,
                                self.intern(Term::Triple(triple)),
                                Some(components),
                            );
                        }
                    }
                }
                Block::Inline(values) => {
                    for value in values.project() {
                        let (lexical, datatype, _) = value?;
                        let datatype = self.intern(Term::Iri(Arc::from(datatype)));
                        let rdf = self.intern(Term::Literal { lexical, datatype });
                        self.projection.value_terms.insert(rdf);
                        dictionary.push(kind, rdf, None);
                    }
                }
                Block::Reference(columns) => {
                    self.add_references(dictionary, languages, cursor, rebuild, columns)?;
                }
            }
        }
        Ok(())
    }

    /// The triple term over the ids `parts`, with the written index of each component.
    fn triple(
        &self,
        dictionary: &Dictionary,
        cursor: &Decoder<'_>,
        parts: [u64; 3],
    ) -> Result<(Triple3, [usize; 3]), HeaderError> {
        let [subject, predicate, object] = parts;
        let triple = (
            self.node(dictionary, subject, cursor)?,
            self.iri(dictionary, predicate, cursor)?,
            resolve(dictionary, object, cursor)?,
        );
        let components = parts.map(|id| dictionary.written(id));
        let [Ok(subject), Ok(predicate), Ok(object)] = components else {
            return Err(cursor.error(OutOfRange));
        };
        Ok((triple, [subject, predicate, object]))
    }

    /// The value of a term that was judged, or, for a lenient projection, the unreadable term of
    /// kind `kind` that takes its id when the judgement fails (P3 2.8).
    fn readable<T>(
        &self,
        dictionary: &mut Dictionary,
        kind: u64,
        judged: Result<T, HeaderError>,
    ) -> Result<Option<T>, FrameIssue> {
        match judged {
            Ok(value) => Ok(Some(value)),
            Err(_) if self.lenient => {
                dictionary.push_unreadable(kind);
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn literal_style(
        &self,
        dictionary: &Dictionary,
        languages: &Languages,
        cursor: &Decoder<'_>,
        form: Option<LiteralForm>,
    ) -> Result<LiteralStyle, HeaderError> {
        match form.ok_or_else(|| cursor.error(InconsistentCounts))? {
            LiteralForm::Typed(id) => Ok(LiteralStyle::Typed(self.iri(dictionary, id, cursor)?)),
            LiteralForm::Language(id, direction) => Ok(LiteralStyle::Language(
                languages.get(id, cursor)?,
                direction,
            )),
        }
    }

    fn add_references(
        &mut self,
        dictionary: &mut Dictionary,
        languages: &Languages,
        cursor: &Decoder<'_>,
        rebuild: &mut Rebuild<'_>,
        columns: ReferenceColumns,
    ) -> Result<(), FrameIssue> {
        let mut forms = columns.forms.map(literal_forms);
        let octets = forms.is_none();
        let kind = if octets { 7 } else { 5 };
        for (digest, length) in columns.digests.into_iter().zip(columns.lengths) {
            let reference = Reference { digest, length };
            let form = match forms.as_mut() {
                Some(forms) => ReferenceForm::Literal(forms.next().flatten()),
                None => ReferenceForm::Octets,
            };
            let judged =
                self.reference_term(dictionary, languages, cursor, rebuild, form, reference);
            let (style, value, lexical) = match judged {
                Ok(judged) => judged,
                Err(error @ FrameIssue::Value(ValueIssue::MaterializedCapacity)) => {
                    return Err(error)
                }
                Err(error @ FrameIssue::Value(ValueIssue::RebuiltCapacity)) if !self.lenient => {
                    return Err(error)
                }
                Err(_) if self.lenient => {
                    dictionary.push_unreadable(kind);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let rdf = self.intern(style.term(lexical));
            if octets {
                self.projection.value_terms.insert(rdf);
            }
            dictionary.push_key(WrittenKey {
                kind,
                rdf,
                components: None,
                value: Some(value),
            });
        }
        Ok(())
    }

    /// The style, the value identifier and the lexical form of the term that names `reference`:
    /// the form of a `literal_ref` term, or the octets type of a `literal_value_ref` term.
    fn reference_term(
        &mut self,
        dictionary: &Dictionary,
        languages: &Languages,
        cursor: &Decoder<'_>,
        rebuild: &mut Rebuild<'_>,
        form: ReferenceForm,
        reference: Reference,
    ) -> Result<(LiteralStyle, usize, Arc<str>), FrameIssue> {
        let (style, octets) = match form {
            ReferenceForm::Literal(form) => {
                let checked = rebuild.check_text(reference);
                if checked == Err(ValueIssue::InvalidUtf8) {
                    return Err(ValueIssue::InvalidUtf8.into());
                }
                let style = self.literal_style(dictionary, languages, cursor, form)?;
                checked?;
                (style, false)
            }
            ReferenceForm::Octets => (
                LiteralStyle::Typed(self.intern(Term::Iri(Arc::from(OCTETS)))),
                true,
            ),
        };
        let (value, lexical) = rebuild.lexical(reference, octets)?;
        Ok((style, value, lexical))
    }

    pub(super) fn iri(
        &self,
        dictionary: &Dictionary,
        id: u64,
        cursor: &Decoder<'_>,
    ) -> Result<usize, HeaderError> {
        self.position(dictionary, id, cursor, |term| matches!(term, Term::Iri(_)))
    }

    pub(super) fn node(
        &self,
        dictionary: &Dictionary,
        id: u64,
        cursor: &Decoder<'_>,
    ) -> Result<usize, HeaderError> {
        self.position(dictionary, id, cursor, |term| {
            matches!(term, Term::Iri(_) | Term::Blank { .. })
        })
    }

    pub(super) fn position(
        &self,
        dictionary: &Dictionary,
        id: u64,
        cursor: &Decoder<'_>,
        valid: impl FnOnce(&Term) -> bool,
    ) -> Result<usize, HeaderError> {
        let index = resolve(dictionary, id, cursor)?;
        if valid(&self.projection.terms[index]) {
            Ok(index)
        } else {
            Err(cursor.error(ForbiddenCombination))
        }
    }
}

/// The shape of a literal term of the wire: its datatype id or its language tag and direction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::v2) enum LiteralShape {
    /// A literal of the datatype that the term with the id names.
    Typed(u64),
    /// A literal with a language tag and, when the form states one, a direction.
    Language(Arc<str>, Option<Direction>),
}

/// A term as the wire of a `terms` frame states it, before the rules of P3 judge it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::v2) enum WireTerm {
    /// An `iri` term with the octets of its text.
    Iri(Vec<u8>),
    /// A `literal` term with the octets of its lexical form.
    Literal(Vec<u8>, LiteralShape),
    /// A `blank` term with the octets of its label.
    Blank(Vec<u8>),
    /// A `triple` term over three term ids.
    Triple([u64; 3]),
    /// A `literal_value` term: its lexical form and its datatype.
    Inline(Arc<str>, &'static str, ValueKey),
    /// A `literal_ref` term: the digest and the length of its value, and its form.
    LiteralRef([u8; 32], u64, LiteralShape),
    /// A `literal_value_ref` term: the digest and the length of its value.
    ValueRef([u8; 32], u64),
}

/// Why a `terms` frame is not decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::v2) enum TermsFault {
    /// The content or the payload of the frame is malformed, for the reason of the first check
    /// that fails (P3 1.4, step 1).
    Malformed(HeaderError),
    /// The text the frame forms is above the capacity for the read.
    Formed,
}

impl From<HeaderError> for TermsFault {
    fn from(error: HeaderError) -> Self {
        Self::Malformed(error)
    }
}

impl From<FrameIssue> for TermsFault {
    fn from(issue: FrameIssue) -> Self {
        Self::Malformed(match issue {
            FrameIssue::Content(error) => error,
            _ => HeaderError {
                reason: UnregisteredValue,
                offset: 0,
            },
        })
    }
}

/// The fault of a `terms` frame that a check outside the cursor of the frame fails.
fn fault(reason: crate::v2::MalformedReason) -> TermsFault {
    TermsFault::Malformed(HeaderError { reason, offset: 0 })
}

impl LiteralColumns {
    #[expect(
        clippy::map_err_ignore,
        reason = "the conversion error carries no detail, so the typed error replaces it"
    )]
    fn shapes(self, languages: &Languages) -> Result<Vec<LiteralShape>, TermsFault> {
        literal_forms(self)
            .map(|form| match form.ok_or(fault(InconsistentCounts))? {
                LiteralForm::Typed(id) => Ok(LiteralShape::Typed(id)),
                LiteralForm::Language(id, direction) => {
                    let index = usize::try_from(id).map_err(|_| fault(OutOfRange))?;
                    let text = languages.entries.get(index).ok_or(fault(OutOfRange))?;
                    Ok(LiteralShape::Language(Arc::clone(text), direction))
                }
            })
            .collect()
    }
}

/// Decode the `terms` frame with the `content` record and the decoded payload `bytes`, whose
/// `id_base` must be `expected_base`, without judging any term (P3, "The `terms` frame"). The
/// bytes that the frame forms are added to `formed`, which must stay within `limit`.
///
/// # Errors
///
/// Returns [`TermsFault::Malformed`] with the reason of the first check that fails when the frame is
/// not as P3 states, and
/// [`TermsFault::Formed`] when the formed text is above `limit`.
pub(in crate::v2) fn decode_terms(
    content: &[u8],
    bytes: &[u8],
    expected_base: u64,
    formed: &mut u64,
    limit: u64,
) -> Result<Vec<WireTerm>, TermsFault> {
    let (runs, restart) = terms_content(content, u128::from(expected_base))?;

    let mut cursor = Decoder::new(bytes, 0);
    cursor.record(2)?;
    let count = cursor.head(4)?;
    let mut blocks = (0..count)
        .map(|_| Block::read(&mut cursor))
        .collect::<Result<Vec<_>, _>>()?;
    let languages = Languages::read(&mut cursor)?;
    cursor.end()?;
    if blocks.len() != runs.len()
        || blocks
            .iter()
            .zip(&runs)
            .any(|((_, block), &(_, count))| !block.count_matches(count))
    {
        return Err(cursor.error(InconsistentCounts).into());
    }
    if blocks
        .iter()
        .zip(&runs)
        .any(|((tag, _), (kind, _))| tag != kind)
    {
        return Err(cursor.error(ForbiddenCombination).into());
    }
    *formed = blocks
        .iter()
        .flat_map(|(_, block)| block.prefixes())
        .try_fold(*formed, |total, &prefix| {
            total.checked_add(prefix).filter(|&next| next <= limit)
        })
        .ok_or(TermsFault::Formed)?;
    for (_, block) in &mut blocks {
        if let Block::Iri(texts) | Block::Literal(texts, _) = block {
            texts.form(restart)?;
        }
    }
    languages.check(&blocks, &cursor)?;
    let mut terms = Vec::new();
    for (_, block) in blocks {
        wire_block(block, &languages, &mut terms)?;
    }
    Ok(terms)
}

/// The terms of one decoded block, in frame order.
fn wire_block(
    block: Block<'_>,
    languages: &Languages,
    terms: &mut Vec<WireTerm>,
) -> Result<(), TermsFault> {
    match block {
        Block::Iri(texts) => terms.extend(
            texts
                .formed
                .into_iter()
                .map(|(_, text)| WireTerm::Iri(text)),
        ),
        Block::Literal(texts, columns) => {
            let shapes = columns.shapes(languages)?;
            terms.extend(
                texts
                    .formed
                    .into_iter()
                    .zip(shapes)
                    .map(|((_, text), shape)| WireTerm::Literal(text, shape)),
            );
        }
        Block::Blank(labels) => terms.extend(
            labels
                .into_iter()
                .map(|label| WireTerm::Blank(label.to_vec())),
        ),
        Block::Triple([subjects, predicates, objects]) => {
            for ((subject, predicate), object) in subjects.into_iter().zip(predicates).zip(objects)
            {
                terms.push(WireTerm::Triple([subject, predicate, object]));
            }
        }
        Block::Inline(values) => {
            for value in values.project() {
                let (lexical, datatype, key) = value?;
                terms.push(WireTerm::Inline(lexical, datatype, key));
            }
        }
        Block::Reference(columns) => {
            let shapes = columns
                .forms
                .map(|forms| forms.shapes(languages))
                .transpose()?;
            for (index, (digest, length)) in
                columns.digests.into_iter().zip(columns.lengths).enumerate()
            {
                terms.push(match &shapes {
                    Some(shapes) => WireTerm::LiteralRef(
                        digest,
                        length,
                        shapes.get(index).cloned().ok_or(fault(OutOfRange))?,
                    ),
                    None => WireTerm::ValueRef(digest, length),
                });
            }
        }
    }
    Ok(())
}
