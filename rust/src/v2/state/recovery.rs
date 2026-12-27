// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 fixed-address recovery over a locked, complete file snapshot.

use std::collections::{BTreeMap, HashMap, HashSet};

use ciborium::value::Value;

use super::{
    error::{require, Result, StateError},
    image::{
        fields, limited_record, list, number, occupy, octets, record, validate_image, Debit, Field,
        FieldKind, FieldValue, LimitedList, Pin,
    },
    release::ReleaseRead,
    slots::{Meter, Protection, Resource, Slot},
};
use crate::{
    v2::{
        attachments::unit_digest, decode_header, frame::encode_plain_frame_with_identifier,
        range::Range,
    },
    wire,
};

/// The header of a working segment: registry version 3.
pub(super) const HEADER: [u8; 11] = [0x87, 1, 2, 3, 1, 0x81, 1, 0x81, 1, 0x81, 1];
pub(super) const ZERO: [u8; 32] = [0; 32];
/// The commit frame type.
const COMMIT: u64 = 14;

fn array32(bytes: &[u8]) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_cause| StateError::Invalid("digest length"))
}

/// The unit digest of `raw`, charged to `meter`.
pub(super) fn digest(raw: &[u8], meter: &mut Meter) -> Result<[u8; 32]> {
    meter.debit(&[(Resource::Hashed, raw.len() as u64), (Resource::Crypto, 1)])?;
    Ok(unit_digest(raw))
}

/// The pages of an image that one decision selects, one bit for each page: bit `i` is set when
/// page `i` is read from bank one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Selection(Vec<u8>);

impl Selection {
    /// The selection of `pages` pages that reads each page from bank zero.
    #[must_use]
    pub fn zero(pages: usize) -> Self {
        Self(vec![0; pages.div_ceil(8)])
    }

    fn all(pages: usize) -> Self {
        let mut bits = vec![0xff; pages.div_ceil(8)];
        if !pages.is_multiple_of(8) {
            if let Some(last) = bits.last_mut() {
                *last = (1_u8 << (pages % 8)) - 1;
            }
        }
        Self(bits)
    }

    /// Whether the selection names only the first `pages` pages.
    fn fits(&self, pages: usize) -> bool {
        self.0
            == Selection::all(pages)
                .0
                .iter()
                .zip(&self.0)
                .map(|(all, held)| all & held)
                .collect::<Vec<_>>()
            && self.0.len() == pages.div_ceil(8)
    }

    /// Whether page `index` is read from bank one.
    #[must_use]
    pub fn bit(&self, index: usize) -> bool {
        self.0
            .get(index / 8)
            .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
    }

    /// The little-endian bytes of the selection.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The selection as a number, when it fits in 64 bits.
    #[must_use]
    pub fn value(&self) -> Option<u64> {
        let (low, high) = self.0.split_at(self.0.len().min(8));
        high.iter().all(|byte| *byte == 0).then(|| {
            low.iter()
                .rev()
                .fold(0_u64, |word, byte| (word << 8) | u64::from(*byte))
        })
    }
}

/// One verified decision. Never substitute a page from another selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    /// The generation of the decision.
    pub generation: u64,
    /// The bank of the decision.
    pub bank: usize,
    /// The invocation identifier of the decision.
    pub invocation: [u8; 32],
    /// The digest of the request of the decision.
    pub request: [u8; 32],
    /// The pages that the decision selects.
    pub selection: Selection,
    /// The identifier of each selected page.
    pub identifiers: Vec<[u8; 32]>,
    /// The generation at which each selected page was written.
    pub page_generations: Vec<u64>,
    /// The image that the decision selects.
    pub image: Vec<u8>,
    /// Generation, invocation and request of every intact decision, oldest first.
    pub decisions: Vec<(u64, [u8; 32], [u8; 32])>,
}

/// The fixed layout of a working file: its release, its definition, its slots and its image.
#[derive(Clone, Debug)]
pub struct Layout {
    /// The immutable prefix of the file.
    pub prefix: Vec<u8>,
    /// The identifier of the release commit.
    pub release: [u8; 32],
    /// The pin of the definition record.
    pub definition: Pin,
    /// The instance of the definition.
    pub instance: [u8; 32],
    /// The pin of the schema.
    pub schema: Pin,
    /// The pin of the placement.
    pub placement: Pin,
    /// The revision of the slot layout.
    pub revision: u64,
    /// The size of each page in bytes.
    pub pages: Vec<u64>,
    /// The digest of the initial image.
    pub initial_digest: [u8; 32],
    /// The initial image.
    pub initial: Vec<u8>,
    /// The fields of the image by number.
    pub fields: BTreeMap<u64, Field>,
    objects: HashSet<[u8; 32]>,
    /// The two banks of slots: one slot for each page, then the decision slot.
    pub banks: [Vec<Slot>; 2],
    /// The closing commit frame.
    pub terminal: Vec<u8>,
    /// The identifier of the closing commit frame.
    pub terminal_identifier: [u8; 32],
    /// The page protection, or `None` for a clear definition.
    pub key: Option<Protection>,
    /// The epoch of the definition.
    pub epoch: u64,
}

/// The inputs of a layout beyond the folded release.
#[derive(Clone, Debug)]
pub struct LayoutInput<'a> {
    /// The immutable prefix of the file.
    pub prefix: &'a [u8],
    /// The identifier of the release commit.
    pub release: [u8; 32],
    /// The pin of the definition.
    pub definition: Pin,
    /// The ceiling on field elements.
    pub max_elements: u64,
    /// The page protection.
    pub key: Option<&'a Protection>,
    /// The revision of the slot layout, `1` or `2`.
    pub revision: u64,
    /// The independently admitted pins of the preceding definition and frozen manifest.
    pub predecessor: Option<(Pin, Pin)>,
    /// Every complete P4 asset that the caller resolved under its own authority.
    pub assets: &'a HashMap<Pin, Vec<u8>>,
}

impl Layout {
    /// The extent of the working file.
    #[must_use]
    pub fn size(&self) -> usize {
        self.banks[1].last().map_or(0, Slot::end) + self.terminal.len()
    }

    /// Split `image` into its pages.
    #[must_use]
    pub fn parts<'i>(&self, image: &'i [u8]) -> Vec<&'i [u8]> {
        let mut rest = image;
        self.pages
            .iter()
            .map(|size| {
                let (page, tail) =
                    rest.split_at(usize::try_from(*size).unwrap_or(0).min(rest.len()));
                rest = tail;
                page
            })
            .collect()
    }

    /// Require that `image` changes the initial image only inside field and presence masks.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Invalid`] when the image does not keep the layout.
    pub fn check_values(&self, image: &[u8]) -> Result<()> {
        require(image.len() == self.initial.len())?;
        let mut occupied = vec![0_u8; image.len()];
        for column in self.fields.values() {
            for index in 0..column.count {
                let value = column.decode(image, index)?;
                if let (FieldKind::Object, Some(FieldValue::Bytes(name))) = (column.kind, value) {
                    let name: [u8; 32] = name
                        .as_slice()
                        .try_into()
                        .map_err(|_cause| StateError::Invalid("object"))?;
                    require(self.objects.contains(&name))?;
                }
                let first = column.start + index * column.stride;
                occupy(&mut occupied, first, first + column.width)?;
                if let Some(presence) = column.presence {
                    occupy(&mut occupied, presence + index, presence + index + 1)?;
                }
            }
        }
        require(
            image
                .iter()
                .zip(&occupied)
                .all(|(byte, mask)| byte & !mask == 0),
        )
    }

    /// Require the fixed shape of the whole working file.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Incomplete`] when `raw` is shorter than the layout, and
    /// [`StateError::Invalid`] for any other difference.
    pub fn verify_structure(&self, raw: &[u8]) -> Result<()> {
        if raw.len() < self.size() {
            return Err(StateError::Incomplete("incomplete working extent"));
        }
        require(raw.len() == self.size())?;
        require(raw.starts_with(&self.prefix) && raw[self.prefix.len()..].starts_with(&HEADER))?;
        for slot in self.banks.iter().flatten() {
            slot.check_shape(raw)?;
        }
        require(raw.ends_with(&self.terminal))
    }

    /// Check both decisions first, then verify only the selected pages.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Invalid`] when no decision is intact or the selected pages
    /// disagree with it, and [`StateError::Capacity`] when the meter or a ledger refuses.
    pub fn recover(&self, raw: &[u8], meter: &mut Meter) -> Result<State> {
        self.verify_structure(raw)?;
        let pages = self.pages.len();
        let mut choices: Vec<(u64, usize, Vec<u8>, Selection)> = Vec::new();
        for bank in 0..2 {
            let decision = self.banks[bank]
                .last()
                .ok_or(StateError::Invalid("decision slot"))?;
            let Some((body, _)) = decision.open(raw, self.key.as_ref(), meter)? else {
                continue;
            };
            require(body.len() >= 136)?;
            let generation = u64::from_le_bytes(
                body[..8]
                    .try_into()
                    .map_err(|_cause| StateError::Invalid("generation"))?,
            );
            let selection = if self.revision == 2 {
                Selection(body[136..].to_vec())
            } else if bank == 1 {
                Selection::all(pages)
            } else {
                Selection::zero(pages)
            };
            require(selection.fits(pages))?;
            if generation == 0 {
                require(body[40..104].iter().all(|byte| *byte == 0))?;
                require(body[8..40] == self.initial_digest)?;
                require(self.revision == 1 || selection.as_bytes().iter().all(|byte| *byte == 0))?;
            } else {
                require(body[40..72] != ZERO)?;
            }
            choices.push((generation, bank, body, selection));
        }
        if choices.is_empty() {
            return Err(StateError::Invalid("no intact decision"));
        }
        choices.sort_by_key(|choice| (choice.0, choice.1));
        let decisions = choices
            .iter()
            .map(|choice| -> Result<_> {
                Ok((
                    choice.0,
                    array32(&choice.2[40..72])?,
                    array32(&choice.2[72..104])?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        if let [first, second] = choices.as_slice() {
            if first.0 == second.0 {
                require(first.0 == 0 && first.2[..104] == second.2[..104])?;
                require(self.revision == 1 || first.2 == second.2)?;
                choices.pop();
            } else {
                require(first.0 + 1 == second.0)?;
            }
        }
        let (generation, bank, body, selection) = choices
            .pop()
            .ok_or(StateError::Invalid("no intact decision"))?;
        let mut chunks = Vec::new();
        let mut identifiers = Vec::new();
        let mut page_generations = Vec::new();
        for index in 0..pages {
            let slot = &self.banks[usize::from(selection.bit(index))][index];
            let Some((clear, identifier)) = slot.open(raw, self.key.as_ref(), meter)? else {
                return Err(StateError::Invalid("selected page integrity"));
            };
            require(clear.len() >= 8)?;
            let written = u64::from_le_bytes(
                clear[..8]
                    .try_into()
                    .map_err(|_cause| StateError::Invalid("written"))?,
            );
            require(written <= generation && (self.revision == 2 || written == generation))?;
            page_generations.push(written);
            identifiers.push(identifier);
            chunks.extend_from_slice(&clear[8..]);
        }
        let image = chunks;
        let mut directory = body[136..].to_vec();
        directory.extend(identifiers.iter().flatten());
        require(body[104..136] == digest(&directory, meter)?)?;
        require(body[8..40] == digest(&image, meter)?)?;
        if generation == 0 {
            require(image == self.initial)?;
        }
        self.check_values(&image)?;
        Ok(State {
            generation,
            bank,
            invocation: array32(&body[40..72])?,
            request: array32(&body[72..104])?,
            selection,
            identifiers,
            page_generations,
            image,
            decisions,
        })
    }

    /// Build the layout of a release whose assets the caller resolved.
    ///
    /// Epoch zero needs no predecessor. A later epoch requires the independently admitted pins
    /// of the immediately preceding definition and frozen manifest.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Continuation`] when the definition does not continue the
    /// predecessor, [`StateError::Migration`] when its migration record does not bind the
    /// predecessor, [`StateError::Opaque`] when the definition is private and `key` does not
    /// name its key, [`StateError::Overflow`] when layout arithmetic leaves the unsigned 64-bit
    /// range, [`StateError::Capacity`] when a count exceeds a ceiling, the error of `debit`,
    /// [`StateError::Unsupported`] when a later epoch has no admitted predecessor, and
    /// [`StateError::Invalid`] for any other contradiction.
    pub fn from_release(
        read: &ReleaseRead,
        input: &LayoutInput<'_>,
        debit: Debit<'_>,
    ) -> Result<Self> {
        require(input.revision == 1 || input.revision == 2)?;
        require(read.tail_indexes_only())?;
        let get = |pin: Pin| {
            input
                .assets
                .get(&pin)
                .cloned()
                .ok_or(StateError::Invalid("unbound state asset"))
        };
        let definition = limited_record(&get(input.definition)?, LimitedList::Pages)?;
        let d = fields::<10>(&definition)?;
        require(
            matches!(&d[0], Value::Text(text) if text == "gts2 state")
                && number(&d[1], u64::MAX)? == 1,
        )?;
        let epoch = number(&d[3], u64::MAX)?;
        if epoch == 0 && input.predecessor.is_none() {
            require(wire::encode(&d[9]) == [0x81, 0x01])?;
        } else {
            check_lineage(d, input.predecessor, &get)?;
            check_migration(d, input.predecessor, &get)?;
        }
        check_protection(&d[8], input.key)?;
        let initial = get(Pin::parse(&d[6])?)?;
        let objects: HashSet<[u8; 32]> = input.assets.keys().map(|pin| pin.digest).collect();
        let schema = Pin::parse(&d[4])?;
        let placement = Pin::parse(&d[5])?;
        let table = validate_image(
            &initial,
            &d[7],
            &get(schema)?,
            &get(placement)?,
            &get,
            &objects,
            input.max_elements,
            debit,
        )?;
        let pages = list(&d[7])?
            .iter()
            .map(|size| number(size, u64::MAX))
            .collect::<Result<Vec<_>>>()?;
        let opener = decode_header(&HEADER, 0)
            .ok()
            .and_then(|decoded| decoded.identifier)
            .ok_or(StateError::Invalid("unsupported header"))?;
        let decision_size = 136
            + if input.revision == 2 {
                pages.len().div_ceil(8)
            } else {
                0
            };
        let lengths: Vec<usize> = pages
            .iter()
            .map(|size| usize::try_from(*size).map(|size| size + 8))
            .collect::<std::result::Result<_, _>>()
            .map_err(|_cause| StateError::Invalid("page size"))?;
        let banks = build_banks(input, opener, &lengths, decision_size)?;
        let root = Range::new(&opener).root();
        let content = wire::encode(&Value::Array(vec![
            Value::from(0_u64),
            Value::Bytes(root.to_vec()),
        ]));
        let (terminal, terminal_identifier) =
            encode_plain_frame_with_identifier(&opener, COMMIT, &content, &[])
                .map_err(|_cause| StateError::Invalid("terminal frame"))?;
        let initial_pin = Pin::parse(&d[6])?;
        Ok(Self {
            prefix: input.prefix.to_vec(),
            release: input.release,
            definition: input.definition,
            instance: octets(&d[2])?,
            schema,
            placement,
            revision: input.revision,
            pages,
            initial_digest: initial_pin.digest,
            initial,
            fields: table,
            objects,
            banks,
            terminal,
            terminal_identifier,
            key: input.key.cloned(),
            epoch,
        })
    }
}

/// Require the protection of the definition to agree with the page key.
/// Lays out both slot banks after the header, one slot per page and a final decision slot.
fn build_banks(
    input: &LayoutInput<'_>,
    opener: [u8; 32],
    lengths: &[usize],
    decision_size: usize,
) -> Result<[Vec<Slot>; 2]> {
    let mut end = input.prefix.len() + HEADER.len();
    let mut banks = [Vec::new(), Vec::new()];
    for (bank, slots) in banks.iter_mut().enumerate() {
        for (index, length) in lengths.iter().copied().chain([decision_size]).enumerate() {
            let slot = Slot::at(
                end,
                opener,
                input.release,
                input.definition,
                input.revision,
                bank as u64,
                index as u64,
                length,
                input.key,
            )?;
            end = slot.end();
            slots.push(slot);
        }
    }
    Ok(banks)
}

fn check_protection(protection: &Value, key: Option<&Protection>) -> Result<()> {
    let clear = Value::Array(vec![
        Value::Text("clear".to_owned()),
        Value::Array(vec![Value::from(1_u64)]),
    ]);
    if *protection == clear {
        return require(key.is_none());
    }
    let [mode, option] = fields::<2>(protection)?;
    let [tag, key_id] = fields::<2>(option)?;
    require(matches!(mode, Value::Text(text) if text == "private") && number(tag, u64::MAX)? == 2)?;
    let key_id = octets(key_id)?;
    if key.is_none_or(|key| key.key_id != key_id) {
        return Err(StateError::Opaque);
    }
    Ok(())
}

/// Require the same instance and exactly the next epoch (P12-3).
///
/// Check the immediate predecessor only, without recursing through migrations.
///
/// # Errors
///
/// Returns [`StateError::Continuation`] when the definition cannot continue the predecessor,
/// including epoch zero, and [`StateError::Unsupported`] when no predecessor is admitted.
pub(super) fn check_lineage(
    d: &[Value; 10],
    predecessor: Option<(Pin, Pin)>,
    get: &dyn Fn(Pin) -> Result<Vec<u8>>,
) -> Result<()> {
    let Some((previous_definition, _)) = predecessor else {
        return Err(StateError::Unsupported(
            "migrated state needs an admitted predecessor",
        ));
    };
    let epoch = number(&d[3], u64::MAX)?;
    if epoch == 0 {
        return Err(StateError::Continuation("epoch zero has no predecessor"));
    }
    let relation = || -> Result<(bool, u64)> {
        let previous = limited_record(&get(previous_definition)?, LimitedList::Pages)?;
        let previous = fields::<10>(&previous)?;
        require(
            matches!(&previous[0], Value::Text(text) if text == "gts2 state")
                && number(&previous[1], u64::MAX)? == 1,
        )?;
        Ok((
            octets(&previous[2])? == octets(&d[2])?,
            number(&previous[3], u64::MAX)?,
        ))
    };
    let (same, before) =
        relation().map_err(|_cause| StateError::Continuation("predecessor definition"))?;
    if !same || before.checked_add(1) != Some(epoch) {
        return Err(StateError::Continuation("instance or epoch"));
    }
    Ok(())
}

/// Require the migration to bind the predecessor pins and the initial image.
///
/// # Errors
///
/// Returns [`StateError::Migration`] when the migration record is absent, malformed or binds
/// other pins, and [`StateError::Unsupported`] when no predecessor is admitted.
pub(super) fn check_migration(
    d: &[Value; 10],
    predecessor: Option<(Pin, Pin)>,
    get: &dyn Fn(Pin) -> Result<Vec<u8>>,
) -> Result<()> {
    let Some((old_definition, old_manifest)) = predecessor else {
        return Err(StateError::Unsupported(
            "migrated state needs an admitted predecessor",
        ));
    };
    let migration = || -> Result<Value> {
        let [tag, pin] = fields::<2>(&d[9])?;
        require(number(tag, u64::MAX)? == 2)?;
        let body = record(&get(Pin::parse(pin)?)?)?;
        fields::<3>(&body)?;
        Ok(body)
    };
    let migration = migration().map_err(|_cause| StateError::Migration("migration record"))?;
    let expected = Value::Array(vec![
        old_definition.record(),
        old_manifest.record(),
        d[6].clone(),
    ]);
    if wire::encode(&migration) != wire::encode(&expected) {
        return Err(StateError::Migration("migration pins"));
    }
    Ok(())
}
