// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 section 10: verify a checkpoint and handoff between two working files.
//!
//! The verifier takes every release identifier, extent, pin, key, grant, head, asset name and
//! field mapping from its caller. Nothing in either file supplies that authority. The operation
//! writes no working byte and invokes no guest.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use ciborium::value::Value;

use super::{
    error::{require, Result, StateError},
    image::{fields, limited_record, number, octets, validate_image, LimitedList, Pin},
    publication::{freeze_blobs, recover, Storage},
    recovery::{check_lineage, digest, Layout, LayoutInput, Selection},
    release::{admit_release, Release},
    slots::{KeyLedger, Meter, Protection, Resource, Resources},
};
use crate::{
    v2::{attachments::unit_digest, reader::ReadCapacity, sealing::SegmentKey, signature::HeldKey},
    wire,
};

/// The P12-2 ceilings of one verification pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffLimits {
    /// Bytes of an immutable prefix that a pass reads.
    pub input_bytes: u64,
    /// Decoded bytes of the assets that a pass resolves.
    pub decoded_bytes: u64,
    /// Pages that a pass counts.
    pub pages: u64,
    /// Schema fields, and field elements, that a pass validates.
    pub fields: u64,
    /// Bindings and asset names that a pass resolves.
    pub references: u64,
    /// Bytes hashed.
    pub bytes_hashed: u64,
    /// Cryptographic operations.
    pub cryptographic_operations: u64,
    /// Working bytes written.
    pub bytes_written: u64,
    /// Working bytes read during recovery.
    pub recovery_bytes: u64,
}

impl Default for HandoffLimits {
    fn default() -> Self {
        Self {
            input_bytes: 1_048_576,
            decoded_bytes: 4_194_304,
            pages: 64,
            fields: 128,
            references: 256,
            bytes_hashed: 16_777_216,
            cryptographic_operations: 1024,
            bytes_written: 1_048_576,
            recovery_bytes: 1_048_576,
        }
    }
}

/// A count of the pass that its own ceiling bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Charge {
    /// Bytes of an immutable prefix.
    InputBytes,
    /// Decoded asset bytes.
    DecodedBytes,
    /// Pages.
    Pages,
    /// Schema fields.
    Fields,
    /// References.
    References,
}

/// The totals of a pass, charged in procedure order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Charges {
    /// Bytes of immutable prefix read.
    pub input_bytes: u64,
    /// Decoded asset bytes.
    pub decoded_bytes: u64,
    /// Pages counted.
    pub pages: u64,
    /// Schema fields validated.
    pub fields: u64,
    /// References resolved.
    pub references: u64,
    /// Bytes hashed.
    pub bytes_hashed: u64,
    /// Cryptographic operations.
    pub cryptographic_operations: u64,
    /// Working bytes written.
    pub bytes_written: u64,
    /// Working bytes read during recovery.
    pub recovery_bytes: u64,
}

/// The charges of one pass. A refused charge fails with [`StateError::Capacity`].
#[derive(Clone, Copy, Debug)]
pub struct Work {
    limits: HandoffLimits,
    /// The meter of the hashing, cryptographic and storage charges.
    pub meter: Meter,
    input_bytes: u64,
    decoded_bytes: u64,
    pages: u64,
    fields: u64,
    references: u64,
}

impl Work {
    /// A pass with nothing charged.
    #[must_use]
    pub const fn new(limits: HandoffLimits) -> Self {
        Self {
            limits,
            meter: Meter::new(Resources {
                read: limits.recovery_bytes,
                write: limits.bytes_written,
                hashed: limits.bytes_hashed,
                crypto: limits.cryptographic_operations,
            }),
            input_bytes: 0,
            decoded_bytes: 0,
            pages: 0,
            fields: 0,
            references: 0,
        }
    }

    /// The ceilings of the pass.
    #[must_use]
    pub const fn limits(&self) -> &HandoffLimits {
        &self.limits
    }

    /// Charge `count` to `charge`.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Capacity`] with the total that the charge would make when it
    /// exceeds the ceiling.
    pub fn debit(&mut self, charge: Charge, count: u64) -> Result<()> {
        let (name, spent, limit) = match charge {
            Charge::InputBytes => (
                "input_bytes",
                &mut self.input_bytes,
                self.limits.input_bytes,
            ),
            Charge::DecodedBytes => (
                "decoded_bytes",
                &mut self.decoded_bytes,
                self.limits.decoded_bytes,
            ),
            Charge::Pages => ("pages", &mut self.pages, self.limits.pages),
            Charge::Fields => ("fields", &mut self.fields, self.limits.fields),
            Charge::References => ("references", &mut self.references, self.limits.references),
        };
        let total = spent.saturating_add(count);
        if total > limit {
            return Err(StateError::Capacity {
                resource: name,
                requested: total,
            });
        }
        *spent = total;
        Ok(())
    }

    /// Every total of the pass.
    #[must_use]
    pub const fn totals(&self) -> Charges {
        Charges {
            input_bytes: self.input_bytes,
            decoded_bytes: self.decoded_bytes,
            pages: self.pages,
            fields: self.fields,
            references: self.references,
            bytes_hashed: self.meter.hashed,
            cryptographic_operations: self.meter.crypto,
            bytes_written: self.meter.write,
            recovery_bytes: self.meter.read,
        }
    }
}

/// Count the reservations that precede each use of a secret.
struct Counting {
    inner: Arc<dyn KeyLedger>,
    uses: AtomicU64,
}

impl KeyLedger for Counting {
    fn reserve_encryptions(&self, count: u64) -> Result<()> {
        self.inner.reserve_encryptions(count)?;
        self.uses.fetch_add(count, Ordering::Relaxed);
        Ok(())
    }

    fn reserve_failed_open(&self) -> Result<()> {
        self.inner.reserve_failed_open()?;
        self.uses.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn release_successful_open(&self) -> Result<()> {
        self.inner.release_successful_open()
    }
}

/// The extent, identifier and generation of one slot, as the caller admits them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotListing {
    /// The absolute offset of the frame.
    pub offset: usize,
    /// The length of the frame.
    pub length: usize,
    /// The identifier of the frame.
    pub identifier: [u8; 32],
    /// The generation of the page, or of the decision.
    pub generation: u64,
}

/// Independently admitted facts about one working file.
#[derive(Clone, Debug)]
pub struct FileAdmission {
    /// The identifier of the release commit.
    pub release: [u8; 32],
    /// The length of the whole file.
    pub length: usize,
    /// The length of the immutable prefix.
    pub immutable_length: usize,
    /// The segment key of the release.
    pub segment_key: SegmentKey,
    /// The page secret of the working segment.
    pub page_key: Protection,
    /// The epoch of the definition.
    pub epoch: u64,
    /// The generation of the selected decision.
    pub generation: u64,
    /// The pins of the preceding definition and frozen manifest.
    pub predecessor: (Pin, Pin),
    /// The required assets by name, in the order the caller states them.
    pub assets: Vec<(String, Pin)>,
    /// The slots in physical order.
    pub slots: Vec<SlotListing>,
    /// The identifier of the closing commit frame.
    pub terminal_commit: [u8; 32],
    /// The pin of the selected image.
    pub selected_image: Pin,
    /// The pin of the frozen manifest of the file.
    pub manifest: Pin,
    /// Each key of `assets` names its member by this prefix, as an IRI.
    pub namespace: String,
}

impl FileAdmission {
    /// The pin admitted for the asset `name`.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Malformed`] when the admission names no such asset.
    pub fn asset(&self, name: &str) -> Result<Pin> {
        self.assets
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, pin)| *pin)
            .ok_or(StateError::Malformed("the admission names no such asset"))
    }
}

/// The publisher's P6 key and the key identifiers trusted for both releases.
#[derive(Clone, Debug)]
pub struct Trust {
    /// The held public key.
    pub key: HeldKey,
    /// The trusted key identifiers.
    pub trusted: Vec<[u8; 32]>,
}

/// Copy an old value, or publish it as an asset and store its digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldMap {
    /// The field of the source layout.
    pub source: u64,
    /// The field of the successor layout.
    pub target: u64,
    /// The asset name that the value is published under, if it is published.
    pub publish: Option<String>,
}

/// What the authorized caller can see or fetch, by P4 name digest.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct View {
    /// Names that the view hides.
    pub hidden: HashSet<[u8; 32]>,
    /// Names that the view omits.
    pub omitted: HashSet<[u8; 32]>,
    /// Names whose fetch is denied.
    pub denied: HashSet<[u8; 32]>,
}

/// The outcome of one check of the procedure.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Verdict {
    /// The check held.
    Verified,
    /// The check failed.
    Invalid,
    /// The key or the view is not available.
    Opaque,
    /// A fetch was denied.
    Unavailable,
    /// A required record is missing.
    Incomplete,
    /// Durability or the state is uncertain.
    Indeterminate,
    /// The operation does not support the shape.
    Unsupported,
    /// The head is the trusted head.
    Current,
    /// The trusted head is ahead.
    Stale,
    /// The evidence does not decide.
    Unknown,
}

impl Verdict {
    /// The name of the verdict in a result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Invalid => "invalid",
            Self::Opaque => "opaque",
            Self::Unavailable => "unavailable",
            Self::Incomplete => "incomplete",
            Self::Indeterminate => "indeterminate",
            Self::Unsupported => "unsupported",
            Self::Current => "current",
            Self::Stale => "stale",
            Self::Unknown => "unknown",
        }
    }
}

/// A trusted observation of an instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    /// The instance.
    pub instance: [u8; 32],
    /// The epoch.
    pub epoch: u64,
    /// The generation.
    pub generation: u64,
    /// The pin of the frozen manifest.
    pub manifest: Pin,
}

impl Head {
    /// Judge this observation against the trusted head `current`.
    #[must_use]
    pub fn compare(&self, current: Option<&Self>) -> Verdict {
        let Some(current) = current else {
            return Verdict::Unknown;
        };
        if self.instance != current.instance {
            return Verdict::Invalid;
        }
        let here = (self.epoch, self.generation);
        let there = (current.epoch, current.generation);
        if here != there {
            return if here < there {
                Verdict::Stale
            } else {
                Verdict::Unknown
            };
        }
        if self.manifest == current.manifest {
            Verdict::Current
        } else {
            Verdict::Invalid
        }
    }
}

/// Return the request body that each recovered decision commits to, in the order of
/// [`State::decisions`](super::State). The application defines the request grammar and the
/// invocation identifiers, and fails with [`StateError::Invalid`] for a decision whose
/// generation or invocation it does not accept.
pub type History<'a> = &'a dyn Fn(&Layout, &super::State) -> Result<Vec<Vec<u8>>>;

/// What a verification pass takes from its caller.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// The publisher's key and the trusted identifiers.
    pub trust: &'a Trust,
    /// The trusted head of the source.
    pub head: Option<&'a Head>,
    /// The authorized mapping of fields.
    pub mapping: Option<&'a [FieldMap]>,
    /// The derivation of the request each source decision commits to, or `None` for no
    /// application-level history check.
    pub history: Option<History<'a>>,
    /// The capacity of the release reads.
    pub capacity: ReadCapacity,
    /// The ceilings of the pass.
    pub limits: HandoffLimits,
    /// What the authorized caller can see or fetch of the successor.
    pub view: &'a View,
    /// A separate trusted head of the candidate. Only it can make the candidate current.
    pub successor_head: Option<&'a Head>,
    /// Dependent effects waiting on a switch to the candidate.
    pub effects: u64,
}

impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Request")
            .field("head", &self.head)
            .field("limits", &self.limits)
            .field("effects", &self.effects)
            .finish_non_exhaustive()
    }
}

/// Each constituent outcome. A field stays `None` when its check never ran.
#[derive(Clone, Debug, Default)]
pub struct Handoff {
    /// Whether the source slot inventory matched its admission.
    pub source_admitted: bool,
    /// Whether the successor slot inventory matched its admission.
    pub successor_admitted: bool,
    /// The source's admission, selection, freeze and currency.
    pub source: Option<Verdict>,
    /// The lineage of the successor's definition.
    pub continuation: Option<Verdict>,
    /// The mapping of the source image onto the successor.
    pub mapping: Option<Verdict>,
    /// The completeness of the successor's release.
    pub completeness: Option<Verdict>,
    /// The rotation of the page key.
    pub key_rotation: Option<Verdict>,
    /// The initialization of the successor's two banks.
    pub initialization: Option<Verdict>,
    /// The currency of the successor.
    pub successor_freshness: Option<Verdict>,
    /// The decision selection of the source and of the successor's first bank.
    pub selected_bank: Option<(Selection, Selection)>,
    /// True only when the whole handoff verified through the candidate's initialization: the
    /// source is admitted, frozen to its admitted pins and current, and the continuation, key
    /// rotation, mapping and both candidate banks hold.
    pub export: bool,
    /// The capacity refusal that ended the pass: the resource and the requested total.
    pub capacity: Option<(&'static str, u64)>,
    /// Encryption and failed-open reservations of both ledgers.
    pub key_uses: u64,
    /// The dependent effects that the result releases.
    pub dependent_effects: u64,
    /// Guest invocations. A verification invokes none.
    pub guest_invocations: u64,
    /// Working bytes written. A verification writes none.
    pub working_bytes_written: u64,
    /// The totals of the pass.
    pub charges: Option<Charges>,
    /// The frozen image and manifest of the source.
    pub frozen: Option<(Vec<u8>, Vec<u8>)>,
    /// The assets of the source release.
    pub source_assets: HashMap<Pin, Vec<u8>>,
    /// Protected payload bytes and successful opens of the source selection.
    pub selection_opens: (u64, u64),
    /// Protected payload bytes and successful opens of the candidate's two banks.
    pub candidate_opens: (u64, u64),
}

impl Handoff {
    /// Whether a refused charge ended the pass.
    #[must_use]
    pub const fn is_capacity(&self) -> bool {
        self.capacity.is_some()
    }
}

fn snapshot(storage: &dyn Storage, size: usize) -> Result<Vec<u8>> {
    let raw = storage.locked(false)?.snapshot(size)?;
    require(raw.len() == size)?;
    Ok(raw)
}

fn schema_debit(work: &mut Work) -> impl FnMut(&str, u64) -> Result<()> + '_ {
    move |resource, count| {
        if resource == "fields" {
            work.debit(Charge::Fields, count)
        } else {
            Ok(())
        }
    }
}

fn build_layout(
    release: &Release,
    admission: &FileAdmission,
    prefix: &[u8],
    predecessor: (Pin, Pin),
    work: &mut Work,
    key: &Protection,
    assets: &HashMap<Pin, Vec<u8>>,
) -> Result<Layout> {
    let max_elements = work.limits.fields;
    let input = LayoutInput {
        prefix,
        release: admission.release,
        definition: admission.asset("definition")?,
        max_elements,
        key: Some(key),
        revision: 2,
        predecessor: Some(predecessor),
        assets,
    };
    Layout::from_release(&release.read, &input, &mut schema_debit(work))
}

/// Compare each slot's extent, identifier and generation, outside the meter.
fn inventory(
    raw: &[u8],
    layout: &Layout,
    admitted: &FileAdmission,
    limits: &HandoffLimits,
) -> Result<bool> {
    let slots: Vec<_> = layout.banks.iter().flatten().collect();
    if slots.len() != admitted.slots.len() || layout.size() != raw.len() {
        return Ok(false);
    }
    let mut probe = Meter::new(Resources {
        read: raw.len() as u64,
        write: 0,
        hashed: limits.bytes_hashed,
        crypto: limits.cryptographic_operations,
    });
    for (slot, wanted) in slots.into_iter().zip(&admitted.slots) {
        if (slot.offset, slot.end() - slot.offset) != (wanted.offset, wanted.length) {
            return Ok(false);
        }
        let Some((clear, identifier)) = slot.open(raw, layout.key.as_ref(), &mut probe)? else {
            return Ok(false);
        };
        let generation = clear.get(..8).map(|bytes| {
            let mut word = [0_u8; 8];
            word.copy_from_slice(bytes);
            u64::from_le_bytes(word)
        });
        if identifier != wanted.identifier || generation != Some(wanted.generation) {
            return Ok(false);
        }
    }
    Ok(layout.terminal_identifier == admitted.terminal_commit)
}

/// Require each intact decision to commit to the request the caller derives.
fn check_history(
    layout: &Layout,
    state: &super::State,
    history: History<'_>,
    work: &mut Work,
) -> Result<()> {
    let bodies = history(layout, state)?;
    require(bodies.len() == state.decisions.len() && bodies.len() == 2)?;
    for ((_, _, committed), body) in state.decisions.iter().zip(&bodies) {
        require(*committed == digest(body, &mut work.meter)?)?;
    }
    Ok(())
}

/// Apply the authorized mapping to the old image. Every byte is compared later.
///
/// # Errors
///
/// Returns [`StateError::Unsupported`] for a field that is repeated or carries presence, which
/// the mapping does not convert.
fn map_image(
    old: &Layout,
    image: &[u8],
    new: &Layout,
    mapping: &[FieldMap],
    assets: &FileAdmission,
    work: &mut Work,
) -> Result<Vec<u8>> {
    let mut output = vec![0_u8; new.initial.len()];
    for row in mapping {
        let before = old
            .fields
            .get(&row.source)
            .ok_or(StateError::Invalid("source field"))?;
        let after = new
            .fields
            .get(&row.target)
            .ok_or(StateError::Invalid("target field"))?;
        if before.count != 1 || after.count != 1 || after.presence.is_some() {
            return Err(StateError::Unsupported("mapped field shape"));
        }
        let Some(super::FieldValue::Bytes(mut value)) = before.decode(image, 0)? else {
            return Err(StateError::Invalid("mapped value"));
        };
        if let Some(name) = &row.publish {
            let pin = assets.asset(name)?;
            work.meter.debit(&[
                (Resource::Hashed, value.len() as u64),
                (Resource::Crypto, 1),
            ])?;
            require(Pin::of(&value) == pin)?;
            value = pin.digest.to_vec();
        }
        require(value.len() as u64 * 8 == after.width && after.start % 8 == 0)?;
        let start =
            usize::try_from(after.start / 8).map_err(|_cause| StateError::Invalid("start"))?;
        output
            .get_mut(start..start + value.len())
            .ok_or(StateError::Invalid("mapped range"))?
            .copy_from_slice(&value);
    }
    Ok(output)
}

/// Verify both banks and both decisions. Selected-page recovery cannot.
fn initialization(
    storage: &dyn Storage,
    layout: &Layout,
    work: &mut Work,
) -> Result<(Selection, Selection)> {
    let raw = {
        let mut file = storage.locked(false)?;
        file.flush().map_err(|error| match error {
            StateError::Io(_) => StateError::Indeterminate("initialization barrier"),
            other => other,
        })?;
        work.meter
            .debit(&[(Resource::Read, layout.size() as u64)])?;
        file.snapshot(layout.size())?
    };
    layout.verify_structure(&raw)?;
    let mut opened = Vec::new();
    for bank in &layout.banks {
        let mut row = Vec::new();
        for slot in bank {
            row.push(
                slot.open(&raw, layout.key.as_ref(), &mut work.meter)?
                    .ok_or(StateError::Invalid("slot integrity"))?,
            );
        }
        opened.push(row);
    }
    let pages = layout.parts(&layout.initial);
    let mut ids: Vec<[u8; 32]> = Vec::new();
    for (which, row) in opened.iter().enumerate() {
        for (index, page) in pages.iter().enumerate() {
            let (clear, identifier) = row.get(index).ok_or(StateError::Invalid("slot"))?;
            let mut expected = vec![0_u8; 8];
            expected.extend_from_slice(page);
            require(*clear == expected)?;
            if which == 0 {
                ids.push(*identifier);
            }
        }
    }
    let bits = vec![0_u8; pages.len().div_ceil(8)];
    let image = digest(&layout.initial, &mut work.meter)?;
    let mut listing = bits.clone();
    listing.extend(ids.iter().flatten());
    let directory = digest(&listing, &mut work.meter)?;
    let mut selections = Vec::new();
    for row in &opened {
        let (body, _) = row.last().ok_or(StateError::Invalid("decision"))?;
        require(body.len() == 136 + bits.len() && body[..8] == [0; 8])?;
        require(body[8..40] == image && body[40..104].iter().all(|byte| *byte == 0))?;
        require(body[104..136] == directory && body[136..] == bits)?;
        selections.push(Selection::zero(pages.len()));
    }
    let [first, second]: [Selection; 2] = selections
        .try_into()
        .map_err(|_cause| StateError::Invalid("decision"))?;
    Ok((first, second))
}

/// Judge a writable clone of a frozen image.
///
/// A clone is valid when it starts a new instance at epoch zero without a migration, takes the
/// admitted frozen image as its initial data and holds fresh key material. The lineage check of
/// P12-3 against the source's admitted definition and frozen manifest decides whether it
/// continues the source; a clone at epoch zero never does. The image validation charges `work`
/// as the main path does.
///
/// Returns whether the clone is valid and whether it continues the source.
///
/// # Errors
///
/// Returns [`StateError::Invalid`] when `definition` is not a record of ten fields, and
/// [`StateError::Capacity`] at the first refused charge.
#[expect(
    clippy::too_many_arguments,
    reason = "the clone, its source and both key materials are distinct admitted facts"
)]
pub fn check_clone<S: std::hash::BuildHasher>(
    definition: &[u8],
    source_instance: &[u8; 32],
    predecessor: (Pin, Pin),
    source_key: &Protection,
    frozen: &[u8],
    assets: &HashMap<Pin, Vec<u8>, S>,
    key: &Protection,
    work: &mut Work,
) -> Result<(bool, bool)> {
    let record_value = limited_record(definition, LimitedList::Pages)?;
    let d = fields::<10>(&record_value)?;
    let get = |pin: Pin| {
        assets
            .get(&pin)
            .cloned()
            .ok_or(StateError::Invalid("unbound state asset"))
    };
    let shape = |work: &mut Work| -> Result<()> {
        require(
            matches!(&d[0], Value::Text(text) if text == "gts2 state")
                && number(&d[1], u64::MAX)? == 1,
        )?;
        require(number(&d[3], u64::MAX)? == 0 && wire::encode(&d[9]) == [0x81, 0x01])?;
        require(octets(&d[2])? != *source_instance)?;
        require(Pin::parse(&d[6])? == Pin::of(frozen))?;
        let [_, option] = fields::<2>(&d[8])?;
        let [_, key_id] = fields::<2>(option)?;
        let key_id = octets(key_id)?;
        require(key_id == key.key_id && key_id != source_key.key_id)?;
        require(key.secret() != source_key.secret())?;
        let objects: HashSet<[u8; 32]> = assets.keys().map(|pin| pin.digest).collect();
        let max_elements = work.limits.fields;
        validate_image(
            frozen,
            &d[7],
            &get(Pin::parse(&d[4])?)?,
            &get(Pin::parse(&d[5])?)?,
            &get,
            &objects,
            max_elements,
            &mut schema_debit(work),
        )?;
        Ok(())
    };
    match shape(work) {
        Ok(()) => {}
        Err(error) if error.is_invalid() => return Ok((false, false)),
        Err(error) => return Err(error),
    }
    match check_lineage(d, Some(predecessor), &get) {
        Ok(()) => Ok((true, true)),
        Err(StateError::Continuation(_)) => Ok((true, false)),
        Err(error) => Err(error),
    }
}

/// Apply the checks of P12 section 10 in order and stop at the first failure.
///
/// The verifier owns every check the procedure states: release admission and asset resolution,
/// the slot inventory, P12-7 selection, the durability barrier, repeat verification and freeze
/// against the admitted pins, the head comparison, key rotation, the lineage and mapping
/// checks, both candidate banks and the candidate's freshness. The caller supplies what the
/// procedure leaves to the host: each [`FileAdmission`] including its asset `namespace`, the
/// trust, the independently trusted heads, the authorized mapping and view, and the history.
/// `history` derives the request body that each source decision commits to, because the request
/// grammar and invocation identifiers belong to the application. The verifier compares each
/// committed digest with the digest of the body and charges the hashing.
///
/// The outcome reports every dimension decided before the stop. A refused charge reports
/// `capacity` with the resource and its requested total. An unavailable page key reports
/// `source` or `key_rotation` as `Opaque`. A mapping that needs a repeated field or presence bit
/// reports `mapping` as `Unsupported`. The operation writes no working byte and invokes no guest.
///
/// The head of the request is the trusted head of the source. Only `successor_head`, a separate
/// trusted head of the candidate, can make the candidate current. The result releases the
/// waiting `effects` only when the candidate is current.
///
/// # Errors
///
/// Returns the failure of a snapshot of either file, and any failure that no check of the
/// procedure decides, such as [`StateError::Malformed`] for an admission that names no
/// `definition`.
pub fn verify_handoff(
    source: &dyn Storage,
    candidate: &dyn Storage,
    old: &FileAdmission,
    new: &FileAdmission,
    request: &Request<'_>,
) -> Result<Handoff> {
    let mut work = Work::new(request.limits);
    let mut result = Handoff::default();
    let ledgers = [
        Arc::new(Counting {
            inner: Arc::clone(&old.page_key.ledger),
            uses: AtomicU64::new(0),
        }),
        Arc::new(Counting {
            inner: Arc::clone(&new.page_key.ledger),
            uses: AtomicU64::new(0),
        }),
    ];
    let old_key = old.page_key.with_ledger(ledgers[0].clone());
    let new_key = new.page_key.with_ledger(ledgers[1].clone());
    match run(
        &mut result,
        &mut work,
        source,
        candidate,
        old,
        new,
        &old_key,
        &new_key,
        request,
    ) {
        Ok(()) => {}
        Err(StateError::Capacity {
            resource,
            requested,
        }) => {
            result.capacity = Some((resource, requested));
        }
        Err(other) => return Err(other),
    }
    result.key_uses = ledgers
        .iter()
        .map(|ledger| ledger.uses.load(Ordering::Relaxed))
        .sum();
    result.charges = Some(work.totals());
    result.working_bytes_written = work.meter.write;
    Ok(result)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the pass state, both files, both keys and the request are distinct inputs of one procedure"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the procedure of P12 section 10 is one ordered sequence that stops at its first failure"
)]
fn run(
    result: &mut Handoff,
    work: &mut Work,
    source: &dyn Storage,
    candidate: &dyn Storage,
    old: &FileAdmission,
    new: &FileAdmission,
    old_key: &Protection,
    new_key: &Protection,
    request: &Request<'_>,
) -> Result<()> {
    // 1. Admit the source and the candidate.
    let old_raw = snapshot(source, old.length)?;
    let admitted = (|| -> Result<(Release, Layout)> {
        let released = admit_release(
            &old_raw,
            old,
            request.trust,
            &View::default(),
            request.capacity,
            work,
        )?;
        require(released.completeness == Verdict::Verified)?;
        let layout = build_layout(
            &released,
            old,
            &old_raw[..old.immutable_length],
            old.predecessor,
            work,
            old_key,
            &released.assets,
        )?;
        require(layout.size() == old.length && layout.epoch == old.epoch)?;
        Ok((released, layout))
    })();
    let (released, old_layout) = match admitted {
        Ok(pair) => pair,
        Err(StateError::Opaque) => {
            result.source = Some(Verdict::Opaque);
            return Ok(());
        }
        Err(error) if error.is_invalid() || matches!(error, StateError::Unsupported(_)) => {
            result.source = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let new_raw = snapshot(candidate, new.length)?;
    let arrived = match admit_release(
        &new_raw,
        new,
        request.trust,
        request.view,
        request.capacity,
        work,
    ) {
        Ok(arrived) => arrived,
        Err(error) if error.is_invalid() => {
            result.completeness = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    result.completeness = Some(arrived.completeness);
    result.source_assets.clone_from(&released.assets);
    if arrived.completeness != Verdict::Verified {
        return Ok(());
    }
    result.source_admitted = inventory(&old_raw, &old_layout, old, work.limits())?;
    if !result.source_admitted {
        // Any uncertainty about the source withholds export and every effect.
        return Ok(());
    }
    // 2. Freeze the source and compare it with the trusted head.
    let mark = (work.meter.opened_bytes, work.meter.opened);
    let frozen_state = (|| -> Result<(super::State, Vec<u8>, Vec<u8>, Pin)> {
        let state = recover(source, &old_layout, &mut work.meter, false)?;
        require(state.generation == old.generation)?;
        let (image, manifest) = freeze_blobs(source, &old_layout, &mut work.meter)?;
        result.selection_opens = (work.meter.opened_bytes - mark.0, work.meter.opened - mark.1);
        require(image == state.image)?;
        if let Some(history) = request.history {
            check_history(&old_layout, &state, history, work)?;
        }
        let frozen = Pin {
            digest: digest(&manifest, &mut work.meter)?,
            size: manifest.len() as u64,
        };
        require(frozen == old.manifest)?;
        let selected = Pin {
            digest: digest(&image, &mut work.meter)?,
            size: image.len() as u64,
        };
        require(selected == old.selected_image)?;
        Ok((state, image, manifest, frozen))
    })();
    let (state, image, manifest, frozen) = match frozen_state {
        Ok(parts) => parts,
        Err(StateError::Indeterminate(_)) => {
            result.source = Some(Verdict::Indeterminate);
            return Ok(());
        }
        Err(error) if error.is_invalid() || matches!(error, StateError::Incomplete(_)) => {
            result.source = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    result.frozen = Some((image.clone(), manifest.clone()));
    let source_verdict = Head {
        instance: old_layout.instance,
        epoch: old_layout.epoch,
        generation: state.generation,
        manifest: frozen,
    }
    .compare(request.head);
    result.source = Some(source_verdict);
    if source_verdict != Verdict::Current {
        return Ok(());
    }
    // 3. Check the mapping in the separately admitted successor.
    let arriving = &arrived.assets;
    if old_key.secret() == new_key.secret() || old_key.key_id == new_key.key_id {
        result.key_rotation = Some(Verdict::Invalid);
        return Ok(());
    }
    result.key_rotation = Some(Verdict::Verified);
    let new_prefix = &new_raw[..new.immutable_length];
    work.debit(Charge::Pages, old_layout.pages.len() as u64)?;
    // The lineage check decides the continuation before anything else of the successor is
    // judged. A malformed definition decides neither.
    let bound = |pin: Pin| {
        arriving
            .get(&pin)
            .cloned()
            .ok_or(StateError::Invalid("unbound state asset"))
    };
    let predecessor = (old.asset("definition")?, frozen);
    let lineage = (|| -> Result<()> {
        let definition = limited_record(&bound(new.asset("definition")?)?, LimitedList::Pages)?;
        check_lineage(fields::<10>(&definition)?, Some(predecessor), &bound)
    })();
    match lineage {
        Ok(()) => {}
        Err(StateError::Continuation(_)) => {
            result.continuation = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) if error.is_invalid() => {
            result.completeness = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) => return Err(error),
    }
    result.continuation = Some(Verdict::Verified);
    let new_layout = match build_layout(
        &arrived,
        new,
        new_prefix,
        predecessor,
        work,
        new_key,
        arriving,
    ) {
        Ok(layout) => layout,
        Err(StateError::Opaque) => {
            result.key_rotation = Some(Verdict::Opaque);
            return Ok(());
        }
        Err(StateError::Migration(_)) => {
            result.mapping = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) if error.is_invalid() => {
            result.completeness = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    work.debit(Charge::Pages, new_layout.pages.len() as u64)?;
    let mapped = (|| -> Result<bool> {
        let mapping = request.mapping.ok_or(StateError::Invalid("mapping"))?;
        require(new.asset("previous")? == old.asset("definition")?)?;
        require(arriving.get(&new.asset("manifest")?) == Some(&manifest))?;
        require(arriving.get(&new.asset("frozen")?) == Some(&image))?;
        let mapped = map_image(&old_layout, &image, &new_layout, mapping, new, work)?;
        new_layout.check_values(&mapped)?;
        Ok(mapped == new_layout.initial
            && Pin {
                digest: digest(&mapped, &mut work.meter)?,
                size: mapped.len() as u64,
            } == new.selected_image)
    })();
    let holds = match mapped {
        Ok(holds) => holds,
        Err(StateError::Unsupported(_)) => {
            result.mapping = Some(Verdict::Unsupported);
            return Ok(());
        }
        Err(error) if error.is_invalid() || matches!(error, StateError::Malformed(_)) => false,
        Err(error) => return Err(error),
    };
    result.mapping = Some(if holds {
        Verdict::Verified
    } else {
        Verdict::Invalid
    });
    if !holds {
        return Ok(());
    }
    // 4. Check the candidate's two banks and both decisions.
    result.successor_admitted = inventory(&new_raw, &new_layout, new, work.limits())?;
    if !result.successor_admitted || new_layout.size() != new.length {
        result.successor_admitted = false;
        result.initialization = Some(Verdict::Invalid);
        return Ok(());
    }
    let mark = (work.meter.opened_bytes, work.meter.opened);
    let selections = match initialization(candidate, &new_layout, work) {
        Ok(selections) => selections,
        Err(StateError::Indeterminate(_)) => {
            result.initialization = Some(Verdict::Indeterminate);
            return Ok(());
        }
        Err(error) if error.is_invalid() || matches!(error, StateError::Incomplete(_)) => {
            result.initialization = Some(Verdict::Invalid);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    result.candidate_opens = (work.meter.opened_bytes - mark.0, work.meter.opened - mark.1);
    result.initialization = Some(Verdict::Verified);
    result.selected_bank = Some((state.selection, selections.0));
    // 5. Report. A separate trusted head alone establishes the candidate's currency.
    let mut product = Work::new(*work.limits());
    let (_, successor_manifest) = freeze_blobs(candidate, &new_layout, &mut product.meter)?;
    let fresh = Pin {
        digest: unit_digest(&successor_manifest),
        size: successor_manifest.len() as u64,
    };
    if fresh != new.manifest {
        result.initialization = Some(Verdict::Invalid);
        return Ok(());
    }
    result.export = true;
    let freshness = Head {
        instance: new_layout.instance,
        epoch: new_layout.epoch,
        generation: 0,
        manifest: fresh,
    }
    .compare(request.successor_head);
    result.successor_freshness = Some(freshness);
    // Withhold every dependent effect unless the candidate is current.
    result.dependent_effects =
        if freshness == Verdict::Current && result.source_admitted && result.successor_admitted {
            request.effects
        } else {
            0
        };
    Ok(())
}
