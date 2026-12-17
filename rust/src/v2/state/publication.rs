// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 publication over storage with stable identity and durable barriers: the locked
//! snapshot, recovery, the frozen manifest and the unpublished initial image.

use ciborium::value::Value;

use super::{
    error::{require, Result, StateError},
    image::Pin,
    recovery::{digest, Layout, State, HEADER, ZERO},
    slots::{Meter, Resource},
};
use crate::wire;

/// A stable locked identity. Reads and writes are exact or fail.
pub trait LockedFile {
    /// The whole working file, which must be exactly `expected_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Incomplete`] when the extent is shorter, [`StateError::Opaque`] when
    /// it changed or is certified, and [`StateError::Io`] on a failed read.
    fn snapshot(&mut self, expected_size: usize) -> Result<Vec<u8>>;

    /// Whether the host's write fence permits a write of `size` bytes at `offset`.
    fn permitted(&self, offset: usize, size: usize) -> bool;

    /// Write `data` at `offset`.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Opaque`] when the write is not authorized and [`StateError::Io`] on
    /// a failed write.
    fn write(&mut self, offset: usize, data: &[u8]) -> Result<()>;

    /// A durability barrier.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] when the barrier fails.
    fn flush(&mut self) -> Result<()>;
}

/// Storage that holds a shared or exclusive lock for the life of the file it returns.
///
/// Refuse unsupported storage before returning. Require durable barriers, stable identity,
/// isolated slot writes and an independently enforced P11 write fence.
pub trait Storage {
    /// Lock the file, shared or `exclusive`. The lock ends when the returned file is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Unsupported`] when the storage contract is unavailable and
    /// [`StateError::Io`] when the file cannot be opened or locked.
    fn locked(&self, exclusive: bool) -> Result<Box<dyn LockedFile + '_>>;
}

fn snapshot(file: &mut dyn LockedFile, layout: &Layout, meter: &mut Meter) -> Result<Vec<u8>> {
    meter.debit(&[(Resource::Read, layout.size() as u64)])?;
    let data = file.snapshot(layout.size())?;
    require(data.len() == layout.size())?;
    Ok(data)
}

/// Select under a shared lock. For `freeze`, first verify a durable snapshot.
///
/// # Errors
///
/// Returns [`StateError::Indeterminate`] when the freeze barrier fails, and the errors of
/// [`Layout::recover`] otherwise.
pub fn recover(
    storage: &dyn Storage,
    layout: &Layout,
    meter: &mut Meter,
    freeze: bool,
) -> Result<State> {
    let mut file = storage.locked(false)?;
    if freeze {
        file.flush().map_err(|error| match error {
            StateError::Io(_) => StateError::Indeterminate("freeze barrier"),
            other => other,
        })?;
    }
    let data = snapshot(file.as_mut(), layout, meter)?;
    layout.recover(&data, meter)
}

/// Encode the P12-14 manifest of an observation without graph or projection.
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "the manifest names each fact of the frozen observation once"
)]
pub fn frozen_manifest(
    release: &[u8; 32],
    definition: &Pin,
    instance: &[u8; 32],
    epoch: u64,
    schema: &Pin,
    placement: &Pin,
    generation: u64,
    image: &Pin,
) -> Vec<u8> {
    wire::encode(&Value::Array(vec![
        Value::Text("gts2 frozen state".to_owned()),
        Value::from(1_u64),
        Value::Bytes(release.to_vec()),
        definition.record(),
        Value::Bytes(instance.to_vec()),
        Value::from(epoch),
        schema.record(),
        placement.record(),
        Value::from(generation),
        image.record(),
        Value::Array(vec![Value::from(1_u64)]),
        Value::Array(vec![Value::from(1_u64)]),
    ]))
}

/// The immutable P4 payloads of a direct observation, in publication order: the image and the
/// manifest. The caller checks disclosure authority and persists both blobs together. The
/// operation makes no currency, graph or projection claim.
///
/// # Errors
///
/// Returns the errors of [`recover`] with `freeze` set.
pub fn freeze_blobs(
    storage: &dyn Storage,
    layout: &Layout,
    meter: &mut Meter,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let state = recover(storage, layout, meter, true)?;
    let image = Pin {
        digest: digest(&state.image, meter)?,
        size: state.image.len() as u64,
    };
    let manifest = frozen_manifest(
        &layout.release,
        &layout.definition,
        &layout.instance,
        layout.epoch,
        &layout.schema,
        &layout.placement,
        state.generation,
        &image,
    );
    Ok((state.image, manifest))
}

fn decision(
    generation: u64,
    image: &[u8],
    invocation: &[u8; 32],
    request: &[u8; 32],
    ids: &[[u8; 32]],
    meter: &mut Meter,
) -> Result<Vec<u8>> {
    let bits = vec![0_u8; ids.len().div_ceil(8)];
    let mut body = generation.to_le_bytes().to_vec();
    body.extend(digest(image, meter)?);
    body.extend(invocation);
    body.extend(request);
    let mut directory = bits.clone();
    directory.extend(ids.iter().flatten());
    body.extend(digest(&directory, meter)?);
    body.extend(bits);
    Ok(body)
}

/// Build an unpublished revision 2 image at generation zero, with both banks holding the
/// initial image. Persist and verify it before exposure. `salt` supplies fresh randomness from
/// the host's cryptographic source for each protected slot.
///
/// # Errors
///
/// Returns [`StateError::Unsupported`] for a revision 1 layout, and [`StateError::Capacity`]
/// when the meter or the key ledger refuses.
pub fn initial_bytes(
    layout: &Layout,
    meter: &mut Meter,
    salt: &mut dyn FnMut() -> [u8; 32],
) -> Result<Vec<u8>> {
    if layout.revision != 2 {
        return Err(StateError::Unsupported("revision 1 is read-only"));
    }
    meter.debit(&[(Resource::Write, layout.size() as u64)])?;
    if let Some(key) = &layout.key {
        key.ledger
            .reserve_encryptions(2 * (layout.pages.len() as u64 + 1))?;
    }
    let mut out = layout.prefix.clone();
    out.extend(HEADER);
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let pages = layout.parts(&layout.initial);
    for (bank, slots) in layout.banks.iter().enumerate() {
        for (slot, page) in slots.iter().zip(&pages) {
            let mut clear = vec![0_u8; 8];
            clear.extend_from_slice(page);
            let parts = slot.prepare(&clear, layout.key.as_ref(), meter, &salt())?;
            if bank == 0 {
                ids.push(parts.identifier);
            }
            out.extend(slot.envelope(&parts));
        }
        let plain = decision(0, &layout.initial, &ZERO, &ZERO, &ids, meter)?;
        let last = slots.last().ok_or(StateError::Invalid("decision slot"))?;
        let parts = last.prepare(&plain, layout.key.as_ref(), meter, &salt())?;
        out.extend(last.envelope(&parts));
    }
    out.extend(&layout.terminal);
    Ok(out)
}
