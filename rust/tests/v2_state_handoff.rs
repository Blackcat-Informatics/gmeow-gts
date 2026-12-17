// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The P12 checkpoint and handoff jobs (P12 section 10) against the shared vector pair.
//!
//! The harness owns what the procedure leaves to the host: the synthetic invocation history of
//! the source, the `urn:handoff:` naming of the release assets, the field mapping, the file
//! locking and the key counters. Each job runs on its own copies of the pair under `.stage/`. An
//! edit changes an admitted input, a file byte or a candidate release; a release edit is written
//! again with the fixture release writer and signed with the public fixture key. The harness
//! compares only the dimensions that the vector's result object names, and it takes their values
//! from the engine.
//!
//! Set `GTS_HANDOFF_JOBS` to a job listing of `scripts/check_v2_conformance.py --list` and
//! `GTS_HANDOFF_OBSERVED` to a file to receive one JSON Lines observation per job.

#![cfg(unix)]

#[expect(
    dead_code,
    reason = "the helpers are shared by several vector tests and this one uses a subset"
)]
mod common;

#[path = "v2_state_handoff/release.rs"]
mod release;

use std::{
    collections::HashMap,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use ciborium::Value;
use gmeow_gts::{
    v2::{
        reader::ReadCapacity,
        sealing::SegmentKey,
        signature::HeldKey,
        state::{
            admit_release, check_clone, freeze_blobs, initial_bytes, verify_handoff, FieldMap,
            FileAdmission, Handoff, HandoffLimits, Head, KeyLedger, Layout, LayoutInput,
            LockedFile, Meter, Pin, Protection, Request, Resources, SlotListing, State, StateError,
            Storage, Trust, View, Work,
        },
    },
    wire,
};
use release::{definition_record, migration_record, write_release, FixtureSigner, PinParts};
use serde_json::{json, Map, Value as Json};
use sha2::{Digest, Sha256};

const PAIR: &str = "P12/working-state-handoff/pair.json";
const INSTANCE_B: [u8; 32] = [0x42; 32];
/// The fixture names each release asset `urn:handoff:<key of assets>`.
const NAMESPACE: &str = "urn:handoff:";
const REBUILT: [&str; 5] = [
    "substituted-manifest",
    "skipped-epoch",
    "wrong-instance",
    "changed-value",
    "epoch-zero",
];

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/v2")
}

fn scratch() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../.stage/handoff-rust")
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = text
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("hex digits"), 16)
                .expect("a hex byte")
        })
        .collect();
    bytes
        .try_into()
        .expect("a hex string of the expected length")
}

fn hex(bytes: &[u8]) -> String {
    common::hex(bytes)
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn pin(value: &Json) -> Pin {
    Pin {
        digest: unhex(value[0][1].as_str().expect("a digest")),
        size: value[1].as_u64().expect("a size"),
    }
}

fn parts(pin: Pin) -> PinParts {
    (pin.digest, pin.size)
}

fn cbor(bytes: &[u8]) -> Value {
    ciborium::de::from_reader(bytes).expect("a CBOR item")
}

/// Counters that start with the encryptions already spent.
struct Ledger {
    counters: Mutex<(u64, i64)>,
}

impl Ledger {
    fn new(spent: u64) -> Arc<Self> {
        Arc::new(Self {
            counters: Mutex::new((spent, 0)),
        })
    }
}

impl KeyLedger for Ledger {
    fn reserve_encryptions(&self, count: u64) -> Result<(), StateError> {
        let mut counters = self
            .counters
            .lock()
            .map_err(|_cause| StateError::Io("counters"))?;
        if counters.0 + count > 1 << 32 {
            return Err(StateError::Capacity {
                resource: "encryptions",
                requested: counters.0 + count,
            });
        }
        counters.0 += count;
        Ok(())
    }

    fn reserve_failed_open(&self) -> Result<(), StateError> {
        let mut counters = self
            .counters
            .lock()
            .map_err(|_cause| StateError::Io("counters"))?;
        if counters.1 >= 1024 {
            return Err(StateError::Capacity {
                resource: "failed opens",
                requested: 1025,
            });
        }
        counters.1 += 1;
        Ok(())
    }

    fn release_successful_open(&self) -> Result<(), StateError> {
        self.counters
            .lock()
            .map_err(|_cause| StateError::Io("counters"))?
            .1 -= 1;
        Ok(())
    }
}

/// A ledger whose evidence is missing. Every use is refused before the key.
struct Unknown;

impl KeyLedger for Unknown {
    fn reserve_encryptions(&self, _count: u64) -> Result<(), StateError> {
        Err(StateError::Capacity {
            resource: "counter evidence",
            requested: 0,
        })
    }

    fn reserve_failed_open(&self) -> Result<(), StateError> {
        self.reserve_encryptions(0)
    }

    fn release_successful_open(&self) -> Result<(), StateError> {
        self.reserve_encryptions(0)
    }
}

/// A locked working file on a POSIX host that guarantees isolated durable writes.
struct StateFile {
    path: PathBuf,
    immutable: usize,
    /// Every durability barrier of the file fails.
    failing_barrier: bool,
}

struct Locked {
    file: File,
    exclusive: bool,
    extent: usize,
    immutable: usize,
    failing_barrier: bool,
}

impl Storage for StateFile {
    fn locked(&self, exclusive: bool) -> Result<Box<dyn LockedFile + '_>, StateError> {
        let file = OpenOptions::new()
            .read(true)
            .write(exclusive)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
            .map_err(|_cause| StateError::Io("open"))?;
        let metadata = file.metadata().map_err(|_cause| StateError::Io("stat"))?;
        if !metadata.is_file() {
            return Err(StateError::Unsupported("regular file required"));
        }
        let locked = if exclusive {
            file.lock()
        } else {
            file.lock_shared()
        };
        locked.map_err(|_cause| StateError::Io("lock"))?;
        Ok(Box::new(Locked {
            file,
            exclusive,
            extent: usize::try_from(metadata.len()).map_err(|_cause| StateError::Io("size"))?,
            immutable: self.immutable,
            failing_barrier: self.failing_barrier,
        }))
    }
}

impl LockedFile for Locked {
    fn snapshot(&mut self, expected_size: usize) -> Result<Vec<u8>, StateError> {
        if self.extent < expected_size {
            return Err(StateError::Incomplete("missing working file extent"));
        }
        if self.extent != expected_size {
            return Err(StateError::Opaque);
        }
        let mut raw = vec![0; expected_size];
        self.file
            .read_exact_at(&mut raw, 0)
            .map_err(|_cause| StateError::Io("short working file read"))?;
        Ok(raw)
    }

    fn permitted(&self, offset: usize, _size: usize) -> bool {
        self.exclusive && offset >= self.immutable
    }

    fn write(&mut self, offset: usize, data: &[u8]) -> Result<(), StateError> {
        if !self.permitted(offset, data.len()) || offset + data.len() > self.extent {
            return Err(StateError::Opaque);
        }
        self.file
            .write_all_at(data, offset as u64)
            .map_err(|_cause| StateError::Io("short working file write"))
    }

    fn flush(&mut self) -> Result<(), StateError> {
        if self.failing_barrier {
            return Err(StateError::Io("durability barrier failed"));
        }
        self.file
            .sync_all()
            .map_err(|_cause| StateError::Io("fsync"))
    }
}

fn storage(path: &Path, immutable: usize) -> StateFile {
    StateFile {
        path: path.to_path_buf(),
        immutable,
        failing_barrier: false,
    }
}

/// Try one exclusive write. Report its disposition and the bytes it changed.
fn attempt_write(
    storage: &StateFile,
    size: usize,
    offset: usize,
    data: &[u8],
) -> (&'static str, usize) {
    let mut file = storage.locked(true).expect("an exclusive lock");
    let before = file.snapshot(size).expect("a snapshot");
    let outcome = if !file.permitted(offset, data.len()) || file.write(offset, data).is_err() {
        "denied"
    } else {
        "written"
    };
    let after = file.snapshot(size).expect("a snapshot");
    (
        outcome,
        before.iter().zip(&after).filter(|(a, b)| a != b).count(),
    )
}

/// The fixture's synthetic invocation history of the source: invocation number n of 1 through
/// 14 repeats byte n 32 times and expects generation n minus one. Each request sets one field
/// element to the draft.
struct Synthetic {
    actor: [u8; 32],
    audience: [u8; 32],
    field: u64,
    element: u64,
}

impl Synthetic {
    fn body(&self, layout: &Layout, n: u64, value: &[u8]) -> Vec<u8> {
        wire::encode(&Value::Array(vec![
            Value::Bytes(layout.release.to_vec()),
            layout.definition.record(),
            Value::from(n - 1),
            Value::Bytes(vec![u8::try_from(n).expect("an invocation byte"); 32]),
            Value::Bytes(self.actor.to_vec()),
            Value::Bytes(self.audience.to_vec()),
            Value::Array(vec![
                Value::Text("changes".to_owned()),
                Value::Array(vec![Value::Array(vec![
                    Value::from(self.field),
                    Value::from(self.element),
                    Value::Array(vec![Value::from(2_u64), Value::Bytes(value.to_vec())]),
                ])]),
            ]),
        ]))
    }

    fn history(&self, layout: &Layout, state: &State) -> Result<Vec<Vec<u8>>, StateError> {
        let column = layout
            .fields
            .get(&self.field)
            .ok_or(StateError::Invalid("draft field"))?;
        let Some(gmeow_gts::v2::state::FieldValue::Bytes(value)) =
            column.decode(&state.image, self.element)?
        else {
            return Err(StateError::Invalid("draft value"));
        };
        state
            .decisions
            .iter()
            .map(|(generation, invocation, _)| {
                let byte = u8::try_from(*generation)
                    .ok()
                    .filter(|byte| *byte != 0 && *invocation == [*byte; 32])
                    .ok_or(StateError::Invalid("invocation history"))?;
                Ok(self.body(layout, u64::from(byte), &value))
            })
            .collect()
    }
}

fn admission(case: &Json, ledger: Arc<dyn KeyLedger>, directory: &Path) -> FileAdmission {
    let name = case["input_file"].as_str().expect("an input file");
    let raw = fs::read(directory.join(name)).expect("a copied input");
    assert!(
        raw.len() as u64 == case["length"].as_u64().expect("a length")
            && sha256(&raw) == case["sha256"].as_str().expect("a digest"),
        "{name}: file identity mismatch"
    );
    let pair = |value: &Json| -> ([u8; 32], [u8; 32]) {
        (
            unhex(value[0].as_str().expect("a key identifier")),
            unhex(value[1].as_str().expect("a key")),
        )
    };
    let (segment_id, segment) = pair(&case["external_segment_key"]);
    let (page_id, page) = pair(&case["external_page_key"]);
    let predecessor = case["predecessor"].as_array().expect("a predecessor");
    FileAdmission {
        release: unhex(case["release"].as_str().expect("a release")),
        length: usize::try_from(case["length"].as_u64().expect("a length")).expect("a size"),
        immutable_length: usize::try_from(case["immutable_length"].as_u64().expect("a prefix"))
            .expect("a size"),
        segment_key: SegmentKey {
            key_id: segment_id,
            segment_key: segment,
        },
        page_key: Protection::new(page_id, page, ledger),
        epoch: case["epoch"].as_u64().expect("an epoch"),
        generation: case["generation"].as_u64().expect("a generation"),
        predecessor: (pin(&predecessor[0]), pin(&predecessor[1])),
        assets: case["assets"]
            .as_object()
            .expect("assets")
            .iter()
            .map(|(name, value)| (name.clone(), pin(value)))
            .collect(),
        slots: case["slots"]
            .as_array()
            .expect("slots")
            .iter()
            .map(|slot| SlotListing {
                offset: usize::try_from(slot["offset"].as_u64().expect("an offset"))
                    .expect("a size"),
                length: usize::try_from(slot["length"].as_u64().expect("a length"))
                    .expect("a size"),
                identifier: unhex(slot["identifier"].as_str().expect("an identifier")),
                generation: slot["generation"].as_u64().expect("a generation"),
            })
            .collect(),
        terminal_commit: unhex(case["terminal_commit"].as_str().expect("a commit")),
        selected_image: pin(&case["selected_image"]),
        manifest: pin(&case["manifest"]),
        namespace: NAMESPACE.to_owned(),
    }
}

/// The segment key context, read from the keys frame of a prefix of the corpus.
fn keys_context(prefix: &[u8]) -> [u8; 32] {
    // The corpus prefixes open with the eleven bytes of a registry 2 header.
    let frame = cbor(&prefix[11..]);
    let Value::Array(items) = frame else {
        panic!("a frame")
    };
    let Value::Bytes(payload) = &items[8] else {
        panic!("a keys payload")
    };
    let table = cbor(payload);
    let context = &table.as_array().expect("a table")[0]
        .as_array()
        .expect("entries")[0]
        .as_array()
        .expect("an entry")[2];
    context
        .as_bytes()
        .and_then(|bytes| bytes.as_slice().try_into().ok())
        .expect("a context")
}

fn salts() -> impl FnMut() -> [u8; 32] {
    let mut counter = 0_u64;
    move || {
        counter += 1;
        blake3::derive_key("handoff fixture salt", &counter.to_le_bytes())
    }
}

/// Write the candidate again with one named edit, re-signed under the P6 key.
///
/// Rebuild every dependent record, pin, outer encoding and signature. The edit reaches the
/// working segment only where the edited release still admits a layout. The two continuity
/// edits keep the original working segment, which no check reads once the continuation fails.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario of the procedure reads top to bottom"
)]
fn rebuild(
    label: &str,
    directory: &Path,
    new: &FileAdmission,
    raw: &[u8],
    trust: &Trust,
    signer: &FixtureSigner,
) -> FileAdmission {
    let mut work = Work::new(HandoffLimits::default());
    let held = admit_release(
        raw,
        new,
        trust,
        &View::default(),
        ReadCapacity::default(),
        &mut work,
    )
    .expect("the corpus successor admits");
    let mut bodies: HashMap<String, Vec<u8>> = new
        .assets
        .iter()
        .map(|(name, pin)| (name.clone(), held.assets[pin].clone()))
        .collect();
    let definition = cbor(&bodies["definition"]);
    let d = definition.as_array().expect("a definition");
    let instance: [u8; 32] = d[2]
        .as_bytes()
        .and_then(|b| b.as_slice().try_into().ok())
        .expect("an instance");
    let mut epoch = u64::try_from(d[3].as_integer().expect("an epoch")).expect("an epoch");
    let schema = Pin::parse(&d[4]).expect("a schema pin");
    let layout = Pin::parse(&d[5]).expect("a layout pin");
    let mut initial = Pin::parse(&d[6]).expect("an initial pin");
    let pages: Vec<u64> = d[7]
        .as_array()
        .expect("pages")
        .iter()
        .map(|page| u64::try_from(page.as_integer().expect("a page")).expect("a page"))
        .collect();
    let key_id: [u8; 32] = d[8].as_array().expect("protection")[1]
        .as_array()
        .expect("an option")[1]
        .as_bytes()
        .and_then(|b| b.as_slice().try_into().ok())
        .expect("a key identifier");
    let migration = Pin::parse(&d[9].as_array().expect("a migration")[1]).expect("a migration pin");
    let encode = |instance: [u8; 32], epoch: u64, initial: Pin, migration: Option<Pin>| {
        definition_record(
            instance,
            epoch,
            parts(schema),
            parts(layout),
            parts(initial),
            &pages,
            Some(key_id),
            migration.map(parts),
        )
    };
    assert_eq!(
        encode(instance, epoch, initial, Some(migration)),
        bodies["definition"],
        "the definition record does not re-encode"
    );
    let previous = cbor(&bodies["migration"]);
    let previous = previous.as_array().expect("a migration record");
    let old_definition = Pin::parse(&previous[0]).expect("a pin");
    let mut old_manifest = Pin::parse(&previous[1]).expect("a pin");
    let mut instance = instance;
    match label {
        "substituted-manifest" => {
            let mut manifest = cbor(&bodies["manifest"]);
            manifest.as_array_mut().expect("a manifest")[2] = Value::Bytes(new.release.to_vec());
            bodies.insert("manifest".to_owned(), wire::encode(&manifest));
            old_manifest = Pin::of(&bodies["manifest"]);
            bodies.insert(
                "migration".to_owned(),
                migration_record(parts(old_definition), parts(old_manifest), parts(initial)),
            );
        }
        "skipped-epoch" => epoch = 9,
        "wrong-instance" => instance = INSTANCE_B,
        "epoch-zero" => epoch = 0,
        "changed-value" => {
            let body = bodies.get_mut("initial").expect("an initial image");
            body.truncate(body.len() - 5);
            body.extend_from_slice(b"other");
            initial = Pin::of(body);
            bodies.insert(
                "migration".to_owned(),
                migration_record(parts(old_definition), parts(old_manifest), parts(initial)),
            );
        }
        other => panic!("no signed rebuild for {other}"),
    }
    let migration = (label != "epoch-zero").then(|| Pin::of(&bodies["migration"]));
    bodies.insert(
        "definition".to_owned(),
        encode(instance, epoch, initial, migration),
    );
    let inputs: Vec<(String, Vec<u8>)> = new
        .assets
        .iter()
        .map(|(name, _)| (name.clone(), bodies[name].clone()))
        .collect();
    let written = write_release(
        &inputs,
        new.segment_key.key_id,
        new.segment_key.segment_key,
        keys_context(&raw[..new.immutable_length]),
        trust.key.key_id,
        signer,
        3,
    )
    .expect("the rebuilt release");
    let tail = &raw[new.immutable_length..];
    let assets: Vec<(String, Pin)> = written
        .assets
        .iter()
        .map(|(name, (digest, size))| {
            (
                name.clone(),
                Pin {
                    digest: *digest,
                    size: *size,
                },
            )
        })
        .collect();
    let mut rebuilt = FileAdmission {
        release: written.release,
        immutable_length: written.prefix.len(),
        assets,
        ..new.clone()
    };
    rebuilt.selected_image = rebuilt.asset("initial").expect("an initial asset");
    let path = directory.join("successor.gts");
    if label == "substituted-manifest" || label == "changed-value" {
        let released = admit_release(
            &written.prefix,
            &rebuilt,
            trust,
            &View::default(),
            ReadCapacity::default(),
            &mut Work::new(HandoffLimits::default()),
        )
        .expect("the rebuilt release admits");
        let key = Protection::new(new.page_key.key_id, *new.page_key.secret(), Ledger::new(0));
        let layout = Layout::from_release(
            &released.read,
            &LayoutInput {
                prefix: &written.prefix,
                release: written.release,
                definition: rebuilt.asset("definition").expect("a definition"),
                max_elements: HandoffLimits::default().fields,
                key: Some(&key),
                revision: 2,
                predecessor: Some((old_definition, old_manifest)),
                assets: &released.assets,
            },
            &mut |_resource: &str, _count: u64| Ok(()),
        )
        .expect("the rebuilt layout");
        let mut meter = Meter::new(Resources {
            read: 1 << 24,
            write: 1 << 24,
            hashed: 1 << 30,
            crypto: 1 << 16,
        });
        let data = initial_bytes(&layout, &mut meter, &mut salts()).expect("an initial image");
        fs::write(&path, &data).expect("the rebuilt candidate");
        rebuilt.slots = layout
            .banks
            .iter()
            .flatten()
            .map(|slot| SlotListing {
                offset: slot.offset,
                length: slot.end() - slot.offset,
                identifier: data[slot.id_at()..slot.id_at() + 32]
                    .try_into()
                    .expect("an identifier"),
                generation: 0,
            })
            .collect();
        let (_, frozen) = freeze_blobs(&storage(&path, written.prefix.len()), &layout, &mut meter)
            .expect("a frozen successor");
        rebuilt.manifest = Pin::of(&frozen);
        rebuilt.length = data.len();
    } else {
        let mut data = written.prefix;
        data.extend_from_slice(tail);
        fs::write(&path, &data).expect("the rebuilt candidate");
        rebuilt.length = data.len();
    }
    rebuilt
}

/// Create instance B from the admitted frozen image without a migration.
fn clone_check(
    old: &FileAdmission,
    result: &Handoff,
    instance: [u8; 32],
) -> Vec<(&'static str, Json)> {
    let (image, manifest) = result.frozen.as_ref().expect("a frozen image");
    let fresh = Protection::new([0x77; 32], [0x78; 32], Ledger::new(0));
    let name = old.asset("definition").expect("a definition");
    let mut definition = cbor(&result.source_assets[&name]);
    let d = definition.as_array_mut().expect("a definition");
    d[2] = Value::Bytes(INSTANCE_B.to_vec());
    d[3] = Value::from(0_u64);
    d[6] = Pin::of(image).record();
    d[8] = Value::Array(vec![
        Value::Text("private".to_owned()),
        Value::Array(vec![
            Value::from(2_u64),
            Value::Bytes(fresh.key_id.to_vec()),
        ]),
    ]);
    d[9] = Value::Array(vec![Value::from(1_u64)]);
    let mut assets = result.source_assets.clone();
    assets.insert(Pin::of(image), image.clone());
    let (valid, continues) = check_clone(
        &wire::encode(&definition),
        &instance,
        (name, Pin::of(manifest)),
        &old.page_key,
        image,
        &assets,
        &fresh,
        &mut Work::new(HandoffLimits::default()),
    )
    .expect("the clone check");
    vec![
        ("clone", json!(if valid { "valid" } else { "invalid" })),
        ("continuation", json!(continues)),
    ]
}

/// Run one job on fresh copies. Return the engine result and the scenario facts.
fn scenario(label: Option<&str>, doc: &Json) -> (Handoff, Vec<(&'static str, Json)>) {
    scenario_in(label.unwrap_or("pair"), label, doc)
}

/// Runs the scenario in the scratch folder `folder`, so that tests that run in parallel never share
/// an input file.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario of the procedure reads top to bottom"
)]
fn scenario_in(
    folder: &str,
    label: Option<&str>,
    doc: &Json,
) -> (Handoff, Vec<(&'static str, Json)>) {
    let [old_case, new_case] = doc["cases"].as_array().expect("cases").as_slice() else {
        panic!("two cases")
    };
    let directory = scratch().join(folder);
    fs::create_dir_all(&directory).expect("a scratch directory");
    for case in [old_case, new_case] {
        let name = case["input_file"].as_str().expect("an input file");
        fs::copy(
            corpus().join("P12/working-state-handoff").join(name),
            directory.join(name),
        )
        .expect("a copied input");
    }
    let spent = |case: &Json| case["encryptions"].as_u64().expect("encryptions");
    let old_ledger: Arc<dyn KeyLedger> = if label == Some("lost-ledger") {
        Arc::new(Unknown)
    } else {
        Ledger::new(spent(old_case))
    };
    let mut old = admission(old_case, old_ledger, &directory);
    let mut new = admission(new_case, Ledger::new(spent(new_case)), &directory);
    let public = fs::read(corpus().join("P12/validator.bin")).expect("the publisher key");
    let key = HeldKey {
        key_id: HeldKey::identifier(2, &public),
        algorithm: 2,
        public_key: public.clone(),
    };
    assert_eq!(
        hex(&key.key_id),
        doc["publisher_key_id"].as_str().expect("a key identifier"),
        "publisher key identifier mismatch"
    );
    let trust = Trust {
        trusted: vec![key.key_id],
        key,
    };
    let witness = &doc["source_witness"];
    let trusted = Head {
        instance: unhex(witness[0].as_str().expect("an instance")),
        epoch: witness[1].as_u64().expect("an epoch"),
        generation: witness[2].as_u64().expect("a generation"),
        manifest: pin(&witness[3]),
    };
    let mut head = Some(trusted);
    let request = Synthetic {
        actor: [0x61; 32],
        audience: [0x62; 32],
        field: 2,
        element: 0,
    };
    let mut limits = HandoffLimits::default();
    let mut view = View::default();
    // Dependent effects that wait on a switch to the candidate. Control 18 asks to switch with
    // one effect waiting, while the external witness still holds the source head.
    let effects = u64::from(label == Some("interrupted"));
    let mut mapping = Some(vec![
        FieldMap {
            source: 1,
            target: 1,
            publish: Some("record".to_owned()),
        },
        FieldMap {
            source: 2,
            target: 2,
            publish: None,
        },
    ]);
    if let Some(label) = label.filter(|label| REBUILT.contains(label)) {
        let signer = FixtureSigner::new(&{
            let mut seed = [0x53; 64];
            seed[32..].fill(0x54);
            seed
        });
        assert_eq!(
            signer.public_bytes(),
            public,
            "the fixture seed does not match the publisher key"
        );
        let raw = fs::read(directory.join("successor.gts")).expect("the candidate");
        new = rebuild(label, &directory, &new, &raw, &trust, &signer);
    }
    let mut source = storage(&directory.join("source.gts"), old.immutable_length);
    let candidate = storage(&directory.join("successor.gts"), new.immutable_length);
    match label {
        Some("stale") => {
            head = head.map(|head| Head {
                generation: 15,
                ..head
            });
        }
        Some("behind") => {
            head = head.map(|head| Head {
                generation: 13,
                ..head
            });
        }
        Some("unwitnessed") => head = None,
        Some(name @ ("hidden" | "missing" | "denied")) => {
            let record = pin(&doc["record"]).digest;
            let set = std::iter::once(record).collect();
            match name {
                "hidden" => view.hidden = set,
                "missing" => view.omitted = set,
                _ => view.denied = set,
            }
        }
        Some("missing-map") => mapping = None,
        Some(name @ ("bad-bank" | "bad-decision")) => {
            let slot = new.slots[if name == "bad-bank" { 2 } else { 3 }];
            let path = directory.join("successor.gts");
            let mut data = fs::read(&path).expect("the candidate");
            data[slot.offset + slot.length / 2] ^= 1;
            fs::write(&path, data).expect("the damaged candidate");
        }
        Some("barrier") => source.failing_barrier = true,
        Some("reuse") => {
            new.page_key = Protection::new(
                new.page_key.key_id,
                *old.page_key.secret(),
                Arc::clone(&new.page_key.ledger),
            );
        }
        Some("foreign-key") => {
            old.page_key = Protection::new(
                [0; 32],
                *old.page_key.secret(),
                Arc::clone(&old.page_key.ledger),
            );
        }
        Some("foreign-successor-key") => {
            new.page_key = Protection::new(
                [0; 32],
                *new.page_key.secret(),
                Arc::clone(&new.page_key.ledger),
            );
        }
        Some("no-credit") => limits.cryptographic_operations = 0,
        _ => {}
    }
    let history = |layout: &Layout, state: &State| request.history(layout, state);
    let result = verify_handoff(
        &source,
        &candidate,
        &old,
        &new,
        &Request {
            trust: &trust,
            head: head.as_ref(),
            mapping: mapping.as_deref(),
            history: Some(&history),
            capacity: ReadCapacity::default(),
            limits,
            view: &view,
            successor_head: None,
            effects,
        },
    )
    .expect("the verification completes");
    let mut extra = Vec::new();
    if matches!(label, Some("certified" | "clone")) {
        assert!(
            result.source == Some(gmeow_gts::v2::state::Verdict::Current)
                && result.successor_admitted,
            "{label:?}: the pair was not admitted"
        );
    }
    if label == Some("certified") {
        let (outcome, changed) = attempt_write(&source, old.length, 0, &[0xff]);
        extra = vec![("write", json!(outcome)), ("changed_bytes", json!(changed))];
    } else if label == Some("clone") {
        extra = clone_check(
            &old,
            &result,
            unhex(doc["instance"].as_str().expect("an instance")),
        );
    }
    (result, extra)
}

/// Every dimension the engine decided. A check that never ran is absent.
fn observed(result: &Handoff, extra: Vec<(&'static str, Json)>) -> Map<String, Json> {
    let mut row = Map::new();
    let mut put = |name: &str, value: Option<Json>| {
        if let Some(value) = value {
            row.insert(name.to_owned(), value);
        }
    };
    let verdict = |value: Option<gmeow_gts::v2::state::Verdict>| value.map(|v| json!(v.as_str()));
    put("source", verdict(result.source));
    put("continuation", verdict(result.continuation));
    put("mapping", verdict(result.mapping));
    put("record", verdict(result.completeness));
    put("key_rotation", verdict(result.key_rotation));
    put("initialization", verdict(result.initialization));
    put("successor_freshness", verdict(result.successor_freshness));
    put(
        "selected_bank",
        result.selected_bank.as_ref().map(|(first, second)| {
            json!([
                first.value().expect("a small selection"),
                second.value().expect("a small selection")
            ])
        }),
    );
    put(
        "working_bytes_written",
        Some(json!(result.working_bytes_written)),
    );
    put("guest_invocations", Some(json!(result.guest_invocations)));
    put("source_admitted", Some(json!(result.source_admitted)));
    put("successor_admitted", Some(json!(result.successor_admitted)));
    put("export", Some(json!(result.export)));
    put(
        "status",
        Some(json!(if result.is_capacity() {
            "capacity"
        } else {
            "complete"
        })),
    );
    put("key_uses", Some(json!(result.key_uses)));
    put("dependent_effects", Some(json!(result.dependent_effects)));
    put(
        "requested",
        result.capacity.map(|(_, requested)| json!(requested)),
    );
    put(
        "image",
        result
            .frozen
            .as_ref()
            .map(|(image, _)| json!(hex(image)))
            .or_else(|| result.is_capacity().then_some(Json::Null)),
    );
    for (name, value) in extra {
        row.insert(name.to_owned(), value);
    }
    row
}

/// Project the engine's observation onto the dimensions the vector names.
fn report(
    label: Option<&str>,
    doc: &Json,
    result: &Handoff,
    extra: Vec<(&'static str, Json)>,
) -> Result<Map<String, Json>, String> {
    let names: Vec<&String> = match label {
        None => doc["result"]
            .as_object()
            .expect("a result")
            .keys()
            .collect(),
        Some(label) => doc["controls"]
            .as_array()
            .expect("controls")
            .iter()
            .find(|control| control["label"] == label)
            .expect("a control")["result"]
            .as_object()
            .expect("a result")
            .keys()
            .collect(),
    };
    let row = observed(result, extra);
    let undecided: Vec<&&String> = names
        .iter()
        .filter(|name| !row.contains_key(name.as_str()))
        .collect();
    if !undecided.is_empty() {
        return Err(format!("check not decided: {undecided:?}"));
    }
    Ok(names
        .iter()
        .map(|name| ((*name).clone(), row[name.as_str()].clone()))
        .collect())
}

/// The two validators must do the same work: the Python reference asserts these subcounts for the
/// pair, and the Rust validator must report the same selection opens, candidate opens, fields and
/// zero working bytes.
#[test]
fn the_pair_charges_match_the_stated_subcounts() {
    let doc: Json =
        serde_json::from_slice(&fs::read(corpus().join(PAIR)).expect("the pair")).expect("JSON");
    let (result, _) = scenario_in("charges", None, &doc);
    assert_eq!(result.selection_opens, (13280, 6));
    assert_eq!(result.candidate_opens, (1344, 4));
    assert_eq!(result.working_bytes_written, 0);
    assert_eq!(
        result.charges.as_ref().map(|charges| charges.fields),
        Some(4)
    );
}

#[test]
fn the_pair_and_its_twenty_controls_match_the_vector() {
    let document = fs::read(corpus().join(PAIR)).expect("the pair");
    let doc: Json = serde_json::from_slice(&document).expect("JSON");
    let controls = doc["controls"].as_array().expect("controls");
    let mut jobs: Vec<(String, Option<&str>, &Json)> =
        vec![(format!("{PAIR}#pair"), None, &doc["result"])];
    for (index, control) in controls.iter().enumerate() {
        jobs.push((
            format!("{PAIR}#controls/{index}"),
            control["label"].as_str(),
            &control["result"],
        ));
    }
    assert_eq!(jobs.len(), 21);
    let listing: HashMap<String, Json> =
        std::env::var_os("GTS_HANDOFF_JOBS").map_or_else(HashMap::new, |path| {
            fs::read_to_string(path)
                .expect("the job listing")
                .lines()
                .map(|line| serde_json::from_str::<Json>(line).expect("a job"))
                .map(|job| (job["id"].as_str().expect("an id").to_owned(), job))
                .collect()
        });
    let mut observations = String::new();
    let mut failures = Vec::new();
    for (id, label, expected) in &jobs {
        let (result, extra) = scenario(*label, &doc);
        match report(*label, &doc, &result, extra) {
            Ok(row) => {
                if Json::Object(row.clone()) != **expected {
                    failures.push(format!(
                        "{id}: expected {expected}, observed {}",
                        Json::Object(row.clone())
                    ));
                }
                if let Some(job) = listing.get(id) {
                    let input =
                        fs::read(corpus().join(job["input_file"].as_str().expect("an input")))
                            .expect("the job input");
                    writeln!(
                        observations,
                        "{}",
                        json!({
                            "id": id,
                            "suite_sha256": job["suite_sha256"],
                            "input_sha256": sha256(&input),
                            "result": row,
                        })
                    )
                    .expect("writing to a string");
                }
            }
            Err(error) => failures.push(format!("{id}: {error}")),
        }
    }
    if let Some(path) = std::env::var_os("GTS_HANDOFF_OBSERVED") {
        fs::write(path, observations).expect("the observations");
    }
    assert!(
        failures.is_empty(),
        "{} of 21 jobs differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
