// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Fixture release writer and signer of the P12 handoff harness.
//!
//! This is test tooling. It writes one sealed, signed segment that binds each asset under
//! `urn:handoff:<name>`: a keys frame, one sealed pack, one sealed member index, one sealed
//! terms frame, one sealed bindings frame and a commit with a direct composite signature.

use ciborium::Value;
use ed25519_dalek::{Signer as _, SigningKey as EdKey};
use gmeow_gts::{
    v2::{
        decode_header,
        sealing::{associated_data, pad, SealKeys},
    },
    wire,
};
use ml_dsa::{signature::Keypair as _, MlDsa65, SigningKey as MlKey};
use sha2::{Digest as _, Sha512};

const NAMESPACE: &str = "urn:handoff:";
const COMPOSITE: u64 = 2;
const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
// The inner types of a sealed frame (P8 section 3.2).
const TERMS: u64 = 1;
const BINDINGS: u64 = 6;
const PACK: u64 = 9;
const MEMBERS: u64 = 10;

/// The signature of a frame, from its identifier.
type Signer<'a> = Option<&'a dyn Fn(&[u8; 32]) -> Value>;

/// A pin as its digest and size.
pub(crate) type PinParts = ([u8; 32], u64);

/// An immutable prefix, its release identity and the pin of each asset.
#[derive(Debug)]
pub(crate) struct Written {
    /// The bytes of the segment.
    pub(crate) prefix: Vec<u8>,
    /// The identifier of the signed commit.
    pub(crate) release: [u8; 32],
    /// The pin of each asset, in the order given.
    pub(crate) assets: Vec<(String, PinParts)>,
}

fn list(items: Vec<Value>) -> Value {
    Value::Array(items)
}

fn pin_record(pin: PinParts) -> Value {
    list(vec![
        list(vec![Value::from(1), Value::Bytes(Vec::from(&pin.0))]),
        Value::from(pin.1),
    ])
}

/// The unit digest of a blob or value body.
#[must_use]
pub(crate) fn unit_digest(body: &[u8]) -> [u8; 32] {
    blake3::derive_key("gts2 unit", body)
}

/// A P12-3 definition record. Epoch zero has no migration.
#[must_use]
#[expect(clippy::too_many_arguments, reason = "the record has ten fields")]
pub(crate) fn definition_record(
    instance: [u8; 32],
    epoch: u64,
    schema: PinParts,
    layout: PinParts,
    initial: PinParts,
    pages: &[u64],
    key_id: Option<[u8; 32]>,
    migration: Option<PinParts>,
) -> Vec<u8> {
    let protection = match key_id {
        None => list(vec![
            Value::Text("clear".into()),
            list(vec![Value::from(1)]),
        ]),
        Some(id) => list(vec![
            Value::Text("private".into()),
            list(vec![Value::from(2), Value::Bytes(Vec::from(&id))]),
        ]),
    };
    let migration = match migration {
        None => list(vec![Value::from(1)]),
        Some(pin) => list(vec![Value::from(2), pin_record(pin)]),
    };
    wire::encode(&list(vec![
        Value::Text("gts2 state".into()),
        Value::from(1),
        Value::Bytes(Vec::from(&instance)),
        Value::from(epoch),
        pin_record(schema),
        pin_record(layout),
        pin_record(initial),
        list(pages.iter().map(|&n| Value::from(n)).collect()),
        protection,
        migration,
    ]))
}

/// A migration record binding the preceding definition and manifest to the new initial image.
#[must_use]
pub(crate) fn migration_record(
    definition: PinParts,
    manifest: PinParts,
    initial: PinParts,
) -> Vec<u8> {
    wire::encode(&list(vec![
        pin_record(definition),
        pin_record(manifest),
        pin_record(initial),
    ]))
}

/// The deterministic composite fixture key of a public 64-byte seed: the ML-DSA-65 seed, then
/// the Ed25519 seed.
pub(crate) struct FixtureSigner {
    ml: MlKey<MlDsa65>,
    ed: EdKey,
}

impl FixtureSigner {
    /// Derive both halves from `seed`.
    #[must_use]
    pub(crate) fn new(seed: &[u8; 64]) -> Self {
        let mut ml = [0_u8; 32];
        ml.copy_from_slice(&seed[..32]);
        let mut ed = [0_u8; 32];
        ed.copy_from_slice(&seed[32..]);
        Self {
            ml: MlKey::<MlDsa65>::from_seed(&ml.into()),
            ed: EdKey::from_bytes(&ed),
        }
    }

    /// The composite public key: ML-DSA-65 key, then the Ed25519 key.
    #[must_use]
    pub(crate) fn public_bytes(&self) -> Vec<u8> {
        let mut out = self.ml.verifying_key().encode().to_vec();
        out.extend_from_slice(self.ed.verifying_key().as_bytes());
        out
    }

    /// Sign `message` with the deterministic composite of P6 section 4.2.
    ///
    /// # Panics
    ///
    /// Panics if the ML-DSA signing loop is refused, which the fixture inputs cannot cause.
    #[must_use]
    pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut representative = Vec::with_capacity(127);
        representative.extend_from_slice(PREFIX);
        representative.extend_from_slice(LABEL);
        representative.push(0);
        representative.extend_from_slice(&Sha512::digest(message));
        let post_quantum = self
            .ml
            .expanded_key()
            .sign_deterministic(&representative, LABEL)
            .expect("the context is short");
        let mut out = post_quantum.encode().to_vec();
        out.extend_from_slice(&self.ed.sign(&representative).to_bytes());
        out
    }
}

struct Peaks {
    stack: Vec<(u32, [u8; 32])>,
    count: u64,
}

fn leaf(identifier: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(
        "gts2 range leaf",
        &wire::encode(&list(vec![Value::Bytes(Vec::from(identifier))])),
    )
}

impl Peaks {
    fn new(opener: &[u8; 32]) -> Self {
        Self {
            stack: vec![(0, leaf(opener))],
            count: 1,
        }
    }

    fn append(&mut self, identifier: &[u8; 32]) {
        let mut height = 0;
        let mut digest = leaf(identifier);
        while let Some(&(top, left)) = self.stack.last() {
            if top != height {
                break;
            }
            self.stack.pop();
            digest = blake3::derive_key(
                "gts2 range node",
                &wire::encode(&list(vec![
                    Value::Bytes(Vec::from(&left)),
                    Value::Bytes(Vec::from(&digest)),
                ])),
            );
            height += 1;
        }
        self.stack.push((height, digest));
        self.count += 1;
    }

    fn root(&self) -> [u8; 32] {
        let peaks = self
            .stack
            .iter()
            .map(|(_, d)| Value::Bytes(Vec::from(d)))
            .collect();
        blake3::derive_key(
            "gts2 range root",
            &wire::encode(&list(vec![Value::from(self.count), list(peaks)])),
        )
    }
}

struct Segment {
    data: Vec<u8>,
    opener: [u8; 32],
    previous: [u8; 32],
    range: Peaks,
    ordinal: u64,
    key_id: [u8; 32],
    context: [u8; 32],
    keys: SealKeys,
}

impl Segment {
    fn new(
        key_id: [u8; 32],
        key: &[u8; 32],
        context: [u8; 32],
        registry: u64,
    ) -> Result<Self, String> {
        let header = wire::encode(&list(vec![
            Value::from(1),
            Value::from(2),
            Value::from(registry),
            Value::from(1),
            list(vec![Value::from(1)]),
            list(vec![Value::from(1)]),
            list(vec![Value::from(1)]),
        ]));
        let opener = decode_header(&header, 0)
            .map_err(|error| format!("header: {error:?}"))?
            .identifier
            .ok_or("unsupported header")?;
        Ok(Self {
            data: header,
            opener,
            previous: opener,
            range: Peaks::new(&opener),
            ordinal: 0,
            key_id,
            context,
            keys: SealKeys::derive(key),
        })
    }

    fn put(
        &mut self,
        kind: u64,
        content: Vec<Value>,
        payload: &[u8],
        sign: Signer<'_>,
    ) -> [u8; 32] {
        let fields = [
            Value::from(kind),
            Value::Bool(kind < 14 || kind == 18),
            Value::Bool(false),
            list(content),
            Value::from(payload.len() as u64),
            Value::Bytes(Vec::from(&blake3::derive_key("gts2 payload", payload))),
        ];
        let mut joined = Vec::new();
        for field in &fields {
            joined.extend(wire::encode(field));
        }
        let mut hasher = blake3::Hasher::new_derive_key("gts2 frame");
        hasher.update(&[0x87, 0x58, 0x20]);
        hasher.update(&self.previous);
        hasher.update(&joined);
        let identifier: [u8; 32] = *hasher.finalize().as_bytes();
        let signatures = sign.map_or_else(Vec::new, |f| vec![f(&identifier)]);
        let mut frame = vec![Value::from(2)];
        frame.extend(fields);
        frame.extend([
            list(vec![Value::from(1)]),
            Value::Bytes(Vec::from(payload)),
            Value::Bytes(Vec::from(&identifier)),
            list(signatures),
        ]);
        self.data.extend(wire::encode(&list(frame)));
        self.previous = identifier;
        self.range.append(&identifier);
        self.ordinal += 1;
        identifier
    }

    fn seal(&mut self, inner_type: u64, content: Vec<Value>, payload: &[u8]) -> Result<(), String> {
        let inner = list(vec![
            Value::from(inner_type),
            list(content),
            Value::from(payload.len() as u64),
            Value::Bytes(Vec::from(&blake3::derive_key("gts2 payload", payload))),
            list(vec![Value::from(1)]),
            Value::Bytes(Vec::from(payload)),
        ]);
        let plain = pad(wire::encode(&inner));
        let ad = associated_data(&self.opener, &self.key_id, &self.context, 0, self.ordinal);
        let (verifier, sealed) = self
            .keys
            .seal(&ad, &plain)
            .map_err(|error| error.to_string())?;
        let ordinal = self.ordinal;
        self.put(
            18,
            vec![
                Value::from(0),
                Value::from(ordinal),
                Value::Bytes(Vec::from(&verifier)),
            ],
            &sealed,
            None,
        );
        Ok(())
    }
}

/// Write one sealed release binding each asset under `urn:handoff:<name>`.
///
/// `assets` lists names and complete P4 bodies in pack order. Equal bodies share one member.
/// `registry` names the opener's generation: `3` for a new release, `2` for a legacy prefix.
///
/// # Errors
///
/// Returns a message for a repeated name, an empty body, an unknown registry or a refused seal.
#[expect(
    clippy::too_many_lines,
    reason = "the release writer lays out one ordered sequence of assets, slots and frames"
)]
pub(crate) fn write_release(
    assets: &[(String, Vec<u8>)],
    segment_key_id: [u8; 32],
    segment_key: [u8; 32],
    context: [u8; 32],
    signer_key_id: [u8; 32],
    signer: &FixtureSigner,
    registry: u64,
) -> Result<Written, String> {
    if assets.is_empty()
        || assets.iter().any(|(_, body)| body.is_empty())
        || assets
            .iter()
            .enumerate()
            .any(|(i, (name, _))| assets[..i].iter().any(|(other, _)| other == name))
        || !(2..=3).contains(&registry)
    {
        return Err("invalid release assets".into());
    }
    let mut segment = Segment::new(segment_key_id, &segment_key, context, registry)?;
    segment.put(
        17,
        vec![Value::from(1), Value::from(0)],
        &wire::encode(&list(vec![
            list(vec![list(vec![
                Value::Bytes(Vec::from(&segment_key_id)),
                Value::from(1),
                Value::Bytes(Vec::from(&context)),
            ])]),
            list(vec![]),
        ])),
        None,
    );
    // One member for each distinct body, in order of first use.
    let mut members: Vec<([u8; 32], &Vec<u8>)> = Vec::new();
    for (_, body) in assets {
        let digest = unit_digest(body);
        if !members.iter().any(|(d, _)| *d == digest) {
            members.push((digest, body));
        }
    }
    let directory: Vec<Value> = members
        .iter()
        .map(|(d, b)| {
            list(vec![
                Value::from(2),
                list(vec![Value::Bytes(Vec::from(d)), list(vec![Value::from(1)])]),
                Value::from(b.len() as u64),
            ])
        })
        .collect();
    let joined: Vec<u8> = members
        .iter()
        .flat_map(|(_, b)| b.iter().copied())
        .collect();
    let pack = segment.ordinal;
    segment.seal(
        PACK,
        vec![
            Value::from(members.len() as u64),
            Value::from(joined.len() as u64),
        ],
        &wire::encode(&list(vec![
            list(directory),
            Value::Bytes(Vec::from(&joined[..])),
        ])),
    )?;
    let mut entries: Vec<([u8; 32], u64)> = members
        .iter()
        .enumerate()
        .map(|(i, (d, _))| (*d, i as u64))
        .collect();
    entries.sort_unstable();
    let entry_values: Vec<Value> = entries
        .iter()
        .map(|(d, i)| {
            list(vec![
                Value::Bytes(Vec::from(d)),
                Value::from(pack),
                Value::from(*i),
            ])
        })
        .collect();
    segment.seal(
        MEMBERS,
        vec![Value::from(0), Value::from(entry_values.len() as u64)],
        &wire::encode(&list(entry_values)),
    )?;
    // Every IRI restarts its own front-coding group, so no name shares a prefix with another.
    let names: Vec<Vec<u8>> = assets
        .iter()
        .map(|(n, _)| format!("{NAMESPACE}{n}").into_bytes())
        .collect();
    let block = list(vec![
        Value::from(1),
        list(names.iter().map(|_| Value::from(0)).collect()),
        list(names.iter().map(|n| Value::from(n.len() as u64)).collect()),
        Value::Bytes(Vec::from(&names.concat()[..])),
    ]);
    segment.seal(
        TERMS,
        vec![
            Value::from(0),
            list(vec![list(vec![
                Value::from(1),
                Value::from(names.len() as u64),
            ])]),
            Value::from(2),
            Value::from(1),
        ],
        &wire::encode(&list(vec![list(vec![block]), list(vec![])])),
    )?;
    let bindings: Vec<Value> = assets
        .iter()
        .enumerate()
        .map(|(i, (_, body))| {
            list(vec![
                list(vec![Value::from(1), Value::from(i as u64)]),
                list(vec![
                    Value::from(1),
                    list(vec![
                        Value::from(1),
                        Value::Bytes(Vec::from(&unit_digest(body))),
                    ]),
                ]),
            ])
        })
        .collect();
    segment.seal(
        BINDINGS,
        vec![Value::from(bindings.len() as u64)],
        &wire::encode(&list(bindings)),
    )?;
    let opener = segment.opener;
    let root = segment.range.root();
    let ordinal = segment.ordinal;
    let sign = |identifier: &[u8; 32]| {
        let subject = wire::encode(&list(vec![
            Value::from(COMPOSITE),
            Value::Bytes(Vec::from(&signer_key_id)),
            Value::Bytes(Vec::from(&opener)),
            Value::Bytes(Vec::from(identifier)),
        ]));
        let message = blake3::derive_key("gts2 signature subject", &subject);
        list(vec![
            Value::from(COMPOSITE),
            Value::Bytes(Vec::from(&signer_key_id)),
            Value::Bytes(Vec::from(&signer.sign(&message)[..])),
        ])
    };
    let release = segment.put(
        14,
        vec![Value::from(ordinal), Value::Bytes(Vec::from(&root))],
        &[],
        Some(&sign),
    );
    Ok(Written {
        prefix: segment.data,
        release,
        assets: assets
            .iter()
            .map(|(n, b)| (n.clone(), (unit_digest(b), b.len() as u64)))
            .collect(),
    })
}
