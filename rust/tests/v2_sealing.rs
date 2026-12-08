// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The cryptography of sealed frames (P8 sections 2, 5, 6 and 9) against the known answers of the
//! shared vectors: X-Wing, AES-256-GCM-SIV, HMAC-SHA-256, HKDF, the key schedule, the HPKE key wrap and
//! the sealed frames of the worked example, sealed again byte for byte.

use std::{fs, path::Path};

use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use ciborium::value::Value;
use gmeow_gts::v2::{
    reader::{read_wire_with_inputs, Opener, ReadCapacity, ReadInputError},
    sealing::{associated_data, hpke, pad, xwing, SealKeys, SealingInput, SegmentKey, SEALED},
    signature::KeyInputs,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::Value as Json;
use sha2::Sha256;

fn document(name: &str) -> Json {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2/P8")
        .join(name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text).expect("the vector is JSON")
}

fn bytes(value: &Json) -> Vec<u8> {
    let hex = value.as_str().expect("a hex string");
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("hex digits are ASCII");
            u8::from_str_radix(digits, 16).expect("a hex byte")
        })
        .collect()
}

fn array<const N: usize>(value: &Json) -> [u8; N] {
    bytes(value)
        .try_into()
        .expect("a value of its fixed length")
}

/// INVARIANT: the X-Wing of `draft-connolly-cfrg-xwing-kem-11` derives the public key of the first
/// test vector from its seed, encapsulates to the printed ciphertext and shared secret from its
/// encapsulation seed, and decapsulates the ciphertext back to the shared secret (P8 9.1).
#[test]
fn xwing_reproduces_the_first_vector_of_the_draft() {
    for case in document("xwing-kat.json")["cases"]
        .as_array()
        .expect("cases")
    {
        let seed: [u8; 32] = array(&case["seed"]);
        let public = xwing::public_key(&seed);
        assert_eq!(public.as_slice(), bytes(&case["pk"]));
        let (ciphertext, shared) = xwing::encapsulate(&public, &array(&case["eseed"]))
            .expect("the vector's public key is valid");
        assert_eq!(ciphertext.as_slice(), bytes(&case["ct"]));
        assert_eq!(shared.as_slice(), bytes(&case["ss"]));
        assert_eq!(xwing::decapsulate(&seed, &ciphertext), shared);
        assert_eq!(
            hpke::recipient_key_id(hpke::HPKE_BASE_XWING, &public).as_slice(),
            bytes(&case["recipient_key_id"])
        );
    }
}

/// INVARIANT: the AEAD of the sealing cipher reproduces each of the 24 known answers of RFC 8452
/// appendix C.2: the ciphertext followed by the 16-byte tag (P8 2 and 6.4 step 6).
#[test]
fn aes_256_gcm_siv_reproduces_the_rfc_8452_answers() {
    let document = document("p8-aead-kat.json");
    let cases = document["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 24);
    for case in cases {
        let key: [u8; 32] = array(&case["key"]);
        let nonce: [u8; 12] = array(&case["nonce"]);
        let sealed = Aes256GcmSiv::new((&key).into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &bytes(&case["plaintext"]),
                    aad: &bytes(&case["aad"]),
                },
            )
            .expect("a short plaintext");
        assert_eq!(sealed, bytes(&case["result"]), "{}", case["label"]);
    }
}

/// INVARIANT: HMAC-SHA-256 with a 32-byte key reproduces the known answer that `P8-4` requires.
#[test]
fn hmac_sha_256_reproduces_the_known_answer() {
    for case in document("p8-hmac-kat.json")["cases"]
        .as_array()
        .expect("cases")
    {
        let mut mac = Hmac::<Sha256>::new_from_slice(&bytes(&case["key"])).expect("a key");
        mac.update(&bytes(&case["message"]));
        assert_eq!(
            mac.finalize().into_bytes().as_slice(),
            bytes(&case["hmac_sha256"])
        );
    }
}

/// INVARIANT: the key schedule derives `K_aead` and `K_commit` of the worked example from the
/// segment key `00..1f`, and the HKDF that carries it reproduces the cases 1 and 3 of RFC 5869
/// appendix A (P8 5).
#[test]
fn the_key_schedule_and_hkdf_reproduce_the_known_answers() {
    for case in document("p8-key-schedule.json")["cases"]
        .as_array()
        .expect("cases")
    {
        if case["segment_key"].is_string() {
            let keys = SealKeys::derive(&array(&case["segment_key"]));
            assert_eq!(keys.aead_key().as_slice(), bytes(&case["k_aead"]));
            assert_eq!(keys.commit_key().as_slice(), bytes(&case["k_commit"]));
        } else {
            let (prk, schedule) =
                Hkdf::<Sha256>::extract(Some(&bytes(&case["salt"])), &bytes(&case["ikm"]));
            assert_eq!(prk.as_slice(), bytes(&case["prk"]));
            let mut okm =
                vec![0; usize::try_from(case["length"].as_u64().expect("length")).expect("small")];
            schedule
                .expand(&bytes(&case["info"]), &mut okm)
                .expect("a short output");
            assert_eq!(okm, bytes(&case["okm"]), "{}", case["label"]);
        }
    }
}

/// INVARIANT: the HPKE key wrap of the suite reproduces every value of the known answer: the public
/// key and its identifier, the `info` of the entry, the shared secret, the key and base nonce of the
/// key schedule, the encapsulation and the wrapped key, and the unwrap of the entry (P8 9.1 and 9.2).
#[test]
fn the_key_wrap_reproduces_the_known_answer() {
    let document = document("p8-wrap-kat.json");
    let case = &document["cases"][0];
    let seed: [u8; 32] = array(&case["read"]["sealing_input"]["recipient_keys"][0]["seed"]);
    let expected = &case["result"];
    let public = xwing::public_key(&seed);
    assert_eq!(public.as_slice(), bytes(&expected["pk"]));
    let recipient_id = hpke::recipient_key_id(hpke::HPKE_BASE_XWING, &public);
    assert_eq!(
        recipient_id.as_slice(),
        bytes(&expected["recipient_key_id"])
    );
    // The encapsulation seed of the vector is the bytes 80 to bf (vectors/v2/P8/INDEX.md).
    let encapsulation_seed: [u8; 64] =
        std::array::from_fn(|index| 0x80 + u8::try_from(index).expect("64 bytes"));
    let (_, shared) = xwing::encapsulate(&public, &encapsulation_seed).expect("a valid key");
    assert_eq!(shared.as_slice(), bytes(&expected["shared_secret"]));
    let info = bytes(&expected["info"]);
    let schedule = hpke::key_schedule(&shared, &info);
    assert_eq!(schedule.key.as_slice(), bytes(&expected["key"]));
    assert_eq!(
        schedule.base_nonce.as_slice(),
        bytes(&expected["base_nonce"])
    );
    let segment_key: [u8; 32] = array(&expected["unwrapped_sk"]);
    let wrapped =
        hpke::wrap(&public, &encapsulation_seed, &info, &segment_key).expect("a valid public key");
    assert_eq!(
        wrapped.encapsulation.as_slice(),
        bytes(&expected["encapsulation"])
    );
    assert_eq!(wrapped.wrapped.as_slice(), bytes(&expected["wrapped"]));
    assert_eq!(
        hpke::unwrap(&seed, &info, &wrapped.encapsulation, &wrapped.wrapped),
        Some(segment_key)
    );
}

/// INVARIANT: `info` binds the recipient entry to its segment, suite, recipient and target
/// (P8 9.2): an entry unwrapped under the `info` of another segment fails and gives no key.
#[test]
fn an_entry_unwrapped_under_another_segments_info_fails() {
    let seed = [9; 32];
    let public = xwing::public_key(&seed);
    let id = hpke::recipient_key_id(hpke::HPKE_BASE_XWING, &public);
    let info = hpke::wrap_info(&[1; 32], hpke::HPKE_BASE_XWING, &id, &[2; 32]);
    let other = hpke::wrap_info(&[3; 32], hpke::HPKE_BASE_XWING, &id, &[2; 32]);
    let wrapped = hpke::wrap(&public, &[5; 64], &info, &[7; 32]).expect("a valid key");
    assert_eq!(
        hpke::unwrap(&seed, &info, &wrapped.encapsulation, &wrapped.wrapped),
        Some([7; 32])
    );
    assert_eq!(
        hpke::unwrap(&seed, &other, &wrapped.encapsulation, &wrapped.wrapped),
        None
    );
}

/// INVARIANT: every sealed frame of the worked example is the sealing of its plaintext under its
/// place: opening it and sealing the plaintext again under the same associated data gives back the
/// synthetic value and the ciphertext byte for byte, and the plaintext is its item padded by
/// `padme` (P8 6.2 to 6.6).
#[test]
fn the_sealed_frames_of_the_worked_example_are_sealed_again_byte_for_byte() {
    let document = document("p8-seal-kat.json");
    let case = &document["cases"][0];
    let raw = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../vectors/v2/P8")
            .join(case["input_file"].as_str().expect("an input file")),
    )
    .expect("the input file");
    let entry = &case["read"]["sealing_input"]["segment_keys"][0];
    let segment_keys = [SegmentKey {
        key_id: array(&entry["key_id"]),
        segment_key: array(&entry["segment_key"]),
    }];
    let inputs = KeyInputs {
        sealing: SealingInput {
            segment_keys: &segment_keys,
            recipient_keys: &[],
        },
        ..KeyInputs::default()
    };
    let capacity = ReadCapacity {
        registry_version: 2,
        ..ReadCapacity::default()
    };
    let read = read_wire_with_inputs(&raw, capacity, &inputs, u64::MAX, None)
        .expect("the credits are not exhausted");
    let segment = &read.segments[0];
    let Opener::Header(Ok(header)) = &segment.opener else {
        panic!("the segment opens with a header");
    };
    let h0 = header.identifier.expect("the header has an identifier");
    let keys = SealKeys::derive(&segment_keys[0].segment_key);
    let mut sealed = 0;
    let mut ordinal = 0_u64;
    for frame in &segment.frames {
        let this_ordinal = ordinal;
        if frame.link.effective_identifier.is_some() {
            ordinal += 1;
        }
        if frame.frame_type != Some(SEALED) {
            continue;
        }
        let envelope = frame.envelope.as_ref().expect("a well-formed frame");
        let Value::Array(content) = ciborium::from_reader(envelope.content).expect("content")
        else {
            panic!("the content of a sealed frame is an array");
        };
        let sv: [u8; 32] = content[2]
            .as_bytes()
            .expect("sv")
            .as_slice()
            .try_into()
            .expect("32 bytes");
        let ad = associated_data(&h0, &segment_keys[0].key_id, b"file-1", 0, this_ordinal);
        let padded = keys
            .open(&ad, &sv, envelope.stored_payload)
            .expect("the frame opens under the segment key");
        let (again, ciphertext) = keys.seal(&ad, &padded).expect("a short plaintext");
        assert_eq!(again, sv);
        assert_eq!(ciphertext, envelope.stored_payload);
        let mut rest = padded.as_slice();
        let _: Value = ciborium::from_reader(&mut rest).expect("the plaintext starts with an item");
        let item = padded.len() - rest.len();
        assert_eq!(pad(padded[..item].to_vec()), padded);
        sealed += 1;
    }
    assert!(sealed >= 2, "the worked example holds sealed frames");
}

/// INVARIANT: a sealing input offered to a read that declares registry version 1 is a typed error,
/// not a read with the input ignored or refused inside the result (P7 2.2).
#[test]
fn a_sealing_input_offered_below_the_sealed_registry_is_a_typed_error() {
    let segment_keys = [SegmentKey {
        key_id: [1; 32],
        segment_key: [2; 32],
    }];
    let inputs = KeyInputs {
        sealing: SealingInput {
            segment_keys: &segment_keys,
            recipient_keys: &[],
        },
        ..KeyInputs::default()
    };
    let capacity = ReadCapacity {
        registry_version: 1,
        ..ReadCapacity::default()
    };
    let error = read_wire_with_inputs(&[], capacity, &inputs, u64::MAX, None)
        .expect_err("registry version 1 has no sealing input");
    assert_eq!(
        error,
        ReadInputError::SealingInputBelowRegistry {
            registry_version: 1
        }
    );
}
