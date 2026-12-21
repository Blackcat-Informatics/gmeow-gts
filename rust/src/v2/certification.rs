// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The generic reader checks of a P11 certification carrier (P11 1.1). They judge the placement of
//! the carrier and the grammar and policy fields of its payload; they parse no DER and verify no
//! signature, which only an explicit certification operation does.

use super::{
    frame::{Storage, COMMIT},
    reader::{ItemKind, Opener, WireFrame, WireSegment},
    Decoder, HeaderError, MalformedReason,
};

/// The domain text of a certification statement.
const DOMAIN: &str = "gts2 certification";
/// The largest decoded payload of a certification, checked before it is parsed.
const PAYLOAD_LIMIT: usize = 1 << 20;
/// The length of every digest and fingerprint of a statement: a full 64-byte hash output.
const DIGEST: usize = 64;
/// The length of the archive identity.
const ARCHIVE: usize = 32;
/// The largest number of CRL strings of a carrier.
const CRL_LIMIT: usize = 16;
/// The length of the minimal header `[1,2,3,1,[1],[1],[1]]` that opens a carrier.
const MINIMAL_HEADER: usize = 11;

/// The first violation of the generic checks of the certification `frame` of `segment`, in the
/// order of P11 1.1: the minimal header at a nonzero boundary with the certification after it
/// (step 1), the 1 MiB bound and the payload grammar with its policy fields (steps 2 and 3), and
/// a plain unsigned commit of count one with an empty payload that ends the segment (step 4). The
/// caller reports it as `malformed_value` at the frame. `payload` is the verified decoded payload.
pub(super) fn carrier_failure(
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    payload: &[u8],
) -> Option<MalformedReason> {
    let Some(header_offset) = minimal_opener(segment, frame) else {
        return Some(MalformedReason::ForbiddenCombination);
    };
    if payload.len() > PAYLOAD_LIMIT {
        return Some(MalformedReason::OutOfRange);
    }
    if let Err(error) = certification(payload, header_offset) {
        return Some(error.reason);
    }
    (!closing_commit(segment)).then_some(MalformedReason::ForbiddenCombination)
}

/// The offset of the carrier header when the segment opens with the minimal header at a nonzero
/// offset and `frame` is the item right after it.
fn minimal_opener(segment: &WireSegment<'_>, frame: &WireFrame<'_>) -> Option<u64> {
    let Opener::Header(Ok(decoded)) = segment.opener else {
        return None;
    };
    let header = decoded.header;
    let opener = segment.items.first()?;
    let minimal = header.registry_version == 3
        && header.hash_algorithm == 1
        && header.profile.is_none()
        && header.canonical.is_none()
        && header.lineage.is_none()
        && opener.kind == ItemKind::Header
        && opener.end - opener.offset == MINIMAL_HEADER;
    let next = segment.items.get(1)?;
    // Positions count the opener as position 0, so the item right after it is at position 1.
    (minimal && opener.offset != 0 && frame.position == 1 && next.kind == ItemKind::Frame)
        .then(|| u64::try_from(opener.offset).ok())
        .flatten()
}

/// Whether the item after the certification is a plain unsigned commit with an empty payload and
/// count one that ends the segment (P11 1.1, step 4). A segment that ends without it fails.
fn closing_commit(segment: &WireSegment<'_>) -> bool {
    let (Some(item), 3, Some(commit)) = (
        segment.items.get(2),
        segment.items.len(),
        segment.frames.get(1),
    ) else {
        return false;
    };
    let Ok(envelope) = &commit.envelope else {
        return false;
    };
    let mut content = Decoder::new(envelope.content, 0);
    let count = content.record(2).and_then(|()| content.uint());
    item.kind == ItemKind::Frame
        && envelope.frame_type == COMMIT
        && envelope.storage == Storage::Plain
        && envelope.signatures.is_empty()
        && envelope.decoded_length == 0
        && count == Ok(1)
}

/// The payload `[statement, signatures, timestamp, crls]` in wire order, the statement decoded at
/// its field: the count of signatures equals the count of signers, a timestamp is present under
/// policy 2 alone, and at most 16 CRL strings, none under policy 1, are counted before they are
/// read.
fn certification(payload: &[u8], header_offset: u64) -> Result<(), HeaderError> {
    let mut outer = Decoder::new(payload, 0);
    outer.record(4)?;
    let (policy, signers) = statement(outer.byte_string(None)?, header_offset)?;
    let counts = outer.error(MalformedReason::InconsistentCounts);
    let signatures = outer.list_len()?;
    if signatures != signers {
        return Err(counts);
    }
    for _ in 0..signatures {
        outer.byte_string(None)?;
    }
    let presence = outer.error(MalformedReason::ForbiddenCombination);
    let timestamp = outer.option(|decoder| decoder.byte_string(None).map(|_| ()))?;
    if timestamp.is_some() != (policy == 2) {
        return Err(presence);
    }
    let bound = outer.error(MalformedReason::OutOfRange);
    let policy_count = outer.error(MalformedReason::InconsistentCounts);
    let crls = outer.list_len()?;
    if crls > CRL_LIMIT {
        return Err(bound);
    }
    // Zero CRL strings is a count that policy 1 fixes (P11 1.1, the policy counts).
    if policy == 1 && crls != 0 {
        return Err(policy_count);
    }
    for _ in 0..crls {
        outer.byte_string(None)?;
    }
    outer.end()
}

/// The embedded statement, one complete record of ten fields in wire order, and its policy and
/// count of signers.
fn statement(bytes: &[u8], header_offset: u64) -> Result<(u64, usize), HeaderError> {
    let mut fields = Decoder::new(bytes, 0);
    fields.record(10)?;
    let domain = fields.error(MalformedReason::ForbiddenCombination);
    if fields.text()? != DOMAIN {
        return Err(domain);
    }
    let revision = fields.error(MalformedReason::OutOfRange);
    if fields.uint()? != 1 {
        return Err(revision);
    }
    let policy = fields.code(2)?;
    fields.byte_string(Some(ARCHIVE))?;
    let purpose = fields.error(MalformedReason::OutOfRange);
    if !(1..=255).contains(&fields.text()?.len()) {
        return Err(purpose);
    }
    let bound = fields.error(MalformedReason::OutOfRange);
    let combination = fields.error(MalformedReason::ForbiddenCombination);
    let sequence = fields.uint()?;
    if sequence == 0 {
        return Err(bound);
    }
    if policy == 1 && sequence != 1 {
        return Err(combination);
    }
    let presence = fields.error(MalformedReason::ForbiddenCombination);
    let previous = fields.option(|decoder| previous(decoder, header_offset))?;
    if previous.is_some() != (sequence > 1) {
        return Err(presence);
    }
    let counts = fields.error(MalformedReason::InconsistentCounts);
    if fields.uint()? != header_offset {
        return Err(counts);
    }
    let required: &[u64] = if policy == 1 { &[1] } else { &[1, 2] };
    rows(&mut fields, required)?;
    let signers = rows(&mut fields, required)?;
    fields.end()?;
    Ok((policy, signers))
}

/// The previous carrier `[offset, encoded_length, sha512, sha3_512]`: a positive length and an
/// extent that ends no later than this carrier's header.
fn previous(fields: &mut Decoder<'_>, header_offset: u64) -> Result<(), HeaderError> {
    fields.record(4)?;
    let offset = fields.uint()?;
    let bound = fields.error(MalformedReason::OutOfRange);
    let length = fields.uint()?;
    if length == 0
        || offset
            .checked_add(length)
            .is_none_or(|end| end > header_offset)
    {
        return Err(bound);
    }
    fields.byte_string(Some(DIGEST))?;
    fields.byte_string(Some(DIGEST)).map(|_| ())
}

/// A list of `[code, digest]` rows, the hash rows or the signer rows: each code registered and
/// strictly above the one before it, each digest of 64 bytes, then the complete list compared with
/// the rows `required` by the policy (a count that differs, then any other difference). Returns
/// the number of rows.
fn rows(fields: &mut Decoder<'_>, required: &[u64]) -> Result<usize, HeaderError> {
    let counts = fields.error(MalformedReason::InconsistentCounts);
    let combination = fields.error(MalformedReason::ForbiddenCombination);
    let count = fields.list_len()?;
    let mut codes = Vec::with_capacity(count.min(required.len()));
    for _ in 0..count {
        fields.record(2)?;
        let order = fields.error(MalformedReason::UnorderedOrRepeated);
        let code = fields.code(2)?;
        if codes.last().is_some_and(|&last| code <= last) {
            return Err(order);
        }
        codes.push(code);
        fields.byte_string(Some(DIGEST))?;
    }
    if codes.len() != required.len() {
        return Err(counts);
    }
    if codes != required {
        return Err(combination);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::{certification, MalformedReason};
    use ciborium::value::Value;

    /// The offset of the carrier header in `P11/archival-1.gts`.
    const HEADER_OFFSET: u64 = 125;

    fn encode(value: &Value) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).expect("a value encodes");
        bytes
    }

    fn array(value: Value) -> Vec<Value> {
        value.into_array().expect("an array")
    }

    /// The certification payload of the archival carrier (policy 2), as its four fields and the
    /// ten decoded fields of its statement.
    fn carrier() -> (Vec<Value>, Vec<Value>) {
        let file = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../vectors/v2/P11/archival-1.gts"),
        )
        .expect("the archival carrier");
        let start = usize::try_from(HEADER_OFFSET).expect("an offset in memory") + 11;
        let frame: Value = ciborium::from_reader(&file[start..]).expect("the frame item");
        let payload = array(frame)
            .swap_remove(8)
            .into_bytes()
            .expect("the payload");
        let fields = array(ciborium::from_reader(payload.as_slice()).expect("the payload record"));
        let statement = fields[0].as_bytes().expect("the statement").clone();
        let statement = array(ciborium::from_reader(statement.as_slice()).expect("a statement"));
        (fields, statement)
    }

    /// The first failure of the payload made of `fields` with `statement` in place of field 0,
    /// and `trailing` appended to the encoded statement.
    fn judge(
        mut fields: Vec<Value>,
        statement: &[Value],
        trailing: &[u8],
    ) -> Option<MalformedReason> {
        let mut bytes = encode(&Value::Array(statement.to_vec()));
        bytes.extend_from_slice(trailing);
        fields[0] = Value::Bytes(bytes);
        certification(&encode(&Value::Array(fields)), HEADER_OFFSET)
            .err()
            .map(|error| error.reason)
    }

    /// INVARIANT: the generic checks give the reason that P11 1.1 names for each edit of the
    /// archival carrier that `P11/admission.json` lists at step 11, and none for the carrier.
    #[test]
    fn each_edit_of_the_carrier_gives_its_named_reason() {
        let (fields, statement) = carrier();
        assert_eq!(
            judge(fields.clone(), &statement, &[]),
            None,
            "the valid carrier"
        );
        let edit = |index: usize, value: Value| {
            let mut edited = statement.clone();
            edited[index] = value;
            judge(fields.clone(), &edited, &[])
        };
        let mut domain = statement.clone();
        domain[0] = Value::Text("gts2 certificatioN".to_owned());
        domain[1] = Value::Integer(0.into());
        assert_eq!(
            judge(fields.clone(), &domain, &[]),
            Some(MalformedReason::ForbiddenCombination),
            "domain"
        );
        assert_eq!(
            edit(1, Value::Integer(0.into())),
            Some(MalformedReason::OutOfRange),
            "revision"
        );
        assert_eq!(
            edit(3, Value::Bytes(vec![0; 31])),
            Some(MalformedReason::WrongLength),
            "width"
        );
        assert_eq!(
            edit(2, Value::Integer(3.into())),
            Some(MalformedReason::UnregisteredValue),
            "policy"
        );
        assert_eq!(
            edit(7, Value::Integer(124.into())),
            Some(MalformedReason::InconsistentCounts),
            "prefix length"
        );
        let mut signers = array(statement[9].clone());
        signers.reverse();
        assert_eq!(
            edit(9, Value::Array(signers)),
            Some(MalformedReason::UnorderedOrRepeated),
            "role order"
        );
        assert_eq!(
            judge(fields.clone(), &statement, &[0]),
            Some(MalformedReason::WrongLength),
            "trailing"
        );
        let mut count = fields.clone();
        let mut signatures = array(count[1].clone());
        signatures.pop();
        count[1] = Value::Array(signatures);
        assert_eq!(
            judge(count, &statement, &[]),
            Some(MalformedReason::InconsistentCounts),
            "count"
        );
        let mut timestamp = fields.clone();
        timestamp[2] = Value::Array(vec![Value::Integer(1.into())]);
        assert_eq!(
            judge(timestamp, &statement, &[]),
            Some(MalformedReason::ForbiddenCombination),
            "timestamp"
        );
        let mut crls = fields.clone();
        crls[3] = Value::Array(vec![Value::Bytes(vec![0]); 17]);
        assert_eq!(
            judge(crls, &statement, &[]),
            Some(MalformedReason::OutOfRange),
            "crls"
        );
    }
}
