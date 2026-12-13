// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! One frame read by ranges (P7 section 3.9, READING A FRAME and LOCAL VERIFICATION OF A FRAME):
//! the head of a frame by walking its CBOR heads, its payload and its tail as ranges, and the four
//! checks that verify it locally.

use super::{
    answer::RangeReason,
    bytes::{Fault, Reader, StringPolicy, CAPACITY},
    Proc,
};
use crate::v2::{
    frame::{decode_frame_for_reader, is_closing_index, last_frame_type, PARITY},
    framing::{item_end, read_head},
    payload::{PayloadBudget, PayloadFields, PayloadState},
};

/// The frame type `keys` and `sealed` (P8).
pub(super) const KEYS_TYPE: u64 = 17;
pub(super) const SEALED_TYPE: u64 = 18;

/// A frame item whose head the read has walked: where its elements stand.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RangeFrame {
    pub(super) x: u64,
    pub(super) end: u64,
    pub(super) kind: u64,
    /// The offset at which each of the elements `0` to `8` starts.
    pub(super) starts: [u64; 9],
    /// The end of element `4`, the `content` record.
    pub(super) content_end: u64,
    pub(super) payload_start: u64,
    pub(super) payload_len: u64,
    pub(super) payload_end: u64,
}

/// The judgement of the frame type that a head walk makes once elements `0` and `1` are read.
#[derive(Clone, Copy, Debug)]
pub(super) enum TypeCheck {
    /// No judgement.
    Open,
    /// The frame is the index that the locator names.
    Index(u64),
    /// The frame is a covered frame of type `want` of a reader of registry version `registry`.
    Covered { want: u64, registry: u64 },
}

/// The judgements that a head walk makes as it passes an element.
#[derive(Clone, Copy, Debug)]
pub(super) struct Hooks {
    pub(super) kind: TypeCheck,
    /// Whether the `content` element is judged against `stored_bytes_per_frame` once passed.
    pub(super) content_limit: bool,
}

impl Hooks {
    pub(super) const NONE: Self = Self {
        kind: TypeCheck::Open,
        content_limit: false,
    };
}

/// A frame type that the registry version of a reader holds.
fn frame_type_known(kind: u64, registry: u64) -> bool {
    (1..=last_frame_type(registry)).contains(&kind)
}

/// The policy of a frame read whole: every string of the head is read.
pub(super) fn read_every_string(_path: &[u64], _kind: u64, _at: u64, _length: u64) -> bool {
    true
}

/// The policy of a head read alone: the strings of the `content` record.
pub(super) fn read_content_strings(path: &[u64], _kind: u64, _at: u64, _length: u64) -> bool {
    path.first() == Some(&4)
}

/// The decision of a frame head about the head of an element: given the path of the element and
/// its offset, length and index, whether the read goes on into it.
type Policy<'a> = &'a mut dyn FnMut(&[u64], u64, u64, u64) -> bool;

impl Reader<'_> {
    /// The head of the frame at `x`: elements `0` to `7` and the head of element `8`. Every read
    /// is made inside the bound.
    pub(super) fn frame_head(
        &mut self,
        x: u64,
        policy: Policy<'_>,
        hooks: Hooks,
    ) -> Result<RangeFrame, Fault> {
        let mut frame = RangeFrame {
            x,
            end: 0,
            kind: 0,
            starts: [0; 9],
            content_end: 0,
            payload_start: 0,
            payload_len: 0,
            payload_end: 0,
        };
        let head = self.head(x)?;
        if head.major != 4 || head.indefinite || head.value != 11 || !head.shortest {
            return Err(Fault::NotFrame);
        }
        let mut offset = head.end;
        for element in 0..8_u64 {
            frame.starts[usize::try_from(element).map_err(|_| Fault::NotFrame)?] = offset;
            let kind = frame.kind;
            let mut read = |path: &[u64], at: u64, length: u64| {
                let mut full = vec![element];
                full.extend_from_slice(path);
                policy(&full, kind, at, length)
            };
            let walked = self.walk(offset, &mut read as StringPolicy<'_>)?;
            self.judge_element(&mut frame, element, offset, walked, hooks)?;
            offset = walked;
        }
        frame.starts[8] = offset;
        let payload = self.head(offset)?;
        if payload.major != 2 || payload.indefinite {
            return Err(Fault::NotBytes);
        }
        frame.payload_start = payload.end;
        frame.payload_len = payload.value;
        if payload.value > self.bound || payload.end > self.bound - payload.value {
            return Err(Fault::Beyond);
        }
        frame.payload_end = payload.end + payload.value;
        Ok(frame)
    }

    /// The judgements of element `element`, which stands at `[offset, end)`.
    fn judge_element(
        &self,
        frame: &mut RangeFrame,
        element: u64,
        offset: u64,
        end: u64,
        hooks: Hooks,
    ) -> Result<(), Fault> {
        match element {
            0 => {
                if end - offset != 1 || self.view(offset, 1)[0] != 2 {
                    return Err(Fault::NotFrame);
                }
            }
            1 => {
                frame.kind = self.value_at(offset, end).ok_or(Fault::NotFrame)?;
                match hooks.kind {
                    TypeCheck::Index(registry) if !is_closing_index(Some(frame.kind), registry) => {
                        return Err(Fault::Stop(RangeReason::IndexItem));
                    }
                    TypeCheck::Open | TypeCheck::Index(_) => {}
                    TypeCheck::Covered { want, registry } => {
                        if !frame_type_known(frame.kind, registry) {
                            return Err(Fault::Stop(RangeReason::FrameType));
                        }
                        if frame.kind != want {
                            return Err(Fault::Stop(RangeReason::Placement));
                        }
                    }
                }
            }
            4 => {
                frame.content_end = end;
                if hooks.content_limit && end - offset > self.capacity.stored_bytes_per_frame {
                    return Err(CAPACITY);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// The frame after the four checks of LOCAL VERIFICATION: its type, `content` record and decoded
/// payload.
#[derive(Debug)]
pub(super) struct Verified {
    pub(super) frame_type: u64,
    pub(super) content: Vec<u8>,
    pub(super) decoded: Vec<u8>,
}

/// The digest at the whole of `item` when it is a `bytes` item of `length` bytes in its shortest
/// form.
fn byte_value(item: &[u8], length: u64) -> Option<[u8; 32]> {
    let head = read_head(item, 0).ok()?;
    if head.major != 2 || head.argument != Some(length) || !head.shortest {
        return None;
    }
    item.get(head.end..)?.try_into().ok()
}

impl Proc<'_, '_> {
    /// The head of the covered frame at `item` (READING A FRAME, step 2): its frame type is checked
    /// against `want`, and check 2 is made on its elements `0` to `7`.
    pub(super) fn covered_head(
        &mut self,
        item: usize,
        want: u64,
        policy: Policy<'_>,
    ) -> Result<RangeFrame, Fault> {
        let (x, end) = (self.offs[item], self.item_end_of(item));
        let saved = self.r.bound;
        self.r.bound = end;
        let hooks = Hooks {
            kind: TypeCheck::Covered {
                want,
                registry: self.registry,
            },
            content_limit: true,
        };
        let head = self.r.frame_head(x, policy, hooks);
        self.r.bound = saved;
        let mut frame = match head {
            Err(Fault::NotFrame) => return Err(Fault::Stop(RangeReason::Placement)),
            Err(fault) => return Err(Fault::Stop(fault.reason(RangeReason::Payload))),
            Ok(frame) => frame,
        };
        frame.end = end;
        if !self.head_of_envelope(&frame) {
            return Err(Fault::Stop(RangeReason::Payload));
        }
        Ok(frame)
    }

    /// Check 2 of LOCAL VERIFICATION on the elements `0` to `7` of `frame`: the envelope judged as a
    /// whole read judges it, on a frame whose elements `8` to `10` are well formed.
    pub(super) fn head_of_envelope(&self, frame: &RangeFrame) -> bool {
        let head = self
            .r
            .view_filled(frame.x + 1, frame.starts[8] - frame.x - 1);
        let mut item = vec![0x8b];
        item.extend(head);
        item.extend([0x40, 0x58, 0x20]);
        item.extend([0; 32]);
        item.push(0x80);
        let registry = if self.opener_registry == 0 {
            self.registry
        } else {
            self.opener_registry
        };
        decode_frame_for_reader(&item, 0, registry, self.registry).is_ok()
    }

    /// Judge the declared lengths of a frame whose head has been walked.
    pub(super) fn judge_lengths(&self, frame: &RangeFrame) -> Result<(), Fault> {
        if frame.payload_len > self.r.capacity.stored_bytes_per_frame {
            return Err(CAPACITY);
        }
        if self
            .r
            .value_at(frame.starts[5], frame.starts[6])
            .is_some_and(|length| length > self.r.capacity.decoded_bytes_per_frame)
        {
            return Err(CAPACITY);
        }
        Ok(())
    }

    /// The covered frame at `item`, read whole in the order of READING A FRAME and verified
    /// locally. `want` is the frame type that `type_runs` names for it.
    pub(super) fn read_covered(&mut self, item: usize, want: u64) -> Result<Verified, Fault> {
        let predecessor = self.item_before(item)?;
        let frame = self.covered_head(item, want, &mut read_every_string)?;
        self.judge_lengths(&frame)?;
        self.r
            .take(frame.payload_start, frame.payload_len)
            .map_err(|fault| Fault::Stop(fault.reason(RangeReason::Payload)))?;
        let tail = frame.end - frame.payload_end;
        if tail > 34 && tail - 34 > self.r.capacity.stored_bytes_per_frame {
            return Err(CAPACITY);
        }
        self.r
            .take(frame.payload_end, tail)
            .map_err(|fault| Fault::Stop(fault.reason(RangeReason::Payload)))?;
        self.verify_frame(&frame, &predecessor)
    }

    /// Checks 2 to 4 of LOCAL VERIFICATION on a frame that has been read whole, with the
    /// predecessor value of check 1.
    pub(super) fn verify_frame(
        &mut self,
        frame: &RangeFrame,
        predecessor: &[u8; 32],
    ) -> Result<Verified, Fault> {
        let payload = Fault::Stop(RangeReason::Payload);
        let item = self.r.view(frame.x, frame.end - frame.x);
        if item_end(&item, 0).ok() != Some(item.len()) {
            return Err(payload);
        }
        let decoded = decode_frame_for_reader(&item, 0, self.opener_registry, self.registry)
            .map_err(|_| payload)?;
        if decoded.computed_identifier(predecessor) != *decoded.identifier {
            return Err(Fault::Stop(RangeReason::Identifier));
        }
        if matches!(
            decoded.storage,
            crate::v2::frame::Storage::Compressed { .. }
        ) {
            self.r.charge(decoded.decoded_length)?;
        }
        let mut capacity = self.r.capacity;
        capacity.decoded_bytes_per_read = u64::MAX;
        let check = PayloadBudget::new(capacity).check(
            &PayloadFields::from(&decoded),
            decoded.check_storage(),
            self.opener_registry,
        );
        let PayloadState::Verified(bytes) = check.state else {
            return Err(payload);
        };
        Ok(Verified {
            frame_type: decoded.frame_type,
            content: decoded.content.to_vec(),
            decoded: bytes.into_owned(),
        })
    }

    /// The item before the frame at item number `index` (READING A FRAME, step 1), read as that
    /// step states, with check 1 of LOCAL VERIFICATION: the predecessor value of the frame.
    pub(super) fn item_before(&mut self, index: usize) -> Result<[u8; 32], Fault> {
        if let Some(known) = self.known.get(&index) {
            return Ok(*known);
        }
        if index == 1 {
            self.known.insert(index, self.h0);
            return Ok(self.h0);
        }
        let (at, x) = (self.offs[index - 1], self.offs[index]);
        let saved = self.r.bound;
        self.r.bound = x;
        let outcome = self.read_item_before(at, x);
        self.r.bound = saved;
        let value = outcome?;
        self.known.insert(index, value);
        Ok(value)
    }

    fn read_item_before(&mut self, at: u64, x: u64) -> Result<[u8; 32], Fault> {
        let identifier = Fault::Stop(RangeReason::Identifier);
        let mut anchor: Option<(u64, u64)> = None;
        let mut policy = |path: &[u64], kind: u64, offset: u64, length: u64| {
            if kind == PARITY && path == [4, 3] {
                anchor = Some((offset, length));
                return true;
            }
            false
        };
        let head = match self.r.frame_head(at, &mut policy, Hooks::NONE) {
            Err(Fault::NotBytes) => return Err(Fault::Stop(RangeReason::Payload)),
            Err(fault) => return Err(Fault::Stop(fault.reason(RangeReason::Identifier))),
            Ok(head) => head,
        };
        if head.payload_end > x {
            return Err(identifier);
        }
        self.r
            .take(head.payload_end, x - head.payload_end)
            .map_err(|fault| Fault::Stop(fault.reason(RangeReason::Identifier)))?;
        let tail = self.r.view(head.payload_end, x - head.payload_end);
        let identifier_end = item_end(&tail, 0).map_err(|_| identifier)?;
        let signatures_end = item_end(&tail, identifier_end).map_err(|_| identifier)?;
        if signatures_end != tail.len() || tail[identifier_end] >> 5 != 4 {
            return Err(identifier);
        }
        let transparent = self.r.view(head.starts[3], head.starts[4] - head.starts[3]);
        let flag = match transparent.as_slice() {
            [flag @ (0xf4 | 0xf5)] => *flag,
            _ => return Err(identifier),
        };
        if head.kind == PARITY && flag == 0xf5 {
            let Some((offset, length)) = anchor.filter(|&(_, length)| length == 32) else {
                return Err(identifier);
            };
            if !self.content_is_record(&head, 5) {
                return Err(identifier);
            }
            let bytes = self.r.view(offset, length);
            return bytes.try_into().map_err(|_| identifier);
        }
        if flag == 0xf5 {
            return Err(identifier);
        }
        byte_value(&tail[..identifier_end], 32).ok_or(identifier)
    }

    /// Whether the `content` record of `frame` is an array of `size` elements, from its first head,
    /// which the walk has read.
    fn content_is_record(&self, frame: &RangeFrame, size: u64) -> bool {
        let length = (frame.content_end - frame.starts[4]).min(9);
        let bytes = self.r.view(frame.starts[4], length);
        read_head(&bytes, 0).is_ok_and(|head| head.major == 4 && head.argument == Some(size))
    }
}
