# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 operation observations computed by the Python implementation.

Descriptions this module does not handle are absent from `ENTRIES`; their jobs report not
run. Within a handled description, a case the implementation cannot compute raises
`NotComputed` with the reason.
"""

import hashlib
import sys
import tempfile
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import cbor2
import check_v2_conformance as suite

from gts.v2.executable import inspect_operation
from gts.v2.rebuild import unit_digest
from gts.v2.state_image import InvalidState
from gts.v2.state_publication import Indeterminate, initial_bytes, publish, recover
from python_operations import NotComputed
from python_operations import p12_support as sup

HANDOFF = "P12/working-state-handoff/pair.json"
EVIDENCE = (
    "page and receipt proofs, directory digests and the evidence controls of P12 "
    "section 9 have no function in the Python implementation"
)


def case_of(job, doc):
    """The description case a job names, and its label."""
    index = job["id"].rpartition("#")[2]
    case = doc["cases"][int(index)]
    return case, case["label"]


# executables.json


def executables(job, expected, doc, corpus):
    case, _ = case_of(job, doc)
    data = corpus.read("P12/" + case["input_file"])
    view = inspect_operation(
        data, bytes.fromhex(case["release"]), case["operation"], **sup.CAP
    )
    op = view.contract
    result = {
        "descriptor": view.identifier.hex(),
        "runtime": op.runtime,
        "code_available": op.code[1] in view.assets,
    }
    request = sup.Invocation(
        view.release,
        view.identifier,
        op,
        0,
        b"i" * 32,
        b"a" * 32,
        b"b" * 32,
        (b"\x02\x00",),
    )
    host = sup.Publisher(request)
    outcome = host.run(data, request)
    result["invocation"] = outcome.status
    for key, value in (
        ("code", op.code[1]),
        ("definition", op.definition[1]),
        ("schema", op.schema),
        ("layout", op.layout),
    ):
        result[key] = [value.digest.hex(), value.size]
    if outcome.status == "committed":
        result["output_hex"] = outcome.outputs[0].hex()
        result["image_digest"] = unit_digest(host.image).hex()
        result["intents"] = list(outcome.intents)
    return {"result": result}


# working-state-handoff/pair.json


def handoff(job, expected, doc, corpus):
    sys.path.insert(0, str(suite.ROOT.parents[1] / "scripts"))
    import v2_handoff_runner as runner

    index = job["id"].rpartition("#")[2]
    label = (
        None
        if index == "pair"
        else doc["controls"][int(index.rpartition("/")[2])]["label"]
    )
    scratch = suite.ROOT.parents[1] / ".stage" / "p12-handoff"
    scratch.mkdir(parents=True, exist_ok=True)
    return {"result": runner.run_pair(label, scratch, doc)}


# validation-delivery.json


def validation_delivery(job, expected, doc, corpus):
    from gts.v2.certification import (
        Authority,
        CertificationLimits,
        CertificationTrust,
        OpenSSLVerification,
    )
    from gts.v2.sealed import RecipientKey
    from gts.v2.validation import Delivery, TimeEvidence, Usage, verify_observations

    case, label = case_of(job, doc)
    data, options = sup.validation_options(corpus)
    if label == "independent-time":

        def authority(role):
            return Authority(
                corpus.read(f"P12/{case[role + '_file']}"),
                corpus.read(f"P12/{case['issuer_file']}"),
                first_sequence=1,
                last_sequence=1,
            )

        trust = CertificationTrust(
            bytes.fromhex(case["archive"]),
            case["purpose"],
            case["policy"],
            (authority("ml"),),
            (authority("slh"),),
            (authority("tsa"),),
            frozenset([case["timestamp_policy"]]),
            infrastructure_algorithms=frozenset(case["infrastructure_algorithms"]),
        )
        with tempfile.TemporaryDirectory(
            dir=suite.ROOT.parents[1] / ".stage"
        ) as scratch:
            evidence = TimeEvidence(
                corpus.read(f"P12/{case['suffix_file']}"),
                trust,
                OpenSSLVerification(Path(scratch)),
                CertificationLimits(),
            )
            at = datetime.fromisoformat(case["evaluation_time"])
            grant = replace(options["grants"][0], valid_until=at + timedelta(seconds=1))
            (row,) = verify_observations(
                data,
                replace(sup.ADMIT, require_time=True),
                **(options | dict(at=at, grants=(grant,), time_evidence=evidence)),
            )
        return {
            "result": {
                "independent_time": row.independent_time.second.strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "freshness": row.freshness,
                "signature": row.signature,
            }
        }
    packed = corpus.read(f"P12/{case['input_file']}")
    member = corpus.read(f"P12/{case['member_file']}")
    recipient = RecipientKey(
        1,
        bytes.fromhex(case["recipient_key_id"]),
        bytes.fromhex(case["recipient_seed"]),
    )
    delivery = Delivery(
        sup.SCOPE.audience,
        sup.Pin(bytes.fromhex(case["member_digest"]), case["member_size"]),
        recipient,
    )
    if (
        unit_digest(member) != bytes.fromhex(case["member_digest"])
        or len(member) != case["member_size"]
    ):
        raise ValueError("member does not match its listed pin")
    (row,) = verify_observations(
        packed, sup.ADMIT, delivery=delivery, usage=Usage(), **options
    )
    (missing,) = verify_observations(
        packed, sup.ADMIT, delivery=replace(delivery, recipient=None), **options
    )
    (wrong,) = verify_observations(
        packed, sup.ADMIT, delivery=replace(delivery, audience=b"D" * 32), **options
    )
    return {
        "result": {
            "authorized_signature": row.signature,
            "missing_recipient": missing.completeness,
            "wrong_audience": wrong.completeness,
        }
    }


# publication.json and state-operations.json

UPDATED = bytes(30) + b"\x2e" + bytes(101)
EDIT_CHANGE = "changes"


def edited(request, *, expected=None, invocation=None, changes=None, extra=None):
    """Return the request with a new expected generation, invocation or change list."""
    decoded = cbor2.loads(request)
    if expected is not None:
        decoded[2] = expected
    if invocation is not None:
        decoded[3] = invocation
    if changes is not None:
        decoded[-1][1] = changes
    if extra is not None:
        decoded[-1][1] = [*decoded[-1][1], *extra]
    return cbor2.dumps(decoded)


def exposure(value):
    return [2, 16, [2, value.to_bytes(2, "little")]]


def selected_banks(layout, state):
    return [(state.selection >> i) & 1 for i in range(len(layout.pages))]


def commit(disk, layout, request, **options):
    """Publish a request that its own bytes authorize, on a fresh meter."""
    return publish(
        disk,
        layout,
        request,
        meter=sup.meter(),
        authorize=lambda r: r == request,
        **options,
    )


def clear_case(corpus, doc, name=None):
    """The clear fixture of the publication description, opened at `name`."""
    case = doc["cases"][0]
    raw = corpus.read("P12/" + (name or case["input_file"]))
    disk, layout, request = sup.open_case(corpus, case)
    disk.data[:] = raw
    return disk, layout, request


def named_file(corpus, data):
    """The P12 file of the corpus whose bytes are `data`."""
    digest = hashlib.sha256(data).hexdigest()
    matches = [
        n for n, d in corpus.files.items() if d == digest and n.startswith("P12/")
    ]
    return matches[0].removeprefix("P12/") if matches else None


def publish_fixture(job, doc, corpus, label):
    case, _ = case_of(job, doc)
    private = label == "private"
    disk, layout, request = sup.open_case(corpus, case, private=private)
    salts = iter(bytes([i]) * 32 for i in range(1, 9))
    import gts.v2.state_slots as slots

    original = slots.secrets.token_bytes
    slots.secrets.token_bytes = lambda _: next(salts)
    try:
        # The initial image consumes the six initial salts before the update takes two more.
        if initial_bytes(layout, sup.meter()) != bytes(disk.data):
            raise ValueError("the initial image differs from the fixture")
        status = commit(disk, layout, request)
    finally:
        slots.secrets.token_bytes = original
    state = recover(disk, layout, sup.meter(), freeze=True)
    data = bytes(disk.data)
    return {
        "result": {
            "file": named_file(corpus, data),
            "selected_banks": selected_banks(layout, state),
            "page_generations": list(state.page_generations),
            "written": disk.written,
            "reserved": layout.reserved,
        },
        "output_sha256": hashlib.sha256(data).hexdigest(),
    }, status


def edit_publication(job, doc, corpus, label):
    disk, layout, request = clear_case(
        corpus, doc, "clear-1.gts" if label != "two-pages" else None
    )
    if label == "selection-crosses":
        request = edited(
            request, expected=1, invocation=b"N" * 32, changes=[exposure(17)]
        )
    elif label == "same-page-twice":
        request = edited(
            request,
            expected=1,
            invocation=b"N" * 32,
            changes=[[2, 7, [2, (48).to_bytes(2, "little")]]],
        )
    elif label == "unchanged":
        request = edited(
            request,
            expected=1,
            invocation=b"N" * 32,
            changes=[[2, 7, [2, (46).to_bytes(2, "little")]]],
        )
    elif label == "two-pages":
        request = edited(request, extra=[exposure(17)])
    status = commit(disk, layout, request)
    state = recover(disk, layout, sup.meter())
    banks = selected_banks(layout, state)
    full = {
        "generation": status[1],
        "decision_bank": state.bank,
        "selected_banks": banks,
        "page_generations": list(state.page_generations),
        "written": disk.written,
    }
    keep = {
        "selection-crosses": full.keys(),
        "same-page-twice": (
            "generation",
            "selected_banks",
            "page_generations",
            "written",
        ),
        "unchanged": ("generation", "selected_banks", "written"),
        "two-pages": ("generation", "selected_banks", "written"),
    }[label]
    return {"result": {k: full[k] for k in keep}}


def before_decision(job, doc, corpus):
    disk, layout, _ = clear_case(corpus, doc)
    updated = corpus.read("P12/clear-1.gts")
    slot = layout.banks[1][0]
    disk.data[slot.offset : slot.end] = updated[slot.offset : slot.end]
    state = recover(disk, layout, sup.meter())
    return {
        "result": {
            "generation": state.generation,
            "selected_banks": selected_banks(layout, state),
        }
    }


def operation_host(*, flushed=True, **options):
    data, request = sup.release(**options)
    host = sup.Publisher(request)
    host.flushed = flushed
    return data, request, host


def flush_cases(label):
    data, request, host = operation_host(flushed=False)
    host.run(data, request)
    if label == "flush-retry":
        again = host.run(data, request)
        return {
            "status": again.status,
            "additional_guest_calls": host.calls - 1,
            "outputs": len(again.outputs),
            "effects": len(again.intents),
        }
    host.flushed = True
    again = host.run(data, request)
    return {
        "status": again.status,
        "generation": again.generation,
        "additional_guest_calls": host.calls - 1,
        "outputs": len(again.outputs),
        "effects": len(again.intents),
    }


def equivalent():
    seen = []
    for runtime, code in (("wasm-core-1", sup.WASM), ("lua-5.4", sup.LUA)):
        data, request, host = operation_host(code=code, runtime=runtime)
        outcome = host.run(data, request)
        seen.append(
            {
                "output_hex": outcome.outputs[0].hex(),
                "image_digest": unit_digest(host.image).hex(),
                "intents": list(outcome.intents),
            }
        )
    if seen[0] != seen[1]:
        raise ValueError("the two runtimes disagree")
    return seen[0]


def validation_rows(corpus, label):
    from gts.v2.validation import verify_observations

    data, options = sup.validation_options(corpus)
    admit = sup.ADMIT
    if label == "different-use":
        admit = replace(admit, scope=replace(sup.SCOPE, purpose="release cargo"))
    elif label == "different-recipient":
        admit = replace(admit, scope=replace(sup.SCOPE, audience=b"D" * 32))
    elif label == "grant":
        signer = options["grants"][0]
        options["grants"] = (
            replace(signer, scope=replace(sup.SCOPE, audience=b"D" * 32)),
        )
    elif label == "no-role":
        options["grants"] = ()
    (row,) = verify_observations(data, admit, **options)
    return row


def validation_result(corpus, label):
    row = validation_rows(corpus, label)
    if label == "signed":
        return {
            "image": row.image,
            "signature": row.signature,
            "scope": row.scope,
            "authority": row.authority,
            "outcome": row.outcome,
            "independent_time": "absent"
            if row.independent_time is None
            else row.independent_time,
            "freshness": row.freshness,
        }
    if label in ("different-use", "different-recipient"):
        return {
            "scope": row.scope,
            "signature": row.signature,
            "accepted": row.accepted,
        }
    if label == "grant":
        return {
            "signature": row.signature,
            "authority": row.authority,
            "accepted": row.accepted,
        }
    return {"signature": row.signature, "authority": row.authority}


def private_receipt(corpus):
    from gts.v2.sealed import RecipientKey
    from gts.v2.validation import Delivery, verify_observations

    data, options = sup.validation_options(corpus)
    packed = corpus.read("P12/validation-private.gts")
    recipient = RecipientKey(
        1,
        bytes.fromhex(
            "facb6f17abd9fb679882d4e4e41256c4b3cd424a8da8e5d23dde398d9db33444"
        ),
        b"\x23" * 32,
    )
    delivery = Delivery(sup.SCOPE.audience, sup.Pin.of(data), recipient)
    (row,) = verify_observations(packed, sup.ADMIT, delivery=delivery, **options)
    (blocked,) = verify_observations(
        packed, sup.ADMIT, delivery=replace(delivery, recipient=None), **options
    )
    return {
        "authorized_signature": row.signature,
        "unauthorized_completeness": blocked.completeness,
        "outer_signature_suffices": blocked.accepted,
    }


PUBLICATION_REASON = {
    "directory": "needs a decision rewritten with recomputed P1 fields",
    "padding-bit": "needs a decision rewritten with recomputed P1 fields",
    "selected-older-page": "needs a damaged page with recomputed fields",
    "legacy": "needs both banks written under revision one",
    "mixed": "needs one page written under revision one",
    "encryption-limit": "needs a counted private ledger",
    "unknown-encryption-count": "needs a lost encryption counter",
    "unknown-opening-count": "needs a lost failed-open counter",
    "exhausted-opening-count": "needs a counted private ledger",
    "rotation": "needs a key rotation migration",
    "clone": "needs a clone of a frozen private image",
    "rollback": "needs a witness of the admitted head",
    "private-release": "needs a sealed immutable release",
    "flush-lost": "the host model keeps its decision across a restart",
    "flush-corrupt": "the host model has no selected page verification",
    "negative": "the result is the arithmetic of the guest runtimes, not of the implementation",
    "minimum": "the result is the arithmetic of the guest runtimes, not of the implementation",
    "shift": "the result is the arithmetic of the guest runtimes, not of the implementation",
    "negative-shift": "the result is the arithmetic of the guest runtimes, not of the implementation",
    "wrap": "the result is the arithmetic of the guest runtimes, not of the implementation",
    "divide-zero": "the result is the arithmetic of the guest runtimes, not of the implementation",
    "small-buffer": "needs a guest that reads with a smaller buffer",
    "bad-transfer": "needs a guest fed a malformed presence byte",
    "lua-char": "needs a guest that passes 256 to char",
    "compile": "needs a warm compilation cache",
    "syntax": "needs a malformed pinned module",
    "initialize": "needs a guest that exhausts memory at initialization",
    "meter": "needs a runtime unable to enforce the meter",
    "signed-mutation": "needs the carrier rebuilt with recomputed P1, P4 and P5 fields",
    "legacy-statement": "needs the carrier rebuilt with a revision one statement",
}


def publication(job, expected, doc, corpus):
    _, label = case_of(job, doc)
    if label in ("clear", "private"):
        fields, _ = publish_fixture(job, doc, corpus, label)
        return fields
    if label in ("selection-crosses", "same-page-twice", "unchanged", "two-pages"):
        return edit_publication(job, doc, corpus, label)
    if label == "before-decision":
        return before_decision(job, doc, corpus)
    if label in ("flush-retry", "flush-restart"):
        return {"result": flush_cases(label)}
    if label == "equivalent":
        return {"result": equivalent()}
    if label in ("signed", "different-use", "different-recipient", "grant"):
        return {"result": validation_result(corpus, label)}
    if label == "private-receipt":
        return {"result": private_receipt(corpus)}
    raise NotComputed(PUBLICATION_REASON.get(label, "no Python scenario for this case"))


# state-operations.json


def crate_state(corpus, doc_path="P12/publication.json"):
    """The clear crate fixture: a disk of its initial file, layout and its update request."""
    publication_doc = suite.description(suite.ROOT / doc_path, corpus.files[doc_path])
    return clear_case(corpus, publication_doc)


def image_label(image):
    return {sup.CRATE: "crate", UPDATED: "updated-crate"}.get(image, "other")


def slot_change(field, index, value):
    return [field, index, [2, value]]


def packed_layout(corpus):
    from gts.v2.state_image import Field

    _, layout, _ = crate_state(corpus)
    column = Field("enum", 1024, 0, 2, 2, None, 0, 3, frozenset({0, 1, 3}))
    return replace(layout, fields={1: column}, initial=bytes(256))


def two_page(corpus):
    disk, layout, request = crate_state(corpus)
    return disk, layout, edited(request, extra=[exposure(17)])


def exposures(layout, state):
    return [layout.fields[2].decode(state.image, i) for i in (7, 16)]


STATE_OPERATION_REASON = {
    "update": "the parity stream of a file has no function in the Python implementation",
    "overflow": "needs a layout with a stride of the largest 64-bit integer",
    "alias": "needs a layout with an overlapping field",
    "epoch": "needs a definition pin of the preceding epoch",
    "missing": "needs a withheld selected slot",
    "duplicate": "needs a decision with a repeated coordinate",
    "unknown-field": "needs a request naming a field the layout does not hold",
    "interrupt-decision": "needs a decision payload written under its old digest",
    "certified": "needs an admitted P11 prefix",
    "page-limit": "needs a one-page admission of a two-page image",
    "old-page-reader": "needs the registry version two reader of a page frame",
    "whole-page": "needs a whole read of a page frame",
    "forward-page": "needs a forward read of a page frame",
    "range-page": "needs a range read of a page frame",
    "slot-length": "needs a rewritten page frame",
    "page-revision": "needs a rewritten page frame",
    "page-flags": "needs a rewritten page frame",
    "decision-read": "needs a failing decision read",
    "private": "needs the private slot lengths and a fresh salt comparison",
    "private-retry": "needs an interrupted private update",
    "private-padding": "needs an authenticated padded page",
    "private-tag": "needs a corrupted tag with recomputed fields",
    "no-key": "needs the private crate without its epoch secret",
    "secret-budget": "needs an exhausted encryption allowance",
    "private-present-zero": "needs a second private update",
    "older-inspector": "needs the registry version two reader of a descriptor",
    "forward-descriptor": "needs a forward read of a descriptor frame",
    "neighbour": "needs the packed status release",
    "memory": "needs the guest memory bound at initialization",
    "unsigned-image": "needs the carrier rebuilt without its statement",
    "substitution": "needs one substitution per input with their results combined",
    "conflict": "needs the carrier rebuilt with two statements",
    "claimed-time": "needs a signer date with no head",
    "trusted-time": "needs P11 policy two evidence for the signed prefix",
}


def operation_status(**options):
    data, request, host = operation_host(**options)
    outcome = host.run(data, request)
    return data, request, host, outcome


def state_operations(job, expected, doc, corpus):
    _, label = case_of(job, doc)
    if label == "initial":
        _, layout, _ = crate_state(corpus)
        image = layout.initial
        return {
            "result": {
                "length": len(image),
                "nonzero_bytes": [[i, b] for i, b in enumerate(image) if b],
                "temperature_7": "absent"
                if layout.fields[1].decode(image, 7) is None
                else "present",
                "exposure_7": layout.fields[2].decode(image, 7),
            }
        }
    if label == "present-zero":
        disk, layout, request = crate_state(corpus)
        request = edited(
            request, invocation=b"N" * 32, changes=[slot_change(1, 7, bytes(2))]
        )
        commit(disk, layout, request)
        image = recover(disk, layout, sup.meter()).image
        return {
            "result": {
                "bytes_28_31": image[28:32].hex(),
                "byte_128": image[128],
                "temperature_7": "absent"
                if layout.fields[1].decode(image, 7) is None
                else "present",
            }
        }
    if label in ("packed", "enum"):
        from gts.v2.state_publication import _apply

        layout = packed_layout(corpus)
        before = bytes(64) + b"\xf3" + bytes(191)
        value = b"\1" if label == "packed" else b"\2"
        try:
            after = _apply(layout, before, [[1, 257, [2, value]]])
            layout.check_values(after)
        except InvalidState:
            return {"result": "invalid"}
        changed = [i for i in range(len(before)) if before[i] != after[i]]
        offset = changed[0]
        # The mask is the field's own bits within the byte, not only those that changed.
        column = layout.fields[1]
        bit = column.address(257)
        if bit // 8 != offset:
            raise ValueError("the changed byte is not the field's byte")
        mask = ((1 << column.width) - 1) << (bit % 8)
        return {
            "result": {
                "offset": offset,
                "mask": f"{mask:02x}",
                "before": f"{before[offset]:02x}",
                "after": f"{after[offset]:02x}",
                "other_bytes": "unchanged" if len(changed) == 1 else "changed",
            }
        }
    if label in ("writers", "retry", "reused-id"):
        disk, layout, request = crate_state(corpus)
        first = commit(disk, layout, request)
        if label == "retry":
            return {"result": {"generation": commit(disk, layout, request)[1]}}
        if label == "reused-id":
            other = edited(request, changes=[[2, 7, [2, (47).to_bytes(2, "little")]]])
            return {"result": commit(disk, layout, other)[0]}
        second = edited(
            request, invocation=b"N" * 32, changes=[slot_change(1, 7, bytes(2))]
        )
        return {"result": [first[0], commit(disk, layout, second)[0]]}
    if label in ("interrupt-data", "durable", "damaged-winner"):
        disk, layout, request = two_page(corpus)
        if label == "damaged-winner":
            commit(disk, layout, request)
            disk.data[layout.banks[1][0].payload_at] ^= 1
            try:
                recover(disk, layout, sup.meter())
            except InvalidState:
                return {"result": "invalid"}
            return {"result": "valid"}
        disk.fail_at = 2 if label == "interrupt-data" else 3
        try:
            commit(disk, layout, request)
        except Indeterminate:
            # The injected fault is meant to interrupt the commit. Recovery below reads the
            # state the interrupted write left behind, which is what this case observes.
            pass
        state = recover(disk, layout, sup.meter())
        return {
            "result": {
                "generation": state.generation,
                "exposures": exposures(layout, state),
            }
        }
    if label in ("wasm", "lua"):
        runtime, code = (
            ("wasm-core-1", sup.WASM) if label == "wasm" else ("lua-5.4", sup.LUA)
        )
        _, _, host, outcome = operation_status(code=code, runtime=runtime)
        return {
            "result": {
                "image": image_label(host.image),
                "generation": outcome.generation,
            }
        }
    if label == "unsigned-width":
        code = (
            b"return {update=function(h) gts.output(h,0,gts.input(h,0)) return 0 end}"
        )
        data, request = sup.release(code, params=[["max", "uint", "one", 8]])
        request = replace(request, inputs=(b"\xff" * 8,))
        outcome = sup.Publisher(request).run(data, request)
        return {"result": {"bytes": outcome.outputs[0].hex()}}
    status_cases = {
        "absent-code": dict(omit=True),
        "unavailable-runtime": dict(runtime="absent"),
        "wasm-start": dict(code=sup.START, runtime="wasm-core-1"),
        "lua-binary": dict(code=b"\x1bLua"),
        "unknown-import": dict(imports=["unsafe"]),
        "slot": dict(code=sup.LUA.replace(b"write(h,2,7", b"write(h,2,8")),
        "trap": dict(code=sup.LUA.replace(b"return 0", b"return 1//0")),
        "invalid-output": dict(
            code=sup.LUA.replace(b"gts.output(h,0,char(z%256,hi))", b"")
        ),
    }
    if label in status_cases:
        _, _, host, outcome = operation_status(**status_cases[label])
        if host.image != sup.CRATE or host.decision is not None:
            raise ValueError("a refusal published")
        return {"result": outcome.status}
    if label in ("fuel", "memory"):
        data, request, host = operation_host()
        position = 0 if label == "fuel" else 1
        limits = sup.LIMITS[:position] + (0,) + sup.LIMITS[position + 1 :]
        sup.with_grant(host, limits=limits)
        return {"result": host.run(data, request).status}
    if label == "wrong-contract":
        data, request, host = operation_host()
        op = request.contract
        statuses = {
            host.run(data, replace(request, contract=replace(op, **change))).status
            for change in (
                dict(abi=2),
                dict(code=op.definition),
                dict(schema=op.layout),
            )
        }
        statuses.add(host.run(data, replace(request, release=bytes(32))).status)
        if len(statuses) != 1 or host.calls:
            raise ValueError("the substitutions disagree")
        return {"result": statuses.pop()}
    if label == "guest-retry":
        data, request, host = operation_host()
        host.run(data, request)
        retry = host.run(data, request)
        return {
            "result": {
                "generation": retry.generation,
                "additional_guest_calls": host.calls - 1,
                "additional_effects": len(retry.intents),
            }
        }
    if label == "flush-failure":
        data, request, host = operation_host(flushed=False)
        outcome = host.run(data, request)
        return {
            "result": {
                "status": outcome.status,
                "released_outputs": len(outcome.outputs),
                "released_effects": len(outcome.intents),
            }
        }
    if label == "inspect":
        data, request, host = operation_host()
        view = inspect_operation(data, request.release, "urn:gts:op", **sup.CAP)
        return {
            "result": {
                "guest_calls": host.calls,
                "effects": 0,
                "descriptor": "verified"
                if view.identifier == request.identifier
                else "invalid",
            }
        }
    if label == "historical":
        _, layout, _ = crate_state(corpus)
        if sup.Pin.of(layout.initial) != sup.ADMIT.image:
            raise ValueError("the signed image is not the initial image")
        disk, layout, request = crate_state(corpus)
        commit(disk, layout, request)
        live = recover(disk, layout, sup.meter()).image
        row = validation_rows(corpus, "signed")
        return {
            "result": {
                "image": row.image,
                "signed_exposure": layout.fields[2].decode(layout.initial, 7),
                "live_exposure": layout.fields[2].decode(live, 7),
                "signature": row.signature,
                "authority": row.authority,
                "freshness": row.freshness,
            }
        }
    if label == "no-role":
        row = validation_rows(corpus, "no-role")
        return {"result": {"signature": row.signature, "authority": row.authority}}
    if label == "partial-view":
        from gts.v2.validation import Delivery, verify_observations

        data, options = sup.validation_options(corpus)
        packed = corpus.read("P12/validation-private.gts")
        delivery = Delivery(sup.SCOPE.audience, sup.Pin.of(data), None)
        (row,) = verify_observations(packed, sup.ADMIT, delivery=delivery, **options)
        return {"result": {"completeness": row.completeness}}
    if label == "external":
        from gts.v2.validation import verify_observations

        data, options = sup.validation_options(corpus)
        (row,) = verify_observations(
            data, sup.ADMIT, unavailable=frozenset([sup.SCOPE.policy]), **options
        )
        return {"result": {"completeness": row.completeness}}
    raise NotComputed(
        STATE_OPERATION_REASON.get(label, "no Python scenario for this case")
    )


def not_implemented(job, expected, doc, corpus):
    raise NotComputed(EVIDENCE)


ENTRIES = {
    "P12/working-evidence.json": not_implemented,
    "P12/working-state-evidence/boundaries.json": not_implemented,
    "P12/working-state-evidence/cases.json": not_implemented,
    "P12/working-state-evidence/controls.json": not_implemented,
    "P12/validation-delivery.json": validation_delivery,
    "P12/publication.json": publication,
    "P12/state-operations.json": state_operations,
    "P12/executables.json": executables,
    HANDOFF: handoff,
}
