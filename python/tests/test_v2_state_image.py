# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 layout arithmetic beyond 64 unsigned bits and the section 1 ceilings."""

import cbor2
import pytest

from gts.v2.state_image import InvalidState, StateOverflow, validate_image

TOP = (1 << 64) - 1
SCHEMA = [
    [1, "temperature", "0.1 Cel", "int", 32, -32768, 32767],
    [2, "exposure", "min", "uint", 32, 0, 65535],
]
PLACEMENT = [[1, 0, 16, 32, [2, 1024]], [2, 16, 16, 32, [1]]]


def bound(value):
    return [2, value.to_bytes(8, "little", signed=True)]


def validate(placement=PLACEMENT, pages=(64, 68), schema=SCHEMA):
    rows = [[*row[:5], *map(bound, row[5:]), [1]] for row in schema]
    return validate_image(
        bytes(sum(pages)),
        list(pages),
        cbor2.dumps(rows),
        cbor2.dumps(placement),
        lambda pin: b"",
        set(),
        max_elements=64,
        debit=lambda resource, count: None,
    )


def test_the_crate_layout_is_admitted():
    assert sorted(validate()) == [1, 2]


@pytest.mark.parametrize(
    "exposure",
    [
        pytest.param([2, 16, 16, TOP, [1]], id="stride"),
        pytest.param([2, TOP, 16, 32, [1]], id="start"),
        pytest.param([2, 16, 16, 32, [2, TOP]], id="presence"),
        pytest.param([2, TOP - 14 - 31 * 16, 16, 16, [1]], id="last bit"),
    ],
)
def test_layout_arithmetic_beyond_64_bits_is_an_overflow(exposure):
    with pytest.raises(StateOverflow):
        validate([PLACEMENT[0], exposure])


def test_a_last_bit_at_the_top_of_the_range_is_outside_the_extent():
    with pytest.raises(InvalidState) as error:
        validate([PLACEMENT[0], [2, TOP - 15 - 31 * 16, 16, 16, [1]]])
    assert type(error.value) is InvalidState


@pytest.mark.parametrize(
    ("changes", "refusal"),
    [
        ({"pages": (1,) * 4097}, ("pages", 4097)),
        ({"pages": (65537,)}, ("page_bytes", 65537)),
        (
            {"schema": SCHEMA[:1] * 4097, "placement": PLACEMENT[:1]},
            ("fields", 4097),
        ),
    ],
    ids=["pages", "page_bytes", "fields"],
)
def test_a_count_above_a_ceiling_is_a_capacity(changes, refusal):
    with pytest.raises(OverflowError) as error:
        validate(**changes)
    assert error.value.args == refusal
