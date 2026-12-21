# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compute the P10, P11 and P12 operation observations with the Python implementation.

Each family module lists the description files it handles in `ENTRIES`, a mapping from the
manifest path of a description to a function

    compute(job, expected, doc, corpus) -> dict

where `job` and `expected` are the plan entries of one job (`scripts/check_v2_conformance.py`),
`doc` is the parsed description file and `corpus` resolves authenticated input bytes. The
function returns the observed value of every field of `job["fields"]`, and no other field,
computed through the public functions of the `gts` package. The expected values of the job are
never read for the answer; they are given only to select the case shape.

A job whose fields the implementation cannot compute raises `NotComputed` with the reason. The
job then has no observation and the table reports it as not run.
"""


class NotComputed(Exception):
    """The Python implementation has no function that computes this job's fields."""


def registry():
    """Return the mapping of description path to compute function over all families."""
    from . import p10_a, p10_b, p11, p12

    entries = {}
    for module in (p10_a, p10_b, p11, p12):
        overlap = entries.keys() & module.ENTRIES.keys()
        if overlap:
            raise ValueError(f"description handled twice: {sorted(overlap)[0]}")
        entries.update(module.ENTRIES)
    return entries
