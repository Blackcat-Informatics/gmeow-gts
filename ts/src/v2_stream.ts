// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The fields of a read with the access `forward` (P7 sections 3.7 and 3.8).
//!
//! SCOPE. A forward read runs the steps of the table STEPS BY ACCESS over the input read as a
//! stream. This module holds the rules of FIELDS BY ACCESS that the producer applies to the
//! `read_result` of the end-true stream point (3.7): `capacity.access` is `forward` and every
//! `content_digest` is `absent`, since a forward read forms no own fold and no fold of the file.
//! The pipeline that forms the rest of the result is the whole pipeline of `v2_read.ts`, run
//! without the labelling steps R15 and R18 (no tag 3, 4 or 6 debit, P7 2.2).
//!
//! NOT IMPLEMENTED. The stream read of 3.8 (the stream points at input points with `end` `false`,
//! the arrival listing, the kept prefixes of the resync scan, and the memory bounds of P7-57 and
//! P7-61) is not formed here. Every input outside the scope of the whole pipeline is refused by
//! the pipeline with a RangeError that names the feature, as for the access `whole`.

import { notImplemented } from "./v2_scope.js";
import type { ReadResult, SegmentResult } from "./v2_read_result.js";

/**
 * The `read_result` of a forward read: the result of the whole pipeline with the fields of
 * FIELDS BY ACCESS (3.7) applied. Every other field is returned as the pipeline forms it.
 *
 * @throws RangeError with the feature-refusal prefix when the file is a first-generation file,
 *   which the forward read of this producer does not form.
 */
export function forwardFields(result: ReadResult): ReadResult {
    const { file } = result;
    if (file.tag !== "second_generation") {
        throw notImplemented(
            "a forward read of a first-generation file (P7 3.8, the generation dispatch)",
        );
    }
    const segments: SegmentResult[] = file.segments.map((segment) => ({
        ...segment,
        contentDigest: undefined,
    }));
    return {
        ...result,
        capacity: { ...result.capacity, access: "forward" },
        file: {
            ...file,
            contentDigest: undefined,
            segments,
        },
    };
}
