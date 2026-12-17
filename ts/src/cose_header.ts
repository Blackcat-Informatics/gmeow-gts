// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
//
// Strict COSE protected-header reader shared by the Node and browser engines.
// It scans the raw bytes and imports nothing from the wire codec.

const MAX_DEPTH = 8;
/** Nesting the lenient scanner follows in unprotected values; deeper values fail closed. */
const MAX_LENIENT_DEPTH = 1024;
const MAX_INT = (1n << 63n) - 1n;
const UTF8 = new TextDecoder("utf-8", { fatal: true });

interface Head {
    major: number;
    info: number;
    arg: bigint;
    next: number;
}

/**
 * Read one item head at `pos`. Null for an indefinite length, a reserved
 * additional info, a truncated head, or an argument that is not in shortest form.
 */
function scanHead(buf: Uint8Array, pos: number): Head | null {
    if (pos >= buf.length) return null;
    const major = buf[pos] >> 5;
    const info = buf[pos] & 0x1f;
    if (info < 24) return { major, info, arg: BigInt(info), next: pos + 1 };
    if (info > 27) return null;
    const width = 1 << (info - 24);
    if (buf.length - pos - 1 < width) return null;
    let arg = 0n;
    for (let i = 0; i < width; i++)
        arg = (arg << 8n) | BigInt(buf[pos + 1 + i]);
    const minimum = [24n, 1n << 8n, 1n << 16n, 1n << 32n][info - 24];
    if (arg < minimum) return null;
    return { major, info, arg, next: pos + 1 + width };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
}

/**
 * Check one header item against the grammar; returns the position after it, or
 * null. `depth` is the level of this item if it is a container.
 */
function scanItem(
    buf: Uint8Array,
    pos: number,
    depth: number,
    isKey: boolean,
): number | null {
    const head = scanHead(buf, pos);
    if (head === null) return null;
    const { major, info, arg, next } = head;
    if (isKey && major !== 0 && major !== 1 && major !== 3) return null;
    switch (major) {
        case 0:
        case 1:
            // Integers lie in -2^63 .. 2^63-1.
            return arg <= MAX_INT ? next : null;
        case 2:
        case 3: {
            if (arg > BigInt(buf.length - next)) return null;
            const end = next + Number(arg);
            if (major === 3) {
                try {
                    UTF8.decode(buf.subarray(next, end));
                } catch {
                    return null;
                }
            }
            return end;
        }
        case 4:
        case 5: {
            if (depth > MAX_DEPTH) return null;
            let at = next;
            let previous: Uint8Array | null = null;
            for (let i = 0n; i < arg; i++) {
                if (major === 4) {
                    const after = scanItem(buf, at, depth + 1, false);
                    if (after === null) return null;
                    at = after;
                    continue;
                }
                const keyEnd = scanItem(buf, at, depth + 1, true);
                if (keyEnd === null) return null;
                const key = buf.subarray(at, keyEnd);
                // Strictly ascending bytewise: sorted, and no duplicate key.
                if (previous !== null && compareBytes(previous, key) >= 0) {
                    return null;
                }
                previous = key;
                const after = scanItem(buf, keyEnd, depth + 1, false);
                if (after === null) return null;
                at = after;
            }
            return at;
        }
        case 7:
            // null, true and false only.
            return info >= 20 && info <= 22 ? next : null;
        default:
            return null;
    }
}

/** The countersignature `[bstr, map, bstr]` at `pos`: the position after it, or null. */
function countersignature(
    buf: Uint8Array,
    pos: number,
    depth: number,
): number | null {
    const head = scanHead(buf, pos);
    if (head === null || head.major !== 4 || head.arg !== 3n) return null;
    let at = head.next;
    const majors: number[] = [];
    for (let i = 0; i < 3; i++) {
        const item = scanHead(buf, at);
        if (item === null) return null;
        majors.push(item.major);
        const after = scanItem(buf, at, depth + 1, false);
        if (after === null) return null;
        at = after;
    }
    return majors[0] === 2 && majors[1] === 5 && majors[2] === 2 ? at : null;
}

/** Whether `pos` holds a nonempty array of countersignature structures. */
function countersignatureList(buf: Uint8Array, pos: number): boolean {
    const head = scanHead(buf, pos);
    if (head === null || head.major !== 4 || head.arg === 0n) return false;
    let at = head.next;
    for (let i = 0n; i < head.arg; i++) {
        const after = countersignature(buf, at, 3);
        if (after === null) return false;
        at = after;
    }
    return true;
}

/** Whether `pos` holds a nonempty array whose items are labels: an integer or a text string. */
function labelsArray(buf: Uint8Array, pos: number): boolean {
    const head = scanHead(buf, pos);
    if (head === null || head.major !== 4 || head.arg === 0n) return false;
    let at = head.next;
    for (let i = 0n; i < head.arg; i++) {
        const item = scanHead(buf, at);
        if (
            item === null ||
            (item.major !== 0 && item.major !== 1 && item.major !== 3)
        ) {
            return false;
        }
        const after = scanItem(buf, at, 3, false);
        if (after === null) return false;
        at = after;
    }
    return true;
}

/** Whether the value at `pos` has the type that the registered header `label` requires (S1 §9.2). */
function registeredValueTyped(
    buf: Uint8Array,
    label: bigint,
    pos: number,
): boolean {
    const head = scanHead(buf, pos);
    if (head === null) return false;
    switch (label) {
        case 2n:
            return labelsArray(buf, pos);
        case 3n:
            return head.major === 0 || head.major === 3;
        case 4n:
        case 5n:
        case 6n:
            return head.major === 2;
        case 7n:
            return (
                countersignature(buf, pos, 2) !== null ||
                countersignatureList(buf, pos)
            );
        default:
            return true;
    }
}

/**
 * Check the registered labels of the header map's `count` entries, starting at
 * `start`, at the top level of the map only (S1 §9.2). Nested maps are not checked.
 */
function registeredParametersTyped(
    prot: Uint8Array,
    count: bigint,
    start: number,
): boolean {
    let at = start;
    for (let i = 0n; i < count; i++) {
        const keyEnd = scanItem(prot, at, 2, true);
        if (keyEnd === null) return false;
        const valueEnd = scanItem(prot, keyEnd, 2, false);
        if (valueEnd === null) return false;
        const key = scanHead(prot, at);
        if (
            key !== null &&
            key.major === 0 &&
            !registeredValueTyped(prot, key.arg, keyEnd)
        ) {
            return false;
        }
        at = valueEnd;
    }
    return true;
}

/**
 * The `alg` (label 1) of a protected header (RFC 9052 §3.1).
 *
 * The protected header is a byte string whose content is deterministically
 * encoded CBOR (definite lengths, shortest-form integers and lengths, map keys in
 * bytewise order of their encodings, no duplicate keys, no trailing bytes)
 * consisting of exactly one map. Every map key, at any depth, is an integer or a
 * text string. Every value, at any depth, is an integer, a byte string, a text
 * string, an array, a map, null, true or false. Every integer, key or value, lies
 * in the range -2^63 to 2^63-1 inclusive. Text strings are valid UTF-8. Nesting
 * is at most 8 levels deep, counting the header map itself as level 1. The map
 * contains the integer key 1, whose value is an integer or a text string. A
 * header that does not meet all of this is malformed and the signature is
 * invalid.
 *
 * Enforced by scanning the raw bytes (`scanItem`), so no decoder behaviour is
 * involved. Returns null if the header is malformed or declares no algorithm.
 */
export function declaredAlgorithm(
    prot: Uint8Array,
): number | bigint | string | null {
    try {
        if (prot.length === 0 || prot[0] >> 5 !== 5) return null;
        if (scanItem(prot, 0, 1, false) !== prot.length) return null;
        const root = scanHead(prot, 0);
        if (root === null) return null;
        if (!registeredParametersTyped(prot, root.arg, root.next)) return null;
        let at = root.next;
        for (let i = 0n; i < root.arg; i++) {
            const keyEnd = scanItem(prot, at, 2, true);
            if (keyEnd === null) return null;
            const valueEnd = scanItem(prot, keyEnd, 2, false);
            if (valueEnd === null) return null;
            if (sameBytes(prot.subarray(at, keyEnd), Uint8Array.of(1))) {
                const value = scanHead(prot, keyEnd);
                if (value === null) return null;
                let result: bigint;
                if (value.major === 0) result = value.arg;
                else if (value.major === 1) result = -1n - value.arg;
                else if (value.major === 3) {
                    return UTF8.decode(prot.subarray(value.next, valueEnd));
                } else return null;
                const asNumber = Number(result);
                return Number.isSafeInteger(asNumber) ? asNumber : result;
            }
            at = valueEnd;
        }
        return null;
    } catch {
        return null;
    }
}

function isBytes(value: unknown): boolean {
    return value instanceof Uint8Array;
}

function isCountersignature(value: unknown): boolean {
    return (
        Array.isArray(value) &&
        value.length === 3 &&
        isBytes(value[0]) &&
        value[1] instanceof Map &&
        isBytes(value[2])
    );
}

/**
 * Whether a decoded unprotected header map keeps the registered parameter types
 * (S1 §9.2): label 2 is absent (protected map only), label 3 is a text string
 * or an unsigned integer, labels 4, 5 and 6 are byte strings and label 7 is a
 * countersignature structure or a nonempty array of them.
 */
export function unprotectedParametersTyped(
    header: Map<unknown, unknown>,
    cose: Uint8Array,
): boolean {
    if (header.has(2)) return false;
    if (header.has(3)) {
        const contentType = header.get(3);
        const unsigned =
            (typeof contentType === "number" &&
                Number.isInteger(contentType) &&
                contentType >= 0) ||
            (typeof contentType === "bigint" && contentType >= 0n);
        if (typeof contentType !== "string" && !unsigned) return false;
        // The encoded item type is what the label rule judges: a decoder turns a float
        // 0.0 into the number 0, and a tag-2 bignum into a bigint. Only an untagged
        // text string or unsigned integer is accepted.
        if (labelThreeTyped(cose) !== true) return false;
    }
    for (const label of [4, 5, 6]) {
        if (header.has(label) && !isBytes(header.get(label))) return false;
    }
    if (!header.has(7)) return true;
    const counter = header.get(7);
    return (
        isCountersignature(counter) ||
        (Array.isArray(counter) &&
            counter.length > 0 &&
            counter.every(isCountersignature))
    );
}

/** One item's end offset, tolerating any well-formed encoding; null if truncated or nested past MAX_LENIENT_DEPTH levels. */
function skipLenient(
    buf: Uint8Array,
    pos: number,
    depth: number,
): number | null {
    if (depth > MAX_LENIENT_DEPTH) return null;
    const children = childrenLenient(buf, pos, depth);
    return children === null ? null : children[children.length - 1];
}

/**
 * The start offsets of an item's children followed by the item's end offset.
 * A scalar has no children. Accepts indefinite lengths and non-shortest heads:
 * the unprotected map has no deterministic-encoding requirement (S1 §9.2).
 */
function childrenLenient(
    buf: Uint8Array,
    pos: number,
    depth: number,
): number[] | null {
    if (pos >= buf.length) return null;
    const major = buf[pos] >> 5;
    const info = buf[pos] & 0x1f;
    let at = pos + 1;
    let arg = BigInt(info);
    if (info >= 24 && info <= 27) {
        const width = 1 << (info - 24);
        if (buf.length - at < width) return null;
        arg = 0n;
        for (let i = 0; i < width; i++) arg = (arg << 8n) | BigInt(buf[at + i]);
        at += width;
    } else if (info > 27 && !(info === 31 && major >= 2 && major <= 5)) {
        return null;
    }
    const indefinite = info === 31;
    if (major === 0 || major === 1 || major === 7) {
        return indefinite ? null : [at];
    }
    if (major === 6) {
        const inner = skipLenient(buf, at, depth + 1);
        return inner === null ? null : [at, inner];
    }
    if (major === 2 || major === 3) {
        if (!indefinite) {
            if (arg > BigInt(buf.length - at)) return null;
            return [at + Number(arg)];
        }
        for (;;) {
            if (at >= buf.length) return null;
            if (buf[at] === 0xff) return [at + 1];
            const chunk = skipLenient(buf, at, depth + 1);
            if (chunk === null) return null;
            at = chunk;
        }
    }
    const starts: number[] = [];
    const total = major === 5 ? 2n : 1n;
    if (!indefinite) {
        if (arg * total > BigInt(buf.length - at)) return null;
        for (let i = 0n; i < arg * total; i++) {
            starts.push(at);
            const end = skipLenient(buf, at, depth + 1);
            if (end === null) return null;
            at = end;
        }
        starts.push(at);
        return starts;
    }
    for (;;) {
        if (at >= buf.length) return null;
        if (buf[at] === 0xff) {
            starts.push(at + 1);
            return starts;
        }
        starts.push(at);
        const end = skipLenient(buf, at, depth + 1);
        if (end === null) return null;
        at = end;
    }
}

/** Skip tag heads; the offset of the first non-tag item. */
function peelTags(buf: Uint8Array, pos: number): number | null {
    let at = pos;
    while (at < buf.length && buf[at] >> 5 === 6) {
        const kids = childrenLenient(buf, at, 0);
        if (kids === null) return null;
        at = kids[0];
    }
    return at < buf.length ? at : null;
}

/**
 * Whether the last label-3 entry of the unprotected map of a COSE_Sign1 is an untagged CBOR
 * text string (major 3) or unsigned integer (major 0), judged on the encoded item. Returns
 * null when the scan cannot classify the map or the entry (malformed or too deep); the caller
 * rejects the header then, so a scan failure never reads as a valid type.
 */
function labelThreeTyped(cose: Uint8Array): boolean | null {
    const body = peelTags(cose, 0);
    if (body === null) return null;
    const items = childrenLenient(cose, body, 0);
    if (items === null || items.length < 3) return null;
    const entries = childrenLenient(cose, items[1], 0);
    if (entries === null) return null;
    let value: number | null = null;
    for (let i = 0; i + 1 < entries.length - 1; i += 2) {
        const key = peelTags(cose, entries[i]);
        if (key === null) return null;
        if (cose[key] >> 5 !== 0) continue;
        const head = childrenLenient(cose, key, 0);
        if (head === null) return null;
        const width = cose[key] & 0x1f;
        let label = BigInt(width);
        if (width >= 24 && width <= 27) {
            label = 0n;
            for (let j = key + 1; j < head[0]; j++)
                label = (label << 8n) | BigInt(cose[j]);
        }
        if (label === 3n) value = entries[i + 1];
    }
    if (value === null) return true;
    if (value >= cose.length) return null;
    const major = cose[value] >> 5;
    return major === 0 || major === 3;
}
