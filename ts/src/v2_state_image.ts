// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 deterministic records and fixed-width state images: the closed P1 record decoder, the
//! pins that name state assets, and the validation of an image against its schema and layout.

import { isUtf8 } from "node:buffer";
import { contextHash } from "./v2_integrity.js";
import { FramingError, head } from "./v2_framing.js";

/** An invalid state field, record or image. */
export class InvalidState extends Error {
    constructor(message = "invalid state record") {
        super(message);
        this.name = "InvalidState";
    }
}

/** A definition that does not continue its admitted predecessor. */
export class InvalidContinuation extends InvalidState {
    constructor(message = "invalid continuation") {
        super(message);
        this.name = "InvalidContinuation";
    }
}

/** A migration record that does not bind the admitted predecessor pins. */
export class InvalidMigration extends InvalidState {
    constructor(message = "invalid migration") {
        super(message);
        this.name = "InvalidMigration";
    }
}

/** Layout arithmetic that leaves the unsigned 64-bit range (P12 section 1). */
export class StateOverflow extends InvalidState {
    constructor(message = "state layout arithmetic") {
        super(message);
        this.name = "StateOverflow";
    }
}

/** An operation outside the supported view. */
export class UnsupportedState extends Error {
    constructor(message: string) {
        super(message);
        this.name = "UnsupportedState";
    }
}

/** A page key that the caller does not hold: its bytes stay opaque and are never opened. */
export class OpaqueState extends Error {
    constructor(message = "opaque") {
        super(message);
        this.name = "OpaqueState";
    }
}

/** A working extent that is shorter than its layout needs. */
export class IncompleteState extends Error {
    constructor(message = "incomplete working extent") {
        super(message);
        this.name = "IncompleteState";
    }
}

/** A read, write or barrier of the host storage that failed. */
export class StorageError extends Error {
    constructor(message: string) {
        super(message);
        this.name = "StorageError";
    }
}

/** A refused charge: the resource and the total that the charge would have reached. */
export class StateCapacity extends Error {
    readonly resource: string;
    readonly requested: number;

    constructor(resource: string, requested: number) {
        super(`state capacity refused: ${resource} ${requested}`);
        this.name = "StateCapacity";
        this.resource = resource;
        this.requested = requested;
    }
}

/** A decoded P1 record: an unsigned or negative integer, bytes, text, a boolean or an array. */
export type Tree = bigint | Uint8Array | string | boolean | Tree[];

const MAX = (1n << 64n) - 1n;
const MAX_RECORD = 1 << 20;
const MAX_DEPTH = 32;

/** The list of a record that P12 section 1 limits to 4096 entries. */
export interface LimitedList {
    readonly resource: string;
    /** The member of the record that is the list; absent when the record itself is. */
    readonly member?: number;
}

export const FIELDS: LimitedList = { resource: "fields" };
export const PAGES: LimitedList = { resource: "pages", member: 7 };

export function require(
    condition: unknown,
    message?: string,
): asserts condition {
    if (!condition) throw new InvalidState(message);
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
    if (left.length !== right.length) return false;
    for (let index = 0; index < left.length; index++) {
        if (left[index] !== right[index]) return false;
    }
    return true;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(
        parts.reduce((sum, part) => sum + part.length, 0),
    );
    let at = 0;
    for (const part of parts) {
        out.set(part, at);
        at += part.length;
    }
    return out;
}

export function hexOf(bytes: Uint8Array): string {
    return Buffer.from(
        bytes.buffer,
        bytes.byteOffset,
        bytes.byteLength,
    ).toString("hex");
}

/** The BLAKE3 name of a unit, blob or value (P4 3). */
export function unitDigest(data: Uint8Array): Uint8Array {
    return contextHash("gts2 unit", data);
}

/** An unsigned integer of at most `maximum`, as a bigint. */
export function number(value: unknown, maximum: bigint = MAX): bigint {
    require(typeof value === "bigint" && value >= 0n && value <= maximum);
    return value;
}

/** An unsigned integer that fits an exact JavaScript number. */
export function safe(value: unknown): number {
    const n = number(value);
    require(n <= BigInt(Number.MAX_SAFE_INTEGER), "integer beyond exact range");
    return Number(n);
}

export function octets(value: unknown, size = 32): Uint8Array {
    require(value instanceof Uint8Array && value.length === size);
    return value;
}

export function label(value: unknown): string {
    require(
        typeof value === "string" &&
            value.length > 0 &&
            Buffer.byteLength(value) <= 255,
    );
    return value;
}

export function fields(value: unknown, size: number): Tree[] {
    require(Array.isArray(value) && value.length === size);
    return value as Tree[];
}

interface Cursor {
    offset: number;
}

function readHead(raw: Uint8Array, cursor: Cursor) {
    let value;
    try {
        value = head(raw, cursor.offset);
    } catch (error) {
        if (error instanceof FramingError) {
            throw new InvalidState("invalid P1 encoding");
        }
        throw error;
    }
    require(!value.indefinite && value.shortest, "invalid P1 encoding");
    cursor.offset = value.end;
    return value;
}

function item(raw: Uint8Array, cursor: Cursor, depth: number): Tree {
    require(depth <= MAX_DEPTH, "invalid P1 encoding");
    const first = cursor.offset;
    const value = readHead(raw, cursor);
    switch (value.major) {
        case 0:
            return value.value;
        case 1:
            return -1n - value.value;
        case 2:
        case 3: {
            const end = cursor.offset + Number(value.value);
            require(value.value <= BigInt(raw.length) &&
                end <= raw.length, "invalid P1 encoding");
            const body = raw.subarray(cursor.offset, end);
            cursor.offset = end;
            if (value.major === 2) return body.slice();
            require(isUtf8(body), "invalid P1 encoding");
            return new TextDecoder().decode(body);
        }
        case 4: {
            require(value.value <=
                BigInt(raw.length - cursor.offset), "invalid P1 encoding");
            const list: Tree[] = [];
            for (let i = 0n; i < value.value; i++) {
                list.push(item(raw, cursor, depth + 1));
            }
            return list;
        }
        case 7:
            require(raw[first] === 0xf4 || raw[first] === 0xf5);
            return raw[first] === 0xf5;
        default:
            throw new InvalidState("invalid P1 encoding");
    }
}

/** Judge the count of a limited list from its head, before any of its entries. */
function checkCount(raw: Uint8Array, { resource, member }: LimitedList): void {
    const cursor: Cursor = { offset: 0 };
    let list = readHead(raw, cursor);
    if (member !== undefined) {
        require(list.major === 4 && list.value > BigInt(member));
        for (let i = 0; i < member; i++) item(raw, cursor, 1);
        list = readHead(raw, cursor);
    }
    require(list.major === 4);
    within(resource, Number(list.value), 4096);
}

/**
 * Admit a complete P1 record without accepting CBOR tags, maps or trailing data.
 *
 * @param limited the list of the record that has a ceiling.
 * @throws InvalidState when the record is not a deterministic P1 array.
 * @throws StateCapacity when the record or that list exceeds its ceiling of P12 section 1.
 */
export function decodeRecord(raw: Uint8Array, limited?: LimitedList): Tree[] {
    require(raw.length > 0);
    within("record_bytes", raw.length, MAX_RECORD);
    if (limited !== undefined) checkCount(raw, limited);
    const cursor: Cursor = { offset: 0 };
    const value = item(raw, cursor, 0);
    require(cursor.offset === raw.length, "invalid P1 encoding");
    require(Array.isArray(value));
    return value;
}

/** A pin names a state asset by the digest and the size of its body (P12 section 3). */
export class Pin {
    readonly digest: Uint8Array;
    readonly size: number;
    readonly key: string;

    constructor(digest: Uint8Array, size: number) {
        this.digest = octets(digest);
        require(Number.isSafeInteger(size) && size >= 0);
        this.size = size;
        this.key = `${hexOf(digest)}/${size}`;
    }

    static parse(value: unknown): Pin {
        const [name, size] = fields(value, 2);
        const [algorithm, digest] = fields(name, 2);
        require(number(algorithm) === 1n);
        return new Pin(octets(digest), safe(size));
    }

    static of(body: Uint8Array): Pin {
        return new Pin(unitDigest(body), body.length);
    }

    equals(other: Pin): boolean {
        return this.key === other.key;
    }

    /** The record `[[1, digest], size]`. */
    record(): Tree {
        return [[1n, this.digest], BigInt(this.size)];
    }
}

/** Bound asset bodies by pin. */
export class Assets {
    readonly #items = new Map<string, { pin: Pin; body: Uint8Array }>();

    static from(entries: Iterable<[Pin, Uint8Array]>): Assets {
        const assets = new Assets();
        for (const [pin, body] of entries) assets.set(pin, body);
        return assets;
    }

    set(pin: Pin, body: Uint8Array): void {
        this.#items.set(pin.key, { pin, body });
    }

    get(pin: Pin): Uint8Array | undefined {
        return this.#items.get(pin.key)?.body;
    }

    has(pin: Pin): boolean {
        return this.#items.has(pin.key);
    }

    /** The asset of a pin, or an `InvalidState` for an unbound one. */
    need(pin: Pin): Uint8Array {
        const body = this.get(pin);
        if (body === undefined) throw new InvalidState("unbound state asset");
        return body;
    }

    get size(): number {
        return this.#items.size;
    }

    pins(): Pin[] {
        return [...this.#items.values()].map((entry) => entry.pin);
    }

    entries(): [Pin, Uint8Array][] {
        return [...this.#items.values()].map((e) => [e.pin, e.body]);
    }

    /** The digests of every bound asset, in hexadecimal. */
    digests(): Set<string> {
        return new Set(this.pins().map((pin) => hexOf(pin.digest)));
    }

    clone(): Assets {
        return Assets.from(this.entries());
    }
}

/** An option of P1: `[1]` for none, or `[2, value]`. */
function optional(value: unknown): Tree | null {
    if (Array.isArray(value) && value.length === 1) {
        number(value[0]);
        return null;
    }
    const [tag, body] = fields(value, 2);
    require(number(tag) === 2n && body !== null && body !== undefined);
    return body;
}

type Kind = "int" | "uint" | "enum" | "bytes" | "object";

function leToBigInt(raw: Uint8Array): bigint {
    let value = 0n;
    for (let index = raw.length - 1; index >= 0; index--) {
        value = (value << 8n) | BigInt(raw[index]);
    }
    return value;
}

/** One column of a state image: a fixed-width field of one or more elements. */
export class Field {
    constructor(
        readonly kind: Kind,
        readonly count: number,
        readonly start: number,
        readonly width: number,
        readonly stride: number,
        readonly presence: number | null,
        readonly low: bigint = 0n,
        readonly high: bigint = 0n,
        readonly codes: ReadonlySet<bigint> = new Set(),
    ) {}

    /** The bit address of an element. */
    address(index: number): number {
        require(Number.isInteger(index) && index >= 0 && index < this.count);
        return this.start + index * this.stride;
    }

    /** The value of an element, or `null` when its presence bit is clear. */
    decode(image: Uint8Array, index: number): bigint | Uint8Array | null {
        const start = this.address(index);
        const shift = start % 8;
        const raw = image.subarray(
            Math.floor(start / 8),
            Math.floor((start + this.width + 7) / 8),
        );
        let value: bigint | Uint8Array;
        if (this.kind === "bytes" || this.kind === "object") {
            value = raw;
        } else {
            value =
                (leToBigInt(raw) >> BigInt(shift)) &
                ((1n << BigInt(this.width)) - 1n);
            if (this.kind === "int" && value >> BigInt(this.width - 1)) {
                value -= 1n << BigInt(this.width);
            }
        }
        if (this.presence !== null) {
            const bit = this.presence + index;
            if (!(image[Math.floor(bit / 8)] & (1 << (bit % 8)))) {
                require(
                    value instanceof Uint8Array
                        ? !value.some((byte) => byte !== 0)
                        : value === 0n,
                );
                return null;
            }
        }
        if (typeof value === "bigint") {
            require(this.low <= value && value <= this.high);
            if (this.kind === "enum") require(this.codes.has(value));
        }
        return value;
    }
}

function parseField(
    schema: unknown,
    layout: unknown,
    asset: (pin: Pin) => Uint8Array,
): [number, Field] {
    const [key, name, unit, kind, count, low, high, dictionary] = fields(
        schema,
        8,
    );
    const [ident, start, width, stride, presenceRaw] = fields(layout, 5);
    require(
        number(key) === number(ident) && number(key) > 0n && number(count) > 0n,
    );
    label(name);
    label(unit);
    require(number(stride) >= number(width) && number(width) > 0n);
    number(start);
    const presenceValue = optional(presenceRaw);
    const presence =
        presenceValue === null ? null : Number(number(presenceValue));
    const lowValue = optional(low);
    const highValue = optional(high);
    const dictionaryValue = optional(dictionary);
    const startBits = Number(start);
    const widthBits = Number(width);
    const strideBits = Number(stride);
    const elements = Number(count);
    const id = safe(key);
    if (kind === "object" || kind === "bytes") {
        require(
            lowValue === null && highValue === null && dictionaryValue === null,
        );
        require(
            number(start) % 8n === 0n &&
                number(width) % 8n === 0n &&
                (number(count) === 1n || number(stride) % 8n === 0n),
        );
        require(kind === "object" ? widthBits === 256 : widthBits <= 65536 * 8);
        return [
            id,
            new Field(
                kind,
                elements,
                startBits,
                widthBits,
                strideBits,
                presence,
            ),
        ];
    }
    require(kind === "int" || kind === "uint" || kind === "enum");
    require(widthBits <= 64);
    const signed = kind === "int";
    const lower = bounded(octets(lowValue, 8), signed);
    const upper = bounded(octets(highValue, 8), signed);
    const bound = 1n << BigInt(widthBits - (signed ? 1 : 0));
    require((signed ? -bound : 0n) <= lower && lower <= upper && upper < bound);
    const codes = new Set<bigint>();
    if (kind === "enum") {
        const pairs = decodeRecord(asset(Pin.parse(dictionaryValue)));
        const names = new Set<string>();
        let last = -1n;
        for (const pair of pairs) {
            const [code, text] = fields(pair, 2);
            const value = number(code);
            require(last < value && lower <= value && value <= upper);
            require(!names.has(label(text)));
            last = value;
            names.add(text as string);
            codes.add(value);
        }
        require(codes.size > 0);
    } else {
        require(dictionaryValue === null);
    }
    return [
        id,
        new Field(
            kind,
            elements,
            startBits,
            widthBits,
            strideBits,
            presence,
            lower,
            upper,
            codes,
        ),
    ];
}

/** Refuse a count above a ceiling of P12 section 1 as a capacity. */
function within(resource: string, count: number, ceiling: number): void {
    if (count > ceiling) throw new StateCapacity(resource, count);
}

/**
 * The last value bit of a field whose records `parseField` admitted, in exact arithmetic.
 *
 * @throws StateOverflow when a value or presence position exceeds 64 unsigned bits.
 */
function lastBit(schema: unknown, layout: unknown): bigint {
    const steps = number(fields(schema, 8)[4]) - 1n;
    const [, start, width, stride, presence] = fields(layout, 5);
    const last = number(start) + steps * number(stride) + number(width) - 1n;
    const base = optional(presence);
    if (last > MAX || (base !== null && number(base) + steps > MAX)) {
        throw new StateOverflow();
    }
    return last;
}

function bounded(raw: Uint8Array, signed: boolean): bigint {
    const value = leToBigInt(raw);
    return signed ? BigInt.asIntN(64, value) : value;
}

/** Mark the bits `[first, end)` as used, requiring that none is used already. */
export function occupy(used: Uint8Array, first: number, end: number): void {
    require(first < end && end <= used.length * 8);
    for (
        let byte = Math.floor(first / 8);
        byte < Math.floor((end + 7) / 8);
        byte++
    ) {
        const lo = Math.max(0, first - byte * 8);
        const hi = Math.min(8, end - byte * 8);
        const mask = (1 << hi) - (1 << lo);
        require(!(used[byte] & mask));
        used[byte] |= mask;
    }
}

/** Charge `count` of a named resource to the pass. */
export type Debit = (resource: string, count: number) => void;

/**
 * Validate page boundaries, field values, presence and all unused bits of an image against its
 * schema and layout records.
 *
 * @throws InvalidState when any check fails.
 * @throws StateOverflow when layout arithmetic leaves the unsigned 64-bit range.
 * @throws StateCapacity when a count exceeds its ceiling or the elements exceed `maxElements`.
 */
export function validateImage(
    image: Uint8Array,
    pages: Tree,
    schema: Uint8Array,
    layout: Uint8Array,
    asset: (pin: Pin) => Uint8Array,
    objects: ReadonlySet<string>,
    maxElements: number,
    debit: Debit,
): Map<number, Field> {
    require(Array.isArray(pages) && pages.length > 0);
    within("pages", pages.length, 4096);
    const sizes = pages.map((n) => {
        require(number(n) > 0n);
        within("page_bytes", Number(n), 65536);
        return Number(n);
    });
    require(image.length === sizes.reduce((sum, n) => sum + n, 0));
    const limits: number[] = [];
    let total = 0;
    for (const n of sizes) {
        total += 8 * n;
        limits.push(total);
    }
    const definitions = decodeRecord(schema, FIELDS);
    const locations = decodeRecord(layout, FIELDS);
    require(definitions.length > 0 && definitions.length === locations.length);
    debit("fields", definitions.length);
    const used = new Uint8Array(image.length);
    const result = new Map<number, Field>();
    let last = 0;
    let remaining = maxElements;
    for (const [index, spec] of definitions.entries()) {
        const [key, field] = parseField(spec, locations[index], asset);
        require(key > last);
        last = key;
        result.set(key, field);
        require(
            lastBit(spec, locations[index]) < BigInt(limits[limits.length - 1]),
        );
        debit("field_elements", field.count);
        remaining -= field.count;
        if (remaining < 0) {
            throw new StateCapacity(
                "state field elements",
                maxElements - remaining,
            );
        }
        if (field.presence !== null) {
            occupy(used, field.presence, field.presence + field.count);
        }
        for (let i = 0; i < field.count; i++) {
            const start = field.address(i);
            const end = start + field.width;
            const page = limits.findIndex((limit) => limit > start);
            require(page >= 0 && end <= limits[page]);
            occupy(used, start, end);
            const value = field.decode(image, i);
            if (value !== null && field.kind === "object") {
                require(
                    value instanceof Uint8Array && objects.has(hexOf(value)),
                );
            }
        }
    }
    for (let i = 0; i < image.length; i++) {
        require((image[i] & ~used[i] & 0xff) === 0);
    }
    return result;
}
