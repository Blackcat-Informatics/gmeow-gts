// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Runs the shared v2 read vectors of a work list through the Swift C ABI wrapper.
//
// usage: GmeowGTSObserveReads WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]
//
// The work list is the one scripts/v2_read_work.py writes. Each line is read by v2ReadResult under
// its declaration. A row whose sixth field is "profile" also carries "result": each failed profile
// check of the read, with the sum of the counts of its profile_violation findings, in ascending
// check order. The observations are JSON lines in the format scripts/count_ts_reads.py compares.
//
// With the two further arguments, each line of the compaction list (id, suite digest, output digest,
// input path, declaration) is compacted by v2Compact and written as {"id", "output"} (lowercase hex)
// or {"id", "error"} (the C ABI error code), in list order.

import Foundation
import GmeowGTS

// The code of the finding profile_violation (P2 section 6.1).
let profileViolation: UInt64 = 46
// The subject kind of a profile (P2 section 6.1).
let profileSubject: UInt64 = 4
// The option item that marks a present option, [2, value].
let presentOption: UInt64 = 2

struct ObserveError: Error, CustomStringConvertible {
    let description: String
}

/// The part of a CBOR item the profile report reads. Integers beyond 2^53 are `.big`.
indirect enum Item {
    case integer(Int64)
    case big
    case array([Item])
    case map([(Item, Item)])
    case tag(Item)
    case other
}

/// A cursor over the CBOR bytes of a read result.
struct Decoder {
    let bytes: [UInt8]
    var position = 0

    init(_ data: Data) {
        bytes = [UInt8](data)
    }

    mutating func argument(_ info: UInt8) throws -> UInt64 {
        if info < 24 {
            return UInt64(info)
        }
        guard (24...27).contains(info) else {
            throw ObserveError(description: "CBOR: unsupported additional information \(info)")
        }
        let size = 1 << Int(info - 24)
        guard position + size <= bytes.count else {
            throw ObserveError(description: "CBOR: truncated argument")
        }
        var value: UInt64 = 0
        for _ in 0..<size {
            value = value << 8 | UInt64(bytes[position])
            position += 1
        }
        return value
    }

    /// A length argument that must fit the bytes that remain.
    mutating func length(_ info: UInt8) throws -> Int {
        let value = try argument(info)
        guard value <= UInt64(bytes.count) else {
            throw ObserveError(description: "CBOR: length exceeds the input")
        }
        return Int(value)
    }

    mutating func item() throws -> Item {
        guard position < bytes.count else {
            throw ObserveError(description: "CBOR: truncated item")
        }
        let initial = bytes[position]
        position += 1
        let major = initial >> 5
        let info = initial & 31
        switch major {
        case 0:
            let value = try argument(info)
            return value >= 1 << 53 ? .big : .integer(Int64(value))
        case 1:
            let value = try argument(info)
            return value >= 1 << 53 ? .big : .integer(-1 - Int64(value))
        case 2, 3:
            let count = try length(info)
            guard position + count <= bytes.count else {
                throw ObserveError(description: "CBOR: truncated string")
            }
            position += count
            return .other
        case 4:
            let count = try length(info)
            var items: [Item] = []
            for _ in 0..<count {
                items.append(try item())
            }
            return .array(items)
        case 5:
            let count = try length(info)
            var pairs: [(Item, Item)] = []
            for _ in 0..<count {
                let key = try item()
                pairs.append((key, try item()))
            }
            return .map(pairs)
        case 6:
            _ = try argument(info)
            return .tag(try item())
        default:
            _ = try argument(info)
            return .other
        }
    }
}

func integer(_ item: Item) -> Int64? {
    if case let .integer(value) = item {
        return value
    }
    return nil
}

/// The value of a present option [2, value], or nil for an absent option [1] or a malformed one.
func present(_ option: Item) -> Item? {
    if case let .array(items) = option, items.count == 2, integer(items[0]) == Int64(presentOption) {
        return items[1]
    }
    return nil
}

/// The check and count of a profile_violation finding, or nil for any other array. A finding is
/// [46, option, option, subject, option, option, option(count)], and a profile subject is
/// [4, profile, option(check)].
func violation(_ items: [Item]) throws -> (check: Int64, count: Int64)? {
    guard items.count == 7, integer(items[0]) == Int64(profileViolation) else {
        return nil
    }
    guard let subject = present(items[2]), case let .array(parts) = subject, parts.count == 3,
        integer(parts[0]) == Int64(profileSubject)
    else {
        return nil
    }
    guard let checkItem = present(parts[2]), let check = integer(checkItem) else {
        throw ObserveError(description: "profile_violation without a check")
    }
    var count: Int64 = 0
    if let countItem = present(items[6]) {
        if case .big = countItem {
            throw ObserveError(description: "profile_violation with a count outside the exact integer range")
        }
        count = integer(countItem) ?? 0
    }
    guard check >= 0, count >= 0 else {
        throw ObserveError(description: "profile_violation with a negative check or count")
    }
    return (check, count)
}

/// The check and count of every profile_violation finding under `item`.
func collect(_ item: Item) throws -> [(check: Int64, count: Int64)] {
    switch item {
    case let .array(items):
        var found = try violation(items).map { [$0] } ?? []
        for child in items {
            found += try collect(child)
        }
        return found
    case let .map(pairs):
        var found: [(check: Int64, count: Int64)] = []
        for (key, value) in pairs {
            found += try collect(key)
            found += try collect(value)
        }
        return found
    case let .tag(inner):
        return try collect(inner)
    default:
        return []
    }
}

/// The profile report of a read result, encoded as a JSON object.
func profileReport(_ readResult: Data) throws -> String {
    var decoder = Decoder(readResult)
    let root = try decoder.item()
    guard decoder.position == decoder.bytes.count else {
        throw ObserveError(description: "CBOR: trailing bytes after the read result")
    }
    var failed: [Int64: Int64] = [:]
    for found in try collect(root) {
        failed[found.check, default: 0] += found.count
    }
    let entries = failed.keys.sorted().map { "[\($0),\(failed[$0]!)]" }
    return "{\"profile\":[" + entries.joined(separator: ",") + "],\"core\":[]}"
}

func jsonString(_ text: String) -> String {
    var out = "\""
    for scalar in text.unicodeScalars {
        switch scalar {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        default:
            if scalar.value < 0x20 {
                out += String(format: "\\u%04x", scalar.value)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
    }
    return out + "\""
}

let hexDigits = Array("0123456789abcdef".utf8)

func hex(_ data: Data) -> String {
    var out: [UInt8] = []
    out.reserveCapacity(data.count * 2)
    for byte in data {
        out.append(hexDigits[Int(byte >> 4)])
        out.append(hexDigits[Int(byte & 15)])
    }
    return String(decoding: out, as: UTF8.self)
}

/// Reads one work-list row and returns its observation as a JSON object.
func observation(_ fields: [String]) throws -> String {
    var parts = [
        "\"id\":" + jsonString(fields[0]),
        "\"suite_sha256\":" + jsonString(fields[1]),
        "\"input_sha256\":" + jsonString(fields[2]),
    ]
    guard let data = FileManager.default.contents(atPath: fields[3]) else {
        parts.append("\"error\":" + jsonString("io: cannot read \(fields[3])"))
        return "{" + parts.joined(separator: ",") + "}"
    }
    let readResult: Data
    do {
        readResult = try GTS.v2ReadResult(data, declaration: fields[4])
    } catch let error as GtsError {
        // A structured C ABI failure is an observation; anything else is a defect in this runner.
        parts.append("\"error\":" + jsonString(error.code))
        return "{" + parts.joined(separator: ",") + "}"
    }
    if fields[5] == "profile" {
        parts.append("\"result\":" + (try profileReport(readResult)))
    }
    parts.append("\"read_result\":" + jsonString(hex(readResult)))
    return "{" + parts.joined(separator: ",") + "}"
}

/// The non-empty tab-separated rows of a list file, each with `count` fields.
func rows(_ path: String, count: Int) throws -> [[String]] {
    guard let work = FileManager.default.contents(atPath: path),
        let text = String(data: work, encoding: .utf8)
    else {
        throw ObserveError(description: "cannot read the list \(path)")
    }
    var result: [[String]] = []
    for (index, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
        if line.isEmpty {
            continue
        }
        let fields = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard fields.count == count else {
            throw ObserveError(description: "\(path) line \(index + 1): bad field count")
        }
        result.append(fields)
    }
    return result
}

/// Compacts one compaction-list row and returns its result as a JSON object.
func compaction(_ fields: [String]) throws -> String {
    let id = "\"id\":" + jsonString(fields[0])
    guard let data = FileManager.default.contents(atPath: fields[3]) else {
        return "{" + id + ",\"error\":" + jsonString("io: cannot read \(fields[3])") + "}"
    }
    do {
        let output = try GTS.v2Compact(data, declaration: fields[4])
        return "{" + id + ",\"output\":" + jsonString(hex(output)) + "}"
    } catch let error as GtsError {
        return "{" + id + ",\"error\":" + jsonString(error.code) + "}"
    }
}

func run() throws {
    let arguments = CommandLine.arguments
    guard arguments.count == 3 || arguments.count == 5 else {
        FileHandle.standardError.write(
            Data("usage: GmeowGTSObserveReads WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]\n".utf8))
        exit(2)
    }
    var lines: [String] = []
    for fields in try rows(arguments[1], count: 6) {
        lines.append(try observation(fields))
    }
    try (lines.joined(separator: "\n") + "\n").write(toFile: arguments[2], atomically: true, encoding: .utf8)
    if arguments.count == 5 {
        var jobs: [String] = []
        for fields in try rows(arguments[3], count: 5) {
            jobs.append(try compaction(fields))
        }
        try (jobs.joined(separator: "\n") + "\n").write(toFile: arguments[4], atomically: true, encoding: .utf8)
    }
}

do {
    try run()
} catch {
    FileHandle.standardError.write(Data("observe_reads: \(error)\n".utf8))
    exit(1)
}
