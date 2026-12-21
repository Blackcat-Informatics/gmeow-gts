// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json.Nodes;
using Gmeow.Gts;

// Runs the shared v2 read vectors of a work list through the C ABI reader.
//
// usage: Gmeow.Gts.Observer WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]
//
// The work list is the one scripts/v2_read_work.py writes: six tab-separated fields per job, the
// job identifier, the suite digest, the input digest, the input path, the read declaration and the
// flag `profile`, which is empty for a job that asks for no profile report. A row whose flag is
// `profile` also carries `result`: each failed profile check of the read, with the sum of the
// counts of its `profile_violation` findings, in ascending check order. Run through
// scripts/count_ts_reads.py's comparison, which is the consumer of the observations.
internal static class Program
{
    // The finding code `profile_violation` (P2 section 6.1) and the profile subject kind (P2 section 6.1).
    private const ulong ProfileViolation = 46;
    private const ulong ProfileSubject = 4;

    // The marker of a present option `[2, value]`; an absent option is `[1]`.
    private const ulong PresentMarker = 2;

    private static int Main(string[] args)
    {
        if (args.Length != 2 && args.Length != 4)
        {
            Console.Error.WriteLine(
                "usage: Gmeow.Gts.Observer WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]");
            return 2;
        }

        try
        {
            var body = new StringBuilder();
            string[] lines = File.ReadAllLines(args[0], Encoding.UTF8);
            for (int number = 1; number <= lines.Length; number++)
            {
                string line = lines[number - 1];
                if (line.Length == 0)
                {
                    continue;
                }
                string[] fields = line.Split('\t');
                if (fields.Length != 6)
                {
                    throw new InvalidDataException($"work line {number}: bad field count");
                }
                body.Append(Observe(fields).ToJsonString()).Append('\n');
            }
            File.WriteAllText(args[1], body.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (args.Length == 4)
            {
                var compacted = new StringBuilder();
                string[] jobs = File.ReadAllLines(args[2], Encoding.UTF8);
                for (int number = 1; number <= jobs.Length; number++)
                {
                    string line = jobs[number - 1];
                    if (line.Length == 0)
                    {
                        continue;
                    }
                    string[] fields = line.Split('\t');
                    if (fields.Length != 5)
                    {
                        throw new InvalidDataException($"compaction line {number}: bad field count");
                    }
                    compacted.Append(Compact(fields).ToJsonString()).Append('\n');
                }
                File.WriteAllText(args[3], compacted.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
        }
        catch (IOException error)
        {
            return Fail(error);
        }
        catch (UnauthorizedAccessException error)
        {
            return Fail(error);
        }
        catch (ArgumentException error)
        {
            return Fail(error);
        }
        catch (NotSupportedException error)
        {
            return Fail(error);
        }
        catch (InvalidDataException error)
        {
            return Fail(error);
        }

        return 0;
    }

    // Reports a failure of the work list or the output file, and returns the exit status.
    private static int Fail(Exception error)
    {
        Console.Error.WriteLine(error);
        return 1;
    }

    // Reads one work-list line and returns its observation. A failed read is an observation with
    // the error code of the C ABI, as the other observers record it.
    private static JsonObject Observe(string[] fields)
    {
        var row = new JsonObject
        {
            ["id"] = fields[0],
            ["suite_sha256"] = fields[1],
            ["input_sha256"] = fields[2],
        };

        byte[] data;
        try
        {
            data = File.ReadAllBytes(fields[3]);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            row["error"] = "io: " + error.Message;
            return row;
        }

        try
        {
            byte[] readResult = Gts.V2ReadResult(data, fields[4]);
            if (fields[5] == "profile")
            {
                row["result"] = ProfileReport(readResult);
            }
            row["read_result"] = Convert.ToHexString(readResult).ToLowerInvariant();
        }
        catch (GtsException error)
        {
            row["error"] = error.Code;
        }
        return row;
    }

    // Compacts one compaction-list line (id, suite digest, output digest, input path, declaration)
    // and returns its observation: the canonical file in lowercase hex, or the C ABI error code.
    private static JsonObject Compact(string[] fields)
    {
        var row = new JsonObject { ["id"] = fields[0] };
        try
        {
            row["output"] = Convert.ToHexString(Gts.V2Compact(File.ReadAllBytes(fields[3]), fields[4])).ToLowerInvariant();
        }
        catch (GtsException error)
        {
            row["error"] = error.Code;
        }
        return row;
    }

    // The profile report of a read result: each failed check and its summed count, in ascending
    // check order, with no core findings.
    private static JsonObject ProfileReport(byte[] readResult)
    {
        var failed = new SortedDictionary<ulong, ulong>();
        Item root = Decode(readResult);
        Collect(root, failed);

        var profile = new JsonArray();
        foreach (KeyValuePair<ulong, ulong> entry in failed)
        {
            profile.Add(new JsonArray(JsonValue.Create(entry.Key), JsonValue.Create(entry.Value)));
        }
        return new JsonObject
        {
            ["profile"] = profile,
            ["core"] = new JsonArray(),
        };
    }

    // Adds the count of every `profile_violation` finding under `item` to its check.
    private static void Collect(Item item, SortedDictionary<ulong, ulong> failed)
    {
        if (item.Major == Major.Array && Violation(item.Items) is { } finding)
        {
            failed[finding.Check] = (failed.TryGetValue(finding.Check, out ulong total) ? total : 0) + finding.Count;
        }
        foreach (Item child in item.Items)
        {
            Collect(child, failed);
        }
    }

    // The check and count of a `profile_violation` finding, or null for any other array. A finding
    // is the seven-item array [46, option, option, subject, option, option, option], whose subject
    // is the option [4, profile, option(check)] and whose last item is the option of its count, which
    // counts as zero when absent.
    private static (ulong Check, ulong Count)? Violation(List<Item> items)
    {
        if (items.Count != 7 || !IsUnsigned(items[0], ProfileViolation))
        {
            return null;
        }
        Item? subject = Present(items[2]);
        if (subject is not { Major: Major.Array, Items.Count: 3 } || !IsUnsigned(subject.Items[0], ProfileSubject))
        {
            return null;
        }
        Item? check = Present(subject.Items[2]);
        if (check is null || !IsInteger(check))
        {
            throw new InvalidDataException("profile_violation without a check");
        }
        Item? count = Present(items[6]);
        return (Unsigned(check), count is not null && IsInteger(count) ? Unsigned(count) : 0);
    }

    // The value of a present option [2, value], or null for an absent option [1] or any other item.
    private static Item? Present(Item option)
    {
        if (option.Major != Major.Array)
        {
            return null;
        }
        return option.Items.Count == 2 && IsUnsigned(option.Items[0], PresentMarker) ? option.Items[1] : null;
    }

    private static bool IsUnsigned(Item item, ulong value) => item.Major == Major.Unsigned && item.Argument == value;

    private static bool IsInteger(Item item) => item.Major is Major.Unsigned or Major.Negative;

    // The value of a non-negative integer item; a negative integer is refused.
    private static ulong Unsigned(Item item)
    {
        if (item.Major != Major.Unsigned)
        {
            throw new InvalidDataException("profile_violation with a negative check or count");
        }
        return item.Argument;
    }

    // A decoded CBOR item, kept as its major type, its argument and its nested items. An array holds
    // its elements, a map holds its keys and values in order, and a tag holds its tagged item.
    private enum Major
    {
        Unsigned,
        Negative,
        Other,
        Array,
        Map,
        Tag,
    }

    private sealed class Item
    {
        public Major Major { get; init; }
        public ulong Argument { get; init; }
        public List<Item> Items { get; } = new();
    }

    // Decodes one deterministic CBOR item that spans the whole of `bytes`.
    private static Item Decode(byte[] bytes)
    {
        int at = 0;
        Item root = Decode(bytes, ref at, 0);
        if (at != bytes.Length)
        {
            throw new InvalidDataException("read_result holds bytes after its CBOR item");
        }
        return root;
    }

    private static Item Decode(byte[] bytes, ref int at, int depth)
    {
        if (depth > 64 || at >= bytes.Length)
        {
            throw new InvalidDataException("read_result is not well-formed CBOR");
        }
        byte head = bytes[at++];
        int major = head >> 5;
        int info = head & 0x1f;
        ulong argument = (ulong)info;
        if (info is >= 24 and <= 27)
        {
            int width = 1 << (info - 24);
            if (bytes.Length - at < width)
            {
                throw new InvalidDataException("read_result is not well-formed CBOR");
            }
            argument = 0;
            for (int n = 0; n < width; n++)
            {
                argument = (argument << 8) | bytes[at++];
            }
        }
        else if (info > 27)
        {
            throw new InvalidDataException("read_result is not deterministic CBOR");
        }

        switch (major)
        {
            case 0:
                return new Item { Major = Major.Unsigned, Argument = argument };
            case 1:
                return new Item { Major = Major.Negative, Argument = argument };
            case 2:
            case 3:
                if ((ulong)(bytes.Length - at) < argument)
                {
                    throw new InvalidDataException("read_result is not well-formed CBOR");
                }
                at += (int)argument;
                return new Item { Major = Major.Other };
            case 4:
            {
                // Every item spans at least one byte, so a count beyond the remaining bytes is malformed.
                if (argument > (ulong)(bytes.Length - at))
                {
                    throw new InvalidDataException("read_result is not well-formed CBOR");
                }
                var array = new Item { Major = Major.Array, Argument = argument };
                for (ulong n = 0; n < argument; n++)
                {
                    array.Items.Add(Decode(bytes, ref at, depth + 1));
                }
                return array;
            }
            case 5:
            {
                if (argument > (ulong)(bytes.Length - at))
                {
                    throw new InvalidDataException("read_result is not well-formed CBOR");
                }
                var map = new Item { Major = Major.Map, Argument = argument };
                for (ulong n = 0; n < argument * 2; n++)
                {
                    map.Items.Add(Decode(bytes, ref at, depth + 1));
                }
                return map;
            }
            case 6:
            {
                var tag = new Item { Major = Major.Tag, Argument = argument };
                tag.Items.Add(Decode(bytes, ref at, depth + 1));
                return tag;
            }
            default:
                return new Item { Major = Major.Other, Argument = argument };
        }
    }
}
