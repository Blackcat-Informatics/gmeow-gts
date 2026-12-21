<?php
// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Runs the shared v2 read vectors of a work list through the C ABI reader.
//
// usage: php -d ffi.enable=1 php/tools/observe_reads.php WORK_TSV OBSERVATIONS_JSONL
//            [COMPACT_TSV COMPACTIONS_JSONL]
//
// The work list is the one scripts/v2_read_work.py writes. Each line is read by
// gts_v2_read_result under its declaration. A row whose sixth field is `profile` also carries
// `result`: each failed profile check of the read, with the sum of the counts of its
// `profile_violation` findings, in ascending check order. The observations are written as JSON
// lines in the format scripts/count_ts_reads.py compares.
//
// The optional compaction list is the compact.tsv of the same script. Each line is compacted by
// gts_v2_compact under its declaration, and the observation carries the canonical file as
// `output` (hex), or the error code as `error`.

declare(strict_types=1);

use Gmeow\Gts\Gts;
use Gmeow\Gts\GtsException;

require __DIR__ . '/../tests/autoload.php';

/** The code of the finding `profile_violation` (P2 section 6.1). */
const PROFILE_VIOLATION = 46;
/** The subject kind of a profile (P2 section 6.1). */
const PROFILE_SUBJECT = 4;
/** The item that marks an absent option, and the item that marks a present one. */
const ABSENT = 1;
const PRESENT = 2;

/** A CBOR map, kept apart from an array because only arrays are findings. */
final class CborMap
{
    /** @param list<array{0: mixed, 1: mixed}> $pairs */
    public function __construct(public readonly array $pairs)
    {
    }
}

/** A CBOR tag, whose inner item is walked as it is. */
final class CborTag
{
    public function __construct(public readonly mixed $inner)
    {
    }
}

/** An integer outside the range of a PHP integer. It is never a finding item. */
final class CborWideInteger
{
}

/**
 * Decodes definite-length CBOR (RFC 8949) into the shapes the profile walk needs.
 *
 * Arrays become lists, maps become CborMap, tags become CborTag and integers become PHP
 * integers. Byte strings, text strings, simple values and floats become null, because the walk
 * never reads them. Indefinite-length items are refused.
 */
final class CborReader
{
    private int $offset = 0;

    public function __construct(private readonly string $bytes)
    {
    }

    public function decode(): mixed
    {
        return $this->item();
    }

    private function item(): mixed
    {
        $initial = ord($this->take(1));
        $major = $initial >> 5;
        $info = $initial & 0x1f;
        switch ($major) {
            case 0:
                $raw = $this->argument($info);
                return $raw < 0 ? new CborWideInteger() : $raw;
            case 1:
                $raw = $this->argument($info);
                return $raw < 0 ? new CborWideInteger() : -1 - $raw;
            case 2:
            case 3:
                $this->take($this->length($info));
                return null;
            case 4:
                $items = [];
                for ($count = $this->length($info); $count > 0; $count--) {
                    $items[] = $this->item();
                }
                return $items;
            case 5:
                $pairs = [];
                for ($count = $this->length($info); $count > 0; $count--) {
                    $key = $this->item();
                    $pairs[] = [$key, $this->item()];
                }
                return new CborMap($pairs);
            case 6:
                $this->argument($info);
                return new CborTag($this->item());
            default:
                return $this->simple($info);
        }
    }

    /** The unsigned argument of an item; a value above the PHP integer range is negative. */
    private function argument(int $info): int
    {
        if ($info < 24) {
            return $info;
        }
        return match ($info) {
            24 => $this->unsigned(1),
            25 => $this->unsigned(2),
            26 => $this->unsigned(4),
            27 => $this->unsigned(8),
            default => throw $this->unsupported($info),
        };
    }

    private function length(int $info): int
    {
        $length = $this->argument($info);
        if ($length < 0) {
            throw new RuntimeException('CBOR length outside the range of a PHP integer');
        }
        return $length;
    }

    /** Skips the payload of a simple value or a float, and returns null. */
    private function simple(int $info): null
    {
        if ($info < 24) {
            return null;
        }
        $size = match ($info) {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            default => throw $this->unsupported($info),
        };
        $this->take($size);
        return null;
    }

    private function unsigned(int $size): int
    {
        $format = match ($size) {
            1 => 'C',
            2 => 'n',
            4 => 'N',
            8 => 'J',
        };
        return unpack($format, $this->take($size))[1];
    }

    private function take(int $size): string
    {
        if ($size > strlen($this->bytes) - $this->offset) {
            throw new RuntimeException('truncated CBOR read result');
        }
        $chunk = substr($this->bytes, $this->offset, $size);
        $this->offset += $size;
        return $chunk;
    }

    private function unsupported(int $info): RuntimeException
    {
        if ($info === 31) {
            return new RuntimeException('indefinite-length CBOR is not supported by this observer');
        }
        return new RuntimeException(sprintf('unsupported CBOR additional information %d', $info));
    }
}

/** The value of an integer, or null for any other value. */
function integer(mixed $value): ?int
{
    return is_int($value) ? $value : null;
}

/** The value of a present option `[2, value]`, or null for an absent one `[1]` or any other value. */
function present(mixed $option): mixed
{
    if (!is_array($option)) {
        return null;
    }
    if (count($option) === 2 && $option[0] === PRESENT) {
        return $option[1];
    }
    return null;
}

/**
 * The check and count of a `profile_violation` finding, or null for any other value.
 *
 * A finding is the seven-item array `[46, option, option, subject, option, option, option]`, whose
 * subject is `[4, profile, option(check)]` and whose last item is the option of its count, which
 * is absent when the count is zero.
 *
 * @param list<mixed> $items
 * @return array{0: int, 1: int}|null
 */
function violation(array $items): ?array
{
    if (count($items) !== 7 || integer($items[0]) !== PROFILE_VIOLATION) {
        return null;
    }
    $subject = present($items[2]);
    if (!is_array($subject) || count($subject) !== 3 || integer($subject[0]) !== PROFILE_SUBJECT) {
        return null;
    }
    $check = present($subject[2]);
    if ($check instanceof CborWideInteger) {
        throw new RuntimeException('profile_violation check outside the range of a PHP integer');
    }
    $check = integer($check);
    if ($check === null) {
        throw new RuntimeException('profile_violation without a check');
    }
    $found = present($items[6]);
    if ($found instanceof CborWideInteger) {
        throw new RuntimeException('profile_violation count outside the range of a PHP integer');
    }
    $count = integer($found) ?? 0;
    if ($check < 0 || $count < 0) {
        throw new RuntimeException('profile_violation with a negative check or count');
    }
    return [$check, $count];
}

/**
 * Adds the count of every `profile_violation` finding under $value to its check.
 *
 * @param array<int, int> $failed
 */
function collect(mixed $value, array &$failed): void
{
    if (is_array($value)) {
        $finding = violation($value);
        if ($finding !== null) {
            [$check, $count] = $finding;
            $failed[$check] = ($failed[$check] ?? 0) + $count;
        }
        foreach ($value as $item) {
            collect($item, $failed);
        }
    } elseif ($value instanceof CborMap) {
        foreach ($value->pairs as [$key, $item]) {
            collect($key, $failed);
            collect($item, $failed);
        }
    } elseif ($value instanceof CborTag) {
        collect($value->inner, $failed);
    }
}

/**
 * The profile report of a read result: each failed check and its summed count.
 *
 * @return array{profile: list<array{0: int, 1: int}>, core: array{}}
 */
function profileReport(string $readResult): array
{
    $failed = [];
    collect((new CborReader($readResult))->decode(), $failed);
    ksort($failed, SORT_NUMERIC);
    $profile = [];
    foreach ($failed as $check => $count) {
        $profile[] = [$check, $count];
    }
    return ['profile' => $profile, 'core' => []];
}

/** Reads one work-list line and returns its observation. */
function observation(
    Gts $gts,
    string $id,
    string $revision,
    string $digest,
    string $path,
    string $declaration,
    bool $profile
): array {
    $row = ['id' => $id, 'suite_sha256' => $revision, 'input_sha256' => $digest];
    $data = @file_get_contents($path);
    if ($data === false) {
        $reason = error_get_last()['message'] ?? 'unreadable input';
        $row['error'] = 'io: ' . $reason;
        return $row;
    }
    try {
        $readResult = $gts->v2ReadResult($data, $declaration);
    } catch (GtsException $error) {
        $row['error'] = $error->errorCode;
        return $row;
    }
    if ($profile) {
        $row['result'] = profileReport($readResult);
    }
    $row['read_result'] = bin2hex($readResult);
    return $row;
}

/** Reads a file whole, or fails naming it. */
function readWhole(string $path, string $what): string
{
    $data = @file_get_contents($path);
    if ($data === false) {
        $reason = error_get_last()['message'] ?? 'unreadable';
        throw new RuntimeException(sprintf('unable to read %s %s: %s', $what, $path, $reason));
    }
    return $data;
}

/** Compacts each line of the compaction list $work and writes one observation per line to $out. */
function compactions(Gts $gts, string $work, string $out): void
{
    $lines = [];
    foreach (explode("\n", readWhole($work, 'compaction list')) as $number => $line) {
        if ($line === '') {
            continue;
        }
        $fields = explode("\t", $line);
        if (count($fields) !== 5) {
            throw new RuntimeException(sprintf('compaction line %d: bad field count', $number + 1));
        }
        [$id, , , $path, $declaration] = $fields;
        $row = ['id' => $id];
        try {
            $row['output'] = bin2hex($gts->v2Compact(readWhole($path, 'input'), $declaration));
        } catch (GtsException $error) {
            $row['error'] = $error->errorCode;
        }
        $lines[] = json_encode($row, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }
    file_put_contents($out, implode("\n", $lines) . "\n");
}

function main(array $argv): int
{
    if (count($argv) !== 3 && count($argv) !== 5) {
        fwrite(
            STDERR,
            "usage: php -d ffi.enable=1 php/tools/observe_reads.php WORK_TSV OBSERVATIONS_JSONL"
            . " [COMPACT_TSV COMPACTIONS_JSONL]\n",
        );
        return 2;
    }
    [, $work, $out] = $argv;
    $text = readWhole($work, 'work list');
    $gts = Gts::load();
    if (count($argv) === 5) {
        compactions($gts, $argv[3], $argv[4]);
    }
    $lines = [];
    foreach (explode("\n", $text) as $number => $line) {
        if ($line === '') {
            continue;
        }
        $fields = explode("\t", $line);
        if (count($fields) !== 6) {
            throw new RuntimeException(sprintf('work line %d: bad field count', $number + 1));
        }
        [$id, $revision, $digest, $path, $declaration, $flag] = $fields;
        $row = observation($gts, $id, $revision, $digest, $path, $declaration, $flag === 'profile');
        $lines[] = json_encode($row, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }
    file_put_contents($out, implode("\n", $lines) . "\n");
    return 0;
}

try {
    exit(main($argv));
} catch (Throwable $error) {
    fwrite(STDERR, 'observe_reads: ' . $error->getMessage() . "\n");
    exit(1);
}
