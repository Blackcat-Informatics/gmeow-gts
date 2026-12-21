# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

# Runs the shared v2 read vectors of a work list through the C ABI reader.
#
# usage: julia --project=julia julia/scripts/observe_reads.jl WORK_TSV OBSERVATIONS_JSONL
#            [COMPACT_TSV COMPACTIONS_JSONL]
#
# The work list is the one `scripts/v2_read_work.py` writes. Each line is read by
# `gts_v2_read_result` under its declaration. A row whose sixth field is `profile` also carries
# `result`: each failed profile check of the read, with the sum of the counts of its
# `profile_violation` findings, in ascending check order. The observations are written as JSON
# lines in the format `scripts/count_ts_reads.py` compares.
#
# The optional compaction list is the `compact.tsv` of the same script. Each line is compacted by
# `gts_v2_compact` under its declaration, and the observation carries the canonical file as
# `output` (hex), or the error code as `error`. The jobs run on every Julia thread
# (`JULIA_NUM_THREADS`); the observations keep work-list order.

using GmeowGTS

# The code of the finding `profile_violation` and the subject kind of a profile (P2 section 6.1).
const PROFILE_VIOLATION = 46
const PROFILE_SUBJECT = 4
# The item that marks an absent option, and the item that marks a present one.
const ABSENT = 1
const PRESENT = 2

# A CBOR item: integers, byte and text strings, arrays, maps and tags; floats and simple values
# are read past and carried as `nothing`. Indefinite lengths are refused.
struct Tagged
    tag::UInt64
    value::Any
end

struct Entries
    items::Vector{Any}
end

function cbor_argument(data::Vector{UInt8}, at::Int, info::UInt8)
    info < 24 && return UInt64(info), at
    width = info == 24 ? 1 : info == 25 ? 2 : info == 26 ? 4 : info == 27 ? 8 : 0
    width == 0 && error("unsupported CBOR length form $info")
    value = UInt64(0)
    for index in 0:(width - 1)
        value = (value << 8) | data[at + index]
    end
    value, at + width
end

function cbor_item(data::Vector{UInt8}, at::Int)
    major = data[at] >> 5
    info = data[at] & 0x1f
    if major == 7
        info == 25 && return nothing, at + 3
        info == 26 && return nothing, at + 5
        info == 27 && return nothing, at + 9
        info >= 28 && error("unsupported CBOR simple form $info")
        return nothing, at + (info == 24 ? 2 : 1)
    end
    argument, at = cbor_argument(data, at + 1, info)
    if major == 0
        return Int128(argument), at
    elseif major == 1
        return -1 - Int128(argument), at
    elseif major == 2 || major == 3
        stop = at + Int(argument)
        return data[at:(stop - 1)], stop
    elseif major == 4
        items = Any[]
        for _ in 1:argument
            item, at = cbor_item(data, at)
            push!(items, item)
        end
        return items, at
    elseif major == 5
        entries = Any[]
        for _ in 1:argument
            key, at = cbor_item(data, at)
            value, at = cbor_item(data, at)
            push!(entries, key, value)
        end
        return Entries(entries), at
    end
    inner, at = cbor_item(data, at)
    Tagged(argument, inner), at
end

# The value of a present option `[2, value]`, or `nothing` for an absent one `[1]`.
function present(option)
    option isa Vector || return nothing
    length(option) == 2 && option[1] == PRESENT && return Some(option[2])
    nothing
end

function integer(value)
    value isa Int128 ? value : nothing
end

# The check and count of a `profile_violation` finding, or `nothing` for any other value. A finding
# is the seven-item array `[46, option, option, subject, option, option, option]`, whose subject is
# `[4, profile, option(check)]` and whose last item is the option of its count.
function violation(items::Vector)
    length(items) == 7 || return nothing
    integer(items[1]) == PROFILE_VIOLATION || return nothing
    subject = present(items[3])
    (subject === nothing || !(something(subject) isa Vector)) && return nothing
    subject = something(subject)
    length(subject) == 3 && integer(subject[1]) == PROFILE_SUBJECT || return nothing
    check = present(subject[3])
    check === nothing && error("profile_violation without a check")
    found = present(items[7])
    count = found === nothing ? 0 : something(integer(something(found)), 0)
    Int(something(integer(something(check)))), Int(count)
end

function collect_violations!(failed::Dict{Int,Int}, value)
    if value isa Vector
        hit = violation(value)
        hit === nothing || (failed[hit[1]] = get(failed, hit[1], 0) + hit[2])
        foreach(item -> collect_violations!(failed, item), value)
    elseif value isa Entries
        foreach(item -> collect_violations!(failed, item), value.items)
    elseif value isa Tagged
        collect_violations!(failed, value.value)
    end
    failed
end

# The profile report of a `read_result`: each failed check and its summed count, as JSON.
function profile_report(read_result::Vector{UInt8})
    value, _ = cbor_item(read_result, 1)
    failed = collect_violations!(Dict{Int,Int}(), value)
    pairs = ["[$check,$(failed[check])]" for check in sort!(collect(keys(failed)))]
    "{\"profile\":[" * join(pairs, ",") * "],\"core\":[]}"
end

function json_string(text::AbstractString)
    out = IOBuffer()
    write(out, '"')
    for character in text
        if character == '"' || character == '\\'
            write(out, '\\', character)
        elseif character < ' '
            write(out, "\\u", lpad(string(UInt16(character), base = 16), 4, '0'))
        else
            write(out, character)
        end
    end
    write(out, '"')
    String(take!(out))
end

hex(bytes::Vector{UInt8}) = bytes2hex(bytes)

function observation(id, revision, digest, path, declaration, profile::Bool)
    row = "{\"id\":$(json_string(id)),\"suite_sha256\":$(json_string(revision)),\"input_sha256\":$(json_string(digest))"
    data = try
        read(path)
    catch error
        return row * ",\"error\":" * json_string("io: " * sprint(showerror, error)) * "}"
    end
    try
        read_result = Vector{UInt8}(GmeowGTS.v2_read_result(data, declaration))
        profile && (row *= ",\"result\":" * profile_report(read_result))
        row * ",\"read_result\":\"" * hex(read_result) * "\"}"
    catch error
        error isa GmeowGTS.GtsError || rethrow()
        row * ",\"error\":" * json_string(error.code) * "}"
    end
end

# The compaction observation of one compaction-list line.
function compaction(id, path, declaration)
    row = "{\"id\":" * json_string(id)
    try
        row * ",\"output\":\"" * hex(Vector{UInt8}(GmeowGTS.v2_compact(read(path), declaration))) * "\"}"
    catch error
        error isa GmeowGTS.GtsError || rethrow()
        row * ",\"error\":" * json_string(error.code) * "}"
    end
end

# The jobs of a work list with `width` tab-separated fields, as closures that return a row.
function jobs(path, width, label, make)
    out = Function[]
    for (number, line) in enumerate(split(read(path, String), '\n'))
        isempty(line) && continue
        fields = split(line, '\t')
        length(fields) == width || error("$label line $number: bad field count")
        push!(out, () -> make(fields))
    end
    out
end

write_rows(path, rows) = write(path, join(rows, "\n") * "\n")

# The jobs are independent and the C ABI is reentrant, so they run on every Julia thread; each row
# keeps its work-list position.
function main(args)
    length(args) in (2, 4) ||
        error("usage: observe_reads.jl WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]")
    reads = jobs(args[1], 6, "work", fields -> observation(fields[1:5]..., fields[6] == "profile"))
    compactions = length(args) == 4 ?
        jobs(args[3], 5, "compaction", fields -> compaction(fields[1], fields[4], fields[5])) :
        Function[]
    every = [compactions; reads]
    rows = Vector{String}(undef, length(every))
    Threads.@threads :dynamic for index in eachindex(every)
        rows[index] = every[index]()
    end
    length(args) == 4 && write_rows(args[4], rows[1:length(compactions)])
    write_rows(args[2], rows[(length(compactions) + 1):end])
end

main(ARGS)
