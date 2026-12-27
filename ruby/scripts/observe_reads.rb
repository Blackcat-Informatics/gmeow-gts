# frozen_string_literal: true

# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

# Runs the shared v2 read vectors of a work list through the Ruby C ABI wrapper.
#
# usage: GTS_LIBGTS=path/to/libgts.so ruby -I ruby/lib ruby/scripts/observe_reads.rb WORK_TSV OBSERVATIONS_JSONL
#        [COMPACT_TSV COMPACTIONS_JSONL]
#
# The work list is the one scripts/v2_read_work.py writes. Each line is read by gts_v2_read_result
# under its declaration. A row whose sixth field is "profile" also carries "result": each failed
# profile check of the read, with the sum of the counts of its profile_violation findings, in
# ascending check order. The observations are JSON lines in the format scripts/count_ts_reads.py
# compares.
#
# The optional compaction list is the compact.tsv of the same script. Each line is compacted by
# gts_v2_compact under its declaration, and the observation carries the canonical file as "output"
# (hex), or the C ABI error code as "error". Run from the repository root.

require "gmeow/gts"
require "json"

module ObserveReads
  # The code of the finding profile_violation (P2 section 6.1).
  PROFILE_VIOLATION = 46
  # The subject kind of a profile (P2 section 6.1).
  PROFILE_SUBJECT = 4
  # The option item that marks a present option, [2, value].
  PRESENT = 2
  # Byte counts of the CBOR argument that follows an initial byte with additional information 24-27.
  ARGUMENT_SIZES = { 24 => 1, 25 => 2, 26 => 4, 27 => 8 }.freeze

  # A tag wrapper; the walk looks through it.
  Tag = Struct.new(:value)
  # A map as its key and value pairs in order.
  CborMap = Struct.new(:pairs)

  module_function

  # Decodes the item at +pos+ and returns [item, position after it]. Integers are Integers, an array
  # is an Array, a map is a CborMap, a tag is a Tag, and every other item is nil.
  def decode_item(data, pos)
    initial = data.getbyte(pos)
    raise "CBOR: truncated item" if initial.nil?

    major = initial >> 5
    info = initial & 31
    pos += 1
    if info < 24
      value = info
    else
      size = ARGUMENT_SIZES[info] or raise "CBOR: unsupported additional information #{info}"
      raise "CBOR: truncated argument" if pos + size > data.bytesize

      value = data.byteslice(pos, size).unpack1("H*").to_i(16)
      pos += size
    end

    case major
    when 0 then [value, pos]
    when 1 then [-1 - value, pos]
    when 2, 3
      raise "CBOR: truncated string" if pos + value > data.bytesize

      [nil, pos + value]
    when 4
      items = Array.new(value) do
        item, pos = decode_item(data, pos)
        item
      end
      [items, pos]
    when 5
      pairs = Array.new(value) do
        key, pos = decode_item(data, pos)
        item, pos = decode_item(data, pos)
        [key, item]
      end
      [CborMap.new(pairs), pos]
    when 6
      inner, pos = decode_item(data, pos)
      [Tag.new(inner), pos]
    else
      [nil, pos]
    end
  end

  def decode(data)
    value, pos = decode_item(data, 0)
    raise "CBOR: trailing bytes after the read result" unless pos == data.bytesize

    value
  end

  # The value of a present option [2, value], or nil for an absent option [1] or a malformed one.
  def present(option)
    option[1] if option.is_a?(Array) && option.length == 2 && option[0] == PRESENT
  end

  # The check and count of a profile_violation finding, or nil for any other array. A finding is
  # [46, option, option, subject, option, option, option(count)], and a profile subject is
  # [4, profile, option(check)].
  def violation(node)
    return nil unless node.length == 7 && node[0] == PROFILE_VIOLATION

    subject = present(node[2])
    return nil unless subject.is_a?(Array) && subject.length == 3 && subject[0] == PROFILE_SUBJECT

    check = present(subject[2])
    raise "profile_violation without a check" unless check.is_a?(Integer)

    count = present(node[6])
    count = 0 unless count.is_a?(Integer)
    raise "profile_violation with a negative check or count" if check.negative? || count.negative?

    [check, count]
  end

  # Adds the count of every profile_violation finding under +value+ to its check.
  def collect(value, failed)
    case value
    when Array
      found = violation(value)
      failed[found[0]] += found[1] if found
      value.each { |item| collect(item, failed) }
    when CborMap
      value.pairs.each do |key, item|
        collect(key, failed)
        collect(item, failed)
      end
    when Tag
      collect(value.value, failed)
    end
  end

  # The profile report of a read result.
  def profile_report(read_result)
    failed = Hash.new(0)
    collect(decode(read_result), failed)
    { "profile" => failed.sort.map { |check, count| [check, count] }, "core" => [] }
  end

  # Reads one work-list row and returns its observation.
  def observation(gts, fields)
    id, revision, digest, path, declaration, flag = fields
    row = { "id" => id, "suite_sha256" => revision, "input_sha256" => digest }
    begin
      data = File.binread(path)
    rescue SystemCallError => e
      row["error"] = "io: #{e.message}"
      return row
    end

    begin
      read_result = gts.v2_read_result(data, declaration)
    rescue Gmeow::Gts::Error => e
      # A structured C ABI failure is an observation; anything else is a defect in this runner.
      row["error"] = e.code
      return row
    end
    row["result"] = profile_report(read_result) if flag == "profile"
    row["read_result"] = read_result.unpack1("H*")
    row
  end

  # Compacts one compaction-list row and returns its observation.
  def compaction(gts, fields)
    id, _revision, _digest, path, declaration = fields
    { "id" => id, "output" => gts.v2_compact(File.binread(path), declaration).unpack1("H*") }
  rescue Gmeow::Gts::Error => e
    { "id" => id, "error" => e.code }
  end

  # Applies +observe+ to each row of the tab-separated list +work_path+, whose rows have +width+
  # fields, and writes the observations to +out_path+ as JSON lines in list order.
  def observe_list(work_path, out_path, width, &observe)
    rows = File.read(work_path, encoding: "UTF-8").each_line(chomp: true).with_index(1).filter_map do |line, number|
      next if line.empty?

      fields = line.split("\t", -1)
      raise "#{work_path} line #{number}: bad field count" unless fields.length == width

      JSON.generate(observe.call(fields))
    end
    File.binwrite(out_path, "#{rows.join("\n")}\n")
  end

  def main(arguments)
    unless [2, 4].include?(arguments.length)
      warn "usage: observe_reads.rb WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]"
      exit 2
    end
    work_path, out_path, compact_path, compacted_path = arguments
    gts = Gmeow::Gts.load
    observe_list(compact_path, compacted_path, 5) { |fields| compaction(gts, fields) } if compact_path
    observe_list(work_path, out_path, 6) { |fields| observation(gts, fields) }
  end
end

ObserveReads.main(ARGV)
