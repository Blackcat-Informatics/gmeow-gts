-- SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

-- Runs the shared v2 read vectors of a work list through the Lua C ABI wrapper.
--
-- usage: LUA_PATH="lua/?.lua;lua/?/init.lua;;" luajit lua/scripts/observe_reads.lua WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]
--
-- The work list is the one scripts/v2_read_work.py writes. Each line is read by gts_v2_read_result
-- under its declaration. A row whose sixth field is "profile" also carries "result": each failed
-- profile check of the read, with the sum of the counts of its profile_violation findings, in
-- ascending check order. The observations are JSON lines in the format
-- scripts/count_ts_reads.py compares. With the two compaction arguments, each row of the compaction
-- list (id, suite, output digest, input path, declaration) is compacted by gts_v2_compact and written
-- as {"id", "output"} (hex) or {"id", "error"}. Run from the repository root with GTS_LIBGTS set.

local gts_module = require("gmeow.gts")

-- The code of the finding profile_violation (P2 section 6.1).
local PROFILE_VIOLATION = 46
-- The subject kind of a profile (P2 section 6.1).
local PROFILE_SUBJECT = 4
-- The option item that marks a present option, [2, value].
local PRESENT = 2
-- Byte counts of the CBOR argument that follows an initial byte with additional information 24-27.
local ARGUMENT_SIZES = { [24] = 1, [25] = 2, [26] = 4, [27] = 8 }
local TWO_53 = 2 ^ 53

local function read_file(path)
  local handle, open_error = io.open(path, "rb")
  if handle == nil then
    error(open_error, 0)
  end
  local data, read_error = handle:read("*a")
  handle:close()
  if data == nil then
    error(read_error, 0)
  end
  return data
end

-- The value of a CBOR argument that begins at `pos`, and the position after it.
local function argument(data, pos, info)
  if info < 24 then
    return info, pos
  end
  local size = ARGUMENT_SIZES[info]
  if size == nil then
    error("CBOR: unsupported additional information " .. info, 0)
  end
  if pos + size - 1 > #data then
    error("CBOR: truncated argument", 0)
  end
  local value = 0
  for offset = 0, size - 1 do
    value = value * 256 + data:byte(pos + offset)
  end
  return value, pos + size
end

-- A length argument, which must be exact as a Lua number.
local function exact(value)
  if value >= TWO_53 then
    error("CBOR: length exceeds the exact integer range", 0)
  end
  return value
end

-- Decodes the item at `pos`. Integers within the exact range are Lua numbers, and larger ones are
-- {kind = "big"}. An array is {kind = "array", n = count, [1..n] = items}, a map is
-- {kind = "map", pairs = {{key, value}, ...}}, a tag is {kind = "tag", value = item}, and every
-- other item is {kind = "other"}.
local function decode_item(data, pos)
  local initial = data:byte(pos)
  if initial == nil then
    error("CBOR: truncated item", 0)
  end
  local major = math.floor(initial / 32)
  local value
  value, pos = argument(data, pos + 1, initial % 32)
  if major == 0 then
    if value >= TWO_53 then
      return { kind = "big" }, pos
    end
    return value, pos
  elseif major == 1 then
    if value >= TWO_53 then
      return { kind = "big" }, pos
    end
    return -1 - value, pos
  elseif major == 2 or major == 3 then
    local length = exact(value)
    if pos + length - 1 > #data then
      error("CBOR: truncated string", 0)
    end
    return { kind = "other" }, pos + length
  elseif major == 4 then
    local count = exact(value)
    local node = { kind = "array", n = count }
    for index = 1, count do
      node[index], pos = decode_item(data, pos)
    end
    return node, pos
  elseif major == 5 then
    local count = exact(value)
    local node = { kind = "map", pairs = {} }
    for index = 1, count do
      local key, value_item
      key, pos = decode_item(data, pos)
      value_item, pos = decode_item(data, pos)
      node.pairs[index] = { key, value_item }
    end
    return node, pos
  elseif major == 6 then
    local inner
    inner, pos = decode_item(data, pos)
    return { kind = "tag", value = inner }, pos
  end
  return { kind = "other" }, pos
end

local function decode(data)
  local value, pos = decode_item(data, 1)
  if pos ~= #data + 1 then
    error("CBOR: trailing bytes after the read result", 0)
  end
  return value
end

-- The value of a present option [2, value], or nil for an absent option [1] or a malformed one.
local function present(option)
  if type(option) == "table" and option.kind == "array" and option.n == 2 and option[1] == PRESENT then
    return option[2]
  end
  return nil
end

-- The check and count of a profile_violation finding, or nil for any other array. A finding is
-- [46, option, option, subject, option, option, option(count)], and a profile subject is
-- [4, profile, option(check)].
local function violation(node)
  if node.n ~= 7 or node[1] ~= PROFILE_VIOLATION then
    return nil
  end
  local subject = present(node[3])
  if type(subject) ~= "table" or subject.kind ~= "array" or subject.n ~= 3 then
    return nil
  end
  if subject[1] ~= PROFILE_SUBJECT then
    return nil
  end
  local check = present(subject[3])
  if type(check) ~= "number" then
    error("profile_violation without a check", 0)
  end
  local count = present(node[7])
  if type(count) == "table" and count.kind == "big" then
    error("profile_violation with a count outside the exact integer range", 0)
  end
  if type(count) ~= "number" then
    count = 0
  end
  if check < 0 or count < 0 then
    error("profile_violation with a negative check or count", 0)
  end
  return check, count
end

-- Adds the count of every profile_violation finding under `value` to its check.
local function collect(value, failed)
  if type(value) ~= "table" then
    return
  end
  if value.kind == "array" then
    local check, count = violation(value)
    if check ~= nil then
      failed[check] = (failed[check] or 0) + count
    end
    for index = 1, value.n do
      collect(value[index], failed)
    end
  elseif value.kind == "map" then
    for _, pair in ipairs(value.pairs) do
      collect(pair[1], failed)
      collect(pair[2], failed)
    end
  elseif value.kind == "tag" then
    collect(value.value, failed)
  end
end

-- The profile report of a read result, encoded as a JSON object.
local function profile_report(read_result)
  local failed = {}
  collect(decode(read_result), failed)
  local checks = {}
  for check in pairs(failed) do
    checks[#checks + 1] = check
  end
  table.sort(checks)
  local entries = {}
  for index, check in ipairs(checks) do
    entries[index] = string.format("[%.0f,%.0f]", check, failed[check])
  end
  return '{"profile":[' .. table.concat(entries, ",") .. '],"core":[]}'
end

local ESCAPES = { ['"'] = '\\"', ["\\"] = "\\\\", ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t" }

local function json_string(text)
  local escaped = text:gsub('[%c"\\]', function(char)
    return ESCAPES[char] or string.format("\\u%04x", char:byte())
  end)
  return '"' .. escaped .. '"'
end

local function hex(bytes)
  return (bytes:gsub(".", function(char)
    return string.format("%02x", char:byte())
  end))
end

-- Splits a line on tabs, keeping empty fields.
local function split_tabs(line)
  local fields = {}
  local start = 1
  while true do
    local tab = line:find("\t", start, true)
    if tab == nil then
      fields[#fields + 1] = line:sub(start)
      return fields
    end
    fields[#fields + 1] = line:sub(start, tab - 1)
    start = tab + 1
  end
end

-- Reads one work-list row and returns its observation as a JSON object.
local function observation(gts, fields)
  local id, revision, digest, path, declaration, flag = fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
  local parts = {
    '"id":' .. json_string(id),
    '"suite_sha256":' .. json_string(revision),
    '"input_sha256":' .. json_string(digest),
  }
  local handle, open_error = io.open(path, "rb")
  local data
  if handle ~= nil then
    data = handle:read("*a")
    handle:close()
  end
  if data == nil then
    parts[#parts + 1] = '"error":' .. json_string("io: " .. tostring(open_error))
    return "{" .. table.concat(parts, ",") .. "}"
  end

  local ok, read_result = pcall(function()
    return gts:v2_read_result(data, declaration)
  end)
  if not ok then
    -- A structured C ABI failure is an observation; anything else is a defect in this runner.
    if type(read_result) ~= "table" then
      error(read_result, 0)
    end
    parts[#parts + 1] = '"error":' .. json_string(read_result.code)
    return "{" .. table.concat(parts, ",") .. "}"
  end
  if flag == "profile" then
    parts[#parts + 1] = '"result":' .. profile_report(read_result)
  end
  parts[#parts + 1] = '"read_result":' .. json_string(hex(read_result))
  return "{" .. table.concat(parts, ",") .. "}"
end

-- Compacts one compaction-list row and returns its observation as a JSON object.
local function compaction(gts, fields)
  local id, path, declaration = fields[1], fields[4], fields[5]
  local data = read_file(path)
  local ok, output = pcall(function()
    return gts:v2_compact(data, declaration)
  end)
  if not ok then
    if type(output) ~= "table" then
      error(output, 0)
    end
    return '{"id":' .. json_string(id) .. ',"error":' .. json_string(output.code) .. "}"
  end
  return '{"id":' .. json_string(id) .. ',"output":' .. json_string(hex(output)) .. "}"
end

local function write_lines(path, lines)
  local handle = assert(io.open(path, "wb"))
  assert(handle:write(table.concat(lines, "\n") .. "\n"))
  assert(handle:close())
end

-- The non-empty lines of the tab-separated list at `path`, split into `width` fields.
local function list_rows(path, width)
  local rows = {}
  local number = 0
  for line in (read_file(path) .. "\n"):gmatch("([^\n]*)\n") do
    number = number + 1
    if line ~= "" then
      local fields = split_tabs(line)
      if #fields ~= width then
        error(string.format("%s line %d: bad field count", path, number), 0)
      end
      rows[#rows + 1] = fields
    end
  end
  return rows
end

local function main(arguments)
  if #arguments ~= 2 and #arguments ~= 4 then
    io.stderr:write("usage: observe_reads.lua WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]\n")
    os.exit(2)
  end
  local gts = gts_module.load()
  local lines = {}
  for _, fields in ipairs(list_rows(arguments[1], 6)) do
    lines[#lines + 1] = observation(gts, fields)
  end
  write_lines(arguments[2], lines)
  if #arguments == 4 then
    local jobs = {}
    for _, fields in ipairs(list_rows(arguments[3], 5)) do
      jobs[#jobs + 1] = compaction(gts, fields)
    end
    write_lines(arguments[4], jobs)
  end
end

main({ ... })
