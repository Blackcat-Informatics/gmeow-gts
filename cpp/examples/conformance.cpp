// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Runs the shared v2 read vectors selected in a work list through the C ABI and writes one
// observation per job. A job that the ABI refuses writes an error observation, which the table
// reports as a mismatch rather than as not run.
//
// Usage: conformance WORK_TSV OBSERVATIONS_JSONL
//
// Each work line holds five tab-separated fields: the job identifier, the suite digest, the input
// digest, the path of the input bytes and the compact JSON read declaration. A sixth field,
// `nested_results`, asks for the list `nested_results` beside the `read_result`. The declaration is
// passed to the ABI unchanged: a job whose case reads under keys carries the `trusted_keys`,
// `held_keys` and `sealing_input` fields of the vector `read` object in it.

#include "gts/gts.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string json_string(const std::string &value) {
  std::string out = "\"";
  for (char ch : value) {
    if (ch == '"' || ch == '\\') {
      out += '\\';
    }
    out += ch;
  }
  out += '"';
  return out;
}

std::string hex(const gts::Bytes &bytes) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (std::uint8_t byte : bytes) {
    out += digits[byte >> 4];
    out += digits[byte & 0x0f];
  }
  return out;
}

std::vector<std::string> split_tabs(const std::string &line) {
  std::vector<std::string> fields;
  std::stringstream stream(line);
  std::string field;
  while (std::getline(stream, field, '\t')) {
    fields.push_back(field);
  }
  return fields;
}

gts::Bytes read_file(const std::string &path) {
  std::ifstream file(path, std::ios::binary);
  if (!file) {
    throw std::runtime_error("cannot open input " + path);
  }
  return gts::Bytes(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

std::string observation(const std::vector<std::string> &fields) {
  const std::string prefix = "{\"id\":" + json_string(fields[0]) +
                             ",\"suite_sha256\":" + json_string(fields[1]) +
                             ",\"input_sha256\":" + json_string(fields[2]);
  try {
    const gts::Bytes data = read_file(fields[3]);
    const gts::Bytes result = gts::v2_read_result(data, fields[4]);
    std::string nested;
    if (fields.size() == 6) {
      nested = ",\"nested_results\":" + json_string(hex(gts::v2_read_nested_results(data, fields[4])));
    }
    return prefix + ",\"read_result\":" + json_string(hex(result)) + nested + "}";
  } catch (const gts::Error &error) {
    std::cerr << fields[0] << ": " << error.code() << ": " << error.message() << '\n';
    return prefix + ",\"error\":" + json_string(error.code()) + "}";
  }
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::cerr << "usage: conformance WORK_TSV OBSERVATIONS_JSONL\n";
    return 2;
  }
  std::ifstream work(argv[1]);
  if (!work) {
    std::cerr << "cannot open work list " << argv[1] << '\n';
    return 2;
  }
  std::ofstream out(argv[2]);
  if (!out) {
    std::cerr << "cannot write observations " << argv[2] << '\n';
    return 2;
  }
  std::string line;
  std::size_t line_number = 0;
  try {
    while (std::getline(work, line)) {
      ++line_number;
      if (line.empty()) {
        continue;
      }
      const std::vector<std::string> fields = split_tabs(line);
      if (fields.size() != 5 && !(fields.size() == 6 && fields[5] == "nested_results")) {
        std::cerr << "work line " << line_number << " does not hold five fields, or six with nested_results\n";
        return 2;
      }
      out << observation(fields) << '\n';
    }
  } catch (const std::exception &error) {
    std::cerr << "work line " << line_number << ": " << error.what() << '\n';
    return 1;
  }
  return 0;
}
