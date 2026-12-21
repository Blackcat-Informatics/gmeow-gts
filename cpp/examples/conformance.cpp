// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Runs the shared v2 read vectors selected in a work list through the C ABI and writes one
// observation per job. A job that the ABI refuses writes an error observation, which the table
// reports as a mismatch rather than as not run.
//
// Usage: conformance WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]
//
// Each work line holds five tab-separated fields: the job identifier, the suite digest, the input
// digest, the path of the input bytes and the compact JSON read declaration. A sixth field,
// `nested_results`, asks for the list `nested_results` beside the `read_result`; the sixth field
// `profile` asks for the profile report `result` beside it, projected from the findings of the
// `read_result` (each `profile_violation` finding whose subject is a profile contributes its
// `count` to its check; checks are summed and listed in ascending order). The declaration is
// passed to the ABI unchanged: a job whose case reads under keys carries the `trusted_keys`,
// `held_keys` and `sealing_input` fields of the vector `read` object in it.
//
// The optional compaction list holds five tab-separated fields per line: the job identifier, the
// suite digest, the output digest, the path of the input bytes and the compact JSON declaration.
// Each line is compacted through `gts::v2_compact`, and one line per job is written in list order:
// `{"id", "output"}` with the canonical file in hexadecimal, or `{"id", "error"}` with the C ABI
// error code.

#include "gts/gts.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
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
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!file) {
    throw std::runtime_error("cannot open input " + path);
  }
  const std::streamoff size = file.tellg();
  if (size < 0) {
    throw std::runtime_error("cannot size input " + path);
  }
  gts::Bytes bytes(static_cast<std::size_t>(size));
  file.seekg(0);
  if (!file.read(reinterpret_cast<char *>(bytes.data()), size)) {
    throw std::runtime_error("cannot read input " + path);
  }
  return bytes;
}

// A decoded CBOR value, reduced to what the projection reads: unsigned integers and arrays. Every
// other item is consumed and kept as `other`.
struct Node {
  enum class Kind { Uint, Array, Other } kind = Kind::Other;
  std::uint64_t number = 0;
  std::vector<Node> items;
};

Node decode(const gts::Bytes &bytes, std::size_t &at, int depth = 0) {
  if (depth > 64 || at >= bytes.size()) {
    throw std::runtime_error("read_result is not well-formed CBOR");
  }
  const std::uint8_t head = bytes[at++];
  const unsigned major = head >> 5;
  const unsigned info = head & 0x1f;
  std::uint64_t argument = info;
  if (info >= 24 && info <= 27) {
    const std::size_t width = std::size_t{1} << (info - 24);
    if (bytes.size() - at < width) {
      throw std::runtime_error("read_result is not well-formed CBOR");
    }
    argument = 0;
    for (std::size_t n = 0; n < width; ++n) {
      argument = (argument << 8) | bytes[at++];
    }
  } else if (info > 27) {
    throw std::runtime_error("read_result is not deterministic CBOR");
  }
  Node node;
  switch (major) {
  case 0:
    node.kind = Node::Kind::Uint;
    node.number = argument;
    break;
  case 2:
  case 3:
    if (bytes.size() - at < argument) {
      throw std::runtime_error("read_result is not well-formed CBOR");
    }
    at += static_cast<std::size_t>(argument);
    break;
  case 4:
    node.kind = Node::Kind::Array;
    for (std::uint64_t n = 0; n < argument; ++n) {
      node.items.push_back(decode(bytes, at, depth + 1));
    }
    break;
  case 5:
    for (std::uint64_t n = 0; n < argument * 2; ++n) {
      decode(bytes, at, depth + 1);
    }
    break;
  case 6:
    decode(bytes, at, depth + 1);
    break;
  default:
    break;
  }
  return node;
}

// The `profile_violation` finding code (P2 section 5.1) and the profile subject kind (P2 section 6).
constexpr std::uint64_t kProfileViolation = 46;
constexpr std::uint64_t kProfileSubject = 4;

// Adds a finding to the per-check counts when it is a `profile_violation` of a profile check. A
// finding is [code, reason, subject, position, offset, length, count], each field after the code an
// option: [1] absent or [2, value] present.
void add_finding(const Node &finding, std::map<std::uint64_t, std::uint64_t> &failed) {
  if (finding.kind != Node::Kind::Array || finding.items.size() != 7 ||
      finding.items[0].kind != Node::Kind::Uint || finding.items[0].number != kProfileViolation) {
    return;
  }
  const Node &subject = finding.items[2];
  if (subject.items.size() != 2 || subject.items[0].number != 2) {
    return;
  }
  const Node &profile = subject.items[1];
  if (profile.items.size() != 3 || profile.items[0].number != kProfileSubject ||
      profile.items[2].items.size() != 2) {
    return;
  }
  const Node &count = finding.items[6];
  failed[profile.items[2].items[1].number] += count.items.size() == 2 ? count.items[1].number : 0;
}

void add_findings(const Node &list, std::map<std::uint64_t, std::uint64_t> &failed) {
  for (const Node &finding : list.items) {
    add_finding(finding, failed);
  }
}

// The profile report of a `read_result`: the findings of the file, of each segment and of each
// frame, as the read result lays them out (P7 section 1.1).
std::string profile_report(const gts::Bytes &result) {
  std::size_t at = 0;
  const Node root = decode(result, at);
  if (at != result.size() || root.items.size() != 7) {
    throw std::runtime_error("read_result is not a seven-field record");
  }
  std::map<std::uint64_t, std::uint64_t> failed;
  const Node &file = root.items[6];
  // A first-generation file [1, bytes] has no findings; a second-generation file is [2, segments,
  // findings, ...].
  if (file.items.size() == 7 && file.items[0].number == 2) {
    add_findings(file.items[2], failed);
    for (const Node &segment : file.items[1].items) {
      if (segment.items.size() != 18) {
        throw std::runtime_error("segment_result is not an eighteen-field record");
      }
      add_findings(segment.items[17], failed);
      for (const Node &frame : segment.items[16].items) {
        if (frame.items.size() != 11) {
          throw std::runtime_error("frame_result is not an eleven-field record");
        }
        add_findings(frame.items[10], failed);
      }
    }
  }
  std::string out = "{\"profile\":[";
  bool first = true;
  for (const auto &[check, count] : failed) {
    out += (first ? "[" : ",[") + std::to_string(check) + "," + std::to_string(count) + "]";
    first = false;
  }
  return out + "],\"core\":[]}";
}

std::string observation(const std::vector<std::string> &fields) {
  const std::string prefix = "{\"id\":" + json_string(fields[0]) +
                             ",\"suite_sha256\":" + json_string(fields[1]) +
                             ",\"input_sha256\":" + json_string(fields[2]);
  try {
    const gts::Bytes data = read_file(fields[3]);
    const gts::Bytes result = gts::v2_read_result(data, fields[4]);
    std::string nested;
    if (fields.size() == 6 && fields[5] == "nested_results") {
      nested = ",\"nested_results\":" + json_string(hex(gts::v2_read_nested_results(data, fields[4])));
    } else if (fields.size() == 6 && fields[5] == "profile") {
      nested = ",\"result\":" + profile_report(result);
    }
    return prefix + ",\"read_result\":" + json_string(hex(result)) + nested + "}";
  } catch (const gts::Error &error) {
    std::cerr << fields[0] << ": " << error.code() << ": " << error.message() << '\n';
    return prefix + ",\"error\":" + json_string(error.code()) + "}";
  }
}

std::string compaction(const std::vector<std::string> &fields) {
  const std::string prefix = "{\"id\":" + json_string(fields[0]);
  try {
    return prefix + ",\"output\":" + json_string(hex(gts::v2_compact(read_file(fields[3]), fields[4]))) + "}";
  } catch (const gts::Error &error) {
    std::cerr << fields[0] << ": " << error.code() << ": " << error.message() << '\n';
    return prefix + ",\"error\":" + json_string(error.code()) + "}";
  }
}

// Compacts each line of the compaction list `work_path` and writes the observations to `out_path`.
int compactions(const char *work_path, const char *out_path) {
  std::ifstream work(work_path);
  if (!work) {
    std::cerr << "cannot open compaction list " << work_path << '\n';
    return 2;
  }
  std::ofstream out(out_path);
  if (!out) {
    std::cerr << "cannot write compactions " << out_path << '\n';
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
      if (fields.size() != 5) {
        std::cerr << "compaction line " << line_number << " does not hold five fields\n";
        return 2;
      }
      out << compaction(fields) << '\n';
    }
  } catch (const std::exception &error) {
    std::cerr << "compaction line " << line_number << ": " << error.what() << '\n';
    return 1;
  }
  return 0;
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 3 && argc != 5) {
    std::cerr << "usage: conformance WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]\n";
    return 2;
  }
  if (argc == 5) {
    if (const int status = compactions(argv[3], argv[4]); status != 0) {
      return status;
    }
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
      if (fields.size() != 5 && !(fields.size() == 6 && (fields[5] == "nested_results" || fields[5] == "profile"))) {
        std::cerr << "work line " << line_number << " does not hold five fields, or six with nested_results or profile\n";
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
