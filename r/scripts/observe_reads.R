#!/usr/bin/env Rscript
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

# Runs the shared v2 read vectors of a work list through the R C ABI wrapper.
#
# usage: Rscript r/scripts/observe_reads.R WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]
#
# With the compaction list of scripts/v2_read_work.py (id, suite digest, output digest, input path,
# declaration), each line is also compacted by v2_compact and written as a JSON line with
# "output" (lowercase hex) or "error" (the C ABI error code).
#
# The work list is the one scripts/v2_read_work.py writes. Each line is read by v2_read_result
# under its declaration. A row whose sixth field is "profile" also carries "result": each failed
# profile check of the read, with the sum of the counts of its profile_violation findings, in
# ascending check order. The observations are JSON lines in the format
# scripts/count_ts_reads.py compares. Run with the gmeowgts package installed and libgts loadable.

suppressPackageStartupMessages(library(gmeowgts))

# The code of the finding profile_violation (P2 section 6.1).
PROFILE_VIOLATION <- 46
# The subject kind of a profile (P2 section 6.1).
PROFILE_SUBJECT <- 4
# The option item that marks a present option, [2, value].
PRESENT <- 2
# Byte counts of the CBOR argument that follows an initial byte with additional information 24-27.
ARGUMENT_SIZES <- c(`24` = 1, `25` = 2, `26` = 4, `27` = 8)
TWO_53 <- 2^53

# Decodes one CBOR data item that spans the whole of `data`. An integer within the exact range is
# {kind = "int", value}, a larger one is {kind = "big"}, an array is {kind = "array", items},
# a map is {kind = "map", pairs = list(list(key, value), ...)}, a tag is {kind = "tag", value}, and
# every other item is {kind = "other"}.
cbor_decode <- function(data) {
  pos <- 1
  n <- length(data)

  exact <- function(value) {
    if (value >= TWO_53) {
      stop("CBOR: length exceeds the exact integer range", call. = FALSE)
    }
    value
  }

  # The value of a CBOR argument with additional information `info`, read from the bytes after it.
  argument <- function(info) {
    if (info < 24) {
      return(info)
    }
    size <- ARGUMENT_SIZES[as.character(info)]
    if (is.na(size)) {
      stop(sprintf("CBOR: unsupported additional information %d", info), call. = FALSE)
    }
    if (pos + size - 1 > n) {
      stop("CBOR: truncated argument", call. = FALSE)
    }
    value <- 0
    for (offset in 0:(size - 1)) {
      value <- value * 256 + as.integer(data[pos + offset])
    }
    pos <<- pos + size
    value
  }

  decode_item <- function() {
    if (pos > n) {
      stop("CBOR: truncated item", call. = FALSE)
    }
    initial <- as.integer(data[pos])
    pos <<- pos + 1
    major <- initial %/% 32
    value <- argument(initial %% 32)
    if (major == 0 || major == 1) {
      if (value >= TWO_53) {
        return(list(kind = "big"))
      }
      return(list(kind = "int", value = if (major == 0) value else -1 - value))
    }
    if (major == 2 || major == 3) {
      length <- exact(value)
      if (pos + length - 1 > n) {
        stop("CBOR: truncated string", call. = FALSE)
      }
      pos <<- pos + length
      return(list(kind = "other"))
    }
    if (major == 4) {
      count <- exact(value)
      items <- vector("list", count)
      for (index in seq_len(count)) {
        items[[index]] <- decode_item()
      }
      return(list(kind = "array", items = items))
    }
    if (major == 5) {
      count <- exact(value)
      pairs <- vector("list", count)
      for (index in seq_len(count)) {
        key <- decode_item()
        pairs[[index]] <- list(key, decode_item())
      }
      return(list(kind = "map", pairs = pairs))
    }
    if (major == 6) {
      return(list(kind = "tag", value = decode_item()))
    }
    list(kind = "other")
  }

  root <- decode_item()
  if (pos != n + 1) {
    stop("CBOR: trailing bytes after the read result", call. = FALSE)
  }
  root
}

# The integer value of an integer node, or NA for any other node (including NULL).
int_value <- function(node) {
  if (identical(node$kind, "int")) node$value else NA_real_
}

# The node of a present option [2, value], or NULL for an absent option [1] or a malformed one.
present <- function(option) {
  if (identical(option$kind, "array") && length(option$items) == 2 &&
        isTRUE(int_value(option$items[[1]]) == PRESENT)) {
    return(option$items[[2]])
  }
  NULL
}

# The check and count of a profile_violation finding, or NULL for any other array. A finding is
# [46, option, option, subject, option, option, option(count)], and a profile subject is
# [4, profile, option(check)].
violation <- function(node) {
  if (length(node$items) != 7 || !isTRUE(int_value(node$items[[1]]) == PROFILE_VIOLATION)) {
    return(NULL)
  }
  subject <- present(node$items[[3]])
  if (!identical(subject$kind, "array") || length(subject$items) != 3) {
    return(NULL)
  }
  if (!isTRUE(int_value(subject$items[[1]]) == PROFILE_SUBJECT)) {
    return(NULL)
  }
  check_node <- present(subject$items[[3]])
  check <- int_value(check_node)
  if (is.na(check)) {
    stop("profile_violation without a check", call. = FALSE)
  }
  count_node <- present(node$items[[7]])
  if (identical(count_node$kind, "big")) {
    stop("profile_violation with a count outside the exact integer range", call. = FALSE)
  }
  count <- int_value(count_node)
  if (is.na(count)) {
    count <- 0
  }
  if (check < 0 || count < 0) {
    stop("profile_violation with a negative check or count", call. = FALSE)
  }
  c(check, count)
}

# Appends the check and count of every profile_violation finding under `node` to `found`.
collect <- function(node, found) {
  if (identical(node$kind, "array")) {
    finding <- violation(node)
    if (!is.null(finding)) {
      found$checks <- c(found$checks, finding[1])
      found$counts <- c(found$counts, finding[2])
    }
    for (item in node$items) {
      collect(item, found)
    }
  } else if (identical(node$kind, "map")) {
    for (pair in node$pairs) {
      collect(pair[[1]], found)
      collect(pair[[2]], found)
    }
  } else if (identical(node$kind, "tag")) {
    collect(node$value, found)
  }
  invisible(NULL)
}

# The profile report of a read result, encoded as a JSON object.
profile_report <- function(read_result) {
  found <- new.env(parent = emptyenv())
  found$checks <- numeric(0)
  found$counts <- numeric(0)
  collect(cbor_decode(read_result), found)
  checks <- sort(unique(found$checks))
  entries <- vapply(checks, function(check) {
    sprintf("[%.0f,%.0f]", check, sum(found$counts[found$checks == check]))
  }, character(1))
  paste0('{"profile":[', paste(entries, collapse = ","), '],"core":[]}')
}

json_string <- function(text) {
  if (!grepl("[\\\\\"\n\r\t]", text)) {
    return(paste0('"', text, '"'))
  }
  text <- gsub("\\", "\\\\", text, fixed = TRUE)
  text <- gsub('"', '\\"', text, fixed = TRUE)
  text <- gsub("\n", "\\n", text, fixed = TRUE)
  text <- gsub("\r", "\\r", text, fixed = TRUE)
  text <- gsub("\t", "\\t", text, fixed = TRUE)
  paste0('"', text, '"')
}

# The lowercase hexadecimal text of a raw vector; as.character of a raw is its two-digit hex.
hex <- function(bytes) {
  paste(as.character(bytes), collapse = "")
}

# Splits a line on tabs, keeping empty fields.
split_tabs <- function(line) {
  strsplit(paste0(line, "\t"), "\t", fixed = TRUE)[[1]]
}

read_bytes <- function(path) {
  size <- file.size(path)
  if (is.na(size)) {
    stop(sprintf("cannot open %s", path), call. = FALSE)
  }
  if (size == 0) {
    return(raw(0))
  }
  readBin(path, what = "raw", n = size)
}

# Reads one work-list row and returns its observation as a JSON object.
observation <- function(fields) {
  id <- fields[1]
  revision <- fields[2]
  digest <- fields[3]
  path <- fields[4]
  declaration <- fields[5]
  flag <- fields[6]
  parts <- c(
    paste0('"id":', json_string(id)),
    paste0('"suite_sha256":', json_string(revision)),
    paste0('"input_sha256":', json_string(digest))
  )
  data <- tryCatch(read_bytes(path), error = function(e) e)
  if (inherits(data, "error")) {
    parts <- c(parts, paste0('"error":', json_string(paste0("io: ", conditionMessage(data)))))
    return(paste0("{", paste(parts, collapse = ","), "}"))
  }

  # A structured C ABI failure is an observation; any other error is a defect in this runner.
  result <- tryCatch(
    v2_read_result(data, declaration),
    gmeowgts_error = function(e) e
  )
  if (inherits(result, "gmeowgts_error")) {
    parts <- c(parts, paste0('"error":', json_string(result$code)))
    return(paste0("{", paste(parts, collapse = ","), "}"))
  }
  if (identical(flag, "profile")) {
    parts <- c(parts, paste0('"result":', profile_report(result)))
  }
  parts <- c(parts, paste0('"read_result":', json_string(hex(result))))
  paste0("{", paste(parts, collapse = ","), "}")
}

# Compacts one compaction-list row and returns its observation as a JSON object.
compaction <- function(fields) {
  id <- paste0('"id":', json_string(fields[1]))
  data <- read_bytes(fields[4])
  result <- tryCatch(
    v2_compact(data, fields[5]),
    gmeowgts_error = function(e) e
  )
  if (inherits(result, "gmeowgts_error")) {
    return(paste0("{", id, ',"error":', json_string(result$code), "}"))
  }
  paste0("{", id, ',"output":', json_string(hex(result)), "}")
}

main <- function(arguments) {
  if (length(arguments) != 2 && length(arguments) != 4) {
    message("usage: observe_reads.R WORK_TSV OBSERVATIONS_JSONL [COMPACT_TSV COMPACTIONS_JSONL]")
    quit(status = 2)
  }
  lines <- readLines(arguments[1], warn = FALSE, encoding = "UTF-8")
  observations <- character(0)
  for (number in seq_along(lines)) {
    line <- lines[number]
    if (!nzchar(line)) {
      next
    }
    fields <- split_tabs(line)
    if (length(fields) != 6) {
      stop(sprintf("work line %d: bad field count", number), call. = FALSE)
    }
    observations <- c(observations, observation(fields))
  }
  writeLines(observations, arguments[2], useBytes = TRUE)
  if (length(arguments) == 4) {
    lines <- readLines(arguments[3], warn = FALSE, encoding = "UTF-8")
    results <- character(0)
    for (number in seq_along(lines)) {
      line <- lines[number]
      if (!nzchar(line)) {
        next
      }
      fields <- split_tabs(line)
      if (length(fields) != 5) {
        stop(sprintf("compaction line %d: bad field count", number), call. = FALSE)
      }
      results <- c(results, compaction(fields))
    }
    writeLines(results, arguments[4], useBytes = TRUE)
  }
}

main(commandArgs(trailingOnly = TRUE))
