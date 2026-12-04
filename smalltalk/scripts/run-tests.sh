#!/usr/bin/env sh
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
set -eu

cd /opt/pharo

# Save the loaded packages in the container's image once. Each suite starts
# from that image and releases its heap before the next suite starts.
pharo eval "Metacello new
  baseline: 'Gts';
  repository: 'tonel:///workspace/smalltalk/src';
  load: #('tests').
Smalltalk snapshot: true andQuit: true"

test_classes=$(pharo eval "[ | classes out |
classes := TestCase allSubclasses select: [ :class |
  class package name asString = 'Gts-Tests' and: [ class isAbstract not ] ].
classes ifEmpty: [ Error signal: 'No SUnit test classes in Gts-Tests' ].
out := Stdio stdout.
(classes collect: [ :class | class name ]) sorted do: [ :name |
  out nextPutAll: name; nextPutAll: String lf ].
out flush.
Smalltalk exitSuccess ] value")

status=0
for test_class in $test_classes; do
  printf 'Running %s\n' "$test_class"
  if pharo eval "[ | result out |
    result := (Smalltalk globals at: #'$test_class') suite run.
    out := Stdio stdout.
    out nextPutAll: result printString; nextPutAll: String lf.
    result failures, result errors do: [ :test | out nextPutAll: test printString; nextPutAll: String lf ].
    out flush.
    result hasPassed ifTrue: [ Smalltalk exitSuccess ] ifFalse: [ Smalltalk exitFailure ] ] value"; then
    continue
  else
    status=$?
    printf '%s exited with status %s\n' "$test_class" "$status" >&2
  fi
done
exit "$status"
