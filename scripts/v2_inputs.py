# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Resolve and authenticate expanded and derived v2 corpus bytes."""

import hashlib
import posixpath
import subprocess
from pathlib import Path


class Corpus:
    def __init__(self, root, files, inputs=None):
        self.root = root
        self.files = files
        self.inputs = inputs

    def resolve(self, name, ref):
        for base in (posixpath.dirname(name), name.split("/")[0], ""):
            path = posixpath.normpath(posixpath.join(base, ref))
            if path in self.files:
                return path
        raise ValueError(f"{name}: unlisted file {ref}")

    def source(self, path):
        local = self.root / path
        if local.is_file():
            return local
        if self.inputs and (self.inputs / "vectors/v2" / path).is_file():
            return self.inputs / "vectors/v2" / path
        return None

    def unpack(self, path):
        local = self.root / path
        args = ["zstd", "-dc", "--long=27"]
        if Path(str(local) + ".zst").is_file():
            return args + [str(local) + ".zst"]
        if Path(str(local) + ".patch.zst").is_file():
            base = self.source("PF-stream/stream-pass.bin")
            if base:
                return args + [f"--patch-from={base}", str(local) + ".patch.zst"]
        raise ValueError(
            f"{path}: missing input, supply --inputs with the extracted archive"
        )

    def read(self, path):
        source = self.source(path)
        data = (
            source.read_bytes()
            if source
            else subprocess.check_output(self.unpack(path))
        )
        self.check(path, hashlib.sha256(data).hexdigest())
        return data

    def check(self, path, digest):
        if digest != self.files[path]:
            raise ValueError(f"{path}: checksum mismatch")

    def verify(self, paths=None):
        for path in self.files if paths is None else sorted(paths):
            if path.endswith("/SHA256SUMS"):
                for line in self.read(path).decode().splitlines():
                    digest, relative = line.split("  ", 1)
                    self.check(self.resolve(path, relative), digest)
                continue
            source = self.source(path)
            if source:
                with source.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256")
            else:
                with subprocess.Popen(
                    self.unpack(path), stdout=subprocess.PIPE
                ) as process:
                    digest = hashlib.file_digest(process.stdout, "sha256")
                    if process.wait():
                        raise ValueError(f"{path}: expansion failed")
            self.check(path, digest.hexdigest())

    def derive(self, path, recipe):
        data = self.read(path)
        if "slices" in recipe:
            pieces = []
            for start, end in recipe["slices"]:
                if not 0 <= start <= end <= len(data):
                    raise ValueError(f"{path}: invalid slice")
                pieces.append(data[start:end])
            data = b"".join(pieces)
        if "append" in recipe:
            data += bytes.fromhex(recipe["append"])
        if "carrier" in recipe:
            data += self.read(recipe["carrier"])
        data = bytearray(data)
        for offset, hex_value in recipe.get("patches", []):
            value = bytes.fromhex(hex_value)
            if not 0 <= offset <= len(data) - len(value):
                raise ValueError(f"{path}: invalid patch")
            data[offset : offset + len(value)] = value
        if "truncate" in recipe:
            length = recipe["truncate"]
            if not 0 <= length <= len(data):
                raise ValueError(f"{path}: invalid truncation")
            del data[length:]
        if len(data) != recipe.get("length", len(data)):
            raise ValueError(f"{path}: wrong derived length")
        return data

    def bind(self, name, doc, case, sources, verify):
        refs = {
            k: self.resolve(name, v)
            for k, v in case.items()
            if k.endswith("_file") and isinstance(v, str)
        }
        if name == "P10/snapshot-query-evidence/invocations.json":
            refs["source"] = self.resolve(name, case["source"])
            self.check(refs["source"], case["source_sha256"])
        if name == "P12/publication.json" and "file" in case["result"]:
            refs["output_file"] = self.resolve(name, case["result"]["file"])
        if "materials" in case:
            refs["materials"] = self.resolve(name, case["materials"])
        for i, member in enumerate(case.get("holder", [])):
            if member["member_file"]:
                refs[f"holder/{i}"] = self.resolve(name, member["member_file"])
        if "source_file" in case.get("compaction", {}):
            refs["compaction/source_file"] = self.resolve(
                name, case["compaction"]["source_file"]
            )
            self.check(
                refs["compaction/source_file"], case["compaction"]["source_sha256"]
            )
        path = refs.get("input_file") or refs.get("source_file")
        digest = None
        recipe = {}
        if "input_file" in doc and not path:
            path = self.resolve(name, doc["input_file"])
        if name == "P11/manifest.json":
            path = self.resolve(name, case["wire"])
            self.check(path, case["file_sha256"])
        if name == "P11/negative.json":
            source = sources[case["source"]]
            path = self.resolve(name, source["wire"])
            digest = case["sha256"]
            recipe = {k: case[k] for k in ("patches", "truncate") if k in case}
            if "replace_carrier" in case:
                recipe.update(
                    slices=[[0, source["source_extent"]]],
                    carrier=self.resolve(name, case["replace_carrier"]),
                )
        if "input_edit" in case or "input_cut" in case:
            edit = case.get("input_edit") or case["input_cut"]
            path = self.resolve(name, edit["file"])
            digest = edit["sha256"]
            recipe = {
                "length": edit["length"],
                "slices": edit.get("slices", [[0, edit["length"]]]),
                "patches": edit.get("patches", []),
            }
        if "replace_byte" in case:
            change = case["replace_byte"]
            offset = change["offset"]
            if self.read(path)[offset] != change["from"]:
                raise ValueError(f"{path}: replacement precondition failed")
            recipe = {"patches": [[offset, bytes([change["to"]]).hex()]]}
        if "suffix_hex" in case:
            recipe = {
                "slices": [[0, doc["prefix_length"]]],
                "append": case["suffix_hex"],
            }
        path = path or name
        if recipe and (verify or not digest):
            actual = hashlib.sha256(self.derive(path, recipe)).hexdigest()
            if digest and actual != digest:
                raise ValueError(
                    f"{name}: derived checksum mismatch for {case.get('name', case.get('label'))}"
                )
            digest = actual
        elif digest and not recipe:
            self.check(path, digest)
        return {
            "input_file": path,
            "input_sha256": digest or self.files[path],
            "references": refs,
            **({"recipe": recipe} if recipe else {}),
        }
