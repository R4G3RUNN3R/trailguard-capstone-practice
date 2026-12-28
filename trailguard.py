#!/usr/bin/env python3
"""Compare an explicit static artifact directory against a trusted manifest."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from contextlib import contextmanager
from pathlib import PurePosixPath
from typing import Iterator

SCHEMA = 1
MAX_ENTRIES = 10_000
MAX_FILES = 5_000
MAX_DEPTH = 64
MAX_PATH_BYTES = 1_024
MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
CHUNK = 64 * 1024
HASH_PATTERN = re.compile(r"[0-9a-f]{64}", re.ASCII)


class UnsafeInput(ValueError):
    """Input was invalid or outside the supported static-tree contract."""


def check_platform() -> None:
    if os.name != "posix" or not all(
        hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "O_CLOEXEC")
    ) or os.open not in os.supports_dir_fd or os.scandir not in os.supports_fd:
        raise UnsafeInput("requires POSIX directory descriptors and O_NOFOLLOW")


def valid_path(path: object) -> bool:
    if not isinstance(path, str) or not path:
        return False
    try:
        if len(path.encode("utf-8")) > MAX_PATH_BYTES:
            return False
    except UnicodeError:
        return False
    parts = path.split("/")
    if len(parts) > MAX_DEPTH + 1:
        return False
    return (
        not any(part in ("", ".", "..") for part in parts)
        and not any(char in path for char in ("\\", ":"))
        and not any(ord(char) < 32 or ord(char) == 127 for char in path)
        and not PurePosixPath(path).is_absolute()
    )


def state(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns,
    )


def same_state(before: os.stat_result, after: os.stat_result) -> bool:
    return state(before) == state(after)


def dir_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def file_flags() -> int:
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def explicit_path(path: str) -> str:
    # Refuse ambiguous POSIX double-leading slashes and raw traversal before
    # abspath can erase the very components that need no-follow validation.
    if path.startswith("//") or ".." in path.split(os.path.sep):
        raise UnsafeInput("ambiguous explicit input path")
    return os.path.abspath(path)


@contextmanager
def open_directory(path: str) -> Iterator[int]:
    """Open every component using directory descriptors; never follow links."""
    absolute = explicit_path(path)
    handle = os.open(os.path.sep, dir_flags())
    try:
        for component in absolute.split(os.path.sep):
            if component:
                child = os.open(component, dir_flags(), dir_fd=handle)
                os.close(handle)
                handle = child
        yield handle
    finally:
        os.close(handle)


def assert_regular(info: os.stat_result, limit: int) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise UnsafeInput("expected ordinary regular file")
    if info.st_nlink != 1:
        raise UnsafeInput("hard-linked files are not supported")
    if info.st_size < 0 or info.st_size > limit:
        raise UnsafeInput("file exceeds size limit")


@contextmanager
def open_regular(name: str, parent: int, limit: int) -> Iterator[tuple[int, os.stat_result]]:
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    assert_regular(before, limit)
    handle = os.open(name, file_flags(), dir_fd=parent)
    try:
        observed = os.fstat(handle)
        assert_regular(observed, limit)
        if not same_state(before, observed):
            raise UnsafeInput("file changed before opening")
        yield handle, observed
        if not same_state(observed, os.fstat(handle)) or not same_state(
            observed, os.stat(name, dir_fd=parent, follow_symlinks=False)
        ):
            raise UnsafeInput("file changed during reading")
    finally:
        os.close(handle)


def hash_file(name: str, parent: int, remaining: int) -> tuple[int, str]:
    limit = min(MAX_FILE_BYTES, remaining)
    with open_regular(name, parent, limit) as (handle, before):
        digest = hashlib.sha256()
        total = 0
        while block := os.read(handle, CHUNK):
            total += len(block)
            if total > limit:
                raise UnsafeInput("file grew beyond size limit")
            digest.update(block)
        if total != before.st_size:
            raise UnsafeInput("file size changed during reading")
    return total, digest.hexdigest()


def scan(root: str) -> dict:
    check_platform()
    root = explicit_path(root)
    if root == os.path.sep:
        raise UnsafeInput("refusing filesystem root")
    files: list[dict] = []
    total_bytes = 0
    entry_count = 0

    def walk(handle: int, prefix: str, depth: int) -> None:
        nonlocal total_bytes, entry_count
        if depth > MAX_DEPTH:
            raise UnsafeInput("directory nesting limit exceeded")
        begin = os.fstat(handle)
        names: list[str] = []
        with os.scandir(handle) as stream:
            for entry in stream:
                entry_count += 1
                if entry_count > MAX_ENTRIES:
                    raise UnsafeInput("directory entry limit exceeded")
                names.append(entry.name)
        for name in sorted(names):
            relative = f"{prefix}/{name}" if prefix else name
            if not valid_path(relative):
                raise UnsafeInput("non-canonical artifact path")
            observed = os.stat(name, dir_fd=handle, follow_symlinks=False)
            if stat.S_ISDIR(observed.st_mode):
                nested = os.open(name, dir_flags(), dir_fd=handle)
                try:
                    if not same_state(observed, os.fstat(nested)):
                        raise UnsafeInput("directory changed before opening")
                    walk(nested, relative, depth + 1)
                    if not same_state(
                        observed, os.stat(name, dir_fd=handle, follow_symlinks=False)
                    ):
                        raise UnsafeInput("directory changed during reading")
                finally:
                    os.close(nested)
            elif stat.S_ISREG(observed.st_mode):
                if len(files) >= MAX_FILES:
                    raise UnsafeInput("file count limit exceeded")
                size, digest = hash_file(name, handle, MAX_TOTAL_BYTES - total_bytes)
                total_bytes += size
                files.append({"path": relative, "size": size, "sha256": digest})
            else:
                raise UnsafeInput("non-regular entry, including symlink or special file")
        if not same_state(begin, os.fstat(handle)):
            raise UnsafeInput("directory changed during reading")

    with open_directory(root) as handle:
        before = os.fstat(handle)
        walk(handle, "", 0)
        # Check that the explicit root still resolves to the same static tree.
        with open_directory(root) as current:
            if not same_state(before, os.fstat(current)):
                raise UnsafeInput("root changed during reading")
    files.sort(key=lambda file: file["path"])
    return {"schema": SCHEMA, "files": files}


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise UnsafeInput("duplicate JSON object key")
        result[key] = value
    return result


def parse_manifest(raw: bytes) -> dict:
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys)
    if (
        type(data) is not dict or set(data) != {"schema", "files"}
        or type(data["schema"]) is not int or data["schema"] != SCHEMA
        or type(data["files"]) is not list or len(data["files"]) > MAX_FILES
    ):
        raise UnsafeInput("invalid manifest structure or schema version")
    seen = set()
    total = 0
    for file in data["files"]:
        if type(file) is not dict or set(file) != {"path", "size", "sha256"}:
            raise UnsafeInput("invalid file record structure")
        path, size, digest = file["path"], file["size"], file["sha256"]
        if (
            not valid_path(path) or path in seen
            or type(size) is not int or not 0 <= size <= MAX_FILE_BYTES
            or type(digest) is not str or HASH_PATTERN.fullmatch(digest) is None
        ):
            raise UnsafeInput("invalid or duplicate file record")
        seen.add(path)
        total += size
        if total > MAX_TOTAL_BYTES:
            raise UnsafeInput("manifest total size exceeds limit")
    for path in seen:
        parts = path.split("/")
        for count in range(1, len(parts)):
            if "/".join(parts[:count]) in seen:
                raise UnsafeInput("file path cannot be an ancestor of another file")
    return data


def read_manifest(path: str, root: str) -> dict:
    check_platform()
    absolute = explicit_path(path)
    root = explicit_path(root)
    if os.path.commonpath((absolute, root)) == root:
        raise UnsafeInput("manifest must be outside the artifact directory")
    parent, name = os.path.split(absolute)
    if not name:
        raise UnsafeInput("manifest is not a regular file")
    with open_directory(parent) as directory:
        with open_regular(name, directory, MAX_MANIFEST_BYTES) as (handle, before):
            chunks = []
            total = 0
            while block := os.read(handle, CHUNK):
                total += len(block)
                if total > MAX_MANIFEST_BYTES:
                    raise UnsafeInput("manifest exceeds size limit")
                chunks.append(block)
            if total != before.st_size:
                raise UnsafeInput("manifest changed during reading")
    return parse_manifest(b"".join(chunks))


def compare(expected: dict, actual: dict) -> dict:
    indexed_expected = {record["path"]: record for record in expected["files"]}
    indexed_actual = {record["path"]: record for record in actual["files"]}
    previous, current = indexed_expected.keys(), indexed_actual.keys()
    missing = sorted(previous - current)
    unexpected = sorted(current - previous)
    modified, unchanged = [], []
    for path in sorted(previous & current):
        if indexed_expected[path] == indexed_actual[path]:
            unchanged.append(path)
        else:
            modified.append(path)
    return {
        "schema": SCHEMA,
        "status": "fail" if missing or unexpected or modified else "pass",
        "missing": missing,
        "unexpected": unexpected,
        "modified": modified,
        "unchanged": unchanged,
    }


def as_json(data: dict) -> str:
    return json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    snapshot = commands.add_parser("snapshot", help="write a manifest to stdout")
    snapshot.add_argument("root", help="explicit static artifact directory")
    verify = commands.add_parser("verify", help="compare against a trusted manifest")
    verify.add_argument("root", help="explicit static artifact directory")
    verify.add_argument("manifest", help="trusted manifest outside the artifact directory")
    args = parser.parse_args(argv)
    try:
        if args.command == "snapshot":
            encoded = as_json(scan(args.root))
            if len(encoded.encode("utf-8")) + 1 > MAX_MANIFEST_BYTES:
                raise UnsafeInput("generated manifest exceeds size limit")
            print(encoded)
            return 0
        trusted = read_manifest(args.manifest, args.root)
        result = compare(trusted, scan(args.root))
        print(as_json(result))
        return 1 if result["status"] == "fail" else 0
    except (UnsafeInput, OSError, UnicodeError, ValueError, RecursionError) as exc:
        # Never echo input contents or OS paths.
        reason = str(exc) if isinstance(exc, UnsafeInput) else type(exc).__name__
        print(as_json({"schema": SCHEMA, "status": "error", "reason": reason}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
