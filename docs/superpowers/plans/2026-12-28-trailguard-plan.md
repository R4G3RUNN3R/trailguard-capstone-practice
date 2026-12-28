# TrailGuard Implementation Plan

> **For agentic workers:** use test-driven implementation and an independent final review.

**Goal:** Compare a trusted original release manifest to a candidate static artifact tree.

**Architecture:** A pure schema/diff layer validates JSON, and a POSIX directory-FD scanner reads only regular files with no symlink following. The CLI streams JSON to stdout, with no writes or network.

**Tech stack:** Python 3.10+ POSIX, unittest.

**Spec:** docs/superpowers/specs/2026-12-28-trailguard-design.md

## Global constraints
No secrets, deployment, network or publication. Manifest outside tree. Static owner-controlled trees only. Reject nonregular files, links, unsafe paths and bounded-input failures. Real filesystem tests, deterministic JSON.

## Review focus
- Symlink/ancestor/hardlink/FIFO attacks must fail closed before reading.
- Malformed JSON duplicate keys, bool as byte size and traversal aliases must fail closed.
- Equal-size modified content must be classified as modified.
- Output order and hashes must be deterministic; manifest may not trust its own self-inclusion.
- Bounded traversal and file bytes; report error instead of partial pass.

## Tasks
1. Tests first: literal snapshot hashes, sorted paths, identical output, missing+added+changed+unchanged, CLI exit codes.
2. Add invalid path/schema tests, including object duplicate key and invalid int; implement strict parse/validation and pure diff.
3. Add symlink, directory symlink, hard-link, FIFO, oversized entry/file tests; implement descriptor-based scanner with O_NOFOLLOW, O_NONBLOCK, fstat and consistency checks; run full suite.
4. Add demo and README with verified commands, explicit static trust scope and no independent human mastery; test clean checkout, package original files only and send parent for independent review; no publication.
