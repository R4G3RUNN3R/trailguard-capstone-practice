# TrailGuard design

TrailGuard is a private, AI-assisted Boot.dev capstone benchmark: a small Linux command-line tool for verifying that a synthetic release directory still matches a previously trusted manifest. It must be useful in a reproducibility workflow, but not claim a release is secure or approved merely because bytes match.

## Approaches and scope
A local deterministic CLI was selected over a service because it keeps evidence on disk and avoids authentication, hosting, networking and ongoing cost. A plain hash list would be shorter but lacks explicit invalid-path rejection and structured differences. Python 3.10+ stdlib only, Linux/macOS POSIX directory descriptors, no packaging dependencies, no secrets or real production files. Input roots are explicit, trusted, static directories, owned by the operator. An attacker that can alter the trusted manifest or race rename untrusted trees is outside the authenticity guarantee.

## Requirements
- snapshot reads a directory without following symlinks and outputs a deterministic JSON manifest; no writes to input.
- manifest records every regular file's canonical POSIX relative path, SHA-256 and byte count; refuses symlinks, hard-linked files, special files, traversal, oversized or unstable input; deterministic sorted records.
- verify compares snapshot with a locally trusted external manifest; reports missing, unexpected, modified and unchanged files and returns exit status 1 for drift, 2 for malformed/unsafe input. Invalid scan cannot yield a pass.
- use bounded input size, duplicate-key detection, strict schema/types/paths, no absolute paths or platform aliases. Never evaluate content or execute files. Idempotent outputs, no raw file contents.
- require manifest path outside snapshot root by documented operator workflow. CLI emits stdout JSON, errors stderr JSON; no network, credentials, subprocesses, publishing or deployment.
- provide independent synthetic fixtures and tests with exact hashes, drift, unsafe entries, denied paths, limits; fresh isolated test run and example usage.
- SHA-256 is evidence of equality to a separately trusted original, not identity, provenance, approval, confidentiality, malware detection or signature. No system-wide tests, no actual release usage.
