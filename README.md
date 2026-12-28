# TrailGuard — offline artifact integrity comparison

TrailGuard compares a static, owner-controlled release directory against a previously trusted JSON manifest. It reports precisely what is missing, new, changed, or unchanged, without executing artifacts or accessing a network.

**Provenance:** Original AI-assisted educational project authored for an authorized Boot.dev capstone benchmark. Synthetic examples only; not a production security product, certification of an actual release, or evidence of independent human programming mastery.

## Motivation

An installation package can be built twice and appear successful while containing different bytes, missing documentation, or an accidental extra file. A simple deterministic tree manifest separates the question “do these bytes match the expected bytes?” from the larger question “is this release safe to approve?” TrailGuard is meant to make the first question easy to test reproducibly.

## Quick Start

Requires Python 3.10+ and a POSIX environment that supports directory descriptors and no-follow file opens. Verified on Linux/Python 3.12; macOS, Windows and remote filesystems are **not validated**. Use a physical, symlink-free, static path; on macOS aliases such as /tmp may require their real directory path.

Run the tests and synthetic demonstration from this repository:

```sh
python3 -m unittest discover -s tests -v
sh demo/run-demo.sh
```

The demo creates its own disposable temporary directory, verifies identical bytes, then introduces one changed file and an unexpected file. It checks actual exit status 1 and prints the resulting report.

## Usage

Create a manifest outside the directory being scanned, then retain it securely and independently:

```sh
python3 trailguard.py snapshot /physical/path/to/artifacts > approved-manifest.json
python3 trailguard.py verify /physical/path/to/candidate approved-manifest.json
```

The shell creates the redirected output file before TrailGuard runs, so never redirect it into the input tree. Use fresh separate output storage, never an already approved manifest that might be truncated on error. The project does not manage signatures, approvals or trust storage.

- Exit **0**: snapshot generated, or candidate files match the expected manifest.
- Exit **1**: verification found byte-level differences or missing/unexpected regular files.
- Exit **2**: malformed input, unsupported environment, unsafe link, unreadable file, configured bound exceeded, or argument error. Non-argument errors yield structured JSON on stderr and no partial success report; argparse reports usage errors as text.
- Differences use stable sorted path lists; manifests contain a schema version, paths, sizes and SHA-256 digests, not file contents.
- Snapshot output does not include timestamps, absolute paths or machine identifiers.

The scanner supports no more than 5,000 files, 10,000 filesystem entries, 64 nested directories, 1,024 UTF-8 bytes in relative paths, 100 MiB per file and 512 MiB total artifact bytes. Manifest input/output is limited to 8 MiB. These are intentional local resource bounds rather than a performance guarantee.

### Trust and limitations

- The manifest must be trusted separately. Matching a compromised manifest proves nothing. SHA-256 comparisons are not signing, attribution, confidentiality, antivirus, entitlement, or authorization checks.
- Inputs must be local, owner-controlled, **quiesced** directories and a regular manifest file outside them. Do not scan a whole home directory or broad filesystem paths. The explicit filesystem root is refused; no symlinks or hardlinks are followed. Ambiguous parent traversal and double-leading slash paths are refused.
- Descriptor-relative traversal, no-follow opens, regular-file checks, link-count checks and consistency checks reduce accidental unsafe reads. This is **not an atomic filesystem snapshot or a guarantee against a concurrent adversary**; another process can change a previously read file during or after verification. Stop writers first, or obtain an independently read-only filesystem snapshot.
- Comparisons cover file names, byte counts and byte hashes only. Permissions, owner IDs, empty directories, xattrs and ACLs are outside scope.
- Filenames are case-sensitive as listed; Windows aliases and Windows filesystem semantics aren't supported. Special files, symbolic links, hardlinked files, malformed UTF-8 and unsafe relative paths are rejected.
- No deployment, no shell execution of artifact content, no external calls, no credentials, no third-party packages.

## Contributing

Run the full suite with `python3 -m unittest discover -s tests -v`. New behavior should include a failing test that catches the bug before a minimal fix. Use isolated synthetic fixtures, never real customer files, private keys or production folders. Do not broaden the static-tree contract without a documented security review. There is no production deployment or project-specific release approval in this benchmark.

## Files

- `trailguard.py` - dependency-free CLI.
- `tests/test_trailguard.py` - standard-library unit/integration test suite using real synthetic temporary trees.
- `demo/run-demo.sh` - synthetic smoke demonstration.
- `docs/superpowers/` - original design and implementation plan.
