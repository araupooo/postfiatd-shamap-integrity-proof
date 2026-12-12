# Postfiatd SHAMap Integrity and Proof Pack

Commit-pinned assessment of postfiatd SHAMap node hashing and
serialization, state and transaction tree construction, missing-node
fetch/serve, and proof generation and verification at commit
`0085a1ff885d6a446369cf73a4430f75af22be55`, with a deterministic
harness covering inclusion proofs and negative proof cases.

**Verdict.** Node hashes are domain-separated SHA-512Half
(`TXN\0`/`SND\0`/`MLN\0`/`MIN\0`); the radix-16 tree shape is
canonical for a given item set; sync admits peer nodes only against
committed branch hashes with an added leaf-position check; proof
paths are leaf-first wire blobs verified root-first against the
committed root. The model reproduces all eight build roots and all
eight tear-down roots published in the pinned unit test exactly.
One exact observation: `verifyProofPath` does not compare the leaf
key with the queried key, so callers must check it (harness case 071).

**Harness.** 84 deterministic cases, 0 failures: hash/prefix
definitions, leaf formulas, pinned root vectors, wire/prefix
round-trips and parser edges, construction properties, inclusion
proofs for state/tx+meta/tx trees, 17 negative proof cases
(tampered leaf, tampered sibling, wrong root, truncated encodings,
malformed paths, non-member), node-ID encoding, and a missing-node
sync simulation. Every case prints its full SHA-256 in the unedited
log.

## Contents

- `assessment-report.md` — numbered claims S1-S14 with pinned
  file/line permalinks.
- `shamap-inventory.md` — generated inventory: 32 pinned files with
  full SHA-256, 61 located symbols with permalinks.
- `claim-evidence-index.md` — every claim mapped to a runnable check
  or pinned source permalink.
- `PERMALINKS.md` — pinned source permalinks and pack-file templates.
- `fresh-clone-repro.md` — clean-checkout reproduction.
- `scripts/extract_inventory.py` — inventory extractor (stdlib only).
- `scripts/shamap_harness.py` — SHAMap specification model + harness.
- `scripts/run_all.sh` — suite driver with digest verification and
  tamper negative tests.
- `scripts/outputs/` — unedited logs, `inventory.json`, `SHA256SUMS`.
- `.github/workflows/ci.yml` — assess + pages jobs.

## Reproduce

```sh
cd scripts
sh run_all.sh --verify-digests
```

Expected: exit 0, final line `run_all: ALL HARNESSES PASSED`.
Committed deterministic outputs are verified against `SHA256SUMS`
before any regeneration; the pinned postfiatd commit is cloned
shallow by SHA (or taken from `$POSTFIATD_SOURCE`), the inventory is
regenerated from pinned git objects and must diff empty against the
committed file, and tampered outputs are proven to fail
verification.

## Boundary

The harness is a specification model in pure Python; it does not
compile or run postfiatd, and does not test copy-on-write sharing,
caches, database storage, or peer transport. See
`assessment-report.md` section 8.
