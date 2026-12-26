# DiffQuorum

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16755/badge)](https://www.bestpractices.dev/projects/16755)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/diffquorum/attestations)
[![CI](https://github.com/Ziqi/diffquorum/actions/workflows/ci.yml/badge.svg)](https://github.com/Ziqi/diffquorum/actions/workflows/ci.yml)

> **English** | [简体中文](./README.zh-CN.md) · `v0.6.0` · Python 3.10+ stdlib (`0 deps`) · [CLI Reference](./docs/CLI_REFERENCE.md)

Zero-dependency deterministic verification engine for **hash-blinded diff review (`SHA-256`)**, **physically isolated holdout evaluation vaults**, and **Rogan-Gladen statistical evaluator calibration**.

> **Models extract; deterministic code decides.**  
> Automated reviewers and judges emit candidate verdicts; pure standard-library code verifies cryptographic submission provenance (`SHA-256` / `HMAC-SHA256`), physical inode disjointness between training and holdout sets, and bias-corrected pass rates with 95% Wilson confidence intervals before any artifact is accepted.

## 30-Second Quickstart

```bash
# Option A: Official Homebrew Tap (macOS & Linuxbrew)
brew install Ziqi/tap/diffquorum
diffquorum rogan-gladen --observed-passes 82 --total 100 --sensitivity 0.94 --specificity 0.92

# Option B: From Git (Python 3.10+ stdlib only, zero pip dependencies)
git clone https://github.com/Ziqi/diffquorum.git && cd diffquorum
python3 scripts/diffquorum.py init --root /tmp/dq-demo
python3 scripts/diffquorum.py quorum --root /tmp/dq-demo --topic "Verify hash-blinded peer diff review"
python3 scripts/diffquorum.py rogan-gladen --observed-passes 82 --total 100 --sensitivity 0.94 --specificity 0.92
```

## What Code Verifies

| Verification Pillar | Deterministic Invariant | CLI Entrypoints |
| :--- | :--- | :--- |
| **Hash-Blinded Diff Review (`SHA-256`)** | Rejects single-model self-synthesis (`SOLO_SYNTHESIS`); requires `>= 2` independent authors, distinct source kinds, and non-identical `SHA-256` submissions bound to `--diff-sha256` before emitting `MULTI_SEAT_DECISION`; exports anonymized `Peer A/B/C` packets (`blind_packet.md`) with local `reveal_map.json`. | `quorum`, `quorum-submit`, `quorum-blind`, `quorum-resolve`, `bundle-ast` |
| **Isolated Holdout Evaluation Vaults** | Proves physical disjointness between training corpora and holdout exam vaults via `realpath` plus `(st_dev, st_ino)` ancestor walks (immune to symlink `..` traversal and case-insensitive filesystems) alongside strict ID decontamination checks. | `exam-isolation`, `blind-eval-check`, `mm-verify` |
| **Rogan-Gladen Statistical Calibration** | Calibrates binary automated judges on dual-class golden labels (`Se`, `Sp`, `Youden's J`, `Cohen's Kappa`) with strict boolean typing, then computes bias-corrected Rogan-Gladen true pass rates with asymptotic 95% Wilson confidence intervals. | `judge-calibrate`, `rogan-gladen` |
| **Cryptographic Approval & Supply-Chain Gates** | Verifies canonical `HMAC-SHA256` cross-node approval anchors (`--key-file` `0600` `O_NOFOLLOW`), zero-trust `#fragment` capability tokens (triple `HMAC` + single-use `jti`), anti-doc-drift pre-push checks, and bit-for-bit reproducible source archives. | `anchor-verify`, `capability-verify`, `release-preflight`, `archive` |
| **Session Coordination & Governance Suite** | Provides `fcntl.flock` mutexes, pre-flight writeability checks, lossless `SHA-256` ledger folding, decision retrospectives (`RIGHT -> SFT`, `WRONG -> SFT + DPO`), and declarative workflow gates. | [`docs/CLI_REFERENCE.md`](./docs/CLI_REFERENCE.md) · [`docs/PITFALLS_AND_FIXES.md`](./docs/PITFALLS_AND_FIXES.md) |

## Reproducibility & Assurance

```bash
python3 -W error -m unittest discover -s tests -v
python3 -W error tests/test_coverage_gate.py --min-coverage 90.0
python3 -W error tests/fuzz_diffquorum.py --iterations 2000
python3 -W error scripts/diffquorum.py sanitize-lint --target .
```

- **Assurance**: OpenSSF Best Practices Silver (`#16755`) · Sigstore SLSA Build L3 · `REUSE 3.3` · `93.10%` core statement coverage · 2,000-iteration fuzz gate · [SECURITY_ASSURANCE_CASE.md](./SECURITY_ASSURANCE_CASE.md).
- **Modular Skills**: [`diffquorum-quorum`](./skills/diffquorum-quorum/SKILL.md) · [`diffquorum-gate`](./skills/diffquorum-gate/SKILL.md) · [`diffquorum-coord`](./skills/diffquorum-coord/SKILL.md).
- **License & Docs**: [MIT License](./LICENSE) · [CHANGELOG.md](./CHANGELOG.md) · [SECURITY.md](./SECURITY.md) · [简体中文](./README.zh-CN.md).
