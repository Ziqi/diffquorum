# DiffQuorum CLI & Archive Reference

Complete reference for all `diffquorum` subcommands, workspace archives, and governance primitives (Python 3.10+ stdlib only; backward-compatible with `.starcouncil/` workspaces and `starcouncil` CLI shims).

## Workspace Archives (`.diffquorum/`)

| Path | Role & Guardrail |
| :--- | :--- |
| `BOARD.md` | Shared status board and active locks (`< 3 KB` limit). |
| `logs/events.jsonl` | Append-only timeline of `init`, `dispatch`, `ack`, `lock`, `review`, and `quorum` events. |
| `pitfalls.md` / `fixes_log.md` | Recorded root-cause pitfalls and fixes surfaced automatically into `quorum` and `review` runs. |
| `meetings/<id>/` | Hash-verified submissions (`--diff-sha256`), `blind_packet.md`, `reveal_map.json`, and `RESOLUTION.json`. |
| `inbox/<seat>.jsonl`, `artifacts/`, `locks/` | Compact inbox envelopes (`O_NOFOLLOW`, `fcntl.flock`, `7d` idempotency, `60s` ACK silence), full disk payloads, and mutexes. |

## Subcommand Groups

### 1. Blind Review & Statistical Evaluation
- `quorum` / `quorum-submit` / `quorum-blind` / `quorum-resolve`: Enforce `>= 2` independent authors, distinct source kinds, and non-identical `SHA-256` hashes before issuing `MULTI_SEAT_DECISION`; anonymize peers into `Peer A/B/C`.
- `judge-calibrate --packet <json>`: Binary judge calibration (`Se`, `Sp`, `Youden's J`, `Cohen's Kappa`) on dual-class golden labels.
- `rogan-gladen --observed-passes <k> --total <n> --sensitivity <se> --specificity <sp>`: Rogan-Gladen de-biased pass rate with asymptotic 95% Wilson CI.
- `exam-isolation --packet <json>`: Verifies physical trainer-examiner vault disjointness via `realpath` and `(st_dev, st_ino)` ancestor walks plus ID decontamination.
- `blind-eval-check` / `mm-verify` / `bundle-ast`: Post-launch zero-context blind evaluation (`B0-B2`), `Fold-A/Fold-B` double-blind M&M autopsies, and Python AST dependency bundling.

### 2. Cryptographic Provenance & Supply Chain
- `anchor-verify --packet <json> [--key-file <0600_key>]`: Canonical `HMAC-SHA256` cross-host approval anchor validation (`diffquorum-cross-host-approval/v1`).
- `capability-verify --packet <json>`: Zero-trust `#fragment` capability token verification (triple `HMAC-SHA256`, single-use `jti`, finite timestamps).
- `release-preflight` / `archive` / `sanitize-lint`: Cross-file version parity, bit-for-bit reproducible PAX source tarballs, and secret/IP/UUID leak scanning.
- `scripts/doc_sync_gate.py --install-hook`: Git `pre-push` gate blocking code/script/registry pushes lacking matching documentation updates.

### 3. Coordination, Locks & Governance Checks
- `init` / `preflight` / `board` / `dispatch` / `ack` / `lock` / `doctor`: Workspace initialization, `<1s` writeability/CLI preflight, `flock` command locking, and workspace integrity checks.
- `plan {open,list,reopen,close}`: Atomic `0600` + `flock` pending-decision lock preventing competing drafts on the same scope.
- `wake-check` / `buried-check` / `extract-error-ids` / `doctor-comms`: ANSI-stripped idle prompt gating, buried approval scanning, narrow-screen wrapped error-ID stitching, and live daemon lock/provenance checks.
- `discuss-check` / `route-risk` / `dict-check` / `peer-gate-check` / `topology-check` / `handoff-check` / `deck-check` / `pipeline-check`: Declarative risk tiers (`R0-R3`), master-dictionary drift scans, context-sliced handoffs, and DAG stage `SHA-256` handoff verification.
- `curate` / `retrospective {open,review,list}` / `meetings` / `qa` / `preset`: Lossless `SHA-256` ledger folding, crash-safe decision retrospectives exporting `RIGHT -> SFT` and `WRONG -> SFT + DPO`, `0600` ledgers, and optional headless runner presets.

See [`docs/PITFALLS_AND_FIXES.md`](./PITFALLS_AND_FIXES.md) for the full catalog of field-tested engineering pitfalls and regressions.
