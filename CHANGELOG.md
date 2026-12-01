# Changelog

## [Unreleased]

- **Sub-Seat `SUBSEAT_PLAN_OPENED` `<=5.5s` Line-Lead Auto-Wakeup & Colloquial `Stop` Approval Gate (`plan_lock.py`, `wake_gates.py`, `docs/PITFALLS_AND_FIXES.md ## 46`)**:
  - Added `scan_subseat_plan_events_cursor` (`1.5s` debounce + 3 anti-ping-pong locks) waking idle `owner_seat` at most once per `(plan_id, reopen_count)` when `seat != owner_seat` opens or reopens a `WAITING_APPROVE` plan.
  - Expanded `_STOP_WAIT_PLAN_RE` (`evaluate_stop_consistency_gate`) to catch colloquial approval prompts (`请回复「开干」或「同意」`, `我即刻进入 Step 2: EXECUTE`) while excluding completed/pass-through statements, and added `开干` to `is_explicit_approval_text`.
- **Declarative Seat-Level `approval_owner` & Fail-Closed Future-Caution Approval Parsing (`plan_lock.py`, `deck_topologies.py`, `wake_gates.py`, `docs/PITFALLS_AND_FIXES.md ## 45`)**:
  - `open_pending_plan(..., seat_approval_owners=...)` resolves per-seat `approval_owner` bindings and rejects conflicting explicit `owner_seat` overrides; `build_default_deck_manifest` stamps `approval_owner` by default.
  - Hardened `HARD_FOLLOWUP_RESTRICTION_RE` / `FOLLOWUP_RESTRICTION_RE` to remain fail-closed on arbitrary imperative prohibitions (`approve。别提交。`, `approve。以后如果报错就停。`) while accepting standalone sentence-0 approvals followed by future-expansion recurrence reminders.

## v0.4.0 (2026-12-01)

Declarative multi-agent deck topologies, live wakeup-daemon provenance verification, 3-gate anti-sweep ticket close safety, and vertical vector hygiene release (zero third-party dependencies, Python 3.10+ stdlib only):

- **Seven Canonical Declarative Deck Topologies (`src/diffquorum/deck_topologies.py`, `src/diffquorum/cli.py`)**:
  - **`deck-check` (`validate_deck_manifest`, `build_default_deck_manifest`, `compute_deck_manifest_sha256`)**: Fail-closed validator for SHA-256-sealed `DECK_MANIFEST.json` contracts (and multi-deck bundles) across 7 canonical topology families (`8` selectable topologies: `squad`, `hub_spoke`, `pipeline`, `foundry`, `overwatch`, `solo`, `red_blue`, `vault`), replacing brittle numeric seat-prefix assumptions.
  - **Heavy-Compute Foundry Purity & Monotonic GPU Lease Guards (`audit_foundry_workspace_purity`, `validate_foundry_gpu_lease`)**: Fails closed whenever commercial Web/SaaS markers (`next.config.*`, `nuxt.config.*`, `remix.config.*`, `svelte.config.*`, `shopify.app.toml`, `vercel.json`, or `package.json` dependencies such as `next`, `stripe`, `@clerk/nextjs`, `next-auth`) are mixed into a domain-model training `foundry`, and enforces monotonic `lease_epoch` + TTL recovery on GPU leases.
  - **`pipeline-check` (`evaluate_pipeline_handoff`)**: Enforces ordered DAG `Stage i -> i+1` forward relays with mandatory 64-hex SHA-256 artifact digests (blocking stage skips and stale digest replays) and bounded `1`-hop `Stage i -> i-1` upstream bounces (`max_bounce_count`, blocking Stage-1 upstream bounce).
- **Live Comms Daemon Provenance Gate & Fast-Wake Dispatch (`src/diffquorum/wake_gates.py`, `src/diffquorum/blackboard.py`, `src/diffquorum/cli.py`)**:
  - **`doctor-comms` (`probe_watcher_daemon_provenance`)**: Inspects `O_NOFOLLOW` `fcntl.flock` watcher locks, verifies the live lock-holder `pid` script `realpath` (`os.path.samefile`) matches canonical watcher scripts (catching unlinked hand-rolled legacy daemons), checks `heartbeat_age_sec <= 30.0`, and requires integer `native_event_cursor_seq >= 0`.
  - **`dispatch --wake` (`dispatch_pointer(..., wake=True)`)**: Marks `<400B` pointer envelopes with `"wake": true` and writes atomic `0600 O_NOFOLLOW` `<seat>.wake.json` markers for zero-grace 6-gate idle wakeup.
- **3-Gate Anti-Sweep Ticket Close Safety & Clause-Punctuation Approval Parsing (`src/diffquorum/wake_gates.py`)**:
  - **`evaluate_ticket_close_safety`**: Blocks blind post-task cleanup loops from closing unread `PENDING` tickets (`unread_ticket_close_rejected`), `<5.0s` `PENDING -> DONE` sweeps that never entered `IN_PROGRESS`/`WAITING_REVIEW` (`pending_actionable_anti_sweep_rejected`), and disjoint `PLN-YYYYMMDD-NNN` cross-plan closes (`disjoint_plan_id_mismatch`), while allowing read no-reply notices (`[INFO-SYNC]`, `[REPORT-NO-REPLY]`, `[TERMINAL-ACK]`, `[DIRECTIVE-ACK]`) to close immediately.
  - **`LEADING_STANDALONE_APPROVAL_SPLIT_RE`**: Splits leading standalone approvals followed by Chinese/English clause punctuation (`Approve，...`, `Approve；...`, `Approve: ...`, excluding `?`/`？`) on sentence `0` while keeping partial-scope restrictions (`只批`/`仅限`/`如果`/`跳过`) and revocations strictly fail-closed.
- **Four New Production Pitfalls (`docs/PITFALLS_AND_FIXES.md` `## 41`–`## 44`)**: Cross-host mesh gatekeeper local wake bridge & full-width clause approval splitting (`#41`), asymmetric embedding vertical vector inspector Golden 6-Piece guardrails & 4-step corpus hygiene (`#42`), blind batch-sweep unread `PENDING` close guardrails (`#43`), and unlinked wakeup daemon `realpath` provenance gate & declarative deck topologies (`#44`).

## v0.3.0 (2026-11-29)

Major multi-agent governance, coordination topology & retrospective protocol release (zero third-party dependencies, Python 3.10+ stdlib only):

- **Four Universal Clean-Room Governance Primitives (`src/diffquorum/policy.py`, `src/diffquorum/cli.py`)**:
  - **`peer-gate-check` (`evaluate_peer_equality_and_release_gate`)**: Codifies daily peer-to-peer autonomy (`daily_coding`, `experiment`, `research`, `local_test`, `draft_doc`, `benchmark`, `bug_triage` require zero administrative coordinator approval) while reserving domain-lead engineering safety gates strictly for `production_release`, `main_branch_merge`, and `external_publish`.
  - **`topology-check` (`evaluate_host_project_lead_topology`)**: Fail-closed validator blocking cross-domain intermediary proxy dispatchers on non-hub multi-project hosts (`>=2` independent domains -> hub connects directly to per-domain project leads, eliminating relay hops and cross-domain context bleed).
  - **`handoff-check` (`validate_scoped_handoff`)**: Strict 5-element context-sliced handoff validator (`diffquorum-scoped-handoff/v1`: `goal`, `owner_lead`, `ssot_pointers`, `hard_guardrails`, optional/required `approval_anchor`) deterministically rejecting raw transcript dumps (`>4096` chars, `>40` lines, or raw transcript tags).
  - **`retrospective` (`open_decision_retrospective`, `review_decision_retrospective`, `list_decision_retrospectives`)**: Atomic `O_NOFOLLOW` `0600` + `fcntl.flock` decision retrospective ledger exporting `RIGHT -> sft_train.jsonl` and `WRONG -> sft_train.jsonl + contrastive dpo_contrast.jsonl (chosen vs rejected)` with crash-safe idempotency and zero deletions.
- **3-Stage Governance Suite, Pending-Decision Lifecycle, Native Cursor Bridge & Anti-Doc-Drift Gate (`policy.py`, `plan_lock.py`, `wake_gates.py`, `governance.py`, `ops.py`, `scripts/doc_sync_gate.py`)**:
  - **`discuss-check` (`D0–D2`), `route-risk` (`R0–R3`), `blind-eval-check` (`B0–B2`), `mm-verify` (`Fold-A/B`) & `dict-check`**: Full `1/2/3-brain` × 3-stage governance validators, double-blind M&M autopsy checks, and zero-token `Master Dict` drift/emoji scanning.
  - **Role-Scoped Pending-Plan Locks & `Stop` Gate**: `--kind {PLAN,DECISION,CIRCUIT_BREAKER,INPUT_REQUIRED}`, atomic `plan reopen`, coexisting same-seat `-2`/`-3` scopes + explicit `--supersede`, `live_footer_markdown`, `512 KiB` read cap, `fleet`/`line`/`self` banners, `evaluate_stop_consistency_gate`, `validate_hooks_json_schema`, and `validate_plan_hook_command`.
  - **Wakeup & Isolation Hardening**: `scan_native_message_events_cursor` (`5.5s` debounce, `24h` survival), `should_dedup_native_message_event` (`2.0s` cross-hook idempotency), `has_send_message_pretool_hook` + `audit_seat_hook_contract`, `audit_launch_args_for_hook_bleed`, `evaluate_unmapped_workspace_write_policy`, `plan_atomic_seat_uuid_rebind`, `evaluate_one_way_guest_dispatch`, `build_headless_review_argv` / `validate_headless_review_spec`, `evaluate_doc_sync_gate`, and 15 production pitfalls (`## 26`–`## 40`).

## v0.2.0 (2026-11-16)

Rebranded to **DiffQuorum** (`Ziqi/diffquorum`, preserving `.starcouncil/` workspace & `starcouncil` CLI backward compatibility) and integrated four code-level upgrades benchmarked from top open-source agent orchestrators:

- **Stage-2 Blind Anonymization & Diff Binding (`quorum-blind` / `--diff-sha256`)**: Added `quorum_submit(..., diff_sha256=...)` and `quorum_render_blind_packet` generating anonymized `Peer A/B/C` review bundles (`blind_packet.md`) paired with local `reveal_map.json` so peer reviewers cannot play model-brand favorites. Kept `council` / `council-submit` / `council-verify` as aliases.
- **ANSI- & Modal-Aware 6-Gate Wakeup (`wake_gates.py`)**: Added `strip_terminal_escapes()` (normalizing CSI cursor moves and OSC sequences), Unicode ellipsis (`Working…` / `Thinking…`) busy detection, `WAITING_MODAL_RE` interactive approval modal blocking above `> Ask anything...`, and native support for `claude`, `codex`, and `opencode` panes alongside `agy`.
- **Zero-Token `<1s` Worker Preflight (`diffquorum preflight`)**: Checks writeability of target directories via `O_NOFOLLOW` probe files (catching read-only sandboxes before wasting tokens), lock contention under `.diffquorum/locks/`, CLI binary existence, and `~/.gemini/antigravity-cli` state writability when `--cli agy` is requested.
- **Optional Runner Presets & Leaner `<100`-Line Skills**: Replaced bloated skills with 3 `<100`-line skills (`diffquorum-coord`, `diffquorum-quorum`, `diffquorum-gate`) carrying `<SUBAGENT-STOP>` subagent containment guards, and added `diffquorum preset --profile generic-ptr|claude-sub|codex|agy-hydrogen` as an optional vendor-neutral command generator (`coverage = 91.81%`, `15` unit tests + `2,000` fuzz iterations).

## v0.1.1 (2026-11-16)

Supply-chain assurance, reproducible release packaging, and verification gate upgrade (under initial name `StarCouncil`):

- **>= 90% Statement Coverage & 2,000-Iteration Fuzzing**: Added stdlib `dis` + `trace` statement coverage gate (`tests/test_coverage_gate.py`, achieving `91.06%`) and dual-mode Google Atheris / property-invariant fuzzer (`tests/fuzz_starcouncil.py`, `2,000` iterations).
- **Reproducible Packaging & `SPDX-2.3` SBOM**: Added deterministic `archive --verify`, executable launcher, `scripts/generate-sbom.py`, detached Ed25519 signatures (`.sig`), and signed in-toto DSSE bundles (`.intoto.jsonl`).
- **GitHub Supply-Chain Hardening**: Pinned all workflow actions (`CI`, `CodeQL`, `OpenSSF Scorecard`, `SLSA Build Level 3 & SBOM Attestation`) to full 40-char commit SHAs with least-privilege permissions, enabled Private Vulnerability Reporting, `Dependabot`, `FSFE REUSE 3.3`, `CITATION.cff`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, and `SECURITY_ASSURANCE_CASE.md`.
- **Permanent Archival & Distribution**: Archived in UNESCO Software Heritage (`swh:1:snp:8ebe52eac91444368f75eeb4aa75324c40bb21f5`) and packaged for official Homebrew distribution.

## v0.1.0 (2026-11-16)

Initial public clean-room release (under initial name `StarCouncil`):

- **Zero-dependency Python 3.10+ microkernel** maintaining `.starcouncil/` **5 Live Archives**: `BOARD.md` (`< 3KB`), `logs/events.jsonl`, `pitfalls.md` & `fixes_log.md`, `meetings/<meeting_id>/` SHA-256 anti-fake-council verifier, and `< 400B` pointer `inbox/<seat>.jsonl` + `artifacts/` + `locks/` (`fcntl.flock`).
- **Anti-resonance & safety hardening**: `O_NOFOLLOW`, `shlex.quote` + `<= 64KB` ASCII stdin SSH transport, `7d` idempotency, `hop <= 1`, `60s` ACK silence, `4/120s` & `6/900s` burst circuit breakers, `6-gate` idle wakeup, two-round Andon cord (`PITFALL_HALT`), `OUTAGE_FAIL_CLOSED`, `HMAC-SHA256` scrubbing, and `sanitize-lint`.
