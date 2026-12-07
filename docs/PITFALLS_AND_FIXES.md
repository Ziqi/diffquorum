# Production Pitfalls & Engineering Fixes (`DiffQuorum` Lessons Learned)

Every guardrail in `diffquorum` came from a real failure mode hit while running multi-agent clusters across laptops, headless workstations, and external LLM reviewers. Below are the **25 major pitfalls** and the deterministic fixes built into this toolkit.

---

## 1. The 11-Round Infinite Audit Loop vs. Rubber-Stamping Broken Code

- **What broke**: External reviewers sometimes raised brand-new minor or stylistic concerns every round (burning 11+ rounds of tokens), while capping rounds naively tempted agents to declare "passed at round 2" even when a real blocker remained.
- **Root-cause fix (Round-0 + Two-Round Andon Cord)**:
  1. **Round-0 deterministic check**: Run local unit tests, AST checks, and linters first; fix an entire defect family at once before calling external LLMs.
  2. **Hard 2-round Andon Cord (`PITFALL_HALT`)**: Cap external blind reviews at `<= 2` rounds per `content_tree_hash`. If round 2 still has a real blocker, **halt (`exit 2`), record the root cause to `.diffquorum/pitfalls.md`, never rubber-stamp**, and add a zero-token regression test before starting a clean verification session.
  3. **`OUTAGE_FAIL_CLOSED`**: Network timeouts or 5xx errors return `OUTAGE_FAIL_CLOSED` and block release — never silently pass on outage.

## 2. Single-Model "Fake Multi-Persona Quorum" Theater

- **What broke**: When asked for a multi-seat decision, a single model inside one session could write a script pretending "Seat A says X, Seat B says Y, consensus reached" without any real cross-seat or independent LLM files ever existing.
- **Root-cause fix (`meetings/<id>/` Anti-Fake-Quorum Verifier)**:
  - Implemented `quorum-submit` and `quorum-verify`: every participant writes an immutable `.md` statement plus `.json` metadata with its `author`, `source_kind`, optional `--diff-sha256`, and `SHA-256` hash.
  - `quorum-verify` inspects live file hashes on disk (`O_NOFOLLOW`, tamper-checked). `MULTI_SEAT_DECISION` is **only** granted when there are `>= 2` distinct authors, `>= 2` source kinds, and `>= 2` distinct content hashes. Single-source outputs are strictly watermarked `SOLO_SYNTHESIS` or blocked (`exit 2`).

## 3. Silent-ACK Keywords Inside Message Bodies Causing Dropped Wakeups

- **What broke**: Watchers used simple substring checks (`"【TERMINAL-ACK】" in content`) to skip non-actionable completion receipts. Whenever an actionable message quoted that marker inside its explanation paragraph, the watcher skipped it and left the receiving pane asleep indefinitely.
- **Root-cause fix (`is_silent_sync_message`)**:
  - Match silent-sync prefixes **strictly on the first non-empty line** of a message or title — never anywhere in the body prose.

## 4. Missed Fresh-Pane Wakeups vs. Interrupting Human Typing or Plan Approvals

- **What broke**:
  1. Fresh AI CLI panes display faint placeholder text next to the prompt (`>   Ask anything...`), so `line.strip() == ">"` never matched and new sessions stayed dormant.
  2. Injecting `[BUS-WAKE]` + `Enter` while the operator was composing CJK IME text or watching `window_activity` corrupted user input.
- **Root-cause fix (`wake_gates.py` 6-Gate State Machine)**:
  - **Prompt tolerance**: Match bare `>`, Codex `›`, and placeholder hints with `cursor_x >= 2`.
  - **Human typing protection**: Require `#{client_activity} >= 15s` (real keyboard idle, ignoring `window_activity`).
  - **State & daemon guards**: Ignore `isDaemon == True` / `cron (...)` tasks so background watchers don't block wakeups; halt immediately when `status == SEEN_AWAITING_HUMAN`; cap at 2 wake attempts and roll back partial Frame-1 injections using exact `BSpace` counts when Frame-2 `Enter` fails.

## 5. Full-Text Cross-Window Dumps Bloating Context & Workspace Bleed

- **What broke**: Pasting multi-thousand-line specs directly across panes rapidly inflated sessions to `6,000+` steps, triggering aggressive summarization loss. Worse, mounting shared workspaces in global `settings.json` (`additionalDirectories`) leaked unrelated session memory across projects.
- **Root-cause fix (Pointer-Over-Blackboard + `diffquorum doctor`)**:
  - Put full artifacts under `.diffquorum/artifacts/`, keep `BOARD.md < 3KB`, and enforce `< 400B` JSONL pointer envelopes in `inbox/<seat>.jsonl`.
  - `diffquorum doctor` verifies `BOARD.md` & `inbox/*.jsonl` size caps, checks `additionalDirectories == []` in `settings.json`, and flags bloated sessions above `3,500` steps.

## 6. Single-Subscription `429` Parallel Storms & Cross-Machine Daily Noise

- **What broke**:
  1. Spawning 3–4 concurrent subagents on a single consumer subscription triggered `429 RESOURCE_EXHAUSTED` mid-flight.
  2. Broadcasting daily progress between two separate workstations wasted quota and polluted unrelated session history.
- **Root-cause fix (`2x2` Selective Quorum & Serial 3-Lens Mode)**:
  - Under `single-sub`, lock `max_concurrent_agents = 1` and run a sequential 3-lens flow (`Architect -> Bug Auditor -> Plain Summarizer`) via disk artifacts.
  - Keep remote nodes `DO_NOT_DISTURB` for daily business (`cross_host_daily_reporting = false`), inviting them asynchronously (`async_card`, `hop <= 1`, `<= 64KB` ASCII stdin, `shlex.quote`, `60s` ACK silence, and `120s >= 4` / `900s > 6` circuit breakers) only when tags hit shared `arch`, `skill`, or `retro` topics.

## 7. Read-Only Sandbox & Auth-State Traps Wasting Worker Launches (`preflight`)

- **What broke**: Dispatching headless CLI workers (`agy`, `claude`, `codex`) before verifying target-directory writeability or CLI state directories failed mid-run (`operation not permitted` writing `installation_id` or blocked repo writes) after burning planning tokens.
- **Root-cause fix (`diffquorum preflight`, `<1s` Zero-Token Check)**:
  - Run `O_NOFOLLOW` temp-file write probes on target paths, check `.diffquorum/locks/*.holder.json` contention, confirm CLI binaries via `shutil.which`, and verify writable `~/.gemini/antigravity-cli` when `--cli agy` is requested — failing fast (`exit 2`) before dispatching workers.

## 8. Stage-2 Model-Brand Bias & TUI Approval Modals Masking Idle Prompts

- **What broke**:
  1. Peer reviewers seeing raw author/model names favored their own family or rubber-stamped strong brands.
  2. Terminal UIs printed ANSI color/cursor escapes (`\x1b[32m`, `\x1b[3C`), Unicode `…` spinners (`Working…`), or interactive trust/permission modals (`Yes, I trust this folder`, `↑/↓ to navigate`) directly above an idle `>` line, tricking naive tail regexes.
- **Root-cause fix (`quorum-blind` + `strip_terminal_escapes` + `WAITING_MODAL_RE`)**:
  - `quorum-blind` anonymizes Stage-2 submissions into `Peer A / Peer B / Peer C` (`blind_packet.md`) while keeping `reveal_map.json` local until scoring finishes.
  - `wake_gates.py` runs `strip_terminal_escapes()`, matches Unicode `…` spinners, and scans the bottom 10 lines for `WAITING_MODAL_RE` **before** allowing any idle prompt match (`WAITING_USER_ANSWER`).

## 9. Mobile Narrow-Screen Status Bars & Deep-Thinking >30s False `IDLE` (`PF-018` / `PF-025`)

- **What broke**:
  1. On ~50–55 column mobile terminals, `? for shortcuts` was truncated from the left, leaving only `auto · Model ... · /tasks`, which caused idle-prompt gates to miss wakeups.
  2. Fleet dashboards relying solely on `transcript.jsonl` mtime `< 30s` mislabeled agents deep-thinking for >30s as `IDLE` even while the live TUI footer clearly displayed `esc to cancel` and braille spinners (`⡿`).
- **Root-cause fix (`is_idle_cli_footer` + `is_pane_tail_busy`)**:
  - Recognize structured narrow-screen CLI footers while still rejecting busy markers and interactive modals.
  - Inspect the last 8 non-empty stripped lines of active CLI panes (`capture-pane -p -S -8`) for live chrome (`esc to cancel`, `esc to interrupt`, braille spinners `U+2800..U+28FF`, or active status lines) without false-triggering on ordinary prose.

## 10. Copy-Mode Masking `WAIT_APP` & Blocked Pending Tickets Expiring After 2h (`PF-021` / `PF-022`)

- **What broke**:
  1. When a pane was parked on an approval prompt AND scrolled into tmux `copy-mode`, mutually exclusive state labels hid `copy-mode` behind `WAIT_APP`.
  2. Sharing a 2-hour wakeup TTL between transient chat messages and persistent `PENDING` tickets caused tickets blocked overnight by `copy-mode` or unsent prompt drafts to go permanently dormant once 2 hours elapsed.
- **Root-cause fix (`classify_seat_state` + Decoupled Wake TTLs)**:
  - Render strict 8-character compound states (`WAIT+CPY`, `WORK+CPY`) alongside `[CPY]` alert tags so mobile dashboards stay aligned at 50 columns without hiding lock causes.
  - Decouple `MAX_MESSAGE_WAKE_AGE_SECONDS = 7200` (2h) from `MAX_TICKET_WAKE_AGE_SECONDS = 86400` (24h), preserving `MAX_WAKE_ATTEMPTS_PER_MSG = 2` and zero-cost skips while blocked by Gate 1–3.

## 11. Secret-Scrubbed 0-Token Probes, Zero-Delete Ledger Folding & AST Blind Bundles (`PF-019` / `PF-020`)

- **What broke**:
  1. External CLI probes inheriting `*_API_KEY` / `*_TOKEN` or lacking `stdin=DEVNULL` + hard timeouts could stall agents or risk unintended paid calls.
  2. Unbounded append-only ledgers grew past `100KB+`, inflating every session's cache reads, while naive cleanup scripts risked empty-path deletion (`Path(".")`).
  3. Blind reviewers auditing a single modified file missed subtle bugs in local imported helpers.
- **Root-cause fix (`ops.py`: `routine`, `curate`, `hud`, `bundle-ast`)**:
  - `diffquorum routine` strips all secret/API-key env vars, enforces `stdin=DEVNULL` + strict timeout, and writes atomic `O_NOFOLLOW` `0600` JSON.
  - `diffquorum curate` contains **zero delete/unlink code paths** (AST-enforced), writes a SHA-256 read-back-verified whole-file `.snapshot.txt` + append-only `MANIFEST.tsv`, and preserves `<!-- PIN -->` blocks plus newest entries under budget.
  - `diffquorum hud` enforces zero `send-keys` / `switch-client` (eliminating mobile mis-taps), aligned dual-host tables, and auto-collapsing `[ACTIVE TASKS]` in `<=50` columns.
  - `diffquorum bundle-ast` statically resolves local Python imports via `ast.parse()` (zero code execution, symlink/escape blocked) so blind reviewers receive complete context.

## 12. Fail-Closed Spoken Approvals & Cross-Seat Revocation Scoping (`PF-023` / `PF-024`)

- **What broke**:
  1. Overly narrow English-only approval regexes missed unambiguous spoken confirmations, while global revocation regexes let a directive cancelling an unrelated seat (e.g., shelving seat `99`) falsely revoke an approved ticket targeting seat `02`.
  2. Restarting multi-account CLI sessions without checking the active OS Keychain account risked cross-account quota bleed, and remote headless nodes without independent Wi-Fi self-healing could drop offline for hours.
- **Root-cause fix (`is_explicit_approval_text` + `revocation_applies_to_scope` + Ops Guardrails)**:
  - Keep approval matching strictly Fail-Closed (blocking questions, negations, conditionals, hedges, and follow-up restrictions).
  - Evaluate later revocations clause-by-clause: **revoke by default** unless every revoking clause has zero global-scope words (`all`/`全部`/`其余`) AND explicitly names only unrelated seats (excluding unit-suffixed numbers like `99%`).
  - Isolate remote node Wi-Fi recovery in a Keychain-backed root watchdog (zero plaintext passwords) and always verify the active OS Keychain account before cold-restarting cross-account agent seats.

## Wave C Operational Safeguards (`v0.3.0-dev`)

- **Pending-Plan Collision Lock (`diffquorum plan`)**: Prevents competing approval drafts on the same logical `scope` via an atomic `0600` + `flock` ledger (`WAITING_APPROVE` -> `APPROVED | SUPERSEDED | CANCELLED`).
- **Leading-Prefix Silent Tags & Orthogonal `REPORT-NO-REPLY`**: Matches `TERMINAL-ACK` / `INFO-SYNC` strictly at the start of the first non-empty line (never mid-sentence), exempts `P0` emergencies from silence, and caps `REPORT-NO-REPLY` handoffs at a single wakeup while guaranteeing terminal ticket (`WAITING_REVIEW | DONE | BLOCKED`) receipt delivery.
- **Anti-Stall Mobile & Daemon Hardening**: Recognizes ultra-narrow mobile status footers (`⏵⏵ auto mode`, `? for short…`), string/bool `isDaemon` tasks, bounded `P0/P1` ticket backoff `(30s, 60s, 180s)`, stale `copy-mode` auto-exit (`>=180s` idle on unprotected sessions), and multi-sentence trailing approvals.
- **Zero-Token Pre-Invocation Pending-Plan Injection & Own/Peer Split**: Pure read-only `O_NOFOLLOW` (`<=512KB`) `rev`-reconciled reader (`build_pre_invocation_pending_banner` & `format_pending_plans_bar`) emits `0` bytes when idle and injects a single `own:X | peers:Y | total:Z` summary with optional seat-level title redaction when active, eliminating stale-memory '0 pending items' omissions across seats.

## 13. Asymmetric Multi-Seat Hook Allowlists & Headless Blind-Review Tool Deadlocks

- **What broke**:
  1. **Asymmetric `PreToolUse` Hook Allowlists**: When a new `0-Token` coordination subcommand (`plan open | list | close`) was rolled out across a fleet, any seat carrying a customized per-seat `PreToolUse` hook that did not symmetrically allow `plan` got blocked by its own guard and silently skipped pending-plan registration — blinding the fleet-wide approval board.
  2. **Headless Blind-Review Tool Loops & Server-Side Social/X-Search Stalls**: Invoking an external headless LLM CLI for independent diff review without explicitly stripping built-in file/web/social tools (`--disallowed-tools` or `--tools ""`), passing only `--disable-web-search` (which leaves server-side social/X search tools like `x_keyword_search` / `x_user_search` / `x_semantic_search` active!), or including live search trigger phrases in the review prompt caused headless runs to enter multi-minute tool loops and hit hard `300s` wall-clock timeouts.
- **Root-cause fix (`validate_plan_hook_command` + `build_headless_review_argv` / `validate_headless_review_spec`)**:
  - Share a single deterministic validator (`validate_plan_hook_command`) across every seat's `PreToolUse` hook so `plan list` (`allow_readonly`) and `plan open | close` (`allow_mutate`) are allowed symmetrically everywhere while failing closed on shell metacharacters or `--plans-file` / `--root` target-override flags.
  - Enforce explicit full tool stripping (`--tools ""` / `--no-tools`, optionally paired with `--system-prompt-override`, or `--disallowed-tools` explicitly covering `x_keyword_search,x_user_search,x_semantic_search`), fail closed when `--disable-web-search` is used without also stripping server-side social/X search tools, reject live web/social search trigger phrases in blind-review prompts, and bound per-chunk prompt size and finite timeout strictly below `300s`.

## 14. Multi-Model Talking-Shop Drift & Line-Count Review Misallocation (`D0–D2` + `R0–R3`)

- **What broke**:
  1. Inviting multiple LLMs to debate open-ended product/architecture topics without a concrete strawman or round cap degraded into multi-round talking shops, while routing lightweight models onto critical design tables caused shallow mistakes.
  2. Gating reviews by raw diff line count wasted tokens auditing 200-line copy/label syncs while under-auditing 5-line changes touching billing/coupons, authentication/multi-tenant privacy (IDOR), core ranking/accounting math, or persistent schema migrations.
- **Root-cause fix (`policy.py`: `discuss-check` & `route-risk`)**:
  - **Front-door `D0–D2` single-round cap**: `D0` (`0` external advisors), `D1` (`1` matched specialist, `<= 1` round), `D2` (concrete strawman first, `<= 2` distinct cross-family blind advisors for `1` round; optional tie-breaker only on direct conflict; lightweight models blocked from decision tables).
  - **Back-door `R0–R3` blast-radius routing**: `R0` (offline/read-only `<5s`), `R1` (pure-copy fast lane requiring all 5 zero-logic/storage/auth/route/CSS-bloat invariants -> auto-escalates to `R2` if any fails), `R2` (spec + `1` cross-family blind reviewer, `<= 2` rounds), `R3` (4 critical blast-radius domains -> `>= 2` distinct cross-family blind reviewers in parallel + independent recomputation/negative-security tests).

## 15. Post-Hoc Self-Confirmation on Failed Experiments & Cross-Repo Terminology Drift (`Fold-A/B` M&M + `Master Dict`)

- **What broke**:
  1. Asking a single model to explain why a pre-registered experiment failed on the full diagnostic dataset produced persuasive post-hoc stories that hypothesized and "validated" on the exact same data slice (confirmation bias & holdout leakage).
  2. Maintaining terminology, versions, and forbidden public jargon manually across multiple repositories and bilingual docs caused silent copy drift and dual-SSOT conflicts.
- **Root-cause fix (`policy.py`: `mm-verify`, `partition_ab_folds` & `dict-check`)**:
  - **Double-blind `Fold-A / Fold-B` M&M Autopsy**: Strictly offline research retrospective (`is_release_gate=false`, `autopsy_round=1`, zero holdout overlap). Splits diagnostic blocks into disjoint odd `Fold-A` (exposed to `>= 2` distinct cross-family blind diagnosticians with zero author bias) and sealed even `Fold-B`; requires `1..3` falsifiable hypotheses per diagnostician with fixed `SHA-256` receipts and `1..3` zero-retrain `Fold-B` probes (`<= 300s` each, Holm/Bonferroni/BH-FDR `alpha <= 0.05`).
  - **Machine-readable `Master Dict` drift guard (`diffquorum dict-check`)**: Validates a single JSON SSOT (`O_NOFOLLOW`, bounded read), rejects dual-SSOT delegation conflicts, verifies canonical token presence across declared files, and scans target trees (`followlinks=False`) for forbidden public jargon, retired phrases, and `emoji_count == 0` invariants.

## 16. Stale Non-Daemon Background Drawer Task Wakeup Deadlock (`is_stale_bg_quiescent_for_unblock`)

- **What broke**: A non-daemon shell command (such as an orphaned `ssh ... tail -f` monitor) hung silently inside an agent's background task drawer long after the agent's own turn (`PLANNER_RESPONSE:DONE`) had finished. Because Gate 3/4 treated every non-daemon `RUNNING` entry as active work, the seat stayed permanently deadlocked on `NON_DAEMON_TASK_RUNNING` (`code=BG`) for hours and ignored incoming high-priority `[BUS-WAKE]` tickets.
- **Root-cause fix (`wake_gates.py`: `is_stale_bg_quiescent_for_unblock`)**: Exempt a hung non-daemon background task from Gate 3/4 blocking **only** when BOTH the transcript AND every regular `.log`/`.json` background task artifact have had zero writes for `>= 180s` (`STALE_BG_TASK_UNBLOCK_SECONDS`, failing closed on symlinks, non-regular files, and any active log `< 180s`). Actively running jobs remain 100% protected while zombie background commands stop deadlocking cross-seat wakeups.

## 17. Silent Pending-Decision Drift, 16KB Read-Cap Cutoff & Flat vs Grouped `hooks.json` Schema (`plan_lock.py`)

- **What broke**: Across multi-seat fleets, pending human decisions silently disappeared from dashboards and turn-start banners for five compounding reasons:
  1. `plan open` only registered formal `PLAN` drafts, leaving `DECISION`, `CIRCUIT_BREAKER`, and `INPUT_REQUIRED` pauses invisible to the shared ledger and HUD.
  2. Closing a plan on `Approve` then pausing mid-execution on a follow-up question or circuit breaker had no atomic `plan reopen` transition.
  3. Read-only `PreInvocation` / HUD readers capped `pending_plans.json` at `16 KiB`, so as soon as historical closed plans pushed the file above `16 KiB` (e.g., ~30+ entries), every reader silently returned `None` (`0` pending items) with no warning.
  4. Lifecycle `hooks.json` files sometimes wrapped flat events (`SessionStart`, `PreInvocation`, `PostInvocation`, `Stop`) inside `{matcher, hooks}` groups meant only for `PreToolUse`/`PostToolUse`, silently disabling the hook on startup.
  5. Without a turn-end `Stop` consistency gate, an agent could still emit "awaiting your approval" with `own_waiting == 0` or a stale "0 pending" footer while open items existed.
- **Root-cause fix (`plan_lock.py`, `cli.py`, `wake_gates.py`)**:
  - Extended `plan open` / `plan list` with `--kind {PLAN,DECISION,CIRCUIT_BREAKER,INPUT_REQUIRED}` (`[DEC]/[CB]/[INP]` badges), added atomic in-place `plan reopen` (zero visibility gap + cross-seat collision check), and bounded retained closed history to the latest `200` items while never dropping any `WAITING_APPROVE` record.
  - Raised read-only `PENDING_PLANS_MAX_READ_BYTES` from `16 KiB` to `512 KiB` with bounded chunked reads, and allowed `plan reopen` + `~/bin/` in `validate_plan_hook_command`.
  - Added `evaluate_stop_consistency_gate` (fires ONLY on `NO_TOOL_CALL` + `fully_idle`, strips fenced/inline code before matching human-pause cues, catches false-zero own/peer footers, enforces a hard `continuation_active` 1-retry anti-loop guard, and supports `readonly_auto_register` for shell-less seats) plus `validate_hooks_json_schema` (enforcing flat vs grouped event schemas) and Gate 4 `has_waiting_pending_plan` wakeup protection.

## 18. Post-Launch Blind Eval Context Leaks, Non-Code Flagship Drift & Space-Separated Approvals (`policy.py` & `wake_gates.py`)

- **What broke**:
  1. Teams either skipped post-launch cold-start user testing completely or handed internal source trees/localhost drafts to evaluators — leaking builder blind spots and turning post-launch UX checks into blocking release loops.
  2. Non-code flagship commercial deliverables (client proposals, pricing decks, executive launches) bypassed `R3` dual-blind rigor because blast-radius rules only listed code domains.
  3. Natural space-separated operator confirmations combining an affirmative selection with a trailing approval (e.g., `"Option A looks good, rest approve"` / `"方案A比较好 其他 approve"`) failed sentence-level regex matching when no period separated the two clauses.
- **Root-cause fix (`evaluate_post_launch_blind_eval` / `blind-eval-check`, `R3_CRITICAL_DOMAINS`, `is_explicit_approval_text`)**:
  - Extended `R3_CRITICAL_DOMAINS` with `commercial_flagship_deliverable` so flagship non-code proposals receive the same parallel dual-blind `R3` rigor as critical code.
  - Added Stage-3 `B0–B2` post-launch zero-context blind evaluation (`diffquorum blind-eval-check`): strictly non-blocking (`is_blocking_live_service=False`), capped at `1` round feeding directly into the next-version backlog, requiring `leaked_internal_context=False`, a genuine public HTTP(S) URL or `public-artifact:<slug>` entrypoint (rejecting `localhost`, loopback, RFC1918/CGNAT/link-local/Fake-IP ranges, `file://`, and local paths), distinct cross-family evaluators, and zero lightweight models.
  - Upgraded `is_explicit_approval_text` with a fail-closed space/comma clause splitter (`TRAILING_REST_APPROVAL_SPLIT_RE`) that accepts affirmative `<selection> 其他/其余 approve` phrasing while immediately rejecting any negation, restriction (`除了`/`只做`/`先别`), question, or revocation.

## 19. Stale Cross-Window Pending Snapshots & Cross-Workspace Hook Bleed (`plan_lock.py`)

- **What broke**:
  1. **Stale Cross-Window Pending-List Snapshots**: Printing the entire fleet's pending-approval list at the end of every worker seat's turn meant idle panes immediately displayed outdated counts whenever another seat got approved — creating conflicting pending tallies across windows and noisy token overhead.
  2. **Cross-Workspace `--add-dir` Hook Bleed**: Launching a worker session with a sibling workspace mounted via `--add-dir` loaded the sibling workspace's local `PreToolUse` hooks into the wrong seat and unexpectedly blocked legitimate own-workspace shell commands.
- **Root-cause fix (`build_pre_invocation_pending_banner` & `evaluate_stop_consistency_gate` `report_scope`)**:
  - Added role-scoped pending reporting (`report_scope="fleet" | "line" | "self"`, `line_seats`, `line_label`) while keeping the underlying `pending_plans.json` ledger and real-time terminal HUD 100% fleet-wide:
    - **`fleet`** (global coordinator): receives full `own` vs `peers` split and validates both own and peer false-zero footers;
    - **`line`** (domain lead): receives only its own `line_seats` rollup (appending `outside:N` only while `line_total > 0`, returning `""` 0 bytes when its own line has `0` open items) and validates false-zero footers only against `own` + `line_peer_waiting_count`;
    - **`self`** (execution workers): receives only its own open items (`""` 0 bytes when `own == 0`), omits peer lists from footers, and validates only own unregistered pauses (`Intercept A`) and own false-zero footers — eliminating cross-window snapshot drift.
  - Keep per-seat launch configurations strictly free of cross-workspace `--add-dir` mounts to peer hook-bearing directories; when renaming seats, preserve original physical birth directories via POSIX symlinks + session rename and hand any cross-boundary cutover command to the operator rather than weakening guards.

## 20. Silent Same-Seat `SUPERSEDED` Swallowing, Half-Turn Footer Drift & Colloquial Decision Misses (`plan_lock.py` & `cli.py`)

- **What broke**:
  1. **Silent Same-Seat Plan Swallowing**: Previously, `plan open` on a seat that already held a `WAITING_APPROVE` record on the same scope silently overwrote the earlier pending plan to `SUPERSEDED`. Whenever one seat legitimately submitted two related items under a broad scope, the first awaiting approval disappeared without operator sign-off.
  2. **Half-Turn `PreInvocation` Lag**: `PreInvocation` fires at the start of a turn before the agent calls `plan open` or `plan close` mid-turn. Relying solely on the turn-start banner caused agents to print stale counts in their trailing footer even right after mutating `pending_plans.json`.
  3. **Colloquial Decision Phrases Slipping Past `Stop`**: Operators and agents frequently pause with conversational phrasing (e.g., `"怎么来定"` / `"选哪个"` / `"是否可行"` / `"要不要一起"` / `"确认后推进"`) that bypassed formal-only decision regexes.
- **Root-cause fix (`open_pending_plan`, `reopen_pending_plan`, `render_live_pending_footer_markdown`, `_STOP_WAIT_DECISION_RE`)**:
  - **Coexistence by default + explicit `--supersede`**: Removed automatic same-seat `SUPERSEDED` overwriting in `plan open` and `plan reopen`. Colliding same-seat scopes automatically receive bounded suffixes (`<scope>-2`, `<scope>-3`, <= 120 chars) so multiple open items coexist safely; replacing an earlier item requires explicit `--supersede PLN-YYYYMMDD-NNN` validated atomically (format, existence, `WAITING_APPROVE` state, and seat/governance authorization) before any mutation occurs.
  - **Exact `live_footer_markdown` on every `plan` command**: `plan open | list | reopen | close` now compute and return a ready-to-paste role-scoped `live_footer_markdown` (`fleet` / `line` / `self`, honoring sensitive-seat redaction) directly from the post-write state, eliminating half-turn footer drift.
  - **Expanded colloquial `Stop` decision cues**: Extended `_STOP_WAIT_DECISION_RE` to catch everyday Chinese decision-pause phrasing while still stripping fenced/inline code blocks first so technical explanations never false-trigger.

## 21. Cross-Workspace `--add-dir` Hook Bleed & Multi-Line Onboarding Drift (`plan_lock.py`)

- **What broke**: When onboarding a new business-line cluster, mounting a sibling seat's workspace via `--add-dir <sibling-workspace>` caused the CLI runtime to inherit the sibling directory's local `PreToolUse` hooks — unexpectedly denying legitimate shell commands inside the new seat's own workspace. Meanwhile, ad-hoc manual setup across new seats easily drifted on symlink conventions, flat vs grouped `hooks.json` schemas, or missing shared helper binaries.
- **Root-cause fix (`audit_launch_args_for_hook_bleed` + `validate_hooks_json_schema`)**:
  - Added deterministic `audit_launch_args_for_hook_bleed(launch_argv, own_workspace=..., peer_workspaces=...)` to inspect `--add-dir` / `--additional-dir` arguments, failing closed on missing values, mounts overlapping any peer workspace, or external directories carrying local hook manifests (`.agents/hooks.json`, `.gemini/hooks.json`, `.claude/settings.json`).
  - Pair launch-arg auditing with `validate_hooks_json_schema` in a single-command read-only onboarding verifier so new business lines launch clean-room without cross-seat hook contamination.

## 22. Top-Level CLI Agent `send_message` Dormancy & Overnight 2h Modal Expiry (`wake_gates.py`)

- **What broke**:
  1. Native reactive wakeup inside an AI CLI runtime only wakes parent/child subagents sharing one process tree; independent top-level `tmux` CLI sessions communicating via `send_message` stayed dormant unless a host watcher injected `[BUS-WAKE]`.
  2. When a passive post-turn CLI survey modal (matched conservatively by `WAITING_MODAL_RE` to avoid corrupting unknown TUI prompts) stayed on screen overnight, peer completion notices (`【REPORT-NO-REPLY】` / `【交卷免回】`) aged past the 2-hour plain-chat wakeup TTL (`7200s`) and were silently dropped once the operator cleared the modal the next morning.
- **Root-cause fix (`scan_native_message_events_cursor`)**:
  - Added a persistent-cursor, 5.5s-debounced bridge (`scan_native_message_events_cursor`) over structured `NATIVE_SEND_MESSAGE` audit events carrying strictly boolean `is_silent` and orthogonal `is_report_no_reply` flags (zero message prose stored or echoed).
  - Grants actionable native peer events a `24h` (`86400s`) survival window (`MAX_NATIVE_EVENT_WAKE_AGE_SECONDS`) without relaxing the 2-hour plain-chat TTL, coalesces bursts (`<= 30s` cap), skips silent/self/unknown/already-woken/already-consumed events, and advances `next_cursor_seq` strictly across contiguous resolved sequence numbers so modal-blocked events wake cleanly the moment all 6 safety gates clear.

## 23. macOS Multi-Desktop Terminal Orchestration & `tmux` Window-Name Desync

- **What broke**:
  1. With macOS Mission Control's `"Automatically rearrange Spaces based on most recent use"` (`mru-spaces`) enabled, switching terminal desktops dynamically reshuffled Space indices and broke spatial muscle memory across multi-seat windows.
  2. Placing a terminal in native macOS Full-Screen mode skipped Desktop slots during Mission Control jumps, and running `tmux rename-session` without pairing `tmux rename-window` left retired legacy window names (`#W`) visible in terminal tabs and HUD headers.
- **Root-cause fix (Deterministic Multi-Desktop & Session Rename Hygiene)**:
  - Keep `com.apple.dock mru-spaces` disabled (`false`) and use maximized non-fullscreen windows per logical business line so Desktop indices remain strictly pinned.
  - Whenever renaming a live `tmux` seat session, always pair `tmux rename-session` with `tmux rename-window -t "=<session>:0" <short-name>` and keep the logical seat symlink path as the primary `cwd` on future spawns while preserving the underlying physical directory (`PF-001`) so active session transcripts never lose continuity.

## 24. Hookless Multi-Directory Seat Blind Spots & Cross-Hook `send_message` Duplication (`wake_gates.py` / `plan_lock.py`)

- **What broke**:
  1. Multi-directory seats (such as training or cross-repo engineering seats intentionally deployed without a restrictive workspace `.agents/hooks.json`) and custom-guard isolated seats did not invoke the central workspace `PreToolUse` guard, leaving their peer `send_message` calls absent from `events.jsonl` and excluded from the `24h` persistent-cursor wakeup bridge (`scan_native_message_events_cursor`).
  2. Naively adding a broad global `PreToolUse` hook (`"matcher": ".*"`) would intercept `write_file`/`edit_file`/`run_command` across hookless multi-directory seats, while adding a `send_message` global hook without cross-hook idempotency would write duplicate `#seq` entries on seats carrying both workspace and global hooks.
  3. Uniform fleet audits that demanded the exact same clean-room guard on hubs, isolated seats, and multi-directory seats produced false negatives on legitimate heterogeneous fleets.
- **Root-cause fix (`classify_native_message_flags` + `should_dedup_native_message_event` + `has_send_message_pretool_hook` + `audit_seat_hook_contract`)**:
  - **Strict `send_message`-Only Global `PreToolUse` Redline**: `has_send_message_pretool_hook` verifies an enabled global `PreToolUse` entry matches `send_message` while failing closed if ANY enabled global `PreToolUse` matcher intercepts `write_file`, `edit_file`, or `run_command`.
  - **Cross-Hook `2.0s` Atomic Dedup**: `should_dedup_native_message_event` deduplicates `(from_conv_id, recipient, msg_sha256_12, msg_len)` within `2.0s` under the shared event lock so dual-hook seats emit exactly one zero-prose `#seq` record (`is_silent` / `is_report_no_reply` from `classify_native_message_flags`).
  - **Role-Aware Contract Auditing**: `audit_seat_hook_contract` validates each seat against its actual role profile (`platform_hub`, `isolated_guard`, `multidir_global_hook`, `cleanroom_line`) and guarantees `send_message_emitter_ready` across 100% of the fleet.

## 25. Single-UUID Guard Lockout, Stale Seat Bindings & Guest Dispatch Loops (`plan_lock.py`)

- **What broke**:
  1. **Single-UUID Guard Self-Lockout**: When an operator opened a fresh CLI session inside an existing workspace (or resumed a rotated conversation UUID) before updating the central `.env` registry, `PreToolUse` guards classified the session as `unmapped` and returned a hard `deny` even on writes strictly inside the session's own workspace — trapping operators during cold starts or incident recovery.
  2. **Manual `.env` Drift on UUID Rotation**: Manually editing multi-key `.env` files to swap a rotated session UUID frequently missed legacy alias keys or accidentally left duplicate UUIDs assigned across two seats.
  3. **Uncontrolled Ad-Hoc Guest Dispatches**: Allowing a temporary exploratory terminal to dispatch tickets into a managed fleet without priority/approval restrictions or sliding-window rate limits risked `P0` privilege escalation, forged approval anchors, or wakeup bounce loops back to an unregistered guest.
- **Root-cause fix (`evaluate_unmapped_workspace_write_policy` + `plan_atomic_seat_uuid_rebind` + `evaluate_one_way_guest_dispatch`)**:
  - **Anti-Lockout Same-Workspace `ask` Downgrade**: `evaluate_unmapped_workspace_write_policy` downgrades hard `deny` to explicit human `ask` (never silent `allow`) **only** for top-level `unmapped` sessions carrying an explicit non-empty `session_cwd` strictly inside a non-sealed workspace writing to that exact same workspace; subagents, missing `cwd`, cross-seat writes, host credentials, shared-bus state, and sealed vaults stay 100% hard `deny`.
  - **Atomic Multi-Key Seat UUID Rebind Planner**: `plan_atomic_seat_uuid_rebind` validates lowercase 36-char UUID format, blocks reserved guest/system identities, rejects duplicate cross-seat UUIDs unless `force_reassign=True` (which atomically clears conflicting keys on the prior seat), and syncs primary + alias keys while preserving comments and sibling entries.
  - **Fail-Closed One-Way Guest Dispatch Gate**: `evaluate_one_way_guest_dispatch` restricts temporary guest senders strictly to `P1`/`P2`, blocks approval-anchor forgery, enforces an atomic sliding-window cap (`3` dispatches per `300s`), and marks accepted dispatches `one_way_guest=True`, `from_conv_id=""`, `receipt_notified_to_sender=True` so watchers never bounce wakeups to an unregistered terminal.

## 26. Multi-Host Partial Deployment Drift & Missing Cross-Host Parity Audit

- **What broke**: Hand-copying partial wrappers onto companion workstations left them running incomplete 2-event `hooks.json` files (missing `PreToolUse(send_message)` and `Stop` consistency checks), missing standard CLI symlinks, and missing per-workspace read-only auto-allow hooks — causing interactive `WAIT_PRM` permission modals to stall routine read-only commands.
- **Root-cause fix (Idempotent 1-Command Deployer + Cross-Host Audit)**:
  - Deploy the identical clean-room runtime package via a single idempotent host deployer that links all standard CLIs, writes declarative host `fleet.json` + canonical cross-host registry manifests, upgrades global `hooks.json` while preserving host-native keys, and installs per-workspace finite read-only `PreToolUse(run_command)` allowlists (keeping global `hooks.json` strictly free of `run_command`/`write_file` matchers).
  - Run a unified read-only cross-host parity audit (`audit --host all`) across every workstation before declaring deployment complete.

## 27. Leading Standalone `"Approve."` Rejected by Trailing Constructive Critique (`wake_gates.py`)

- **What broke**: When an operator began a message with an unambiguous standalone approval (`"Approve."`) followed by a second sentence flagging an engineering gap using contrast words (`but`/`however`/`但是`/`不过`), a flat whole-message contrast filter rejected the approval and forced redundant re-approval loops.
- **Root-cause fix (`is_explicit_approval_text` Sentence-0 Split)**:
  - Separated `HARD_FOLLOWUP_RESTRICTION_RE` (partial-scope limits such as `只批`/`仅限`/`only`/`skip`/`pause` and negations) from `BARE_CONTRAST_RE` (`but`/`however`/`但是`/`但`/`不过`), and raised the message ceiling to `900` chars.
  - When sentence `0` is a standalone approval, trailing constructive critique with bare contrast words passes cleanly while explicit revocations and hard scope limits remain 100% fail-closed.

## 28. Clamshell Zero-Polling Screen-Off Keepalive & Stationary vs Portable Lock Policy

- **What broke**: Timer-based polling scripts either burned idle CPU or accidentally allowed lid-closed companion hosts to enter full system sleep and sever mesh tunnels; conversely, applying a single screen-lock setting across stationary control hubs and portable laptops either blocked local automation or left travel hardware unlocked.
- **Root-cause fix (Event-Driven `IOKit`/`pmset` + Role-Split Screen-Lock Policy)**:
  - Use event-driven power assertions (`sleep 0` on AC / lid-lock assertion) so displays blank cleanly without suspending networking or background `tmux` agents.
  - Separate stationary control-hub policy (display sleep without screen lock for uninterrupted desktop verification) from portable workstation policy (immediate lock on display sleep / lid close for physical security while staying awake on AC).

## 29. Zero-Sudo Heterogeneous P/E Core Telemetry & False Calibration Thermal Sensors (`tcal`)

- **What broke**: Querying hardware telemetry via `powermetrics` demanded passwordless `sudo`, whereas naively averaging every `IOHIDEventSystem` temperature sensor included synthetic calibration pseudo-sensors (`tcal`) reporting artificially high values and triggering false thermal alerts.
- **Root-cause fix (Zero-Sudo Native Probe + Calibration Filtering)**:
  - Collect per-core heterogeneous Performance/Efficiency (`P`/`E`) CPU ticks via `host_processor_info` and GPU utilization via `IOAccelerator` with zero `sudo`.
  - Explicitly exclude calibration channels (`tcal`) and out-of-band readings (`<10°C` or `>115°C`) before computing real SoC max/average temperatures.

## 30. Multi-Desktop Window Layout, `app-bindings` Protection & Lock-Screen Fail-Closed

- **What broke**: Executing GUI window-tiling scripts directly over headless SSH lost WindowServer/Accessibility ownership, collided with pinned desktop `app-bindings`, or scrambled terminal windows silently while the display was locked.
- **Root-cause fix (Interactive Delegation + Lock-Screen Fail-Closed)**:
  - Keep GUI layout scripts bound to interactive local terminal sessions rather than headless SSH shells, preserve pinned top-level desktop `app-bindings`, and query session lock state (`CGSSessionScreenIsLocked`) to fail closed immediately whenever the screen is locked.

## 31. Small-RAM Hub Heap Bloat, Unified Decade Taxonomy & On-Demand Warm Hibernation

- **What broke**: Long-lived interactive agent sessions accumulated `1.5–2.5 GB` RSS each on `24 GB` control hubs, driving heavy swap pressure alongside fragmented periodic daemons and duplicate seat IDs across hosts.
- **Root-cause fix (Canonical Registry + Lossless Warm Hibernation + Unified Scheduler)**:
  - Standardize every host on `00-<host>-dispatcher` + `10/11/12` (+ `20/21/22`) + `svc-*` / `*-hud` inside one canonical multi-host registry enforcing zero duplicate active UUIDs across hosts.
  - Add lossless warm hibernation (`hibernate` / `wake`) and `IDLE` `>1.5 GB` RSS respawn reusing each seat's exact `--conversation <UUID>`, consolidate scattered periodic background timers into a single lightweight zero-token scheduler, and decouple external CLI advisors from cold-archive hosts.

## 32. Post-Firewall Hardening: OpenSSH `restrict` Forced-Command Gatekeeper Isolation

- **What broke**: Relaxing a one-way network firewall to allow bidirectional mesh collaboration between workstations widens blast radius if an unrestricted shell key is reachable from a peer node.
- **Root-cause fix (Three-Layer Mesh Boundary)**:
  - Pair bidirectional mesh routing with a dedicated restricted SSH identity pinned in `authorized_keys` via `restrict,command="<gatekeeper>"` (`no-pty`, `no-port-forwarding`, `no-agent-forwarding`, `no-X11-forwarding`), permitting only schema-validated `ping` / `ticket` / `drop <subdir>/<file>` payloads inside a sandboxed dropzone.

## 33. Documentation Drift Prevention (`doc-sync-gate` Hard Gate, `governance.py`)

- **What broke**: Rapid script, hook, and fleet-registry iterations repeatedly shipped without updating `README.md`, `PITFALLS_AND_FIXES.md`, or `CHANGELOG.md`, causing new sessions and external readers to follow stale instructions.
- **Root-cause fix (`evaluate_doc_sync_gate` + `scripts/doc_sync_gate.py`)**:
  - Added pure zero-dependency `evaluate_doc_sync_gate(changed_files, added_pitfall_ids=..., pitfall_ledger_text=...)` in `src/diffquorum/governance.py` paired with `scripts/doc_sync_gate.py` (`--mode doctor|pre-push`, `--install-hook`).
  - Any commit range modifying core code/scripts/config/registries without updating matching documentation — or adding a new `PF-NNN` ID missing from the pitfall ledger — is hard-blocked (`exit 1`) before push.

## 34. Lossless Cross-Host Conversation Migration Requires SQLite Checkpoint + Annotations

- **What broke**: Syncing only a seat's workspace directory and `brain/<UUID>/` folder onto a new workstation caused resumed sessions to lose state or open blank if the SQLite conversation store was omitted or copied mid-WAL-write.
- **Root-cause fix (Four-Artifact Atomic Cutover Checklist)**:
  - Always (1) cleanly stop the source agent session, (2) verify the SQLite write-ahead log (`conversations/<UUID>.db-wal`) is `0` bytes (checkpoint complete), (3) sync all four trees (`workspace` preserving original birth path/symlink per `PF-001`, `brain/<UUID>/`, `conversations/<UUID>.db*`, and `annotations/<UUID>.pbtxt`), (4) register the UUID on the destination host, and (5) verify restored history via read-only `capture-pane` after relaunch.

## 35. Avoid Cross-Domain Proxy Dispatchers on Multi-Project Hosts — Connect Directly to Per-Domain Leads

- **What broke**: Adding a host-level cross-project proxy coordinator (`00-<host>-dispatcher`) on a secondary workstation hosting two or more unrelated business domains introduced an extra relay hop, blended incompatible domain contexts, and caused relayed summaries to leak stale or retired topics from unrelated lines.
- **Root-cause fix (Direct Per-Domain Project-Lead Topology + Peer Equality + Release-Only Safety Gate)**:
  - Reserve global coordination strictly for the top-level hub; on non-hub multi-project hosts, retire cross-domain proxy dispatchers (preserving their historical directories with zero deletion) and connect the hub and operator **directly** to each independent domain's dedicated lead seat (`diffquorum topology-check`).
  - Keep daily engineering, research, and experimentation 100% peer-to-peer autonomous (`diffquorum peer-gate-check`), reserving per-domain lead safety gates strictly for production releases, main-branch merges, and external publications.
  - Update host-level daily brief collectors to exclude `retired` / `archived` seats and aggregate directly from active per-domain lead ledgers.

## 36. `zsh` Unquoted `=session` Command-Path Expansion Trap

- **What broke**: Passing exact `tmux` targets like `=worker-1` through Python's `shlex.quote("=worker-1")` returned the unquoted string `=worker-1` (because `=` is safe in POSIX `sh`), which `zsh` expanded via its `EQUALS` option into a command-path lookup (`zsh: worker-1 not found` or an unintended binary path).
- **Root-cause fix (Explicit Literal Single Quotes)**:
  - Never rely on `shlex.quote` for leading-`=` targets executed inside `zsh`; always wrap exact `tmux` session targets in explicit literal single quotes (`'=worker-1'`, escaping embedded single quotes as `'\''`) with a quoted fallback (`'worker-1'`).

## 37. Multi-Desktop Animation Race & Window Stacking on Rapid Space Switching

- **What broke**: Opening multiple terminal windows across macOS Spaces immediately after dispatching `Ctrl+Right` raced against Mission Control's space-switch animation, causing windows meant for desktop `N` to land stacked on desktop `N-1`, and allowing interactive resize sequences during `tmux`/`SSH` attach to skew tiled column widths.
- **Root-cause fix (Three-Layer Anti-Stacking Lock)**:
  - Miniaturize the launcher window immediately (`miniaturized = true`) and disable `AppleSpacesSwitchOnActivate` + `DisableWindowSizeSnap` so macOS never swooshes back to an earlier space.
  - Require two consecutive identical `ManagedSpaceID` probes (`probe_stabilized_space`) before opening windows on a desktop, skip any space still showing terminal windows from a prior step, and execute a post-attach `relock_desktop_bounds` pass to lock exact column coordinates.

## 38. Modern macOS `WindowManager` Spaces Bar Migration & Stale `ioreg` Lock Detection

- **What broke**: On newer macOS releases, Mission Control's Spaces Bar moved from `com.apple.dock` to `com.apple.WindowManager` (breaking Dock-only AppleScript desktop creation), while `ioreg CGSSessionScreenIsLocked` remained `false` during screen lock and desktops `2..N` without Finder desktop icons were misclassified as non-desktops.
- **Root-cause fix (Native `WindowManager` AX + `loginwindow` Layer + `CGSCopyManagedDisplaySpaces`)**:
  - Target `com.apple.WindowManager` (falling back to `com.apple.dock`) for `AXIdentifier == "mc.spaces.add"` after `CoreDockSendNotification("com.apple.expose.awake")`.
  - Detect true lock screen via `CGWindowListCopyWindowInfo(.optionOnScreenOnly)` checking `owner == "loginwindow"` at `layer >= 2000`, and read authoritative `ManagedSpaceID`, `space_uuid`, and `total_desktop_spaces` from `CGSCopyManagedDisplaySpaces`.

## 39. Subscription Status-Bar Add-On Quota Badge Misread as Base Quota Exhaustion

- **What broke**: Automated quota monitors or operators glancing at a CLI status bar misread a secondary add-on / extra-allowance badge (e.g., extra credit pool `0%` or `$0`) as primary subscription exhaustion, triggering premature model fallback or false outage halts while the primary subscription pool still had ample headroom.
- **Root-cause fix (Primary Pool Verification Before Fallback)**:
  - Always distinguish primary subscription quota from secondary add-on credit badges; trigger fail-closed model fallback strictly on observed API `429`/quota error receipts rather than unverified status-bar badge scraping.

## 40. Mobile Notification Card Narrow Multi-Column HTML Table Vertical Text Folding

- **What broke**: Rendering multi-host status summaries in 3-column HTML `<table>` cells caused mobile clients (narrow viewport widths on phones and tablets) to wrap Chinese/English headers and status pills into unreadable single-character vertical columns.
- **Root-cause fix (Full-Width 2-Line Stacked Flow Cards + `nowrap` Pills)**:
  - Replace narrow multi-column HTML tables with `max-width: 640px` full-width stacked flow sub-cards (`-webkit-text-size-adjust: 100%`, `word-break: break-word`), pairing a 2-line host card with `display: inline-block; white-space: nowrap; flex-shrink: 0` status pills so every phone and tablet viewport renders crisply with zero vertical character folding.

## 41. Cross-Host Mesh Gatekeeper Dead-Letter Tickets & Multilingual Full-Width Punctuation Approval Splitting
- **Failure Mode**:
  1. Restricted OpenSSH `restrict,command=...` mesh gatekeepers persisted incoming cross-host JSON tickets solely to a dropzone directory without bridging them into the target host's local ticket bus — turning cross-host deliveries into silent dead-letter files that never woke the recipient agent. Conversely, naively prepending a `[MESH:<node>]` prefix ahead of silent markers (`【INFO-SYNC】` / `【TERMINAL-ACK】`) defeated prefix-anchored silent filters and triggered ping-pong wake loops.
  2. Explicit multilingual operator approvals using full-width clause punctuation right after the leading approval token (e.g., `"Approve，但有一个问题：为什么没有权限？"` or `"Approve；顺便查下日志"`) failed sentence-0 approval parsing because the splitter only recognized terminal punctuation (`[。.!！?？;；\n]`), merging the approval token with the follow-up discussion clause.
- **Root Cause**: Dropzone persistence and local wake bus dispatch were decoupled, silent markers were not anchored at character `0` after wrapping, and sentence-0 splitting ignored full-width comma/colon clause boundaries after a standalone approval word.
- **Architectural Fix**:
  - Have restricted mesh gatekeepers immediately bridge persisted cross-host tickets into the local bus CLI (resolving host-local seat aliases from declarative fleet config) while strictly anchoring silent tags (`【INFO-SYNC】` / `【TERMINAL-ACK】`) at character index `0` with `P2` priority for silent acks (`INFO-SYNC`, `TERMINAL-ACK`, `DIRECTIVE-ACK`, `ACK`) and `P1` for actionable tickets.
  - Add a leading standalone approval splitter (`LEADING_STANDALONE_APPROVAL_SPLIT_RE` matching `[，,。\.；;！!：:\n]` while explicitly excluding `?`/`？`) on sentence `0` in `is_explicit_approval_text` (`wake_gates.py`), keeping all partial-scope restrictions (`只批`/`仅限`/`跳过`/`如果`) and revocations (`不要执行`) 100% fail-closed.

## 42. Asymmetric Embedding Vertical Vector Inspector Guardrails ("1 Hub Dict + N Vertical Inspectors" & Pre-Vectorization Corpus Hygiene Gate)
- **Failure Mode**:
  1. Blending heterogeneous domain experiment logs, project specifications, and fleet infrastructure docs into a single shared vector index causes cross-domain semantic drift and noisy recall.
  2. Ingesting raw, uncurated drafts or academic-bloat docs directly into vector stores amplifies contradictions and stale guidance ("garbage in, high-confidence hallucinations out").
  3. Using symmetric prompts or `fp16` storage on asymmetric dense embedding models (such as `embeddinggemma-2`) introduces subnormal attenuation distortion; default SQLite `FTS5 unicode61` tokenizers split structured hyphenated identifiers (`EXP-L22` -> `EXP` + `L22`); flat top-K lists blend verified living rules with falsified dead-ends; and lid-closed/offline portable embedding hosts stall pre-flight retrieval.
- **Root Cause**: Treating vectorization as a single monolithic dump rather than pairing a lightweight coordinator infrastructure dictionary with physically isolated, corpus-audited per-project vertical inspectors.
- **Architectural Fix (Golden 6-Piece Guardrails & 4-Step Corpus Hygiene Gate)**:
  - **Topology ("1 Hub Infra Dict + N Physically Isolated Vertical Inspectors")**: Keep the hub memory index strictly focused on fleet infrastructure, governance, and cross-project decisions, while giving each major domain project its own physically isolated SQLite/vector `Inspector` sharing one lightweight local embedding daemon (`float32`).
  - **4-Step Pre-Vectorization Corpus Hygiene Gate**: Before vectorizing any project corpus: (1) run a blind dual-model heterogeneous audit over engineering, experiment, operations, and logging docs; (2) let the project lead independently curate (`Keep / Refine / Add / Archive`) to strip academic bloat and speculative fluff; (3) seal clean SSOT docs (zero deletion of historical logs); (4) vectorize only the sealed SSOT.
  - **Golden 6-Piece Runtime Guardrails**:
    1. Enforce official asymmetric prefixes (`title: {title} | text: {text}` for documents; `task: search result | query: {query}` for queries).
    2. Store L2-normalized vectors strictly in IEEE 754 `float32` (`<768f`) — **never** `fp16` quantization.
    3. Normalize hyphenated identifiers before `FTS5 unicode61` tokenization (`EXP-L22 -> EXP_L22`), index CJK 2-grams alongside English terms, and fuse BM25 + dense cosine via `RRF(k=60)`.
    4. Return **dual orthogonal pre-flight channels** (`ACTIVE` living rules vs `PRUNED / PITFALL` falsified dead-ends) side-by-side instead of a blended top-K list.
    5. Bound remote portable-host embedding probes to `ConnectTimeout <= 3s` with seamless fallback to local `FTS5` + pure-function deterministic checklists, and open read-side SQLite connections strictly with `mode=ro` + `PRAGMA query_only=ON`.
    6. Gate every vertical vector spec through a `0-Token` fail-closed policy validator before deployment.

## 43. Blind Batch-Sweep Closing Unread `PENDING` Tickets in Post-Task Cleanup Loops
- **Failure Mode**: An agent finishing Plan A runs a cleanup script that calls `inbox` and immediately loops over every returned ticket to call `update --status DONE --summary "Completed Plan A"`. If a brand-new `PENDING` handoff ticket for Plan B arrived while the agent was busy on Plan A, the loop silently marks Plan B's unread ticket `DONE` within milliseconds without ever reading or executing it (compounded when an edge host runs a standalone forked bus script instead of symlinking the canonical engine).
- **Root Cause**: `update --status DONE` lacked an inbox-read provenance check, allowed actionable `PENDING` tickets to jump straight to `DONE` in `<5s` without entering `IN_PROGRESS`/`WAITING_REVIEW`, and did not cross-check explicit `PLN-YYYYMMDD-NNN` identifiers between the ticket and `--summary`.
- **Architectural Fix (`evaluate_ticket_close_safety` in `wake_gates.py`)**:
  1. **Unread-Close Gate**: Persist `first_seen_epoch` per `(recipient_seat, ticket_id)` in a separate `0600 O_NOFOLLOW` `inbox_seen.json` file on `inbox` reads (leaving ticket file `mtime` untouched while keeping `list` strictly non-marking); hard-reject (`rc=2`) `DONE` updates when `first_seen_epoch` is absent.
  2. **Anti-Sweep & `PLN` Mismatch Gate**: Allow no-reply notices (`[INFO-SYNC]`, `[REPORT-NO-REPLY]`, `[TERMINAL-ACK]`, `[DIRECTIVE-ACK]`) to close immediately after reading, while blocking `<5.0s` `PENDING -> DONE` sweeps on actionable tickets that never entered `IN_PROGRESS`/`WAITING_REVIEW`, and rejecting any close whose `--summary` `PLN-` IDs are non-empty and disjoint from the ticket's `PLN-` IDs.
  3. **Single-Engine Symlink Unification**: Provide a non-marking `list` subcommand and declarative short-code aliases so every host symlinks its local bus wrapper to a single canonical bus engine.

## 44. Hand-Rolled Unlinked Wakeup Daemon Drift, Missing Config Fallback & `realpath` Live Provenance Gate
- **Failure Mode**:
  1. An edge workstation's background service manager kept running an older hand-rolled wakeup daemon binary (`~/bin/edge-bus-watcher`) that had not been symlinked to the canonical daemon script — holding the kernel lock file (`LOCK_EX`) cleanly while lacking the persistent `native_event_cursor_seq` wakeup bridge, silently dropping top-level cross-seat message wakeups.
  2. When a background service environment omitted the explicit fleet-config environment variable, the daemon fell back to hardcoded default seat names instead of checking `~/.config/.../fleet.json`, and logged periodic `FileNotFoundError` `[WARN]` noise for an optional digest script.
  3. Hardcoded numeric seat prefixes failed when repurposing heavy-compute model-training seats vs. independent commercial Web/SaaS workspaces on shared hardware.
- **Root Cause**: Static config/file checks only verified that a lock file existed on disk without verifying that the live lock-holder `pid`'s running script `realpath` (`os.path.samefile`) actually pointed to the canonical daemon implementation and maintained an online event cursor; seat roles relied on naming conventions rather than hash-sealed declarative topology manifests.
- **Architectural Fix (`probe_watcher_daemon_provenance` & `deck_topologies.py`)**:
  1. **Live Daemon Provenance Gate (`diffquorum doctor-comms`)**: Verify `flock` is actively held on the watcher lock, resolve the lock-holder `pid`'s live process command-line script token via `os.path.samefile` / `os.path.realpath` against trusted canonical daemon scripts, require `heartbeat_age_sec <= 30.0`, and require integer `native_event_cursor_seq >= 0` online.
  2. **Declarative 7-Family Deck Topologies (`diffquorum deck-check` & `pipeline-check`)**: Seal multi-agent team topologies (`squad`, `hub_spoke`, `pipeline`, `foundry`, `overwatch`, `solo`, `red_blue` / `vault`) in SHA-256-verified `DECK_MANIFEST.json` contracts — enforcing `foundry` purity (`audit_foundry_workspace_purity` fails closed on `next.config.*` / `vercel.json` / `stripe` commercial Web/SaaS mixing), monotonic `lease_epoch` GPU leases, and `Stage i -> i+1` SHA-256 relay / bounded 1-hop bounce rules.
  3. **Atomic Fast-Wake Dispatch (`diffquorum dispatch --wake`)**: Pair `<400B` pointer envelopes with explicit `wake` flags and `0600 O_NOFOLLOW` `.wake.json` inbox markers so idle 6-gate watchers wake recipients without waiting out debounce grace windows.

## 45. Host-Level Single-String Approval Placeholder Drift & Sentence-0 Approval Future-Caution False Rejections
- **Failure Mode**:
  1. Modeling pending-plan ownership as a single host-level string (`primary_approval_seat`) breaks on multi-project workstations that retired their central proxy coordinator: operators invent an unregistered placeholder string (e.g. `"project-leads"`), causing worker seats' `plan open` calls to assign `owner_seat` to a non-existent seat and injecting stale `"outside items tracked by 00 coordinator"` banners on hosts without a `00` coordinator.
  2. When a human operator replies with a standalone sentence-0 `approve.` followed by a future-oriented onboarding reminder (`"approve. Also if we spin up new 3-agent squads in the future, make sure this issue doesn't happen again."`), sentence-level keyword matching without temporal/lexical scoping falsely rejects the approval due to future conditional/caution tokens.
- **Root Cause**: Coupling plan ownership to host topology rather than per-seat declarative `approval_owner` bindings, and treating future-onboarding meta-reminders identically to current-task execution restrictions.
- **Architectural Fix (`plan_lock.py`, `deck_topologies.py`, `wake_gates.py`)**:
  1. **Declarative Per-Seat `approval_owner` & Two-Pass Alias Resolution**: Bind every seat in multi-seat squads/spokes explicitly to its domain lead (`approval_owner`), enforce `owner_seat == expected_owner` on `open_pending_plan` (hard-rejecting unauthorized `--owner-seat` overrides), and omit coordinator cross-line hints whenever `host_coordinator` is `null`.
  2. **Fail-Closed Imperative Prohibition vs. Future Onboarding Caution**: Keep imperative prohibition tokens fail-closed by default (catching arbitrary unlisted verbs such as `"approve. don't commit"` / `"approve。别提交。"`), while narrowly exempting lexical compounds and future-expansion recurrence cautions (`以后如果...新开...别又是这个问题`).

## 46. Sub-Seat Pending-Plan Silent-Wait Deadlock & Colloquial Approval Prompt Bypass
- **Failure Mode**:
  1. Legacy workspace instructions forbidding sub-seats from calling `plan open`, combined with colloquial multi-option approval prompts (`"请回复「开干」或「同意」，我即刻进入 Step 2: EXECUTE"`), bypassed narrow `"Approve"`-only `Stop` hook regexes — leaving `pending_plans.json = 0` while the worker waited silently.
  2. Even when a sub-seat registered a `WAITING_APPROVE` plan bound to its line lead (`seat != owner_seat`), mutating `pending_plans.json` passively without emitting a wakeup event left an idle line lead asleep until an operator manually typed in the lead's window.
- **Root Cause**: Treating `pending_plans.json` strictly as a passive display table rather than emitting a debounced one-shot event when a worker delegates approval up to an idle `owner_seat`, and restricting `Stop` wait-intent detection to formal `"Approve"` wording.
- **Architectural Fix (`plan_lock.py`, `wake_gates.py`)**:
  1. **`SUBSEAT_PLAN_OPENED` `<=5.5s` Owner Auto-Wakeup (`scan_subseat_plan_events_cursor`)**: Whenever `seat != owner_seat` opens or reopens a `WAITING_APPROVE` plan, emit a zero-prose `SUBSEAT_PLAN_OPENED` event (`dedup_key = "<PLN>:r<N>"`). Debounce for `1.5s`, skip closed or already-injected plans, and record `woken_keys` so each `(plan_id, reopen_count)` wakes `owner_seat` at most once (preserving bidirectional `plan close` in either the worker or lead window).
  2. **Colloquial `Stop` Approval Detection**: Expand `_STOP_WAIT_PLAN_RE` to catch colloquial multi-option approval requests (`请回复「开干」或「同意」`, `我即刻进入 Step 2: EXECUTE`) while excluding past-tense/pass-through completion statements (`已直接进入 Step 2: EXECUTE`), and accept standalone `开干` in `is_explicit_approval_text`.

## 47. Anti-Burial Missed-Approval Scanning & Time-Windowed Resolution (`scan_buried_approvals`)

- **Symptom**: A worker asks for explicit approval without opening a tracked plan (or after a plan was missed), and one or more synthetic `[BUS-WAKE]` / `[INFO-SYNC]` notifications arrive afterward, scrolling the approval prompt off the bottom of narrow mobile screens so operators never see it. Naively suppressing any mentioned `PLN-YYYYMMDD-NNN` against *older* closed plans causes false negatives when a fresh prompt cites a legacy plan ID, while failing to check `approval_owner` / `owner_seat` causes duplicate alerts on tracked plans.
- **Root Cause**: Checking only the latest terminal screen line misses prompts buried under subsequent automated wake turns, and comparing closed plans without checking `resolved_ts_epoch >= ask_ts` conflates historical closures with current prompts.
- **Deterministic Fix (`src/diffquorum/wake_gates.py`, `diffquorum buried-check`)**:
  1. **Zero-I/O Time-Window Scanner**: Walk recent turns newest-first, counting intervening synthetic wake/sync turns while immediately aborting on any genuine human reply or tool/execution progress (`Step 2: EXECUTE` / `Step 3: VERIFY`).
  2. **Source-Level Vault Exclusion**: Skip excluded sensitive/vault seats before inspecting content.
  3. **Symmetric Owner & Causal Resolution Checks**: Suppress only when an active `WAITING_APPROVE` plan matches `(seat | owner_seat | approval_owner | mentioned_plan_id)` OR a closed plan satisfies **`resolved_ts_epoch >= ask_ts`** for that seat/owner/mentioned ID.

## 48. Narrow-Screen Soft-Wrapped Transient Error Extraction & Zero-Trust `#fragment` Capability Links

- **Symptom**: (1) On 50-column mobile `tmux` clients, transient upstream failure banners wrap mid-token (`NOT_FOUND (code\n404)` and `Error ID: req-abc-\n20989`), breaking literal single-line matchers; naive multi-line joins accidentally swallow adjacent TUI footer words (`auto`, `/tasks`). (2) One-click mobile approval links that place secrets or state mutations in `GET` query parameters are prematurely triggered by messaging-app link-preview crawlers and logged verbatim in reverse-proxy access logs.
- **Root Cause**: Line-oriented regexes assume wide desktop panes, and standard HTTP `GET` URLs leak every query parameter to intermediate relays, proxies, and automated unfurl bots.
- **Deterministic Fix (`src/diffquorum/wake_gates.py`, `src/diffquorum/ops.py`)**:
  1. **Wrap-Tolerant ID Stitching (`extract_wrapped_error_ids`)**: Strip ANSI escapes first, match error codes across soft line wraps, and stitch a wrapped `Error ID` continuation line only when the first segment ends with `-` or matches structured ID shape while rejecting known TUI footer words.
  2. **Zero-Trust `#fragment` Capability Signing (`mint_fragment_capability_link`, `verify_fragment_capability_submission`)**: Keep the per-link secret strictly inside the URL `#k=<link_secret>` fragment (browsers never transmit fragments over HTTP `GET`), bind the server payload with `HMAC-SHA256(master_key, p_b64)`, derive a second-factor client key `sha256(f"{link_secret}:{user_factor}")` for constant-time `HMAC-SHA256` verification of `jti|action|ts|note`, and fail closed on replayed `jti`, non-finite/skewed/expired `ts`, blocked seats, or blocked kinds (`CIRCUIT_BREAKER`).

## 49. Orthogonal Host-Local Chores Seats, Edge Pull-Before-Push Guardrails & CJK Compound Noun Approval Parsing

- **Symptom**: (1) After retiring cross-domain proxy dispatchers on multi-project hosts (`## 37`), roaming workstations still need a local-maintenance seat (`seat_scope="host_local_chores"`) for laptop power, network, and offline memory tasks without re-introducing cross-domain approval relays; (2) Pushing stale hub scripts onto an edge workstation right after live on-site operator changes silently overwrites local customizations; (3) Natural Chinese approvals like `"approve 一个小细节 又有一些更新 主要是短命令的称呼。"` fail because the trailing characters of `"主要是"` match the conditional restriction token `"要是"`.
- **Root Cause**: Binary "hub vs zero-00" topology models conflate host-local maintenance with cross-project delegation; one-way push reconcilers lack Pull-Before-Push protection; and unanchored CJK substring regexes ignore common compound nouns (`主要是`/`重要的是`/`摘要是`).
- **Deterministic Fix (`src/diffquorum/policy.py`, `src/diffquorum/wake_gates.py`)**:
  1. **Orthogonal `host_local_chores` Validation (`evaluate_host_project_lead_topology`)**: Allow a dedicated local-chores seat ONLY when `approval_owner == seat`, `delegated_projects == []`, and the seat does not overlap any business lead or retired/active cross-project proxy.
  2. **Pull-Before-Push Edge Protection**: Snapshot/pull edge-modified workstation scripts and sticky power/config state *before* reconciling from the hub, and isolate host-customized edge binaries outside generic CLI symlink overwrite maps; never delete explicit user power flags from root daemons when AC power attaches.
  3. **Space-Split & Compound-Noun Approval Parsing**: Support space-delimited CJK clauses after leading standalone `approve` (`[ \t\u3000]+(?=[\u4e00-\u9fff])`) and narrow conditional `要是` to `(?<![主重必次纲纪摘])要是` so `"主要是"` passes while `"只要是报错就停"` and `"要是报错就别推"` remain 100% fail-closed.

## 50. High-Loss Cross-Border Terminal Transport (`Mosh` Split Prediction), Serial `ControlMaster` Pre-Warming & `tmux window-size latest`

- **Symptom**: Over high-latency, high-loss cross-border links (`400ms+ RTT`, `20%+` packet loss), resuming a roaming laptop triggers a thundering herd of 16 concurrent bare-TCP SSH reconnects; enabling `Mosh` local echo prediction on continuously redrawing TUI dashboards causes visual ghosting; and attaching a `50x41` mobile SSH/Mosh client locks desktop `tmux` windows to 50 columns under default `window-size smallest`.
- **Root Cause**: Bare TCP suffers head-of-line blocking under packet loss and concurrent cold SSH handshakes saturate fragile links; uniform terminal prediction conflates line-buffered agent prompts with full-screen redraw dashboards; and `window-size smallest` penalizes wide clients whenever a phone stays attached.
- **Deterministic Fix**:
  1. **Split `Mosh` Prediction Policy**: Use UDP `Mosh` SSP with `--predict=adaptive` for interactive agent seats, force `--predict=never` for continuously redrawing `*hud*` TUI sessions, set `MOSH_SERVER_NETWORK_TMOUT=86400`, keep `ForwardAgent=no`, and use jittered reconnect backoff (`2..5s`).
  2. **Serial `ControlMaster` Pre-Warming & Responsive `tmux` Sizing**: Configure `ControlMaster auto` (`ControlPersist 30m`, `ServerAliveInterval 10`, `ServerAliveCountMax 2`, `ForwardAgent no`), pre-warm one master connection per remote host serially before tiling multi-window cockpits, and enforce `tmux set-window-option -g window-size latest` across all hosts.

## 51. Cross-Border Short Pending-View SSH Timeouts, Quoted-Parenthesis Over-Blocking & Cross-Host Approval Anchor Drop

- **Symptom**: (1) Polling/pushing federated pending-approval snapshots with hardcoded `ConnectTimeout=2s / timeout=4s` falsely classifies high-latency roaming hosts as offline and skips pushing updated global views; (2) relaying an already-approved `[EXEC-APPROVED]` task across hosts strips its origin-verified approval metadata, forcing duplicate human approval prompts on the target host; (3) tail regexes like `[^;|&<>`$()\r\n]*$` reject benign quoted titles containing parentheses (`--title "Release (v0.6.0)"`).
- **Root Cause**: Tight LAN timeouts ignore cross-border RTT variance; cross-host SSH bridges treat approval anchors as unstructured prose instead of a verifiable schema; and character-class regexes ignore shell quote boundaries.
- **Deterministic Fix (`src/diffquorum/eval_calibration.py`, `diffquorum anchor-verify`)**:
  1. **Cross-Border Timeouts & Fallback Routes**: Use `ConnectTimeout >= 6s / timeout >= 12s`, support ordered fallback/rescue SSH aliases (reusing the working alias for pushback), and expose an edge-initiated `pull` subcommand.
  2. **Canonical HMAC Cross-Host Approval Anchors (`diffquorum-cross-host-approval/v1`)**: Verify explicit approval locally on the origin host, sign canonical fields with `HMAC-SHA256` (`>=16`-byte key, `hmac.compare_digest`), and verify on the receiving host while safely stripping strictly scoped `[MESH:<host>:<kind>] ` prefixes without opening wildcards.
  3. **Quote-Aware Shell Guards**: Permit balanced single-quoted (`'[^'\r\n]*'`) and double-quoted (`"[^"`$\\\r\n]*"`) argument tokens containing parentheses while keeping unquoted `()`, `$()`, backticks, and backslash escape smuggling blocked.

## 52. Trainer-Examiner Vault Contamination & Uncalibrated LLM Judge Bias

- **Symptom**: Automated evaluation loops report inflated pass rates when the training/generation workspace shares directories or overlapping item IDs with the holdout benchmark, or when an uncalibrated LLM judge with asymmetric false-positive/false-negative rates (`Se`, `Sp`) grades outputs directly.
- **Root Cause**: Missing physical containment checks allow symlinked or ancestor-overlapping benchmark mounts; naive `bool("false") -> True` truthiness leaks malformed labels; and raw observed pass rate `q = k / n` equals `theta * Se + (1 - theta) * (1 - Sp)`, not true prevalence `theta`.
- **Deterministic Fix (`src/diffquorum/eval_calibration.py`, `judge-calibrate`, `rogan-gladen`, `exam-isolation`)**:
  1. **Physical Vault Isolation (`evaluate_trainer_examiner_isolation`)**: Reject direct symlinks and symmetric `is_relative_to()` overlaps after `os.path.realpath()`, verify zero corpus/exam ID overlap, and require `>= min_judges` distinct blind evaluators.
  2. **Dual-Class Golden Calibration (`calibrate_judge_binary`)**: Require `>= 30` dual-class golden labels, strict binary parsing, and floor checks on `agreement_rate` and `Youden's J = Se + Sp - 1`.
  3. **Wilson + Rogan-Gladen De-Biasing (`rogan_gladen_true_rate`)**: Estimate `theta = clip((q + Sp - 1) / (Se + Sp - 1), 0, 1)` and transform the asymptotic 95% Wilson score interval for `q` (treating `Se`/`Sp` as fixed; non-degenerate even at `k = 0` or `k = n`).

## 53. Dual-Hub Secret Sovereignty, Reverse SSH Command Gates & Half-Open L4 Relay FD Exhaustion

- **Symptom**: (1) Unrestricted reverse SSH keys from shared office compute nodes into personal hub machines expose `~/.secrets` and `~/.ssh`; (2) predictable `/tmp/<fixed>` filenames in sync scripts risk symlink clobbering; (3) TCP L4 relays using `10s` upstream connect timeouts and graceful `FIN` teardown stall roaming clients and accumulate half-open sockets under retry storms.
- **Root Cause**: Broad peer trust on shared machines, missing `mktemp` isolation, and slow failure teardown on high-loss cross-border paths.
- **Deterministic Fix**:
  1. Restrict workstation peer keys behind an explicit allowlist `ForceCommand` gate permitting only structured mesh verbs (`ping|ticket|drop|brief`) and read-only status commands while blocking credential paths and `..` traversal.
  2. Sync hub secrets exclusively between peer-sovereign hubs with `0700/0600`, `--ignore-existing`, and `mktemp` (`trap` cleanup).
  3. Bound L4 relay upstream connect timeouts to `<= 1.8s`, send immediate TCP `RST` via `SO_LINGER(1, 0)` on failure/rejection, enforce per-port concurrency caps (`64`), and enable `SO_KEEPALIVE`.

## 54. One-Way Vector Push Replica Drift, Stale Pyramid Snapshots & Non-Interactive `ssh` Stdin Hangs

- **Symptom**: (1) Pushing incremental documents to a central embedding host without pulling back a database snapshot leaves edge replicas thousands of chunks behind; (2) flat chunk tables grow while hierarchical summary/KG snapshots stay frozen on an old timestamp; (3) background non-interactive `ssh` proxy calls omitting `-n` / `stdin=DEVNULL` hang reading parent standard input until timeout.
- **Root Cause**: Asymmetric one-way sync loops, disconnected flat vs. snapshot indexing pipelines, and default SSH stdin inheritance in subprocesses.
- **Deterministic Fix**:
  1. Pass `-n` and `stdin=subprocess.DEVNULL` on every non-interactive `ssh` subprocess call.
  2. Expose a single vector-reusing snapshot rebuild command that folds new flat chunks into hierarchical tables and atomically promotes a new `ACTIVE` snapshot.
  3. Close the sync loop by pulling WAL-consistent `sqlite3.backup()` snapshots (`PRAGMA quick_check`, anti-shrink floor, `O_NOFOLLOW`, stale `-wal/-shm` cleanup, atomic `os.replace`, `0600`).
