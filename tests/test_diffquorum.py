#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 DiffQuorum Contributors
# SPDX-License-Identifier: MIT
"""Deterministic clean-room unit tests for DiffQuorum (5 live archives, blind quorum, 6 gates, preflight & presets)."""

from __future__ import annotations

import ast
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

PKG_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = PKG_ROOT / "src"
SCRIPT = PKG_ROOT / "scripts" / "diffquorum.py"
LEGACY_SCRIPT = PKG_ROOT / "scripts" / "starcouncil.py"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from diffquorum.blackboard import (  # noqa: E402
    MAX_ENVELOPE_BYTES,
    MAX_STDIN_BYTES,
    ack_pointer,
    build_ssh_peer_command,
    dispatch_pointer,
    dq_dir,
    ingest_peer_stdin,
    init_workspace,
    read_board,
    refresh_board_locks,
    run_preflight,
    run_with_lock,
    update_board,
    verify_pointer_envelope,
)
from diffquorum.governance import (  # noqa: E402
    build_runner_preset,
    evaluate_review_gate,
    format_plain_3line,
    lint_plain_summary,
    log_fix,
    log_pitfall,
    plan_council,
    probe_model_receipt,
    pseudonymize_text,
    quorum_render_blind_packet,
    quorum_submit,
    quorum_verify,
    render_council_workflow,
    run_doctor,
    run_release_preflight,
    run_sanitize_lint,
    verify_model_identity,
)
from diffquorum.ops import (  # noqa: E402
    _disp_width,
    collect_ast_imports,
    curate_ledger,
    render_dual_hud,
    run_readonly_probe,
    scrub_probe_env,
)
from diffquorum.wake_gates import (  # noqa: E402
    apply_wake_attempt,
    classify_seat_state,
    evaluate_six_gates,
    extract_user_request_text,
    is_awaiting_human_approve,
    is_bare_idle_prompt,
    is_explicit_approval_text,
    is_idle_cli_footer,
    is_pane_tail_busy,
    revocation_applies_to_scope,
    strip_terminal_escapes,
)


class DiffQuorumCleanRoomTests(unittest.TestCase):
    def run_cli(
        self,
        *args: str,
        check: bool = True,
        input_bytes: bytes | None = None,
        script_path: pathlib.Path = SCRIPT,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(script_path), *args],
            input=input_bytes,
            capture_output=True,
            check=check,
        )

    def test_01_init_five_archives_board_budget_and_doctor_purity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            res = init_workspace(root, topology="local-tmux", subscription="single-sub")
            self.assertTrue(res["ok"])
            self.assertEqual(res["max_concurrent_agents"], 1)
            self.assertTrue((root / ".diffquorum" / "logs" / "events.jsonl").is_file())
            self.assertTrue((root / ".diffquorum" / "fixes_log.md").is_file())
            self.assertTrue((root / ".diffquorum" / "meetings").is_dir())

            ok_board = update_board(root, "# Board\n\nAll good.\n")
            self.assertLess(ok_board["bytes"], 3072)
            self.assertIn("All good.", read_board(root))
            refreshed = refresh_board_locks(root)
            self.assertTrue(refreshed["ok"])
            with self.assertRaises(ValueError):
                update_board(root, "x" * 3072)

            clean_settings = root / "clean_settings.json"
            clean_settings.write_text(json.dumps({"additionalDirectories": []}), encoding="utf-8")
            doc_ok = run_doctor(root, settings_path=clean_settings, transcript_steps=120)
            self.assertTrue(doc_ok["ok"], doc_ok)

            dirty_settings = root / "dirty_settings.json"
            dirty_settings.write_text(json.dumps({"additionalDirectories": ["/tmp/other"]}), encoding="utf-8")
            doc_bad = run_doctor(root, settings_path=dirty_settings, transcript_steps=3800)
            self.assertFalse(doc_bad["ok"])
            failed_names = {c["check"] for c in doc_bad["checks"] if not c["ok"]}
            self.assertIn("settings_additional_dirs", failed_names)
            self.assertIn("session_bloat_check", failed_names)

    def test_02_dispatch_pointer_envelope_limit_and_symlink_nofollow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)
            long_summary = "A" * 500
            res = dispatch_pointer(
                root,
                from_seat="lead",
                to_seat="builder",
                summary=long_summary,
                artifact_text="Full detailed spec saved to disk.",
                event_id="evt-ptr-001",
                now_ts=1000.0,
            )
            self.assertEqual(res["action"], "DISPATCHED")
            self.assertLess(res["pointer_bytes"], MAX_ENVELOPE_BYTES)
            inbox_file = root / ".diffquorum" / "inbox" / "builder.jsonl"
            lines = inbox_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertLess(len(lines[0].encode("utf-8")), MAX_ENVELOPE_BYTES)

            evil_target = root / "outside.jsonl"
            evil_target.write_text("", encoding="utf-8")
            sym_inbox = root / ".diffquorum" / "inbox" / "reviewer.jsonl"
            sym_inbox.symlink_to(evil_target)
            with self.assertRaises(OSError):
                dispatch_pointer(
                    root,
                    from_seat="lead",
                    to_seat="reviewer",
                    summary="symlink probe",
                    event_id="evt-ptr-002",
                    now_ts=1001.0,
                )

    def test_03_idempotency_hop_cap_ack_silence_and_resonance_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)

            with self.assertRaises(ValueError):
                dispatch_pointer(root, from_seat="lead", to_seat="builder", summary="hop2", hop=2, event_id="evt-h2", now_ts=1000.0)

            first = dispatch_pointer(root, from_seat="lead", to_seat="builder", summary="once", event_id="evt-dedup-1", now_ts=2000.0)
            dup = dispatch_pointer(root, from_seat="lead", to_seat="builder", summary="twice", event_id="evt-dedup-1", now_ts=2100.0)
            self.assertEqual(first["action"], "DISPATCHED")
            self.assertEqual(dup["action"], "DEDUP_SKIPPED")

            ack_pointer(root, seat="builder", event_id="evt-dedup-1", emit_reply_to="lead", priority="P1", now_ts=3000.0)
            with self.assertRaises(ValueError):
                dispatch_pointer(
                    root,
                    from_seat="builder",
                    to_seat="lead",
                    summary="ack echo",
                    kind="ACK",
                    priority="P1",
                    event_id="evt-ack-echo",
                    now_ts=3020.0,
                )
            p0_ack = dispatch_pointer(
                root,
                from_seat="builder",
                to_seat="lead",
                summary="p0 alert",
                kind="ACK",
                priority="P0",
                event_id="evt-ack-p0",
                now_ts=3025.0,
            )
            self.assertEqual(p0_ack["action"], "DISPATCHED")

            for idx in range(4):
                dispatch_pointer(
                    root,
                    from_seat="lead",
                    to_seat="builder",
                    summary=f"burst {idx}",
                    event_id=f"evt-fast-{idx}",
                    now_ts=10000.0 + idx * 10,
                )
            with self.assertRaises(ValueError) as ctx_fast:
                dispatch_pointer(
                    root,
                    from_seat="lead",
                    to_seat="builder",
                    summary="burst overflow",
                    event_id="evt-fast-overflow",
                    now_ts=10040.0,
                )
            self.assertIn("RESONANCE_CIRCUIT_OPEN", str(ctx_fast.exception))

            for idx in range(7):
                dispatch_pointer(
                    root,
                    from_seat="builder",
                    to_seat="lead",
                    summary=f"slow {idx}",
                    event_id=f"evt-slow-{idx}",
                    now_ts=20000.0 + idx * 125,
                )
            with self.assertRaises(ValueError) as ctx_slow:
                dispatch_pointer(
                    root,
                    from_seat="builder",
                    to_seat="lead",
                    summary="slow overflow",
                    event_id="evt-slow-overflow",
                    now_ts=20875.0,
                )
            self.assertIn("RESONANCE_CIRCUIT_OPEN", str(ctx_slow.exception))

    def test_04_ssh_federated_shlex_quote_and_ascii_stdin_limits(self) -> None:
        argv = build_ssh_peer_command("workstation", "/opt/bin/diffquorum;rm -rf /")
        self.assertEqual(argv[:6], ["ssh", "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "workstation"])
        self.assertIn("'/opt/bin/diffquorum;rm -rf /'", argv[6])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root, topology="ssh-federated", host_alias="workstation")

            with self.assertRaises(ValueError):
                ingest_peer_stdin(root, b"a" * (MAX_STDIN_BYTES + 1))

            with self.assertRaises(ValueError):
                ingest_peer_stdin(root, "非ASCII".encode("utf-8"))

            bad_host = json.dumps(
                {
                    "from_host": "rogue-box",
                    "from_seat": "remote-hub",
                    "to_seat": "lead",
                    "summary": "hello",
                    "hop": 1,
                    "event_id": "evt-ssh-bad",
                }
            ).encode("ascii")
            with self.assertRaises(ValueError):
                ingest_peer_stdin(root, bad_host, now_ts=5000.0)

            good = json.dumps(
                {
                    "from_host": "workstation",
                    "from_seat": "remote-hub",
                    "to_seat": "lead",
                    "summary": "RFC review feedback attached",
                    "hop": 1,
                    "event_id": "evt-ssh-ok",
                }
            ).encode("ascii")
            ok_res = ingest_peer_stdin(root, good, now_ts=5000.0)
            self.assertEqual(ok_res["action"], "DISPATCHED")

    def test_05_flock_resource_mutex_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)
            rc = run_with_lock(root, "browser", "lead", [sys.executable, "-c", "import sys; sys.exit(0)"])
            self.assertEqual(rc, 0)
            self.assertFalse((root / ".diffquorum" / "locks" / "browser.holder.json").exists())
            ev_actions = [
                json.loads(ln)["action"]
                for ln in (root / ".diffquorum" / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            self.assertIn("LOCK_ACQUIRE", ev_actions)
            self.assertIn("LOCK_RELEASE", ev_actions)

    def test_06_six_gate_wakeup_client_activity_daemon_human_wait_and_bspace_rollback(self) -> None:
        base_snap = {
            "msg_id": "msg-001",
            "msg_text": "Please inspect evt-001",
            "msg_status": "PENDING",
            "msg_attempts": 0,
            "last_attempt_ts": 0.0,
            "pane_in_mode": 0,
            "pane_fg": "agy",
            "agy_in_tree": True,
            "client_activity_ts": 900.0,
            "capture_lines": ["──────", ">   Ask anything...", "──────"],
            "cursor_x": 4,
            "transcript_last_type": "PLANNER_RESPONSE",
            "transcript_last_status": "DONE",
            "transcript_has_tool_calls": False,
            "running_tasks": [{"description": "cron (daily-watch)", "status": "running", "isDaemon": True}],
            "recent_seat_wakes": [],
        }
        now = 1000.0
        ok_res = evaluate_six_gates(base_snap, now_ts=now)
        self.assertTrue(ok_res["wake"], ok_res)

        body_mention = dict(base_snap, msg_text="Please handle follow-up\nNote: ignore 【TERMINAL-ACK】 in body")
        self.assertTrue(evaluate_six_gates(body_mention, now_ts=now)["wake"])
        head_silent = dict(base_snap, msg_text="【TERMINAL-ACK】All done")
        self.assertFalse(evaluate_six_gates(head_silent, now_ts=now)["wake"])

        typing_snap = dict(base_snap, client_activity_ts=990.0)
        self.assertEqual(evaluate_six_gates(typing_snap, now_ts=now)["reason"], "CLIENT_TYPING_ACTIVE")

        human_wait = dict(base_snap, msg_status="SEEN_AWAITING_HUMAN")
        self.assertEqual(evaluate_six_gates(human_wait, now_ts=now)["reason"], "SEEN_AWAITING_HUMAN")

        wstate: dict = {}
        r1 = apply_wake_attempt(wstate, seat="lead", msg_id="msg-001", frame1_ok=True, frame2_ok=False, now_ts=1000.0)
        self.assertEqual(r1["attempts"], 1)
        self.assertEqual(r1["cleanup_keys"], ["BSpace"] * len("[BUS-WAKE]"))
        self.assertEqual(r1["status"], "PENDING")
        r2 = apply_wake_attempt(wstate, seat="lead", msg_id="msg-001", frame1_ok=True, frame2_ok=True, now_ts=1040.0)
        self.assertEqual(r2["attempts"], 2)
        self.assertEqual(r2["status"], "SEEN_AWAITING_HUMAN")

    def test_07_quorum_single_sub_serial_remote_dnd_and_workflow_ast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root, topology="ssh-federated", subscription="single-sub", host_alias="workstation")

            daily = plan_council(root, topic="安排社区发帖时间", tags_csv="outreach")
            self.assertEqual(daily["max_concurrent_agents"], 1)
            self.assertEqual(daily["execution_pattern"], "serial_3_lens_single_session")
            self.assertEqual(len(daily["serial_lenses"]), 3)
            self.assertNotIn("remote-hub", [s["id"] for s in daily["invited_seats"]])

            arch = plan_council(root, topic="优化跨机 Skill 架构", tags_csv="skill")
            rem = [s for s in arch["invited_seats"] if s["id"] == "remote-hub"]
            self.assertEqual(len(rem), 1)
            self.assertEqual(rem[0]["mode"], "async_card")

            wf_src = render_council_workflow("检查边界条件", model_tier="pro")
            tree = compile(wf_src, "wf.py", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT | ast.PyCF_ONLY_AST)
            compile(wf_src, "wf.py", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
            agent_calls = [
                n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "agent"
            ]
            self.assertGreaterEqual(len(agent_calls), 1)
            for c in agent_calls:
                self.assertIn("model", [kw.arg for kw in c.keywords])

    def test_08_review_two_round_andon_cord_fail_closed_hmac_and_plain_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)

            r0 = evaluate_review_gate(root, level=0, content_tree_hash="deadbeef0001")
            self.assertEqual(r0["status"], "PASS_LOCAL_ONLY")

            r_gpu = evaluate_review_gate(root, level=1, content_tree_hash="deadbeef0002", requires_local_sampling=True, gpu_locked=True)
            self.assertEqual(r_gpu["status"], "DEFERRED_RESOURCE_BUSY")
            r_code = evaluate_review_gate(root, level=1, content_tree_hash="deadbeef0002", requires_local_sampling=False, gpu_locked=True)
            self.assertEqual(r_code["status"], "PASS")

            r_outage = evaluate_review_gate(root, level=2, content_tree_hash="deadbeef0003", external_status="timeout")
            self.assertEqual(r_outage["status"], "OUTAGE_FAIL_CLOSED")
            self.assertTrue(r_outage["blocked"])

            r_halt = evaluate_review_gate(
                root,
                level=2,
                content_tree_hash="deadbeef0004",
                round_num=2,
                blockers=["uncaught symlink traversal"],
            )
            self.assertEqual(r_halt["status"], "PITFALL_HALT")
            self.assertTrue(r_halt["blocked"])
            self.assertIn("PITFALL_HALT", (root / ".diffquorum" / "pitfalls.md").read_text(encoding="utf-8"))

            secret = "ephemeral-secret-2026"
            sample_home = "/".join(["", "Users", "alice_dev", "project"])
            sample_ip = ".".join(["100", "88", "77", "66"])
            scrubbed = pseudonymize_text(f"path={sample_home} host={sample_ip}", secret)
            self.assertNotIn("alice_dev", scrubbed)
            self.assertNotIn(sample_ip, scrubbed)
            self.assertEqual(scrubbed, pseudonymize_text(f"path={sample_home} host={sample_ip}", secret))

            msg = format_plain_3line("已完成修改", "全套单测通过", "无")
            self.assertTrue(lint_plain_summary(msg)["ok"])
            self.assertFalse(lint_plain_summary("已完成双向强绑定 【TERMINAL-ACK】")["ok"])

    def test_09_clean_room_tree_passes_sanitize_lint_and_skill_length_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = pathlib.Path(tmp)
            p_home = "/".join(["", "Users", "alice_private", "secret.py"])
            p_ip = ".".join(["192", "168", "10", "55"])
            p_uuid = "-".join(["12345678", "9abc", "4def", "8123", "abcdef012345"])
            (bad_dir / "leak.txt").write_text(f"{p_home}\n{p_ip}\n{p_uuid}\n", encoding="utf-8")
            bad_rep = run_sanitize_lint(bad_dir)
            self.assertFalse(bad_rep["ok"])
            rules = {f["rule"] for f in bad_rep["findings"]}
            self.assertEqual(rules, {"HOME_ABS_PATH", "PRIVATE_OR_TAILSCALE_IP", "REAL_SESSION_UUID"})

        for skill in ("diffquorum-coord", "diffquorum-quorum", "diffquorum-gate"):
            sf = PKG_ROOT / "skills" / skill / "SKILL.md"
            self.assertTrue(sf.is_file(), f"Missing {sf}")
            txt = sf.read_text(encoding="utf-8")
            self.assertLess(len(txt.splitlines()), 100)
            self.assertIn("<SUBAGENT-STOP>", txt)

        clean_rep = run_sanitize_lint(PKG_ROOT)
        self.assertTrue(clean_rep["ok"], f"Clean-room leak detected: {clean_rep['findings']}")
        r_cli = self.run_cli("sanitize-lint", "--target", str(PKG_ROOT))
        self.assertEqual(r_cli.returncode, 0)

    def test_10_live_events_jsonl_pitfalls_and_fixes_log_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)
            log_pitfall(root, title="Quote leak bug", root_cause="Used unquoted string", guard="Use shlex.quote")
            log_fix(root, title="Quote fix", fix_summary="Switched to shlex.quote", files="src/diffquorum/blackboard.py")

            cn = plan_council(root, topic="Check security hardening")
            self.assertTrue(any("Quote leak bug" in p for p in cn["recent_pitfalls"]))

            rv = evaluate_review_gate(
                root,
                level=2,
                content_tree_hash="deadbeef0099",
                round_num=2,
                blockers=[],
                record_fix="Added nofollow guard",
            )
            self.assertEqual(rv["status"], "PASS")
            self.assertIn("Added nofollow guard", (root / ".diffquorum" / "fixes_log.md").read_text(encoding="utf-8"))

            events = [
                json.loads(ln)["action"]
                for ln in (root / ".diffquorum" / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            for expected in ("INIT", "LOG_PITFALL", "LOG_FIX", "QUORUM_PLAN", "REVIEW"):
                self.assertIn(expected, events)

    def test_11_anti_fake_quorum_blocks_solo_or_duplicate_and_allows_verified_multi_seat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)

            quorum_submit(root, meeting_id="rfc-solo", author="lead", source_kind="local_seat", content="Only one view.")
            solo_blocked = quorum_verify(root, meeting_id="rfc-solo", require_multi_seat=True)
            self.assertTrue(solo_blocked["blocked"])
            self.assertEqual(solo_blocked["decision_grade"], "SOLO_SYNTHESIS")
            self.assertIn("Fake-Quorum Guard Blocked", (root / ".diffquorum" / "pitfalls.md").read_text(encoding="utf-8"))

            solo_allowed = quorum_verify(root, meeting_id="rfc-solo", require_multi_seat=False)
            self.assertFalse(solo_allowed["blocked"])
            self.assertEqual(solo_allowed["decision_grade"], "SOLO_SYNTHESIS")

            r_blk = self.run_cli("quorum-verify", "--root", str(root), "--meeting-id", "rfc-solo", check=False)
            self.assertEqual(r_blk.returncode, 2)

            quorum_submit(root, meeting_id="rfc-dup", author="lead", source_kind="local_seat", content="Same copied opinion")
            quorum_submit(root, meeting_id="rfc-dup", author="builder", source_kind="external_llm", content="Same copied opinion")
            dup_res = quorum_verify(root, meeting_id="rfc-dup", require_multi_seat=True)
            self.assertTrue(dup_res["blocked"])
            self.assertEqual(dup_res["decision_grade"], "SOLO_SYNTHESIS")

            quorum_submit(root, meeting_id="rfc-real", author="lead", source_kind="local_seat", content="Keep interfaces minimal.")
            quorum_submit(root, meeting_id="rfc-real", author="advisor", source_kind="external_llm", content="Verified hash checks prevent tampering.")
            ok_res = quorum_verify(root, meeting_id="rfc-real", require_multi_seat=True, resolution_summary="Adopt hash check.")
            self.assertFalse(ok_res["blocked"])
            self.assertEqual(ok_res["decision_grade"], "MULTI_SEAT_DECISION")
            self.assertEqual(ok_res["distinct_authors"], ["advisor", "lead"])

            (root / ".diffquorum" / "meetings" / "rfc-real" / "submissions" / "lead__local_seat.md").write_text("Tampered!", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_tamp:
                quorum_verify(root, meeting_id="rfc-real", require_multi_seat=True)
            self.assertIn("TAMPERED_SUBMISSION_HASH_MISMATCH", str(ctx_tamp.exception))

    def test_12_preflight_zero_token_readiness_and_legacy_starcouncil_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)
            fake_agy_dir = root / "agy_state"
            fake_agy_dir.mkdir()

            ok_pf = run_preflight(root, write_paths=[str(root)], cli_tools=["python3"], agy_state_dir=fake_agy_dir)
            self.assertTrue(ok_pf["ok"], ok_pf)
            self.assertFalse(ok_pf["blocked"])

            r_bad_cli = self.run_cli("preflight", "--root", str(root), "--cli", "nonexistent_dq_tool_xyz", check=False)
            self.assertEqual(r_bad_cli.returncode, 2)
            self.assertFalse(json.loads(r_bad_cli.stdout.decode("utf-8"))["ok"])

            bad_agy_sym = root / "sym_agy"
            bad_agy_sym.symlink_to(fake_agy_dir)
            bad_pf = run_preflight(root, cli_tools=["agy"], agy_state_dir=bad_agy_sym)
            self.assertFalse(bad_pf["ok"])
            self.assertTrue(any(c["check"] == "agy_state_dir" and not c["ok"] for c in bad_pf["checks"]))

            # Legacy .starcouncil/ fallback + scripts/starcouncil.py shim
            legacy_ws = root / "legacy_ws"
            legacy_dir = legacy_ws / ".starcouncil"
            legacy_dir.mkdir(parents=True)
            (legacy_dir / "BOARD.md").write_text("# Legacy Board\n", encoding="utf-8")
            self.assertEqual(dq_dir(legacy_ws), legacy_dir)
            self.assertIn("Legacy Board", read_board(legacy_ws))

            import diffquorum

            shim_ver = self.run_cli("--version", script_path=LEGACY_SCRIPT)
            self.assertEqual(shim_ver.returncode, 0)
            self.assertIn(diffquorum.__version__, shim_ver.stdout.decode("utf-8"))

    def test_13_wake_gates_ansi_strip_unicode_ellipsis_and_modal_blocking(self) -> None:
        colored_prompt = "\x1b[32m>\x1b[0m\x1b[3CAsk anything..."
        self.assertEqual(strip_terminal_escapes(colored_prompt), "> Ask anything...")
        self.assertTrue(is_bare_idle_prompt([colored_prompt], cursor_x=4))
        self.assertFalse(is_bare_idle_prompt(["⠋ Thinking…"], cursor_x=4))
        self.assertFalse(is_bare_idle_prompt(["Allow once [Y/n]", ">   Ask anything..."], cursor_x=4))

        base_snap = {
            "msg_id": "msg-ansi",
            "msg_text": "check",
            "msg_status": "PENDING",
            "msg_attempts": 0,
            "last_attempt_ts": 0.0,
            "pane_in_mode": 0,
            "pane_fg": "claude",
            "agy_in_tree": False,
            "client_activity_ts": 100.0,
            "capture_lines": [colored_prompt],
            "cursor_x": 4,
            "transcript_last_type": "PLANNER_RESPONSE",
            "transcript_last_status": "DONE",
            "transcript_has_tool_calls": False,
            "running_tasks": [],
            "recent_seat_wakes": [],
        }
        self.assertTrue(evaluate_six_gates(base_snap, now_ts=1000.0)["wake"])
        self.assertTrue(evaluate_six_gates(dict(base_snap, pane_fg="codex", capture_lines=["›"]), now_ts=1000.0)["wake"])

        modal_snap = dict(
            base_snap,
            capture_lines=["Approve plan? ↑/↓ to navigate • enter Toggle", ">   Ask anything..."],
        )
        modal_res = evaluate_six_gates(modal_snap, now_ts=1000.0)
        self.assertFalse(modal_res["wake"])
        self.assertEqual(modal_res["reason"], "WAITING_USER_ANSWER")

        ellipsis_snap = dict(base_snap, capture_lines=["Working…"])
        ellipsis_res = evaluate_six_gates(ellipsis_snap, now_ts=1000.0)
        self.assertFalse(ellipsis_res["wake"])
        self.assertEqual(ellipsis_res["reason"], "PROMPT_BUSY_OR_MISSING")

    def test_14_quorum_diff_sha256_and_stage2_blind_peer_anonymization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)

            quorum_submit(
                root,
                meeting_id="m-blind",
                author="seat-kimi",
                source_kind="external_llm",
                content="Check symlink guard first.",
                diff_sha256="abc123def456",
            )
            quorum_submit(
                root,
                meeting_id="m-blind",
                author="seat-grok",
                source_kind="remote_node",
                content="Narrow matcher to mutating tools.",
                diff_sha256="abc123def456",
            )
            quorum_submit(
                root,
                meeting_id="m-blind",
                author="seat-lead",
                source_kind="local_seat",
                content="Ensure coverage remains >= 90%.",
                diff_sha256="abc123def456",
            )

            blind_res = quorum_render_blind_packet(root, meeting_id="m-blind", seed=42)
            self.assertTrue(blind_res["ok"])
            self.assertEqual(blind_res["labels"], ["Peer A", "Peer B", "Peer C"])

            packet_txt = pathlib.Path(blind_res["blind_packet"]).read_text(encoding="utf-8")
            self.assertIn("Peer A", packet_txt)
            self.assertIn("Peer B", packet_txt)
            self.assertIn("Peer C", packet_txt)
            self.assertNotIn("seat-kimi", packet_txt)
            self.assertNotIn("seat-grok", packet_txt)
            self.assertNotIn("seat-lead", packet_txt)

            reveal = json.loads(pathlib.Path(blind_res["reveal_map"]).read_text(encoding="utf-8"))
            authors_mapped = {v["author"] for v in reveal.values()}
            self.assertEqual(authors_mapped, {"seat-kimi", "seat-grok", "seat-lead"})
            self.assertTrue(all(v["diff_sha256"] == "abc123def456" for v in reveal.values()))

            cli_ver = self.run_cli("quorum-verify", "--root", str(root), "--meeting-id", "m-blind", "--resolution", "Ship Stage-2 fix")
            self.assertEqual(cli_ver.returncode, 0)
            out_json = json.loads(cli_ver.stdout.decode("utf-8"))
            self.assertEqual(out_json["decision_grade"], "MULTI_SEAT_DECISION")
            self.assertEqual(out_json["bound_diff_hashes"], ["abc123def456"])

    def test_15_optional_runner_presets_including_agy_hydrogen(self) -> None:
        for prof in ("agy-hydrogen", "claude-sub", "codex", "generic-ptr"):
            res = build_runner_preset(prof, task_pointer="artifacts/task-01.md")
            self.assertTrue(res["ok"])
            self.assertEqual(res["profile"], prof)
            self.assertIn("artifacts/task-01.md", " ".join(res["argv"]))

        hydro = build_runner_preset("agy-hydrogen", task_pointer="artifacts/task-01.md", model_override="gemini-4-hydrogen-xhigh")
        self.assertEqual(hydro["selected_model"], "gemini-4-hydrogen-xhigh")
        self.assertIn("Optional", hydro["notes"])
        self.assertEqual(hydro["preflight_argv"], ["diffquorum", "preflight", "--cli", "agy"])

        with self.assertRaises(ValueError):
            build_runner_preset("unknown-profile", task_pointer="artifacts/task-01.md")

        bad_cli = self.run_cli("preset", "--profile", "unknown-profile", "--task-pointer", "artifacts/x.md", check=False)
        self.assertEqual(bad_cli.returncode, 2)

    def test_16_model_downgrade_fail_closed_probe_and_quorum_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)

            ok = verify_model_identity("claude-opus-5-5-high", "claude-opus-5-5-high", root=root)
            self.assertTrue(ok["ok"])
            self.assertFalse(ok["blocked"])

            down = verify_model_identity("claude-opus-5-5-high", "gemini-flash-lite", root=root)
            self.assertFalse(down["ok"])
            self.assertTrue(down["blocked"])
            self.assertEqual(down["status"], "MODEL_DOWNGRADE_DETECTED")

            miss = verify_model_identity("kimi-k3.1-pro", "", root=root)
            self.assertTrue(miss["blocked"])
            self.assertEqual(miss["status"], "MODEL_IDENTITY_MISSING")

            bad_obs = verify_model_identity("kimi-k3.1-pro", "bad model!", root=root)
            self.assertTrue(bad_obs["blocked"])
            self.assertEqual(bad_obs["status"], "MODEL_IDENTITY_INVALID")

            with self.assertRaises(ValueError):
                verify_model_identity("bad slug!", "kimi-k3.1-pro")

            # Receipt probe (top-level & nested usage.model)
            rec_ok = root / "receipt_ok.json"
            rec_ok.write_text(json.dumps({"usage": {"model": "kimi-k3.1-pro"}}), encoding="utf-8")
            p_ok = probe_model_receipt(rec_ok, expected_model="kimi-k3.1-pro", root=root)
            self.assertTrue(p_ok["ok"])

            rec_bad = root / "receipt_bad.json"
            rec_bad.write_text(json.dumps({"model": "cheap-mini"}), encoding="utf-8")
            cli_bad = self.run_cli(
                "model-probe",
                "--root",
                str(root),
                "--expected",
                "kimi-k3.1-pro",
                "--receipt",
                str(rec_bad),
                check=False,
            )
            self.assertEqual(cli_bad.returncode, 2)
            self.assertEqual(json.loads(cli_bad.stdout.decode("utf-8"))["status"], "MODEL_DOWNGRADE_DETECTED")

            cli_ok = self.run_cli(
                "model-probe",
                "--expected",
                "kimi-k3.1-pro",
                "--observed",
                "kimi-k3.1-pro",
            )
            self.assertEqual(cli_ok.returncode, 0)

            # Quorum submit rejects silent downgrade fail-closed
            with self.assertRaises(ValueError) as ctx_down:
                quorum_submit(
                    root,
                    meeting_id="m-model",
                    author="seat-a",
                    source_kind="external_llm",
                    content="Review findings A",
                    expected_model="claude-opus-5-5-high",
                    observed_model="cheap-flash",
                )
            self.assertIn("MODEL_DOWNGRADE_DETECTED", str(ctx_down.exception))

            # Quorum verify with --require-model-match blocks unverified submissions
            quorum_submit(root, meeting_id="m-strict", author="seat-a", source_kind="local_seat", content="Alpha view.")
            quorum_submit(root, meeting_id="m-strict", author="seat-b", source_kind="external_llm", content="Beta view.")
            unv = quorum_verify(root, meeting_id="m-strict", require_multi_seat=True, require_model_match=True)
            self.assertTrue(unv["blocked"])
            self.assertEqual(unv["reason"], "MODEL_DOWNGRADE_BLOCKED")

            # Verified matching models pass strict quorum-verify
            quorum_submit(
                root,
                meeting_id="m-verified",
                author="seat-a",
                source_kind="local_seat",
                content="Verified alpha.",
                expected_model="claude-opus-5-5-high",
                observed_model="claude-opus-5-5-high",
            )
            quorum_submit(
                root,
                meeting_id="m-verified",
                author="seat-b",
                source_kind="external_llm",
                content="Verified beta.",
                expected_model="kimi-k3.1-pro",
                observed_model="kimi-k3.1-pro",
            )
            cli_ver = self.run_cli(
                "quorum-verify",
                "--root",
                str(root),
                "--meeting-id",
                "m-verified",
                "--require-model-match",
            )
            self.assertEqual(cli_ver.returncode, 0)
            self.assertEqual(json.loads(cli_ver.stdout.decode("utf-8"))["decision_grade"], "MULTI_SEAT_DECISION")

            # Post-submission tampered metadata model mismatch fails closed
            meta_fp = root / ".diffquorum" / "meetings" / "m-verified" / "submissions" / "seat-b__external_llm.json"
            doc = json.loads(meta_fp.read_text(encoding="utf-8"))
            doc["observed_model"] = "silent-flash"
            meta_fp.write_text(json.dumps(doc), encoding="utf-8")
            tampered_m = quorum_verify(root, meeting_id="m-verified", require_multi_seat=True)
            self.assertTrue(tampered_m["blocked"])
            self.assertEqual(tampered_m["reason"], "MODEL_DOWNGRADE_BLOCKED")

    def test_17_pf016_timer_filter_pf017_xml_unwrap_and_gate4_newer_ticket_unblock(self) -> None:
        # PF-017: Unwrap <USER_REQUEST> ignoring trailing XML wrappers & block nested tag smuggling
        wrapped = (
            "<USER_REQUEST>\nApprove\n</USER_REQUEST>"
            "<ADDITIONAL_METADATA>timezone=UTC</ADDITIONAL_METADATA>"
            "<USER_SETTINGS_CHANGE>theme=dark</USER_SETTINGS_CHANGE>"
        )
        self.assertEqual(extract_user_request_text(wrapped), "Approve")
        plain_meta = "Ship it<ADDITIONAL_METADATA>x=1</ADDITIONAL_METADATA>"
        self.assertEqual(extract_user_request_text(plain_meta), "Ship it")
        with self.assertRaises(ValueError):
            extract_user_request_text("<USER_REQUEST>hi <USER_REQUEST>nested</USER_REQUEST></USER_REQUEST>")
        with self.assertRaises(ValueError):
            extract_user_request_text("<USER_REQUEST>unclosed")

        base_snap = {
            "msg_id": "msg-v03",
            "msg_text": "check",
            "msg_status": "PENDING",
            "msg_attempts": 0,
            "last_attempt_ts": 0.0,
            "pane_in_mode": 0,
            "pane_fg": "agy",
            "agy_in_tree": True,
            "client_activity_ts": 100.0,
            "capture_lines": [">   Ask anything..."],
            "cursor_x": 4,
            "transcript_last_type": "PLANNER_RESPONSE",
            "transcript_last_status": "DONE",
            "transcript_has_tool_calls": False,
            "running_tasks": [],
            "recent_seat_wakes": [],
        }

        # PF-016: Standing timers must NOT block idle wakeup, while foreground tasks still block
        timer_snap = dict(
            base_snap,
            running_tasks=[
                {"description": "1d 19h timer running", "status": "running", "isDaemon": False},
                {"description": "Timer: periodic patrol", "status": "running", "isDaemon": False},
                {"description": "background watch", "kind": "timer", "status": "running", "isDaemon": False},
            ],
        )
        self.assertTrue(evaluate_six_gates(timer_snap, now_ts=1000.0)["wake"])

        fg_snap = dict(
            base_snap,
            running_tasks=[{"description": "pytest unit suite", "status": "running", "isDaemon": False}],
        )
        fg_res = evaluate_six_gates(fg_snap, now_ts=1000.0)
        self.assertFalse(fg_res["wake"])
        self.assertEqual(fg_res["reason"], "NON_DAEMON_TASK_RUNNING")

        # Gate 4: Stale awaiting-Approve blocks older/equal tickets, but newer ready ticket unblocks
        self.assertTrue(is_awaiting_human_approve("请先审核上面的计划。回复“Approve”后执行"))
        stale_blocked = dict(
            base_snap,
            transcript_last_text="请先审核上面的计划。回复“Approve”后我再开始执行",
            transcript_mtime_ts=500.0,
            newest_ready_ticket_ts=450.0,
        )
        r_blk = evaluate_six_gates(stale_blocked, now_ts=1000.0)
        self.assertFalse(r_blk["wake"])
        self.assertEqual(r_blk["reason"], "AWAITING_HUMAN_APPROVE")

        newer_unblocked = dict(stale_blocked, newest_ready_ticket_ts=520.0)
        r_ok = evaluate_six_gates(newer_unblocked, now_ts=1000.0)
        self.assertTrue(r_ok["wake"])

    def test_18_review_two_round_hard_cap_and_strict_400b_pointer_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root)

            # <= 2 review round hard cap triggers ROUND_CAP_HALT even with zero blockers
            r3 = evaluate_review_gate(root, level=2, content_tree_hash="deadbeef1234", round_num=3, blockers=[])
            self.assertEqual(r3["status"], "ROUND_CAP_HALT")
            self.assertTrue(r3["blocked"])

            r2_l1 = evaluate_review_gate(root, level=1, content_tree_hash="deadbeef1234", round_num=2, blockers=[])
            self.assertEqual(r2_l1["status"], "ROUND_CAP_HALT")
            self.assertTrue(r2_l1["blocked"])

            with self.assertRaises(ValueError):
                evaluate_review_gate(root, level=2, content_tree_hash="deadbeef1234", round_num=0)

            # Strict <400B pointer envelope verification
            ok_ptr = dispatch_pointer(
                root,
                from_seat="lead",
                to_seat="builder",
                summary="Short pointer summary",
                event_id="evt-strict-ok",
                strict_envelope=True,
                now_ts=1000.0,
            )
            self.assertTrue(ok_ptr["ok"])
            self.assertLess(ok_ptr["pointer_bytes"], MAX_ENVELOPE_BYTES)

            with self.assertRaises(ValueError) as ctx_big:
                dispatch_pointer(
                    root,
                    from_seat="lead",
                    to_seat="builder",
                    summary="X" * 380,
                    event_id="evt-strict-big",
                    strict_envelope=True,
                    now_ts=1001.0,
                )
            self.assertIn("POINTER_ENVELOPE_OVERSIZED", str(ctx_big.exception))

            with self.assertRaises(ValueError):
                verify_pointer_envelope("line1\nline2")
            with self.assertRaises(ValueError):
                verify_pointer_envelope("[]")
            with self.assertRaises(ValueError):
                verify_pointer_envelope(json.dumps({"id": "e1"}))

    def test_19_wave_b_wake_gates_narrow_footer_deep_thinking_ttl_and_fail_closed_approval(self) -> None:
        # PF-018: narrow mobile idle footer allowed; busy/modal footers blocked
        self.assertTrue(is_idle_cli_footer("? for shortcuts"))
        self.assertTrue(is_idle_cli_footer("auto · Gemini 4 ... · /tasks"))
        self.assertFalse(is_idle_cli_footer("auto · Gemini 4 ... · esc to interrupt"))
        self.assertFalse(is_idle_cli_footer("Allow once (y/n)"))
        self.assertFalse(is_idle_cli_footer("Random prose line"))

        # PF-025: deep-thinking pane tail busy detection without prose false positives
        self.assertTrue(is_pane_tail_busy(["line", "⡿ Thinking…", "auto · esc to cancel"]))
        self.assertTrue(is_pane_tail_busy("Generating…"))
        self.assertFalse(is_pane_tail_busy(["Summary: WORKING / IDLE verified.", ">", "? for shortcuts"]))

        # PF-022: exact <=8-char dual-state classifier (WAIT+CPY / WORK+CPY / DAEMON / OFFLINE)
        self.assertEqual(classify_seat_state(online=False), "OFFLINE")
        self.assertEqual(classify_seat_state(online=True, is_daemon=True), "DAEMON")
        self.assertEqual(classify_seat_state(online=True, pane_busy=True, copy_mode=True), "WORK+CPY")
        self.assertEqual(classify_seat_state(online=True, pane_busy=True, awaiting_approve=True), "WORKING")
        self.assertEqual(classify_seat_state(online=True, awaiting_approve=True, copy_mode=True), "WAIT+CPY")
        self.assertEqual(classify_seat_state(online=True, awaiting_approve=True, copy_mode=False), "WAIT_APP")
        self.assertEqual(classify_seat_state(online=True, transcript_busy=True, copy_mode=True), "WORK+CPY")
        self.assertEqual(classify_seat_state(online=True, copy_mode=True), "COPY-MOD")
        self.assertEqual(classify_seat_state(online=True), "IDLE")

        # PF-021: decoupled wakeup TTL (2h plain message vs 24h blocked PENDING ticket)
        base_snap = {
            "msg_id": "m-ttl",
            "msg_text": "check",
            "msg_status": "PENDING",
            "msg_attempts": 0,
            "last_attempt_ts": 0.0,
            "pane_in_mode": 0,
            "pane_fg": "agy",
            "agy_in_tree": True,
            "client_activity_ts": 100.0,
            "capture_lines": ["auto · Gemini 4 ... · /tasks"],
            "cursor_x": 3,
            "transcript_last_type": "PLANNER_RESPONSE",
            "transcript_last_status": "DONE",
            "transcript_has_tool_calls": False,
            "running_tasks": [],
            "recent_seat_wakes": [],
        }
        r_msg_old = evaluate_six_gates(dict(base_snap, item_kind="msg", item_age_sec=10800.0), now_ts=1000.0)
        self.assertFalse(r_msg_old["wake"])
        self.assertEqual(r_msg_old["reason"], "MESSAGE_WAKE_TTL_EXPIRED")

        r_tkt_6h = evaluate_six_gates(dict(base_snap, item_kind="ticket", item_age_sec=21600.0), now_ts=1000.0)
        self.assertTrue(r_tkt_6h["wake"])

        r_tkt_25h = evaluate_six_gates(dict(base_snap, item_kind="ticket", item_age_sec=90000.0), now_ts=1000.0)
        self.assertFalse(r_tkt_25h["wake"])
        self.assertEqual(r_tkt_25h["reason"], "TICKET_WAKE_TTL_EXPIRED")

        # PF-023: conservative multilingual approvals + fail-closed cross-seat revocation scoping
        for ok_txt in ("approve", "我都同意", "都同意", "全同意", "好嘞，我都同意", "按这个执行"):
            self.assertTrue(is_explicit_approval_text(ok_txt), ok_txt)
        for bad_txt in (
            "我都同意？",
            "我都同意，但是先别改",
            "不要按这个执行",
            "我不同意",
            "全同意，只改第一个",
            "qapprove",
            "approve. cancel it later",
        ):
            self.assertFalse(is_explicit_approval_text(bad_txt), bad_txt)

        seats = {
            "coord": ("coord", "00"),
            "builder": ("builder", "02"),
            "audit": ("audit", "99"),
        }
        self.assertFalse(
            revocation_applies_to_scope("这个99 的就先不用管了", from_seat="coord", to_seat="builder", known_seats=seats)
        )
        self.assertTrue(
            revocation_applies_to_scope("这个99 的就先不用管了", from_seat="coord", to_seat="audit", known_seats=seats)
        )
        for must_revoke in ("不用执行了", "02 先不用管了", "99 和全部都不用管了", "99% 不用管了", "99 不用管了，算了"):
            self.assertTrue(
                revocation_applies_to_scope(must_revoke, from_seat="coord", to_seat="builder", known_seats=seats),
                must_revoke,
            )

        seats_json = json.dumps(seats)
        cli_ok = self.run_cli(
            "approve-check",
            "--text", "我都同意",
            "--later-text", "99 不用管了",
            "--from", "coord", "--to", "builder",
            "--seats-json", seats_json,
        )
        self.assertEqual(cli_ok.returncode, 0)
        cli_rev = self.run_cli(
            "approve-check",
            "--text", "我都同意",
            "--later-text", "99 不用管了，算了",
            "--from", "coord", "--to", "builder",
            "--seats-json", seats_json,
            check=False,
        )
        self.assertEqual(cli_rev.returncode, 2)

    def test_20_wave_b_ops_hud_curate_routine_and_ast_bundler(self) -> None:
        ops_path = SRC_DIR / "diffquorum" / "ops.py"
        ops_tree = ast.parse(ops_path.read_text(encoding="utf-8"))
        # Zero delete paths & zero tmux mutating strings inside ops.py
        for stmt in ops_tree.body[1:]:
            for node in ast.walk(stmt):
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, ("unlink", "rmtree", "remove"))
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    self.assertNotIn("send-keys", node.value)
                    self.assertNotIn("switch-client", node.value)

        # 1) Dual-table 50-col HUD (WAIT+CPY, WORK+CPY, DAEMON, active tasks, OFFLINE fallback)
        hud_snap = {
            "clock": "15:40:00",
            "watcher_tag": "WD:OK(2s)",
            "lock_tag": "LOCK:FREE",
            "local_hw": "memF:25% dsk:48G",
            "local_seats": [
                {"short": "00-coord", "state": "IDLE", "tkt": 0, "size": "50x40"},
                {"short": "01-build", "pane_busy": True, "copy_mode": True, "tkt": 1, "size": "80x55"},
                {"short": "02-audit", "awaiting_approve": True, "copy_mode": True, "wait_sec": 180, "snippet": "Plan waiting", "tkt": 1, "size": "80x55"},
            ],
            "remote": {
                "online": True,
                "rtt_ms": 22,
                "health": "px/wd:OK",
                "cache_age_sec": 15,
                "hw": "mem:40/96G dsk:18% ld:1.4",
                "seats": [
                    {"short": "00-hub 总控", "awaiting_approve": True, "wait_sec": 60, "snippet": "Remote plan", "tkt": None, "size": "50x40"},
                    {"short": "04-gw 网关", "is_daemon": True, "tkt": None, "size": "120x40"},
                ],
            },
            "active_tasks": [
                {"status": "IN_PROGRESS", "seat": "01", "num": "#020", "updated_ts": 200, "title": "【Approved】Refactor pipeline"},
                {"status": "PENDING", "seat": "02", "num": "#021", "updated_ts": 300, "title": "Review audit bundle"},
            ],
        }
        rendered = render_dual_hud(hud_snap, width=50, color=False)
        self.assertIn("[!] WAIT APPROVE (2)", rendered)
        self.assertIn("LOC 02-audit 3m [CPY] Plan waiting", rendered)
        self.assertIn("REM 00-hub 总控 1m Remote plan", rendered)
        self.assertIn("01-build     WORK+CPY t:1  80x55", rendered)
        self.assertIn("02-audit     WAIT+CPY t:1  80x55   <--!", rendered)
        self.assertIn("04-gw 网关   DAEMON   t:-  120x40", rendered)
        self.assertIn("[ACTIVE TASKS] (2)", rendered)
        self.assertIn("RUN 01 #020 Refactor pipeline", rendered)
        self.assertLess(rendered.index("#020"), rendered.index("#021"))
        for ln in rendered.splitlines():
            self.assertLessEqual(_disp_width(ln), 50, f"HUD line overflowed 50 cols: {ln!r}")

        off_hud = render_dual_hud(
            {"local_seats": [], "remote": {"online": False, "consecutive_failures": 2, "error": "timeout>8s"}},
            width=50,
            color=False,
        )
        self.assertIn("[REMOTE] OFFLINE fail=2 (timeout>8s)", off_hud)
        self.assertNotIn("WAIT APPROVE", off_hud)
        self.assertNotIn("[ACTIVE TASKS]", off_hud)

        # 2) Routine probe: secret scrubbing, timeout fail-closed, healthy JSON, symlink rejection
        clean_env = scrub_probe_env({"PATH": "/usr/bin", "OPENAI_API_KEY": "sk-1", "KIMI_TOKEN": "tok", "XDG_CONFIG_HOME": "/tmp"})
        self.assertIn("PATH", clean_env)
        self.assertNotIn("OPENAI_API_KEY", clean_env)
        self.assertNotIn("KIMI_TOKEN", clean_env)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            out_p = root / "probe.json"
            r_to = run_readonly_probe([sys.executable, "-c", "import time; time.sleep(5)"], output_path=out_p, timeout_sec=0.2)
            self.assertFalse(r_to["online"])
            self.assertEqual(r_to["consecutive_failures"], 1)
            r_ok = run_readonly_probe([sys.executable, "-c", 'print(\'{"host":"node-a","ok":true}\')'], output_path=out_p, timeout_sec=2.0)
            self.assertTrue(r_ok["online"])
            self.assertEqual(r_ok["consecutive_failures"], 0)
            sym_p = root / "sym.json"
            sym_p.symlink_to(out_p)
            with self.assertRaises(ValueError):
                run_readonly_probe([sys.executable, "-c", "print('{}')"], output_path=sym_p)

            # 3) Zero-delete ledger curator: PIN preserved + whole-file SHA-256 snapshot + MANIFEST.tsv
            ledger = root / "PROJECT_LEDGER.md"
            entries = [f"## [2026-11-{day:02d}] Entry {day}\n\n" + ("detail " * 80) for day in range(20, 5, -1)]
            ledger.write_text("# Ledger\n\n<!-- PIN -->\nPinned invariant\n<!-- /PIN -->\n\n" + "\n\n".join(entries) + "\n", encoding="utf-8")
            orig_bytes = ledger.read_bytes()
            dry = curate_ledger(ledger, max_bytes=2000, keep_entries=3, dry_run=True)
            self.assertEqual(dry["action"], "DRY_RUN")
            self.assertEqual(ledger.read_bytes(), orig_bytes)
            cur = curate_ledger(ledger, max_bytes=2000, keep_entries=3, dry_run=False)
            self.assertEqual(cur["action"], "CURATED")
            self.assertLessEqual(cur["hot_bytes"], 2000)
            self.assertIn("Pinned invariant", ledger.read_text(encoding="utf-8"))
            snap_file = root / cur["snapshot"]
            self.assertEqual(snap_file.read_bytes(), orig_bytes)
            self.assertIn(cur["orig_sha256"], (root / "archive" / "MANIFEST.tsv").read_text(encoding="utf-8"))

            # 3b) Compiled Truth + <!-- timeline --> split: upper truth preserved byte-for-byte (ignores fenced demo sentinel)
            tl_ledger = root / "STATE_TIMELINE.md"
            compiled_head = (
                "# Project Compiled Truth\n\n"
                "## [2026-11-22] Active Architecture State\n"
                "| Claim | valid_from | valid_until |\n"
                "| :--- | :--- | :--- |\n"
                "| Pointer envelope <=400B | 2026-11-01 | null |\n\n"
                "```markdown\n"
                "<!-- timeline -->\n"
                "```\n\n"
                "<!-- timeline -->"
            )
            tl_orig = (compiled_head + "\n\n" + "\n\n".join(entries) + "\n").encode("utf-8")
            tl_ledger.write_bytes(tl_orig)
            tl_cur = curate_ledger(tl_ledger, max_bytes=2400, keep_entries=3, dry_run=False)
            self.assertEqual(tl_cur["action"], "CURATED")
            self.assertEqual(tl_cur["mode"], "compiled_truth_timeline")
            tl_hot_txt = tl_ledger.read_text(encoding="utf-8")
            self.assertTrue(tl_hot_txt.startswith(compiled_head + "\n\n> **Lossless Snapshot**:"))
            self.assertIn("Entry 20", tl_hot_txt)
            self.assertNotIn("Entry 6", tl_hot_txt)
            self.assertEqual((root / tl_cur["snapshot"]).read_bytes(), tl_orig)

            for bad_l in ("", ".", "..", "/"):
                with self.assertRaises(ValueError):
                    curate_ledger(bad_l)

            # 4) AST import bundler: traces local relative imports & rejects symlink/path escapes
            pkg = root / "demo_repo" / "pkg"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "helper.py").write_text("def val():\n    return 42\n", encoding="utf-8")
            (pkg / "app.py").write_text("from .helper import val\nimport json\n", encoding="utf-8")
            bundled = collect_ast_imports(["pkg/app.py"], repo_root=root / "demo_repo", max_depth=2)
            self.assertTrue(bundled["ok"])
            paths = {f["path"] for f in bundled["files"]}
            self.assertEqual(paths, {"pkg/app.py", "pkg/helper.py"})
            self.assertEqual(bundled["edges"], [{"from": "pkg/app.py", "to": "pkg/helper.py"}])

            outside = root / "outside.py"
            outside.write_text("x = 1\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                collect_ast_imports([str(outside)], repo_root=root / "demo_repo")

            # 5) CLI smoke check on hud / curate / routine / bundle-ast
            self.assertEqual(self.run_cli("hud", "--snapshot-json", json.dumps(hud_snap), "--width", "50").returncode, 0)
            self.assertEqual(self.run_cli("curate", str(ledger), "--max-bytes", "999999").returncode, 0)
            self.assertEqual(
                self.run_cli("routine", "--output", str(out_p), "--", sys.executable, "-c", 'print(\'{"ok":true}\')').returncode,
                0,
            )
            self.assertEqual(self.run_cli("bundle-ast", "--repo-root", str(root / "demo_repo"), "--entry", "pkg/app.py").returncode, 0)

    def test_21_release_preflight_and_objective_blocker_convergence(self) -> None:
        import io
        import tarfile

        import diffquorum

        # 1) DiffQuorum repo itself passes release-preflight cleanly
        self_rep = run_release_preflight(PKG_ROOT, expected_version=diffquorum.__version__)
        self.assertTrue(self_rep["ok"], self_rep["issues"])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_workspace(root / "ws")

            # 2) Subjective style / wishlist findings demoted to non_blocking_notes -> PASS
            r_demote = evaluate_review_gate(
                root / "ws",
                level=2,
                content_tree_hash="abc123456789",
                round_num=1,
                blockers=["Prefer punchier intro tone", "Add optional graph export plugin"],
                blocker_classes=["prose_style", "scope_wishlist"],
            )
            self.assertEqual(r_demote["status"], "PASS")
            self.assertFalse(r_demote["blocked"])
            self.assertEqual(len(r_demote["non_blocking_notes"]), 2)

            # Objective defect class continues to block cleanly
            r_obj = evaluate_review_gate(
                root / "ws",
                level=2,
                content_tree_hash="abc123456789",
                round_num=1,
                blockers=["sdist omits sample fixture", "Optional wording tweak"],
                blocker_classes=["install_or_packaging", "prose_style"],
            )
            self.assertEqual(r_obj["status"], "FIX_DEFECT_FAMILY")
            self.assertTrue(r_obj["blocked"])
            self.assertEqual(r_obj["blockers"], ["sdist omits sample fixture"])

            # 3) Synthetic repo with version mismatch, narrow clock assertion, reviewer codename & UNKNOWN PKG-INFO
            bad_repo = root / "bad_repo"
            (bad_repo / "src" / "demo").mkdir(parents=True)
            (bad_repo / ".github" / "workflows").mkdir(parents=True)
            (bad_repo / "tests").mkdir(parents=True)
            (bad_repo / "samples").mkdir(parents=True)
            (bad_repo / "samples" / "case.json").write_text("{}", encoding="utf-8")
            (bad_repo / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.3.8"\n', encoding="utf-8")
            (bad_repo / "CITATION.cff").write_text("cff-version: 1.2.0\nversion: 0.3.8\n", encoding="utf-8")
            (bad_repo / "src" / "demo" / "__init__.py").write_text('__version__ = "0.3.8"\n', encoding="utf-8")
            (bad_repo / ".github" / "workflows" / "ci.yml").write_text("run: gen-sbom --version 0.3.8\n", encoding="utf-8")
            tok_reviewer = "ki" + "mi"
            (bad_repo / "tests" / "test_app.py").write_text(
                f"# Regression from {tok_reviewer} round 2\n"
                f"def test_{tok_reviewer}_round(self):\n"
                "    p = 'samples/case.json'\n"
                "    assert elapsed < 0.2\n",
                encoding="utf-8",
            )
            rep_bad = run_release_preflight(bad_repo, expected_version="0.3.9")
            self.assertFalse(rep_bad["ok"])
            joined = "\n".join(rep_bad["issues"])
            self.assertIn("pyproject.toml", joined)
            self.assertIn("CITATION.cff", joined)
            self.assertIn("__init__.py", joined)
            self.assertIn("ci.yml", joined)
            self.assertIn("narrow wall-clock", joined)
            self.assertIn("test identifier", joined)
            self.assertIn("test comment", joined)
            self.assertIn("MANIFEST.in", joined)

            sdist_bad = root / "demo-0.3.9.tar.gz"
            with tarfile.open(sdist_bad, "w:gz") as tf:
                pkg_bytes = b"Metadata-Version: 2.1\nName: UNKNOWN\nVersion: 0.3.8\n"
                ti = tarfile.TarInfo("demo-0.3.9/PKG-INFO")
                ti.size = len(pkg_bytes)
                tf.addfile(ti, io.BytesIO(pkg_bytes))
            rep_sdist = run_release_preflight(bad_repo, expected_version="0.3.9", sdist_tar=sdist_bad)
            self.assertIn("UNKNOWN", "\n".join(rep_sdist["issues"]))

            self.assertEqual(
                self.run_cli("release-preflight", "--repo-root", str(PKG_ROOT), "--expected-version", diffquorum.__version__).returncode,
                0,
            )
            self.assertEqual(self.run_cli("release-preflight", "--repo-root", str(bad_repo), "--expected-version", "0.3.9", check=False).returncode, 2)

    def test_cold_interrupted_error_message_recovery(self) -> None:
        from diffquorum.wake_gates import evaluate_six_gates
        base = {
            "msg_text": "TKT-20261124-001 ready",
            "msg_status": "PENDING",
            "pane_in_mode": 0,
            "pane_fg": "agy",
            "client_activity_ts": 100.0,
            "capture_lines": [">   Ask anything..."],
            "cursor_x": 2,
            "transcript_last_type": "ERROR_MESSAGE",
            "transcript_last_status": "DONE",
            "transcript_has_tool_calls": False,
            "running_tasks": [],
        }
        fresh = evaluate_six_gates({**base, "transcript_mtime_ts": 190.0}, now_ts=200.0)
        self.assertFalse(fresh["wake"])
        self.assertEqual(fresh["reason"], "TRANSCRIPT_NOT_IDLE")
        settled = evaluate_six_gates({**base, "transcript_mtime_ts": 150.0}, now_ts=200.0)
        self.assertTrue(settled["wake"])
        self.assertEqual(settled["gate"], "all_6_passed")

    def test_wave_c_plan_lock_anti_stall_and_receipts(self) -> None:
        import os
        from diffquorum.ops import evaluate_two_cap_alert_latch, list_meetings, record_meeting, summarize_qa_directory
        from diffquorum.plan_lock import close_pending_plan, list_pending_plans, open_pending_plan, supersede_plans_for_scope
        from diffquorum.wake_gates import (
            classify_wake_block_code,
            collect_terminal_ticket_receipts,
            evaluate_six_gates,
            is_explicit_approval_text,
            is_idle_cli_footer,
            is_report_no_reply_message,
            is_silent_sync_message,
            should_auto_exit_stale_copy_mode,
            should_defer_low_priority_wake,
            verify_cached_host_approval,
        )

        with tempfile.TemporaryDirectory() as tmp:
            pfile = pathlib.Path(tmp) / "pending_plans.json"
            r1 = open_pending_plan(pfile, seat="lead", scope="Core Bus", title="Initial draft")
            self.assertTrue(r1["ok"])
            self.assertFalse(r1["collision"])
            self.assertEqual(os.stat(pfile).st_mode & 0o777, 0o600)

            r_col = open_pending_plan(pfile, seat="worker", scope="core-bus", title="Competing draft")
            self.assertFalse(r_col["ok"])
            self.assertTrue(r_col["collision"])
            self.assertEqual(len(r_col["conflicts"]), 1)

            r_close = close_pending_plan(pfile, seat="lead", plan_id=r1["plan"]["plan_id"], status="APPROVED")
            self.assertEqual(r_close["plan"]["status"], "APPROVED")
            self.assertEqual(list_pending_plans(pfile)["count"], 0)

            r2 = open_pending_plan(pfile, seat="worker", scope="core-bus", title="Follow-up draft")
            self.assertFalse(r2["collision"])
            self.assertEqual(supersede_plans_for_scope(pfile, "core-bus", superseded_by="TKT-900"), [r2["plan"]["plan_id"]])

            # Leading-only silent tag + P0 never silent + orthogonal report-no-reply single-wake
            self.assertTrue(is_silent_sync_message("【TERMINAL-ACK】 finished", priority="P1"))
            self.assertFalse(is_silent_sync_message("【TERMINAL-ACK】 emergency", priority="P0"))
            self.assertFalse(is_silent_sync_message("Reply with 【TERMINAL-ACK】 after check", priority="P2"))
            self.assertTrue(is_report_no_reply_message("【交卷免回】 summary ready"))

            base_snap = {
                "msg_text": "【交卷免回】 summary ready",
                "msg_status": "PENDING",
                "pane_in_mode": 0,
                "pane_fg": "agy",
                "client_activity_ts": 100.0,
                "capture_lines": [">", "⏵⏵ auto mode"],
                "cursor_x": 2,
                "transcript_last_type": "PLANNER_RESPONSE",
                "transcript_last_status": "DONE",
                "transcript_has_tool_calls": False,
                "running_tasks": [{"status": "running", "isDaemon": "true", "description": "Dev server"}],
            }
            w_first = evaluate_six_gates({**base_snap, "msg_attempts": 0}, now_ts=200.0)
            self.assertTrue(w_first["wake"])
            w_second = evaluate_six_gates({**base_snap, "msg_attempts": 1, "last_attempt_ts": 120.0}, now_ts=200.0)
            self.assertFalse(w_second["wake"])
            self.assertEqual(w_second["reason"], "MAX_ATTEMPTS_SEEN_AWAITING_HUMAN")

            # P0/P1 ticket backoff survives past 2 attempts instead of dying
            hi_snap = {
                **base_snap,
                "msg_text": "TKT-100 urgent",
                "item_kind": "ticket",
                "priority": "P1",
                "msg_attempts": 3,
                "last_attempt_ts": 10.0,
            }
            self.assertTrue(evaluate_six_gates(hi_snap, now_ts=300.0)["wake"])

            # Trailing multi-sentence approval & standalone Chinese words
            self.assertTrue(is_explicit_approval_text("好嘞我先去休息了。approve"))
            self.assertTrue(is_explicit_approval_text("通过"))
            self.assertFalse(is_explicit_approval_text("先不通过"))
            self.assertTrue(is_idle_cli_footer("? for short…"))
            self.assertTrue(should_auto_exit_stale_copy_mode(pane_in_mode=True, min_client_idle_sec=190.0))
            self.assertEqual(classify_wake_block_code("gate1_copy_mode"), "COPY_MODE")
            self.assertTrue(should_defer_low_priority_wake(human_reply_age_sec=45.0, priority="P2"))

            # Terminal ticket receipt wake & host approval cache verification
            receipts = collect_terminal_ticket_receipts(
                [{"ticket_id": "TKT-77", "status": "DONE", "from_seat": "lead", "updated_epoch": 500.0}],
                {},
                watermark_ts=100.0,
            )
            self.assertEqual(len(receipts), 1)
            ok_cache, _ = verify_cached_host_approval(
                {"ok": True, "verified_epoch": 195.0, "conv_id": "u1", "step_index": 3, "content_sha256": "abc"},
                {"conv_id": "u1", "step_index": 3, "content_sha256": "abc"},
                now_ts=200.0,
            )
            self.assertTrue(ok_cache)

            # Read-only Q&A directory, 0600 meeting ledger & 2-cap alert latch
            qa = summarize_qa_directory([{"seat": "lead", "user_inputs": ["[BUS-WAKE]", "Status?"], "last_reply": "Ready"}])
            self.assertEqual(qa[0]["last_question"], "Status?")
            mpath = pathlib.Path(tmp) / "meetings.jsonl"
            self.assertEqual(list_meetings(mpath, digest_only=True)["digest"], "")
            record_meeting(mpath, title="Arch Sync", topic="Plan Lock", participants=["lead", "worker"], decision="Approved")
            self.assertEqual(os.stat(mpath).st_mode & 0o777, 0o600)
            self.assertIn("Arch Sync", list_meetings(mpath, digest_only=True)["digest"])
            latch = evaluate_two_cap_alert_latch({"s1": 2}, ["s1"], hour_local=14)
            self.assertEqual(latch["notify_keys"], [])

    def test_pre_invocation_pending_banner_own_vs_peer_split_auto_collapse_and_redaction(self) -> None:
        from diffquorum.plan_lock import (
            build_pre_invocation_pending_banner,
            close_pending_plan,
            format_pending_plans_bar,
            open_pending_plan,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            primary = root / "primary_plans.json"
            mirror = root / "mirror_plans.json"

            self.assertEqual(build_pre_invocation_pending_banner("builder", primary, mirror_path=mirror), "")
            self.assertEqual(format_pending_plans_bar(primary, mirror_path=mirror, width=60), "")

            r1 = open_pending_plan(primary, seat="lead", scope="router-arch", title="[Step 1] Router Plan <script>x</script>")
            r2 = open_pending_plan(primary, seat="builder", scope="ci-matrix", title="Packaging Matrix")
            r3 = open_pending_plan(primary, seat="vault", scope="sensitive-audit", title="CONFIDENTIAL_AUDIT_TITLE")
            self.assertFalse(r1["collision"])
            self.assertFalse(r2["collision"])
            self.assertFalse(r3["collision"])

            mirror.write_text('{"schema_version":"1.0","rev":1,"plans":[]}', encoding="utf-8")

            banner = build_pre_invocation_pending_banner(
                "builder",
                primary,
                mirror_path=mirror,
                redacted_seats={"vault"},
            )
            self.assertIn("own:1 | peers:2 | total:3", banner)
            self.assertIn("lead(", banner)
            self.assertIn("builder(", banner)
            self.assertIn("vault(1 pending)", banner)
            self.assertNotIn("CONFIDENTIAL_AUDIT_TITLE", banner)
            self.assertNotIn("sensitive-audit", banner)
            self.assertNotIn("<script>", banner)

            bar_wide = format_pending_plans_bar(primary, mirror_path=mirror, width=90, redacted_seats={"vault"})
            self.assertTrue(bar_wide.startswith("[APR:3] "))
            self.assertIn("vault(1 pending)", bar_wide)
            self.assertNotIn("CONFIDENTIAL_AUDIT_TITLE", bar_wide)

            bar_narrow = format_pending_plans_bar(primary, mirror_path=mirror, width=40, redacted_seats={"vault"})
            self.assertLessEqual(len(bar_narrow), 40)

            for pid, owner in (
                (r1["plan"]["plan_id"], "lead"),
                (r2["plan"]["plan_id"], "builder"),
                (r3["plan"]["plan_id"], "vault"),
            ):
                close_pending_plan(primary, seat=owner, plan_id=pid, status="APPROVED")
            self.assertEqual(build_pre_invocation_pending_banner("builder", primary), "")
            self.assertEqual(format_pending_plans_bar(primary), "")

            sym = root / "sym.json"
            sym.symlink_to(primary)
            self.assertEqual(build_pre_invocation_pending_banner("builder", sym), "")
            big = root / "big.json"
            big.write_text(
                '{"rev":99,"plans":[{"seat":"lead","status":"WAITING_APPROVE","title":"' + ("A" * 530000) + '"}]}',
                encoding="utf-8",
            )
            self.assertEqual(build_pre_invocation_pending_banner("builder", big), "")

    def test_plan_hook_allowlist_symmetry_and_headless_review_guards(self) -> None:
        from diffquorum.governance import build_headless_review_argv, validate_headless_review_spec
        from diffquorum.plan_lock import validate_plan_hook_command

        # 1) Multi-seat PreToolUse hook symmetry for plan open/list/close
        self.assertEqual(validate_plan_hook_command("diffquorum plan list")["mode"], "allow_readonly")
        self.assertEqual(validate_plan_hook_command("python3 /usr/local/bin/star-bus.py plan open --seat s1 --scope demo --title T")["mode"], "allow_mutate")
        self.assertEqual(validate_plan_hook_command("star-bus plan close --seat s1 --plan-id PLN-1 --status APPROVED")["mode"], "allow_mutate")
        for bad_cmd in (
            "",
            "diffquorum plan list; id",
            "diffquorum plan list --plans-file /tmp/evil.json",
            "diffquorum plan list '--plans-file' /tmp/evil.json",
            'diffquorum plan list "--plans-file=/tmp/evil.json"',
            "diffquorum plan open --root /tmp/x --seat s1 --scope a --title b",
            "diffquorum plan open '--root' /tmp/escape --seat s1 --scope a --title b",
            'diffquorum plan open "--root=/tmp/escape" --seat s1 --scope a --title b',
            "/tmp/attacker/diffquorum plan list",
            "./diffquorum plan list",
            "python3 diffquorum plan list",
            "python3 star-bus.py plan open --seat s1 --scope a --title b",
            "/tmp/attacker/python3 /usr/local/bin/star-bus.py plan list",
            "diffquorum plan delete --seat s1",
            "curl plan list",
            "diffquorum dispatch --summary hi",
            "diffquorum plan 'unterminated",
        ):
            res = validate_plan_hook_command(bad_cmd)
            self.assertFalse(res["allowed"], f"Expected deny for {bad_cmd!r}: {res}")

        # 1b) Symlinked plans_path leaf or parent must be rejected before dereferencing (O_NOFOLLOW parity)
        from diffquorum.plan_lock import close_pending_plan, list_pending_plans, open_pending_plan, supersede_plans_for_scope

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            real_target = root / "real_plans.json"
            leaf_link = root / "link_plans.json"
            leaf_link.symlink_to(real_target)
            with self.assertRaises(ValueError):
                open_pending_plan(leaf_link, seat="lead", scope="sym-test", title="No")
            with self.assertRaises(ValueError):
                list_pending_plans(leaf_link)
            with self.assertRaises(ValueError):
                close_pending_plan(leaf_link, seat="lead", scope="sym-test")
            with self.assertRaises(ValueError):
                supersede_plans_for_scope(leaf_link, "sym-test", superseded_by="TKT-1")
            self.assertFalse(real_target.exists())

        # 2) Headless blind-review CLI tool-stripping, X/social search blocking & <300s timeout guard
        clean_prompt = "Audit the provided unified diff for objective defects only."
        argv = build_headless_review_argv("reviewer-cli", model="frontier-reasoner", prompt=clean_prompt)
        self.assertIn("--disallowed-tools", argv)
        self.assertIn("x_keyword_search", argv[argv.index("--disallowed-tools") + 1])
        ok_spec = validate_headless_review_spec(argv=argv, prompt=clean_prompt, timeout_sec=180)
        self.assertTrue(ok_spec["ok"], ok_spec)

        argv_all_off = build_headless_review_argv(
            "reviewer-cli",
            model="frontier-reasoner",
            prompt=clean_prompt,
            disable_all_tools=True,
            system_prompt_override="Static diff review only. Do not invoke any search tools.",
        )
        self.assertIn("--tools", argv_all_off)
        self.assertIn("--system-prompt-override", argv_all_off)
        self.assertTrue(validate_headless_review_spec(argv=argv_all_off, prompt=clean_prompt, timeout_sec=180)["ok"])

        # Partial --disable-web-search without stripping server-side X/social search must fail closed
        partial_web_only = validate_headless_review_spec(
            argv=["reviewer-cli", "--disable-web-search", "--disallowed-tools", "Bash,WebSearch", clean_prompt],
            prompt=clean_prompt,
            timeout_sec=120,
        )
        self.assertFalse(partial_web_only["ok"])
        self.assertIn("incomplete_web_only_strip", "\n".join(partial_web_only["issues"]))
        # Pairing --disable-web-search with --tools "" passes cleanly
        self.assertTrue(
            validate_headless_review_spec(
                argv=["reviewer-cli", "--disable-web-search", "--tools", "", clean_prompt],
                prompt=clean_prompt,
                timeout_sec=120,
            )["ok"]
        )

        bad_spec = validate_headless_review_spec(
            argv=["reviewer-cli", "--print", clean_prompt],
            prompt="Please web_search and x_keyword_search the latest docs and audit this diff.",
            timeout_sec=360,
        )
        self.assertFalse(bad_spec["ok"])
        joined = "\n".join(bad_spec["issues"])
        self.assertIn("missing_tool_strip", joined)
        self.assertIn("search_trigger_in_prompt", joined)
        self.assertIn("timeout_exceeds_deadline", joined)
        self.assertFalse(validate_headless_review_spec(argv=argv, prompt=clean_prompt, timeout_sec=float("nan"))["ok"])

        with self.assertRaises(ValueError):
            build_headless_review_argv("reviewer-cli", model="m1", prompt="p", disallowed_tools=())

        # 3) Stale non-daemon background drawer task deadlock exemption (>=180s transcript + task log quiescence)
        from diffquorum.wake_gates import is_stale_bg_quiescent_for_unblock

        self.assertTrue(is_stale_bg_quiescent_for_unblock(transcript_age_sec=240.0, task_log_ages_sec=[210.0, 190.0]))
        self.assertFalse(is_stale_bg_quiescent_for_unblock(transcript_age_sec=240.0, task_log_ages_sec=[45.0]))
        self.assertFalse(is_stale_bg_quiescent_for_unblock(transcript_age_sec=90.0, task_log_ages_sec=[300.0]))
        self.assertFalse(is_stale_bg_quiescent_for_unblock(transcript_age_sec=float("nan"), task_log_ages_sec=[300.0]))

        base_snap = {
            "pane_in_mode": 0,
            "pane_fg": "agy",
            "client_activity_ts": 900.0,
            "capture_lines": [">", "? for shortcuts"],
            "cursor_x": 2,
            "transcript_last_type": "PLANNER_RESPONSE",
            "transcript_last_status": "DONE",
            "transcript_has_tool_calls": False,
            "transcript_mtime_ts": 700.0,
            "running_tasks": [{"isDaemon": False, "status": "running", "description": "ssh remote tail -f"}],
            "allow_stale_bg_unblock": True,
        }
        # Active task log (<180s) stays protected on Gate 4
        blocked_snap = evaluate_six_gates({**base_snap, "task_log_ages_sec": [30.0]}, now_ts=1000.0)
        self.assertFalse(blocked_snap["wake"])
        self.assertEqual(blocked_snap["reason"], "NON_DAEMON_TASK_RUNNING")
        # Both transcript (300s) and task logs (220s) silent >=180s -> deadlock unblocked
        unblocked_snap = evaluate_six_gates({**base_snap, "task_log_ages_sec": [220.0]}, now_ts=1000.0)
        self.assertTrue(unblocked_snap["wake"], unblocked_snap)

    def test_governance_policy_suite_discussion_blast_radius_mm_and_master_dict(self) -> None:
        from diffquorum.policy import (
            R1_FAST_LANE_INVARIANTS,
            audit_master_dictionary_drift,
            evaluate_blast_radius_route,
            evaluate_discussion_plan,
            partition_ab_folds,
            validate_mm_autopsy_packet,
        )

        # 1) D0..D2 front-door discussion cap & specialty routing
        self.assertTrue(evaluate_discussion_plan(tier="D0", rounds_requested=0, author_family="family_a")["ok"])
        self.assertFalse(
            evaluate_discussion_plan(
                tier="D0", rounds_requested=1, author_family="family_a", advisor_models=["m1"], advisor_families=["family_b"]
            )["ok"]
        )
        self.assertTrue(
            evaluate_discussion_plan(
                tier="D1",
                rounds_requested=1,
                author_family="family_a",
                advisor_models=["frontier-b"],
                advisor_families=["family_b"],
                specialty_domain="pricing_and_product_pruning",
            )["ok"]
        )
        d2_ok = evaluate_discussion_plan(
            tier="D2",
            rounds_requested=1,
            author_family="family_a",
            advisor_models=["frontier-b", "frontier-c"],
            advisor_families=["family_b", "family_c"],
            has_strawman=True,
        )
        self.assertTrue(d2_ok["ok"], d2_ok)
        d2_bad = evaluate_discussion_plan(
            tier="D2",
            rounds_requested=2,
            author_family="family_a",
            advisor_models=["fast-mini-1", "frontier-a"],
            advisor_families=["family_b", "family_a"],
            has_strawman=False,
        )
        self.assertFalse(d2_bad["ok"])
        joined_d2 = "\n".join(d2_bad["issues"])
        self.assertIn("discussion_round_cap_exceeded", joined_d2)
        self.assertIn("missing_strawman", joined_d2)
        self.assertIn("lightweight_model_forbidden", joined_d2)
        self.assertIn("same_family_self_review", joined_d2)

        # 1b) Lightweight model delimiter checks (`:` / `@`) and D0 stray advisor_families
        self.assertFalse(
            evaluate_discussion_plan(
                tier="D1",
                rounds_requested=1,
                author_family="family_a",
                advisor_models=["phi4-mini:latest"],
                advisor_families=["family_b"],
            )["ok"]
        )
        self.assertFalse(
            evaluate_discussion_plan(
                tier="D0",
                rounds_requested=0,
                author_family="family_a",
                advisor_families=["family_b"],
            )["ok"]
        )

        # 2) R0..R3 blast-radius 4-tier routing including R1 pure-copy fast lane
        self.assertTrue(evaluate_blast_radius_route(offline_or_readonly=True, claimed_tier="R0")["ok"])
        all_r1 = {k: True for k in R1_FAST_LANE_INVARIANTS}
        r1_ok = evaluate_blast_radius_route(pure_copy_candidate=True, r1_invariants=all_r1, claimed_tier="R1")
        self.assertTrue(r1_ok["ok"] and r1_ok["fast_lane_eligible"])

        # Violating or omitting R1 invariants must auto-escalate to R2 and reject claimed R1
        r1_escalated = evaluate_blast_radius_route(
            pure_copy_candidate=True,
            r1_invariants={**all_r1, "zero_logic_math_changes": False},
            claimed_tier="R1",
        )
        self.assertFalse(r1_escalated["ok"])
        self.assertEqual(r1_escalated["required_tier"], "R2")

        # Unknown critical domain must fail closed to R3 (never fast_lane_eligible)
        r_unk = evaluate_blast_radius_route(
            offline_or_readonly=True,
            critical_domains_touched=["unlisted_critical_surface"],
            claimed_tier="R0",
        )
        self.assertFalse(r_unk["ok"])
        self.assertEqual(r_unk["required_tier"], "R3")
        self.assertFalse(r_unk["fast_lane_eligible"])

        # Critical domain auto-escalates to R3 requiring 2 distinct cross-family reviewers + independent tests
        r3_bad = evaluate_blast_radius_route(
            critical_domains_touched=["auth_or_multitenant_privacy"],
            claimed_tier="R2",
            author_family="family_a",
            reviewer_families=["family_b"],
            has_written_spec=True,
        )
        self.assertFalse(r3_bad["ok"])
        self.assertEqual(r3_bad["required_tier"], "R3")
        r3_ok = evaluate_blast_radius_route(
            critical_domains_touched=["billing_or_redemption", "auth_or_multitenant_privacy"],
            claimed_tier="R3",
            author_family="family_a",
            reviewer_families=["family_b", "family_c"],
            has_written_spec=True,
            independent_verification_passed=True,
            review_round=2,
        )
        self.assertTrue(r3_ok["ok"], r3_ok)

        # 3) Fold-A / Fold-B anti-self-confirmation double-blind M&M autopsy
        folds = partition_ab_folds(["W01", "W02", "W03", "W04", "W05", "W06"], embargo_blocks=1, holdout_blocks=["W07"])
        self.assertEqual(folds["fold_a"], ["W01", "W05"])
        self.assertEqual(folds["fold_b"], ["W03"])
        self.assertEqual(folds["embargoed"], ["W02", "W04", "W06"])
        with self.assertRaises(ValueError):
            partition_ab_folds(["W01", "W07"], holdout_blocks=["W07"])

        valid_mm = {
            "experiment_status": "REJECTED",
            "is_release_gate": False,
            "autopsy_round": 1,
            "author_family": "family_a",
            "fold_a_blocks": folds["fold_a"],
            "fold_b_blocks": folds["fold_b"],
            "holdout_blocks": ["W07"],
            "exposed_to_diagnosticians": "fold_a_only",
            "contains_author_hypotheses": False,
            "diagnosticians": [
                {
                    "model_family": "family_b",
                    "saw_fold_b": False,
                    "report_sha256": "a" * 64,
                    "hypotheses": [
                        {
                            "mechanism": "feature distribution shift in bucket 3",
                            "fold_b_metric": "rank_corr_delta",
                            "expected_direction": "up",
                            "single_variable_change": "drop unstable feature group",
                        }
                    ],
                },
                {
                    "model_family": "family_c",
                    "saw_fold_b": False,
                    "report_sha256": "b" * 64,
                    "hypotheses": [
                        {
                            "mechanism": "cache eviction overhead under burst load",
                            "fold_b_metric": "p99_latency_delta",
                            "expected_direction": "threshold",
                            "single_variable_change": "increase cache ttl window",
                        }
                    ],
                },
            ],
            "converged_probes": [
                {"fold_b_metric": "rank_corr_delta", "zero_retrain": True, "max_runtime_sec": 180},
            ],
            "multiple_testing_correction": "holm",
            "alpha": 0.05,
        }
        self.assertTrue(validate_mm_autopsy_packet(valid_mm)["ok"])

        # Hardening regressions: omitted author_family, unregistered Fold-B probe metric, 3-diag duplicate hash, huge int alpha
        no_auth = {**valid_mm, "author_family": ""}
        self.assertIn("missing_author_family", "\n".join(validate_mm_autopsy_packet(no_auth)["issues"]))
        unreg_probe = {
            **valid_mm,
            "converged_probes": [{"fold_b_metric": "post_hoc_unlisted_metric", "zero_retrain": True, "max_runtime_sec": 60}],
        }
        self.assertIn("unregistered_fold_b_probe_metric", "\n".join(validate_mm_autopsy_packet(unreg_probe)["issues"]))
        dup3 = {
            **valid_mm,
            "diagnosticians": [
                *valid_mm["diagnosticians"],
                {**valid_mm["diagnosticians"][0], "model_family": "family_d"},
            ],
        }
        self.assertIn("duplicate_diagnosis_hashes", "\n".join(validate_mm_autopsy_packet(dup3)["issues"]))
        huge_int = {**valid_mm, "alpha": 10**400}
        self.assertIn("invalid_alpha", "\n".join(validate_mm_autopsy_packet(huge_int)["issues"]))

        bad_mm = {
            **valid_mm,
            "is_release_gate": True,
            "autopsy_round": 2,
            "fold_b_blocks": ["W01", "W03"],
            "exposed_to_diagnosticians": "full",
            "contains_author_hypotheses": True,
            "alpha": 0.25,
        }
        res_bad_mm = validate_mm_autopsy_packet(bad_mm)
        self.assertFalse(res_bad_mm["ok"])
        joined_mm = "\n".join(res_bad_mm["issues"])
        self.assertIn("mm_must_not_be_release_gate", joined_mm)
        self.assertIn("self_confirmation_leak", joined_mm)
        self.assertIn("fold_b_exposed", joined_mm)

        # 4) Machine-readable Master Dictionary cross-repo drift & emoji guard (+ CLI)
        with tempfile.TemporaryDirectory() as tmp:
            troot = pathlib.Path(tmp)
            dict_p = troot / "master_dict.json"
            dict_p.write_text(
                json.dumps(
                    {
                        "schema_version": "diffquorum_master_dict/v1",
                        "version": "1.0.0",
                        "single_authority_domains": {"primary_nav": "NAMING_V1"},
                        "canonical_tokens": {
                            "platform_version": {"value": "v2.0", "required_in": ["README.md", "README.zh-CN.md"]}
                        },
                        "canonical_terms": {
                            "workspace": {"zh": "工作区", "en": "Workspace", "forbidden": ["legacy-box"]}
                        },
                        "retired_phrases": ["Old Brand v0"],
                        "typography_invariants": {"emoji_count": 0},
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            (troot / "README.md").write_text("# Demo v2.0\nWorkspace docs.\n", encoding="utf-8")
            (troot / "README.zh-CN.md").write_text("# 示例 v2.0\n工作区文档。\n", encoding="utf-8")
            clean_rep = audit_master_dictionary_drift(dict_p, troot)
            self.assertTrue(clean_rep["ok"], clean_rep)

            # Single-file dict-check must STILL enforce canonical_tokens required_in + colored status emoji + invalid UTF-8 byte cannot bypass
            (troot / "README.md").write_bytes(b"# Demo v1.9\nStatus: \xf0\x9f\x9f\xa2\xff legacy-box\n")
            sf_rep = audit_master_dictionary_drift(dict_p, troot / "README.md")
            self.assertFalse(sf_rep["ok"])
            joined_sf = "\n".join(sf_rep["findings"])
            self.assertIn("canonical_token_drift", joined_sf)
            self.assertIn("legacy-box", joined_sf)
            self.assertIn("emoji violation", joined_sf)

            # FIFO in directory must not hang or crash scanner
            import os as _os

            if hasattr(_os, "mkfifo"):
                _os.mkfifo(str(troot / "dummy.fifo"))

            # Introduce drift, forbidden phrase, and emoji -> Fail-Closed
            (troot / "README.md").write_text("# Demo v1.9\nUses legacy-box and Old Brand v0 \U0001f680\n", encoding="utf-8")
            drift_rep = audit_master_dictionary_drift(dict_p, troot)
            self.assertFalse(drift_rep["ok"])
            joined_dr = "\n".join(drift_rep["findings"])
            self.assertIn("canonical_token_drift", joined_dr)
            self.assertIn("legacy-box", joined_dr)
            self.assertIn("Old Brand v0", joined_dr)
            self.assertIn("emoji violation", joined_dr)

            # CLI exit codes: 0 on pass, 2 on fail (including Fail-Closed R1 without explicit invariants JSON)
            mm_file = troot / "mm_valid.json"
            mm_file.write_text(json.dumps(valid_mm), encoding="utf-8")
            self.assertEqual(self.run_cli("mm-verify", "--packet", str(mm_file)).returncode, 0)
            self.assertEqual(
                self.run_cli("discuss-check", "--tier", "D0", "--rounds", "0", "--author-family", "family_a").returncode,
                0,
            )
            self.assertEqual(
                self.run_cli("route-risk", "--offline-or-readonly", "--claimed-tier", "R0").returncode,
                0,
            )
            self.assertEqual(
                self.run_cli("route-risk", "--pure-copy-candidate", "--claimed-tier", "R1", check=False).returncode,
                2,
            )
            self.assertEqual(
                self.run_cli(
                    "route-risk",
                    "--pure-copy-candidate",
                    "--r1-invariants-json",
                    json.dumps(all_r1),
                    "--claimed-tier",
                    "R1",
                ).returncode,
                0,
            )
            self.assertEqual(
                self.run_cli("dict-check", "--dict", str(dict_p), "--target", str(troot), check=False).returncode,
                2,
            )

    def test_pending_kinds_reopen_stop_consistency_gate_and_hooks_json_schema(self) -> None:
        from diffquorum.plan_lock import (
            PLAN_MAX_CLOSED_RETAIN,
            build_pre_invocation_pending_banner,
            close_pending_plan,
            evaluate_stop_consistency_gate,
            format_pending_plans_bar,
            list_pending_plans,
            open_pending_plan,
            reopen_pending_plan,
            validate_hooks_json_schema,
            validate_plan_hook_command,
        )
        from diffquorum.wake_gates import evaluate_six_gates

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pfile = root / "pending_plans.json"

            # 1) All 4 kinds (PLAN / DECISION / CIRCUIT_BREAKER / INPUT_REQUIRED) + badges + 512KB tolerance
            r_dec = open_pending_plan(pfile, seat="lead", scope="route-choice", title="Pick option A or B", kind="DECISION")
            r_cb = open_pending_plan(pfile, seat="worker", scope="billing-gate", title="Quota circuit breaker", kind="CIRCUIT_BREAKER")
            r_inp = open_pending_plan(pfile, seat="vault", scope="secret-input", title="CONFIDENTIAL_INPUT", kind="INPUT_REQUIRED")
            self.assertEqual(r_dec["plan"]["kind"], "DECISION")
            self.assertEqual(r_cb["plan"]["kind"], "CIRCUIT_BREAKER")
            self.assertEqual(r_inp["plan"]["kind"], "INPUT_REQUIRED")
            self.assertEqual(list_pending_plans(pfile, kind="DECISION")["count"], 1)

            banner_peer = build_pre_invocation_pending_banner("lead", pfile, redacted_seats={"vault"})
            self.assertIn("lead[DEC](", banner_peer)
            self.assertIn("worker[CB](", banner_peer)
            self.assertIn("vault(1 pending)", banner_peer)
            self.assertNotIn("CONFIDENTIAL_INPUT", banner_peer)

            # Sensitive seat can view its own pending item when allow_self_view=True
            banner_self = build_pre_invocation_pending_banner("vault", pfile, redacted_seats={"vault"}, allow_self_view=True)
            self.assertIn("vault[INP](", banner_self)
            self.assertIn("CONFIDENTIAL_INPUT", banner_self)

            bar = format_pending_plans_bar(pfile, width=120, redacted_seats={"vault"})
            self.assertIn("lead[DEC]:", bar)
            self.assertIn("worker[CB]:", bar)
            self.assertIn("vault(1 pending)", bar)
            self.assertNotIn("CONFIDENTIAL_INPUT", bar)

            # 2) Close then reopen in place (zero gap + collision check + auth check)
            close_pending_plan(pfile, seat="lead", plan_id=r_dec["plan"]["plan_id"], status="APPROVED")
            self.assertEqual(list_pending_plans(pfile, kind="DECISION")["count"], 0)
            with self.assertRaises(PermissionError):
                reopen_pending_plan(pfile, seat="outsider", plan_id=r_dec["plan"]["plan_id"])
            re_ok = reopen_pending_plan(
                pfile,
                seat="lead",
                plan_id=r_dec["plan"]["plan_id"],
                kind="CIRCUIT_BREAKER",
                title="Reopened on mid-flight gate",
                note="Need confirmation",
            )
            self.assertTrue(re_ok["ok"] and not re_ok["collision"])
            self.assertEqual(re_ok["plan"]["status"], "WAITING_APPROVE")
            self.assertEqual(re_ok["plan"]["kind"], "CIRCUIT_BREAKER")
            self.assertEqual(re_ok["plan"]["reopen_count"], 1)

            # Cross-seat collision when reopening a closed scope already claimed by another seat
            close_pending_plan(pfile, seat="lead", plan_id=r_dec["plan"]["plan_id"], status="CANCELLED")
            open_pending_plan(pfile, seat="worker", scope="route-choice", title="Worker took scope", kind="PLAN")
            re_col = reopen_pending_plan(pfile, seat="lead", plan_id=r_dec["plan"]["plan_id"])
            self.assertFalse(re_col["ok"])
            self.assertTrue(re_col["collision"])

            # 3) CLI plan open --kind / list --kind / reopen
            cli_p = root / "cli_plans.json"
            self.assertEqual(
                self.run_cli(
                    "plan", "open", "--plans-file", str(cli_p),
                    "--seat", "lead", "--scope", "cli-dec", "--title", "CLI Decision", "--kind", "DECISION",
                ).returncode,
                0,
            )
            self.assertEqual(
                self.run_cli("plan", "list", "--plans-file", str(cli_p), "--kind", "DECISION").returncode,
                0,
            )
            self.assertEqual(
                self.run_cli(
                    "plan", "close", "--plans-file", str(cli_p),
                    "--seat", "lead", "--scope", "cli-dec", "--status", "APPROVED",
                ).returncode,
                0,
            )
            self.assertEqual(
                self.run_cli(
                    "plan", "reopen", "--plans-file", str(cli_p),
                    "--seat", "lead", "--scope", "cli-dec", "--kind", "INPUT_REQUIRED", "--note", "Need key",
                ).returncode,
                0,
            )
            self.assertEqual(list_pending_plans(cli_p, kind="INPUT_REQUIRED")["count"], 1)

            # 4) Hook allowlist permits `plan reopen` and `~/bin/`
            self.assertEqual(
                validate_plan_hook_command("~/bin/star-bus plan reopen --seat lead --scope cli-dec")["mode"],
                "allow_mutate",
            )

            # 5) Stop consistency gate: Intercept A/B, code-block stripping, readonly_auto_register, 1-retry anti-loop
            # Ignored when termination_reason != NO_TOOL_CALL or not fully_idle
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="请先审核上面的计划，回复 Approve 后我再开始执行。",
                    own_waiting_count=0,
                    peer_waiting_count=0,
                    termination_reason="TOOL_CALL",
                )["decision"],
                "allow",
            )
            # Quoted inside fenced or inline code block -> NOT a false positive
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="Updated regex for `请先审核上面的计划`.\n```\nReply Approve to proceed\n```\nDone.",
                    own_waiting_count=0,
                    peer_waiting_count=0,
                )["decision"],
                "allow",
            )
            # Intercept A: unregistered DECISION while own_waiting == 0 -> continue
            stop_a = evaluate_stop_consistency_gate(
                response_text="目前有两套架构方案，请你拍板选定方案 A 还是方案 B。",
                own_waiting_count=0,
                peer_waiting_count=0,
            )
            self.assertEqual(stop_a["decision"], "continue")
            self.assertEqual(stop_a["inferred_kind"], "DECISION")
            # Shell-less readonly seat OR continuation_active=True -> auto_register + allow (never infinite loop!)
            stop_ro = evaluate_stop_consistency_gate(
                response_text="目前有两套架构方案，请你拍板选定方案 A 还是方案 B。",
                own_waiting_count=0,
                peer_waiting_count=0,
                readonly_auto_register=True,
            )
            self.assertEqual(stop_ro["decision"], "allow")
            self.assertEqual(stop_ro["action"], "auto_register")
            stop_loop = evaluate_stop_consistency_gate(
                response_text="目前有两套架构方案，请你拍板选定方案 A 还是方案 B。",
                own_waiting_count=0,
                peer_waiting_count=0,
                continuation_active=True,
            )
            self.assertEqual(stop_loop["decision"], "allow")
            self.assertEqual(stop_loop["action"], "auto_register")
            # Intercept B: false-zero peer footer while peer_waiting == 2 -> continue on first pass, allow on continuation
            stop_b = evaluate_stop_consistency_gate(
                response_text="已完成检查。\n\n**当前待你拍板清单（本席 0 项 | 全机他席 0 项）：无**",
                own_waiting_count=0,
                peer_waiting_count=2,
            )
            self.assertEqual(stop_b["decision"], "continue")
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="已完成检查。\n\n**当前待你拍板清单（本席 0 项 | 全机他席 0 项）：无**",
                    own_waiting_count=0,
                    peer_waiting_count=2,
                    continuation_active=True,
                )["decision"],
                "allow",
            )

            # 6) hooks.json flat vs grouped schema validator
            good_hooks = {
                "sync": {
                    "enabled": True,
                    "PreInvocation": [{"command": "python3 hook.py"}],
                    "Stop": [{"command": "python3 hook.py"}],
                    "PreToolUse": [{"matcher": "run_command", "hooks": [{"command": "python3 guard.py"}]}],
                }
            }
            self.assertTrue(validate_hooks_json_schema(good_hooks)["ok"])
            bad_hooks = {
                "broken": {
                    "PreInvocation": [{"matcher": "*", "hooks": [{"command": "python3 hook.py"}]}],
                    "Stop": [{"matcher": "*", "hooks": [{"command": "python3 hook.py"}]}],
                }
            }
            bad_res = validate_hooks_json_schema(bad_hooks)
            self.assertFalse(bad_res["ok"])
            self.assertIn("flat event must not wrap", "\n".join(bad_res["issues"]))

            # 7) Gate 4 pending_plans wakeup protection (protects any open WAITING_APPROVE kind unless strictly newer ticket)
            snap_pending = {
                "pane_in_mode": 0,
                "pane_fg": "agy",
                "client_activity_ts": 100.0,
                "capture_lines": [">", "? for shortcuts"],
                "cursor_x": 2,
                "transcript_last_type": "PLANNER_RESPONSE",
                "transcript_last_status": "DONE",
                "transcript_has_tool_calls": False,
                "has_waiting_pending_plan": True,
                "pending_plan_updated_ts": 500.0,
                "newest_ready_ticket_ts": 400.0,
            }
            g_blk = evaluate_six_gates(snap_pending, now_ts=1000.0)
            self.assertFalse(g_blk["wake"])
            self.assertEqual(g_blk["reason"], "AWAITING_HUMAN_APPROVE")
            g_ok = evaluate_six_gates({**snap_pending, "newest_ready_ticket_ts": 600.0}, now_ts=1000.0)
            self.assertTrue(g_ok["wake"], g_ok)
            g_nan = evaluate_six_gates({**snap_pending, "pending_plan_updated_ts": float("nan"), "newest_ready_ticket_ts": 600.0}, now_ts=1000.0)
            self.assertFalse(g_nan["wake"])
            self.assertEqual(g_nan["reason"], "AWAITING_HUMAN_APPROVE")

            # 8) Retention cap retains all WAITING_APPROVE + bounded latest closed entries
            self.assertEqual(PLAN_MAX_CLOSED_RETAIN, 200)

    def test_29_three_stage_blind_eval_commercial_r3_and_space_approval(self) -> None:
        from diffquorum.policy import evaluate_blast_radius_route, evaluate_post_launch_blind_eval
        from diffquorum.wake_gates import is_explicit_approval_text

        # 1) Non-code commercial_flagship_deliverable auto-escalates to R3 dual-blind review
        r3_under = evaluate_blast_radius_route(
            critical_domains_touched=["commercial_flagship_deliverable"],
            claimed_tier="R2",
            author_family="family_a",
            reviewer_families=["family_b"],
            has_written_spec=True,
        )
        self.assertFalse(r3_under["ok"])
        self.assertEqual(r3_under["required_tier"], "R3")
        r3_ok = evaluate_blast_radius_route(
            critical_domains_touched=["commercial_flagship_deliverable"],
            claimed_tier="R3",
            author_family="family_a",
            reviewer_families=["family_b", "family_c"],
            has_written_spec=True,
            independent_verification_passed=True,
        )
        self.assertTrue(r3_ok["ok"], r3_ok["issues"])

        # 2) Stage-3 post-launch zero-context blind evaluation (B0..B2)
        self.assertTrue(evaluate_post_launch_blind_eval(tier="B0", author_family="family_a", eval_round=0)["ok"])
        self.assertFalse(evaluate_post_launch_blind_eval(tier="B0", author_family="family_a", eval_round=1)["ok"])
        self.assertFalse(
            evaluate_post_launch_blind_eval(
                tier="B0",
                author_family="family_a",
                eval_round=0,
                evaluator_models=["frontier-model-b"],
                evaluator_families=["family_b"],
            )["ok"]
        )
        self.assertTrue(
            evaluate_post_launch_blind_eval(
                tier="B1",
                author_family="family_a",
                external_entrypoint="public-artifact:executive-deck-v1.pdf",
                evaluator_models=["frontier-model-b"],
                evaluator_families=["family_b"],
            )["ok"]
        )
        self.assertTrue(
            evaluate_post_launch_blind_eval(
                tier="B2",
                author_family="family_a",
                external_entrypoint="https://app.example.com/start",
                evaluator_models=["frontier-model-b", "frontier-model-c"],
                evaluator_families=["family_b", "family_c"],
                evaluator_personas=["first_time_user", "enterprise_buyer"],
            )["ok"]
        )

        # Reject internal/private/CGNAT/fake-IP/file/local entrypoints & context leaks
        cgnat_host = ".".join(("100", "64", "2", "9"))
        fake_host = ".".join(("198", "18", "0", "25"))
        rfc1918_host = ".".join(("192", "168", "1", "20"))
        for bad_ep in (
            "",
            "http://localhost:3000",
            "http://127.0.0.1:8000",
            f"http://{rfc1918_host}:8080",
            f"http://{cgnat_host}/demo",
            f"http://{fake_host}/demo",
            f"http://[::ffff:{fake_host}]/demo",
            f"http://[::ffff:{cgnat_host}]/demo",
            "http://[invalid",
            "http://intranet/portal",
            "http://2130706433/",
            "file:///etc/hosts",
            "/tmp/internal-draft.pdf",
            "~/private/spec.md",
        ):
            r_ep = evaluate_post_launch_blind_eval(
                tier="B1",
                author_family="family_a",
                external_entrypoint=bad_ep,
                evaluator_models=["frontier-model-b"],
                evaluator_families=["family_b"],
            )
            self.assertFalse(r_ep["ok"], f"Expected rejection for internal entrypoint {bad_ep!r}")
            self.assertTrue(any("invalid_or_internal_external_entrypoint" in x for x in r_ep["issues"]))

        r_fail = evaluate_post_launch_blind_eval(
            tier="B2",
            author_family="family_a",
            external_entrypoint="https://app.example.com",
            leaked_internal_context=True,
            is_blocking_live_service=True,
            eval_round=2,
            evaluator_models=["small-fast-model", "frontier-model-a"],
            evaluator_families=["family_b", "family_a"],
            evaluator_personas=["buyer", "buyer"],
        )
        self.assertFalse(r_fail["ok"])
        joined = "\n".join(r_fail["issues"])
        for expected_code in (
            "blind_eval_must_not_block_live_service",
            "blind_eval_round_cap_exceeded",
            "internal_context_leaked",
            "lightweight_model_forbidden",
            "same_family_self_eval",
            "duplicate_evaluator_persona",
        ):
            self.assertIn(expected_code, joined)

        # CLI blind-eval-check returns exit 0 on valid B2 and exit 2 on internal entrypoint
        r_cli_ok = self.run_cli(
            "blind-eval-check",
            "--tier", "B2",
            "--author-family", "family_a",
            "--external-entrypoint", "https://app.example.com/demo",
            "--evaluator-model", "frontier-model-b",
            "--evaluator-family", "family_b",
            "--evaluator-model", "frontier-model-c",
            "--evaluator-family", "family_c",
            "--evaluator-persona", "buyer",
            "--evaluator-persona", "auditor",
        )
        self.assertEqual(r_cli_ok.returncode, 0, r_cli_ok.stdout + r_cli_ok.stderr)
        r_cli_bad = self.run_cli(
            "blind-eval-check",
            "--tier", "B1",
            "--author-family", "family_a",
            "--external-entrypoint", "http://localhost:8080",
            "--evaluator-model", "frontier-model-b",
            "--evaluator-family", "family_b",
            check=False,
        )
        self.assertEqual(r_cli_bad.returncode, 2)

        # 3) Space- & comma-separated '<selection> 其他/其余 approve' (Fail-Closed on negations/restrictions)
        self.assertTrue(is_explicit_approval_text("方案A比较好 其他 approve"))
        self.assertTrue(is_explicit_approval_text("选项一不错，其余同意"))
        self.assertTrue(is_explicit_approval_text("选方案二 剩下的都批准"))
        for bad_txt in (
            "方案A不好 其他 approve",
            "方案A不好。其他 approve",
            "方案A不好\n其他 approve",
            "方案A未通过 其他 approve",
            "只选方案A 其他 approve",
            "方案A暂缓 其他 approve",
            "别选方案A 其他 approve",
            "除了方案B 其他 approve",
            "只做方案A 其他 approve",
            "先别改A 其他 approve",
            "方案A行吗？其他 approve",
            "不要用方案A 其他 approve",
        ):
            self.assertFalse(is_explicit_approval_text(bad_txt), f"Must reject {bad_txt!r}")

    def test_role_scoped_pending_banner_and_stop_gate(self) -> None:
        from diffquorum.plan_lock import (
            VALID_REPORT_SCOPES,
            build_pre_invocation_pending_banner,
            evaluate_stop_consistency_gate,
            normalize_report_scope,
            open_pending_plan,
        )

        self.assertEqual(VALID_REPORT_SCOPES, ("fleet", "line", "self"))
        self.assertEqual(normalize_report_scope(None), "fleet")
        self.assertEqual(normalize_report_scope(""), "fleet")
        self.assertEqual(normalize_report_scope(" LINE "), "line")
        with self.assertRaises(ValueError):
            normalize_report_scope("unknown-scope")

        with tempfile.TemporaryDirectory() as tmp:
            pfile = pathlib.Path(tmp) / "pending_plans.json"
            open_pending_plan(pfile, seat="fleet_hub", scope="global-release", title="Global rollout plan", kind="PLAN")
            open_pending_plan(pfile, seat="redacted_vault", scope="vault-gate", title="TOP_SECRET_VAULT", kind="CIRCUIT_BREAKER")

            # 1) When domain line has 0 open items and worker_a has 0 open items -> both emit "" (0 bytes); fleet_hub sees all
            b_fleet = build_pre_invocation_pending_banner(
                "fleet_hub", pfile, redacted_seats={"redacted_vault"}, report_scope="fleet"
            )
            self.assertIn("own:1 | peers:1 | total:2", b_fleet)
            self.assertIn("redacted_vault(1 pending)", b_fleet)
            self.assertNotIn("TOP_SECRET_VAULT", b_fleet)

            self.assertEqual(
                build_pre_invocation_pending_banner(
                    "domain_lead",
                    pfile,
                    redacted_seats={"redacted_vault"},
                    report_scope="line",
                    line_seats={"domain_lead", "worker_a", "worker_b"},
                    line_label="ML-LINE",
                ),
                "",
            )
            self.assertEqual(
                build_pre_invocation_pending_banner("worker_a", pfile, redacted_seats={"redacted_vault"}, report_scope="self"),
                "",
            )

            # 2) Add line peer & worker items -> line sees line items + outside count; worker sees own only; vault retains self-view
            open_pending_plan(pfile, seat="worker_b", scope="model-fork", title="Select training branch", kind="DECISION")
            open_pending_plan(pfile, seat="worker_a", scope="ci-fix", title="Patch pipeline", kind="PLAN")

            b_line = build_pre_invocation_pending_banner(
                "domain_lead",
                pfile,
                redacted_seats={"redacted_vault"},
                report_scope="line",
                line_seats={"domain_lead", "worker_a", "worker_b"},
                line_label="ML-LINE",
            )
            self.assertIn("[DIFFQUORUM ML-LINE PENDING PLANS | own:0 | line_peers:2 | line_total:2 | outside:2]", b_line)
            self.assertIn("worker_b[DEC](", b_line)
            self.assertIn("worker_a(", b_line)
            self.assertNotIn("Global rollout plan", b_line)
            self.assertNotIn("TOP_SECRET_VAULT", b_line)

            # Redacted seat placed inside a line stays redacted to line peers
            b_line_red = build_pre_invocation_pending_banner(
                "domain_lead",
                pfile,
                redacted_seats={"redacted_vault"},
                report_scope="line",
                line_seats={"domain_lead", "redacted_vault"},
                line_label="SEC-LINE",
            )
            self.assertIn("redacted_vault(1 pending)", b_line_red)
            self.assertNotIn("TOP_SECRET_VAULT", b_line_red)

            b_self = build_pre_invocation_pending_banner("worker_a", pfile, redacted_seats={"redacted_vault"}, report_scope="self")
            self.assertIn("[DIFFQUORUM OWN PENDING PLANS | own:1]", b_self)
            self.assertIn("worker_a(", b_self)
            self.assertNotIn("worker_b", b_self)
            self.assertNotIn("Global rollout plan", b_self)
            self.assertNotIn("TOP_SECRET_VAULT", b_self)

            b_vault_self = build_pre_invocation_pending_banner(
                "redacted_vault", pfile, redacted_seats={"redacted_vault"}, allow_self_view=True, report_scope="self"
            )
            self.assertIn("TOP_SECRET_VAULT", b_vault_self)
            b_vault_red = build_pre_invocation_pending_banner(
                "redacted_vault", pfile, redacted_seats={"redacted_vault"}, allow_self_view=False, report_scope="self"
            )
            self.assertIn("redacted_vault(1 pending)", b_vault_red)
            self.assertNotIn("TOP_SECRET_VAULT", b_vault_red)

            # 3) Role-scoped Stop consistency gate
            # self scope: never blocks over peer false-zero when own==0; still catches own false-zero & Intercept A
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="Done.\n**Pending approvals: own:0 | peers:0**",
                    own_waiting_count=0,
                    peer_waiting_count=3,
                    report_scope="self",
                )["decision"],
                "allow",
            )
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="Done.\n**Own pending approvals: own:0**",
                    own_waiting_count=1,
                    peer_waiting_count=3,
                    report_scope="self",
                )["decision"],
                "continue",
            )
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="Please choose option A or B before proceeding.",
                    own_waiting_count=0,
                    peer_waiting_count=3,
                    report_scope="self",
                )["decision"],
                "continue",
            )
            # line scope: blocks false-zero when line_peer_waiting_count > 0, allows when line_peer_waiting_count == 0
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="Done.\n**Line pending approvals: line_peers:0**",
                    own_waiting_count=0,
                    peer_waiting_count=2,
                    line_peer_waiting_count=0,
                    report_scope="line",
                )["decision"],
                "allow",
            )
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="Done.\n**Line pending approvals: line_peers:0**",
                    own_waiting_count=0,
                    peer_waiting_count=2,
                    line_peer_waiting_count=1,
                    report_scope="line",
                )["decision"],
                "continue",
            )
            with self.assertRaises(ValueError):
                evaluate_stop_consistency_gate(
                    response_text="Done.",
                    own_waiting_count=0,
                    peer_waiting_count=0,
                    report_scope="bad-scope",
                )

    def test_coexisting_plans_explicit_supersede_live_footer_and_colloquial_wait(self) -> None:
        from diffquorum.plan_lock import (
            close_pending_plan,
            evaluate_stop_consistency_gate,
            list_pending_plans,
            open_pending_plan,
            render_live_pending_footer_markdown,
            reopen_pending_plan,
        )

        with tempfile.TemporaryDirectory() as tmp:
            pfile = pathlib.Path(tmp) / "pending_plans.json"

            # 1) Same-seat open_pending_plan coexists via bounded -2 / -3 scope suffixes instead of silently superseding
            r1 = open_pending_plan(pfile, seat="worker_a", scope="release-prep", title="First task", kind="PLAN", report_scope="self")
            r2 = open_pending_plan(pfile, seat="worker_a", scope="release-prep", title="Second task", kind="DECISION", report_scope="self")
            self.assertTrue(r1["ok"] and r2["ok"])
            self.assertEqual(r2["superseded_own_ids"], [])
            self.assertEqual(r1["plan"]["scope"], "release-prep")
            self.assertEqual(r2["plan"]["scope"], "release-prep-2")
            self.assertEqual(list_pending_plans(pfile, seat="worker_a")["count"], 2)
            self.assertIn("**Own Pending approvals (2):", r2["live_footer_markdown"])
            self.assertIn("First task", r2["live_footer_markdown"])
            self.assertIn("Second task", r2["live_footer_markdown"])

            # Long 120-char scope truncates cleanly while staying valid <= 120 chars
            long_scope = "a" * 120
            rl1 = open_pending_plan(pfile, seat="worker_b", scope=long_scope, title="Long 1", kind="PLAN")
            rl2 = open_pending_plan(pfile, seat="worker_b", scope=long_scope, title="Long 2", kind="PLAN")
            self.assertEqual(len(rl1["plan"]["scope"]), 120)
            self.assertLessEqual(len(rl2["plan"]["scope"]), 120)
            self.assertTrue(rl2["plan"]["scope"].endswith("-2"))

            # 2) Explicit --supersede validates atomically (format / missing / closed / auth) before mutating
            with self.assertRaises(ValueError):
                open_pending_plan(pfile, seat="worker_a", scope="release-prep", title="Bad id", supersede_ids=["not-a-plan-id"])
            with self.assertRaises(KeyError):
                open_pending_plan(pfile, seat="worker_a", scope="release-prep", title="Missing", supersede_ids=["PLN-20990101-999"])
            with self.assertRaises(PermissionError):
                open_pending_plan(
                    pfile,
                    seat="worker_b",
                    scope="release-prep",
                    title="Unauthorized hijack",
                    supersede_ids=[r1["plan"]["plan_id"]],
                )
            # Failed supersede left r1 untouched
            self.assertEqual(list_pending_plans(pfile, seat="worker_a")["count"], 2)

            # Authorized explicit supersede replaces ONLY the named ID and preserves r2
            r3 = open_pending_plan(
                pfile,
                seat="worker_a",
                scope="release-prep",
                title="First task revised",
                supersede_ids=[r1["plan"]["plan_id"]],
                report_scope="self",
            )
            self.assertEqual(r3["superseded_own_ids"], [r1["plan"]["plan_id"]])
            self.assertEqual(r3["plan"]["scope"], "release-prep")
            self.assertEqual(list_pending_plans(pfile, seat="worker_a")["count"], 2)

            # Superseding an already-closed plan fails closed
            with self.assertRaises(ValueError):
                open_pending_plan(
                    pfile,
                    seat="worker_a",
                    scope="release-prep",
                    title="Already superseded",
                    supersede_ids=[r1["plan"]["plan_id"]],
                )

            # 3) Reopening r1 coexists with r3 via -3 suffix instead of silently overwriting r3
            re1 = reopen_pending_plan(pfile, seat="worker_a", plan_id=r1["plan"]["plan_id"], report_scope="self")
            self.assertTrue(re1["ok"])
            self.assertEqual(re1["superseded_own_ids"], [])
            self.assertEqual(re1["plan"]["scope"], "release-prep-3")
            self.assertEqual(list_pending_plans(pfile, seat="worker_a")["count"], 3)
            self.assertIn("**Own Pending approvals (3):", re1["live_footer_markdown"])

            # 4) Role-scoped live_footer_markdown (fleet / line / self + redaction)
            open_pending_plan(pfile, seat="vault", scope="secret-scope", title="CONFIDENTIAL_XYZ", kind="CIRCUIT_BREAKER")
            raw_doc = json.loads(pfile.read_text(encoding="utf-8"))
            f_fleet = render_live_pending_footer_markdown("lead", raw_doc, redacted_seats={"vault"}, report_scope="fleet")
            self.assertIn("**Pending approvals (own: 0 | peers: 6):", f_fleet)
            self.assertIn("vault(1 pending)", f_fleet)
            self.assertNotIn("CONFIDENTIAL_XYZ", f_fleet)
            f_line = render_live_pending_footer_markdown(
                "domain_lead",
                raw_doc,
                redacted_seats={"vault"},
                report_scope="line",
                line_seats={"domain_lead", "worker_a"},
                line_label="APP-LINE",
            )
            self.assertIn("**Line Pending approvals [APP-LINE] (own: 0 | line_peers: 3 | total: 3; outside: 3):", f_line)
            self.assertNotIn("CONFIDENTIAL_XYZ", f_line)
            f_vault_self = render_live_pending_footer_markdown(
                "vault", raw_doc, redacted_seats={"vault"}, allow_self_view=True, report_scope="self"
            )
            self.assertIn("CONFIDENTIAL_XYZ", f_vault_self)

            # Close returns updated live_footer_markdown
            cl = close_pending_plan(
                pfile,
                seat="worker_a",
                plan_id=re1["plan"]["plan_id"],
                status="CANCELLED",
                report_scope="self",
            )
            self.assertIn("**Own Pending approvals (2):", cl["live_footer_markdown"])

            # 5) CLI --supersede & --report-scope end-to-end
            cli_p = root_p = pathlib.Path(tmp) / "cli_coexist.json"
            c1 = json.loads(
                self.run_cli(
                    "plan", "open", "--plans-file", str(cli_p),
                    "--seat", "worker_a", "--scope", "sync-doc", "--title", "Doc draft 1", "--report-scope", "self",
                ).stdout.decode("utf-8")
            )
            c2 = json.loads(
                self.run_cli(
                    "plan", "open", "--plans-file", str(cli_p),
                    "--seat", "worker_a", "--scope", "sync-doc", "--title", "Doc draft 2",
                    "--supersede", c1["plan"]["plan_id"], "--report-scope", "self",
                ).stdout.decode("utf-8")
            )
            self.assertEqual(c2["superseded_own_ids"], [c1["plan"]["plan_id"]])
            self.assertIn("**Own Pending approvals (1):", c2["live_footer_markdown"])
            cl_list = json.loads(
                self.run_cli("plan", "list", "--plans-file", str(root_p), "--seat", "worker_a", "--report-scope", "self").stdout.decode("utf-8")
            )
            self.assertEqual(cl_list["count"], 1)
            self.assertIn("**Own Pending approvals (1):", cl_list["live_footer_markdown"])

            # 6) Colloquial Chinese decision phrases caught by Stop gate, code blocks never false-trigger
            for cue_text in (
                "关于命名方案你看怎么来定？",
                "这两个目录结构你准备选哪个？",
                "把旧别名一并清理是否可行？",
                "这次改版要不要一起加上缓存层？",
                "细节已整理完毕，确认后推进。",
            ):
                res = evaluate_stop_consistency_gate(
                    response_text=cue_text, own_waiting_count=0, peer_waiting_count=0, report_scope="self"
                )
                self.assertEqual(res["decision"], "continue", f"Expected continue for {cue_text!r}")
                self.assertEqual(res["inferred_kind"], "DECISION")
            self.assertEqual(
                evaluate_stop_consistency_gate(
                    response_text="Updated regex for `怎么来定` and `是否可行`.\n```\n选哪个 / 确认后推进\n```\nAll green.",
                    own_waiting_count=0,
                    peer_waiting_count=0,
                    report_scope="self",
                )["decision"],
                "allow",
            )
            for narrative_txt in (
                "已按主理人确认后执行全部修改并完成验收。",
                "经评审同意后开始部署，现已全部通过。",
                "本轮已验证旧方案是否可行，结论不可行并已完成上线。",
                "经确认同意后开始切流，现已恢复。",
                "已讨论了要不要一起加缓存，结论暂不引入。",
            ):
                n_res = evaluate_stop_consistency_gate(
                    response_text=narrative_txt, own_waiting_count=0, peer_waiting_count=0, report_scope="self"
                )
                self.assertEqual(n_res["decision"], "allow", f"False-positive on {narrative_txt!r}: {n_res}")
                self.assertEqual(n_res["action"], "allow", f"Phantom auto_register on {narrative_txt!r}: {n_res}")

    def test_native_message_cursor_bridge_and_hook_bleed_audit(self) -> None:
        from diffquorum.plan_lock import audit_launch_args_for_hook_bleed
        from diffquorum.wake_gates import (
            MAX_NATIVE_EVENT_WAKE_AGE_SECONDS,
            NATIVE_EVENT_DEBOUNCE_SECONDS,
            scan_native_message_events_cursor,
        )

        self.assertEqual(NATIVE_EVENT_DEBOUNCE_SECONDS, 5.5)
        self.assertEqual(MAX_NATIVE_EVENT_WAKE_AGE_SECONDS, 86400.0)
        seats = {"lead", "worker_a", "worker_b"}

        # 1) Invalid numeric parameters fail closed
        with self.assertRaises(ValueError):
            scan_native_message_events_cursor([], seat_registry=seats, debounce_sec=-1.0)
        with self.assertRaises(ValueError):
            scan_native_message_events_cursor([], seat_registry=seats, max_age_sec=0.0)

        # 2) Mixed stream: non-target event, silent event, self-send, unknown seat, expired (>24h),
        #    consumed by newer turn, orthogonal report-no-reply (survives 6.3h modal block!), and burst debounce
        now_ep = 100000.0
        events = [
            {"seq": 10, "event": "TICKET_CREATED", "ts_epoch": now_ep - 500},
            {"seq": 11, "event": "NATIVE_SEND_MESSAGE", "from_seat": "worker_a", "to_seat": "lead", "is_silent": True, "ts_epoch": now_ep - 400},
            {"seq": 12, "event": "NATIVE_SEND_MESSAGE", "from_seat": "lead", "to_seat": "lead", "is_silent": False, "ts_epoch": now_ep - 300},
            {"seq": 13, "event": "NATIVE_SEND_MESSAGE", "from_seat": "worker_a", "to_seat": "ghost_seat", "is_silent": False, "ts_epoch": now_ep - 250},
            {"seq": 14, "event": "NATIVE_SEND_MESSAGE", "from_seat": "worker_a", "to_seat": "lead", "is_silent": False, "ts_epoch": now_ep - 90000},
            {"seq": 15, "event": "NATIVE_SEND_MESSAGE", "from_seat": "worker_a", "to_seat": "worker_b", "is_silent": False, "ts_epoch": now_ep - 200},
            # Overnight 6.3h report-no-reply event (overrides is_silent=True and survives 24h window!)
            {"seq": 16, "event": "NATIVE_SEND_MESSAGE", "from_seat": "worker_b", "to_seat": "lead", "is_silent": True, "is_report_no_reply": True, "ts_epoch": now_ep - 22680},
            # Fresh event still within 5.5s debounce window for worker_a
            {"seq": 17, "event": "NATIVE_SEND_MESSAGE", "from_seat": "lead", "to_seat": "worker_a", "is_silent": False, "ts_epoch": now_ep - 2.0},
        ]
        res1 = scan_native_message_events_cursor(
            events,
            seat_registry=seats,
            cursor_seq=9,
            now_ts=now_ep,
            recipient_last_active_ts={"worker_b": now_ep - 50.0},
        )
        # seq 10..15 all resolved (10 non-target, 11 silent, 12 self, 13 unknown, 14 expired, 15 consumed); cursor stops before 16
        self.assertEqual(res1["next_cursor_seq"], 15)
        self.assertEqual(res1["consumed_seqs"], [15])
        self.assertEqual(res1["skipped_seqs"], [11, 12, 13, 14])
        self.assertIn("lead", res1["ready_by_seat"])
        self.assertEqual([e["seq"] for e in res1["ready_by_seat"]["lead"]], [16])
        self.assertTrue(res1["ready_by_seat"]["lead"][0]["is_report_no_reply"])
        self.assertEqual(res1["pending_debounce_seats"], ["worker_a"])

        # After lead wakes seq 16 and 6 seconds pass so seq 17 settles, worker_a becomes ready and cursor advances to 16
        res2 = scan_native_message_events_cursor(
            events,
            seat_registry=seats,
            cursor_seq=res1["next_cursor_seq"],
            woken_seqs={"16": now_ep},
            now_ts=now_ep + 6.0,
        )
        self.assertEqual(res2["next_cursor_seq"], 16)
        self.assertEqual([e["seq"] for e in res2["ready_by_seat"]["worker_a"]], [17])
        self.assertEqual(res2["pending_debounce_seats"], [])

        # Once seq 17 is woken too, cursor reaches 17 and nothing remains pending
        res3 = scan_native_message_events_cursor(
            events,
            seat_registry=seats,
            cursor_seq=res2["next_cursor_seq"],
            woken_seqs={16, 17},
            now_ts=now_ep + 7.0,
        )
        self.assertEqual(res3["next_cursor_seq"], 17)
        self.assertEqual(res3["ready_by_seat"], {})

        # Far-future corrupted timestamp (>300s ahead) is skipped cleanly instead of pinning next_cursor_seq
        res_fut = scan_native_message_events_cursor(
            [{"seq": 18, "event": "NATIVE_SEND_MESSAGE", "from_seat": "lead", "to_seat": "worker_a", "ts_epoch": now_ep + 9999.0}],
            seat_registry=seats,
            cursor_seq=17,
            now_ts=now_ep,
        )
        self.assertEqual(res_fut["next_cursor_seq"], 18)
        self.assertEqual(res_fut["skipped_seqs"], [18])
        self.assertEqual(res_fut["pending_debounce_seats"], [])

        # Unread sender override prevents false consumption even if recipient had activity after ev_ts
        from datetime import datetime, timezone

        ev_iso = "2026-11-27T01:00:00Z"
        ev_ep = datetime(2026, 11, 27, 1, 0, 0, tzinfo=timezone.utc).timestamp()
        res_unread = scan_native_message_events_cursor(
            [{"seq": 20, "event": "NATIVE_SEND_MESSAGE", "from_seat": "worker_a", "to_seat": "worker_b", "ts": ev_iso}],
            seat_registry={"worker_b": {}},
            cursor_seq=0,
            now_ts=ev_ep + 120.0,
            recipient_last_active_ts={"worker_b": ev_ep + 60.0},
            recipient_unread_senders={"worker_b": {"worker_a"}},
        )
        self.assertIn("worker_b", res_unread["ready_by_seat"])

        # 3) Cross-workspace --add-dir hook-bleed auditor
        with tempfile.TemporaryDirectory() as tmp:
            troot = pathlib.Path(tmp)
            own_ws = troot / "seat-alpha"
            peer_ws = troot / "seat-beta"
            ext_hook_dir = troot / "shared-tools"
            clean_data_dir = troot / "clean-data"
            for d in (own_ws, peer_ws, ext_hook_dir / ".agents", clean_data_dir):
                d.mkdir(parents=True, exist_ok=True)
            (ext_hook_dir / ".agents" / "hooks.json").write_text('{"g":{"enabled":true}}', encoding="utf-8")

            ok_res = audit_launch_args_for_hook_bleed(
                ["agent-cli", "--add-dir", str(own_ws), f"--add-dir={clean_data_dir}"],
                own_workspace=own_ws,
                peer_workspaces=[peer_ws],
            )
            self.assertTrue(ok_res["ok"], ok_res)

            peer_res = audit_launch_args_for_hook_bleed(
                ["agent-cli", "--add-dir", str(peer_ws)],
                own_workspace=own_ws,
                peer_workspaces=[peer_ws],
            )
            self.assertFalse(peer_res["ok"])
            self.assertEqual(peer_res["violations"][0]["code"], "cross_workspace_peer_mount")

            ext_res = audit_launch_args_for_hook_bleed(
                ["agent-cli", f"--additional-dir={ext_hook_dir}"],
                own_workspace=own_ws,
                peer_workspaces=[peer_ws],
            )
            self.assertFalse(ext_res["ok"])
            self.assertEqual(ext_res["violations"][0]["code"], "external_hook_bearing_dir")

            bad_flag = audit_launch_args_for_hook_bleed(
                ["agent-cli", "--add-dir", "--other-flag", "--add-dir="],
                own_workspace=own_ws,
                peer_workspaces=[peer_ws],
            )
            self.assertFalse(bad_flag["ok"])
            self.assertEqual(bad_flag["violation_count"], 2)

    def test_global_send_message_dedup_and_role_aware_hook_audit(self) -> None:
        from diffquorum.plan_lock import audit_seat_hook_contract, has_send_message_pretool_hook
        from diffquorum.wake_gates import classify_native_message_flags, should_dedup_native_message_event

        # 1) Pure boolean leading-prefix classification
        self.assertEqual(classify_native_message_flags(""), (False, False))
        self.assertEqual(classify_native_message_flags("Hello peer"), (False, False))
        self.assertEqual(classify_native_message_flags("【INFO-SYNC】status snapshot"), (True, False))
        self.assertEqual(classify_native_message_flags("【REPORT-NO-REPLY】done\nbody 【INFO-SYNC】"), (False, True))

        # 2) Cross-hook 2.0s dedup helper
        recent = [
            "not-a-dict",
            {"seq": 9, "event": "TICKET_UPDATE", "from_conv_id": "c1", "recipient": "c2"},
            {
                "seq": 10,
                "event": "NATIVE_SEND_MESSAGE",
                "from_conv_id": "c1",
                "recipient": "c2",
                "msg_sha256_12": "abcdef123456",
                "msg_len": 42,
                "ts_epoch": 1700000100.0,
            },
        ]
        self.assertEqual(
            should_dedup_native_message_event(
                recent, from_conv_id="c1", recipient="c2", msg_sha256_12="abcdef123456", msg_len=42, now_ts=1700000101.5
            ),
            10,
        )
        self.assertIsNone(
            should_dedup_native_message_event(
                recent, from_conv_id="c1", recipient="c2", msg_sha256_12="abcdef123456", msg_len=42, now_ts=1700000105.0
            )
        )
        self.assertIsNone(
            should_dedup_native_message_event(
                recent, from_conv_id="c1", recipient="c3", msg_sha256_12="abcdef123456", msg_len=42, now_ts=1700000101.0
            )
        )
        with self.assertRaises(ValueError):
            should_dedup_native_message_event(
                recent, from_conv_id="c1", recipient="c2", msg_sha256_12="a", msg_len=1, now_ts=1.0, window_sec=-1.0
            )
        with self.assertRaises(ValueError):
            should_dedup_native_message_event(
                recent, from_conv_id="c1", recipient="c2", msg_sha256_12="a", msg_len=1, now_ts=float("nan")
            )

        # 3) Global PreToolUse(send_message) redline: NEVER match write_file/edit_file/run_command
        good_global = {
            "pending-sync": {
                "enabled": True,
                "PreInvocation": [{"type": "command", "command": "python3 /opt/pending-hook.py", "timeout": 5}],
                "Stop": [{"type": "command", "command": "python3 /opt/pending-hook.py", "timeout": 5}],
                "PreToolUse": [
                    {
                        "matcher": "send_message",
                        "hooks": [{"type": "command", "command": "python3 /opt/pending-hook.py", "timeout": 5}],
                    }
                ],
            }
        }
        self.assertTrue(has_send_message_pretool_hook(good_global))
        self.assertFalse(has_send_message_pretool_hook("bad"))
        self.assertFalse(
            has_send_message_pretool_hook(
                {
                    "disabled": {"enabled": False, "PreToolUse": [{"matcher": "send_message", "hooks": [{"command": "python3 /opt/pending-hook.py"}]}]},
                    "empty_matcher": {"enabled": True, "PreToolUse": [{"matcher": "", "hooks": [{"command": "python3 /opt/pending-hook.py"}]}]},
                }
            )
        )
        # Regex-invalid matcher falls back safely to pipe split; wildcard matcher fails closed
        bad_regex_global = {
            "sync": {
                "enabled": True,
                "PreToolUse": [{"matcher": "[send_message|send_message", "hooks": [{"command": "python3 /opt/pending-hook.py"}]}],
            }
        }
        self.assertTrue(has_send_message_pretool_hook(bad_regex_global))
        wildcard_global = {
            "sync": {
                "enabled": True,
                "PreInvocation": [{"command": "python3 /opt/pending-hook.py"}],
                "Stop": [{"command": "python3 /opt/pending-hook.py"}],
                "PreToolUse": [{"matcher": ".*", "hooks": [{"command": "python3 /opt/pending-hook.py"}]}],
            }
        }
        self.assertFalse(has_send_message_pretool_hook(wildcard_global))

        # 4) Role-aware seat hook contract auditor across all 4 profiles
        hub_local = {
            "hub": {
                "enabled": True,
                "PreInvocation": [{"command": "python3 ./guard.py"}],
                "PreToolUse": [{"matcher": "send_message", "hooks": [{"command": "python3 ./guard.py"}]}],
            }
        }
        iso_local = {
            "iso": {
                "enabled": True,
                "PreToolUse": [{"matcher": "write_file", "hooks": [{"command": "python3 ./isolated_guard.py"}]}],
            }
        }
        clean_local = {
            "clean": {
                "enabled": True,
                "PreToolUse": [
                    {"matcher": "send_message", "hooks": [{"command": "python3 ./guard.py"}]},
                    {"matcher": "write_file", "hooks": [{"command": "python3 ./cleanroom.py"}]},
                ],
            }
        }
        self.assertTrue(
            audit_seat_hook_contract(
                role_profile="platform_hub",
                local_hooks_doc=hub_local,
                global_hooks_doc=good_global,
                expected_local_markers=("guard.py",),
            )["ok"]
        )
        self.assertTrue(
            audit_seat_hook_contract(
                role_profile="isolated_guard",
                local_hooks_doc=iso_local,
                global_hooks_doc=good_global,
                expected_local_markers=("isolated_guard.py",),
            )["ok"]
        )
        self.assertTrue(
            audit_seat_hook_contract(
                role_profile="multidir_global_hook",
                local_hooks_doc=None,
                global_hooks_doc=good_global,
            )["ok"]
        )
        self.assertTrue(
            audit_seat_hook_contract(
                role_profile="cleanroom_line",
                local_hooks_doc=clean_local,
                global_hooks_doc=good_global,
                expected_local_markers=("guard.py", "cleanroom.py"),
            )["ok"]
        )

        # Negative cases: unknown role, empty expected_local_markers, PreInvocation-only without global send_message, disabled hook, broken schema
        with self.assertRaises(ValueError):
            audit_seat_hook_contract(role_profile="invalid_role", local_hooks_doc=None, global_hooks_doc=good_global)
        for strict_role, doc_sample in (
            ("platform_hub", hub_local),
            ("isolated_guard", iso_local),
            ("cleanroom_line", clean_local),
        ):
            res_empty = audit_seat_hook_contract(
                role_profile=strict_role,
                local_hooks_doc=doc_sample,
                global_hooks_doc=good_global,
                expected_local_markers=(),
            )
            self.assertFalse(res_empty["ok"], f"{strict_role} must fail closed when expected_local_markers is empty")
            self.assertIn("missing_expected_local_markers", res_empty["issues"])
        pre_only_local = {"hub": {"enabled": True, "PreInvocation": [{"command": "python3 ./guard.py"}]}}
        g_no_send = {
            "pending-sync": {
                "enabled": True,
                "PreInvocation": [{"command": "python3 /opt/pending-hook.py"}],
                "Stop": [{"command": "python3 /opt/pending-hook.py"}],
            }
        }
        res_no_emit = audit_seat_hook_contract(
            role_profile="platform_hub",
            local_hooks_doc=pre_only_local,
            global_hooks_doc=g_no_send,
            expected_local_markers=("guard.py",),
        )
        self.assertFalse(res_no_emit["ok"])
        self.assertFalse(res_no_emit["send_message_emitter_ready"])
        self.assertIn("missing_send_message_emitter", res_no_emit["issues"])
        disabled_local = {"hub": {"enabled": False, "PreToolUse": [{"matcher": "send_message", "hooks": [{"command": "python3 ./guard.py"}]}]}}
        self.assertFalse(
            audit_seat_hook_contract(
                role_profile="platform_hub",
                local_hooks_doc=disabled_local,
                global_hooks_doc=good_global,
                expected_local_markers=("guard.py",),
            )["ok"]
        )
        bad_local = {"iso": {"SessionStart": [{"matcher": ".*", "hooks": [{"command": "python3 ./isolated_guard.py"}]}]}}
        self.assertFalse(
            audit_seat_hook_contract(
                role_profile="multidir_global_hook",
                local_hooks_doc=bad_local,
                global_hooks_doc=wildcard_global,
            )["ok"]
        )
        self.assertFalse(
            audit_seat_hook_contract(
                role_profile="isolated_guard",
                local_hooks_doc=None,
                global_hooks_doc=wildcard_global,
                expected_local_markers=("isolated_guard.py",),
            )["ok"]
        )
        self.assertFalse(
            audit_seat_hook_contract(
                role_profile="cleanroom_line",
                local_hooks_doc=hub_local,
                global_hooks_doc=good_global,
                expected_local_markers=("guard.py", "cleanroom.py"),
            )["ok"]
        )

    def test_unmapped_anti_lockout_atomic_rebind_and_one_way_guest_dispatch(self) -> None:
        from diffquorum.plan_lock import (
            evaluate_one_way_guest_dispatch,
            evaluate_unmapped_workspace_write_policy,
            plan_atomic_seat_uuid_rebind,
        )

        # 1) Unmapped top-level session with explicit own cwd downgrades hard deny -> ask (NEVER allow)
        r_ask = evaluate_unmapped_workspace_write_policy(
            seat="unmapped",
            session_cwd="/work/line-a",
            target_path="/work/line-a/notes.md",
            cwd_owner_seat="line-a",
            target_owner_seat="line-a",
            sealed_seats=("vault-seat",),
        )
        self.assertEqual(r_ask["decision"], "ask")
        self.assertEqual(r_ask["code"], "unmapped_own_workspace_ask")

        # Mapped own-workspace allows; mapped cross-seat denies
        self.assertEqual(
            evaluate_unmapped_workspace_write_policy(
                seat="line-a",
                session_cwd="/work/line-a",
                target_path="/work/line-a/notes.md",
                cwd_owner_seat="line-a",
                target_owner_seat="line-a",
            )["decision"],
            "allow",
        )
        self.assertEqual(
            evaluate_unmapped_workspace_write_policy(
                seat="line-a",
                session_cwd="/work/line-a",
                target_path="/work/line-b/notes.md",
                cwd_owner_seat="line-a",
                target_owner_seat="line-b",
            )["decision"],
            "deny",
        )

        # Fail-closed hard deny: empty seat, subagent, missing cwd, cross-seat, sealed seat, cred, bus, sealed path
        for bad_kw in (
            {"seat": "", "session_cwd": "/work/line-a", "target_path": "/work/line-a/a.md", "cwd_owner_seat": "line-a", "target_owner_seat": "line-a"},
            {"seat": "unmapped", "session_cwd": "/work/line-a", "target_path": "/work/line-a/a.md", "cwd_owner_seat": "line-a", "target_owner_seat": "line-a", "is_subagent": True},
            {"seat": "unmapped", "session_cwd": "", "target_path": "/work/line-a/a.md", "cwd_owner_seat": "line-a", "target_owner_seat": "line-a"},
            {"seat": "unmapped", "session_cwd": "/work/line-a", "target_path": "/work/line-b/a.md", "cwd_owner_seat": "line-a", "target_owner_seat": "line-b"},
            {"seat": "unmapped", "session_cwd": "/work/vault-seat", "target_path": "/work/vault-seat/a.md", "cwd_owner_seat": "vault-seat", "target_owner_seat": "vault-seat", "sealed_seats": ("vault-seat",)},
            {"seat": "unmapped", "session_cwd": "/work/line-a", "target_path": "/work/creds/key.pem", "cwd_owner_seat": "line-a", "target_owner_seat": "line-a", "is_sensitive_cred": True},
            {"seat": "unmapped", "session_cwd": "/work/line-a", "target_path": "/work/.bus/env", "cwd_owner_seat": "line-a", "target_owner_seat": "line-a", "is_bus_path": True},
            {"seat": "unmapped", "session_cwd": "/work/line-a", "target_path": "/work/sealed/x", "cwd_owner_seat": "line-a", "target_owner_seat": "line-a", "is_sealed_path": True},
        ):
            self.assertEqual(evaluate_unmapped_workspace_write_policy(**bad_kw)["decision"], "deny", f"Must hard-deny {bad_kw}")

        # 2) Atomic seat UUID rebind planner (validates UUID, blocks guest/system seats & duplicate cross-seat UUIDs, clears on force_reassign)
        uid_a = "-".join(("11111111", "1111", "4111", "8111", "111111111111"))
        uid_b = "-".join(("22222222", "2222", "4222", "8222", "222222222222"))
        uid_c = "-".join(("33333333", "3333", "4333", "8333", "333333333333"))
        sample_env = (
            "# Fleet UUID registry\n"
            f"SEAT_A_CONV_ID={uid_a}\n"
            f"SEAT_A_LEGACY_ID={uid_a}\n"
            f"export SEAT_B_CONV_ID={uid_b}\n"
        )
        key_map = {
            "SEAT_A_CONV_ID": "seat-a",
            "SEAT_A_LEGACY_ID": "seat-a",
            "SEAT_B_CONV_ID": "seat-b",
        }
        for bad_seat in ("guest-lab", "Guest-Lab", "UNMAPPED", "SYSTEM-WATCHER"):
            self.assertFalse(
                plan_atomic_seat_uuid_rebind(
                    env_text=sample_env,
                    seat=bad_seat,
                    new_uuid=uid_c,
                    seat_keys=("SEAT_A_CONV_ID",),
                    key_to_seat=key_map,
                )["ok"],
                f"Must reject reserved identity regardless of case: {bad_seat!r}",
            )
        self.assertFalse(
            plan_atomic_seat_uuid_rebind(
                env_text=sample_env,
                seat="seat-a",
                new_uuid="not-a-uuid",
                seat_keys=("SEAT_A_CONV_ID",),
                key_to_seat=key_map,
            )["ok"]
        )
        self.assertFalse(
            plan_atomic_seat_uuid_rebind(
                env_text=sample_env,
                seat="seat-a",
                new_uuid=uid_c,
                seat_keys=(),
                key_to_seat=key_map,
            )["ok"]
        )
        dup_blocked = plan_atomic_seat_uuid_rebind(
            env_text=sample_env,
            seat="seat-a",
            new_uuid=uid_b,
            seat_keys=("SEAT_A_CONV_ID", "SEAT_A_LEGACY_ID"),
            key_to_seat=key_map,
        )
        self.assertFalse(dup_blocked["ok"])
        self.assertEqual(dup_blocked["error"], "duplicate_cross_seat_uuid")

        # Rebind seat-a cleanly to fresh UUID + inserts missing alias key while preserving comment & seat-b
        ok_plan = plan_atomic_seat_uuid_rebind(
            env_text=sample_env,
            seat="seat-a",
            new_uuid=uid_c,
            seat_keys=("SEAT_A_CONV_ID", "SEAT_A_LEGACY_ID", "SEAT_A_EXTRA_ID"),
            key_to_seat=key_map,
        )
        self.assertTrue(ok_plan["ok"], ok_plan)
        self.assertIn("# Fleet UUID registry", ok_plan["rendered_env"])
        self.assertIn(f"SEAT_A_CONV_ID={uid_c}", ok_plan["rendered_env"])
        self.assertIn(f"SEAT_A_LEGACY_ID={uid_c}", ok_plan["rendered_env"])
        self.assertIn(f"SEAT_A_EXTRA_ID={uid_c}", ok_plan["rendered_env"])
        self.assertIn(f"export SEAT_B_CONV_ID={uid_b}", ok_plan["rendered_env"])

        # force_reassign clears old conflicting seat key atomically so zero duplicate UUID remains
        force_plan = plan_atomic_seat_uuid_rebind(
            env_text=sample_env,
            seat="seat-a",
            new_uuid=uid_b,
            seat_keys=("SEAT_A_CONV_ID", "SEAT_A_LEGACY_ID"),
            key_to_seat=key_map,
            force_reassign=True,
        )
        self.assertTrue(force_plan["ok"], force_plan)
        self.assertEqual(force_plan["cleared_conflict_keys"], ["SEAT_B_CONV_ID"])
        self.assertIn("SEAT_B_CONV_ID=\n", force_plan["rendered_env"])

        # 3) One-way guest dispatch gate (blocks P0, blocks approval anchor, enforces 3/300s sliding window)
        with self.assertRaises(ValueError):
            evaluate_one_way_guest_dispatch(sender="guest-lab", priority="P1", recent_dispatch_epochs=[], now_ts=float("nan"))
        with self.assertRaises(ValueError):
            evaluate_one_way_guest_dispatch(sender="guest-lab", priority="P1", recent_dispatch_epochs=[], now_ts=1000.0, max_per_window=0)

        self.assertEqual(
            evaluate_one_way_guest_dispatch(sender="unknown-guest", priority="P1", recent_dispatch_epochs=[], now_ts=1000.0)["code"],
            "unrecognized_guest_sender",
        )
        self.assertEqual(
            evaluate_one_way_guest_dispatch(
                sender="guest-lab", priority="P1", recent_dispatch_epochs=[], now_ts=1000.0, has_approval_anchor=True
            )["code"],
            "guest_approval_anchor_forbidden",
        )
        self.assertEqual(
            evaluate_one_way_guest_dispatch(sender="guest-lab", priority="P0", recent_dispatch_epochs=[], now_ts=1000.0)["code"],
            "guest_priority_forbidden",
        )
        g_ok = evaluate_one_way_guest_dispatch(
            sender="guest-lab", priority="P2", recent_dispatch_epochs=[500.0, 900.0, 950.0], now_ts=1000.0
        )
        self.assertTrue(g_ok["ok"], g_ok)
        self.assertTrue(g_ok["one_way_guest"])
        self.assertEqual(g_ok["from_conv_id"], "")
        self.assertTrue(g_ok["receipt_notified_to_sender"])
        self.assertEqual(g_ok["recent_count"], 2)
        self.assertEqual(g_ok["remaining_in_window"], 0)

        g_lim = evaluate_one_way_guest_dispatch(
            sender="guest-lab", priority="P1", recent_dispatch_epochs=[800.0, 900.0, 950.0], now_ts=1000.0
        )
        self.assertFalse(g_lim["ok"])
        self.assertEqual(g_lim["code"], "GUEST_DISPATCH_RATE_LIMITED")

    def test_40_sentence0_approval_critique_and_doc_sync_gate(self) -> None:
        from diffquorum.governance import evaluate_doc_sync_gate
        from diffquorum.wake_gates import is_explicit_approval_text

        # 1) Leading standalone Approve. with trailing constructive critique passes; revocations & partial scope fail closed
        self.assertTrue(
            is_explicit_approval_text("Approve. 但是这里还有一个部署漂移问题需要一并补齐。")
        )
        self.assertTrue(is_explicit_approval_text("approve 。完了以后再核对两个巡检状态"))
        self.assertTrue(
            is_explicit_approval_text("Approve，但有一个问题：为什么边缘节点没有权限呢？这个不存在风险吧？")
        )
        self.assertTrue(is_explicit_approval_text("Approve；顺便查一下网关日志。"))
        self.assertTrue(is_explicit_approval_text("Approve, but why did the worker lack permissions?"))
        self.assertFalse(is_explicit_approval_text("Approve. 但是先别做。"))
        self.assertFalse(is_explicit_approval_text("Approve. 只批第1项。"))
        self.assertFalse(is_explicit_approval_text("Approve，但只批第一项。"))
        self.assertFalse(is_explicit_approval_text("Approve，如果测试过了再继续。"))
        self.assertFalse(is_explicit_approval_text("Approve？这个还没确认吧"))
        self.assertFalse(is_explicit_approval_text("Approve，是不是还要再改一下代码？"))
        self.assertFalse(is_explicit_approval_text("Approve. However, pause deployment until tomorrow."))

        # 2) Anti-doc-drift gate catches missing doc updates and undocumented pitfall IDs
        drift = evaluate_doc_sync_gate(["src/diffquorum/wake_gates.py"])
        self.assertFalse(drift["ok"], drift)
        self.assertTrue(any("doc_drift" in i for i in drift["issues"]))

        missing_pf = evaluate_doc_sync_gate(
            ["src/diffquorum/wake_gates.py", "docs/PITFALLS_AND_FIXES.md"],
            added_pitfall_ids={"PF-999"},
            pitfall_ledger_text="## 33. Doc Sync Gate\n",
        )
        self.assertFalse(missing_pf["ok"], missing_pf)
        self.assertIn("PF-999", missing_pf["missing_pitfall_ids"])

        synced = evaluate_doc_sync_gate(
            ["src/diffquorum/wake_gates.py", "docs/PITFALLS_AND_FIXES.md", "README.md", "CHANGELOG.md"],
            added_pitfall_ids={"PF-055"},
            pitfall_ledger_text="PF-055 documented\n",
        )
        self.assertTrue(synced["ok"], synced)

    def test_41_v030_peer_gate_topology_handoff_and_retrospective(self) -> None:
        from diffquorum.policy import (
            evaluate_host_project_lead_topology,
            evaluate_peer_equality_and_release_gate,
            list_decision_retrospectives,
            open_decision_retrospective,
            review_decision_retrospective,
            validate_scoped_handoff,
        )

        # 1) peer-gate-check: daily peer equality vs release-only safety gatekeeper
        daily_ok = evaluate_peer_equality_and_release_gate(action="daily_coding", actor_seat="worker-a")
        self.assertTrue(daily_ok["ok"])
        self.assertFalse(daily_ok["requires_coordinator_approval"])
        daily_blk = evaluate_peer_equality_and_release_gate(
            action="experiment", actor_seat="worker-a", coordinator_block_requested=True
        )
        self.assertFalse(daily_blk["ok"])
        rel_bad = evaluate_peer_equality_and_release_gate(action="production_release", actor_seat="worker-a")
        self.assertFalse(rel_bad["ok"])
        rel_ok = evaluate_peer_equality_and_release_gate(
            action="production_release", actor_seat="worker-a", release_gatekeeper_seat="domain-lead-1"
        )
        self.assertTrue(rel_ok["ok"])
        self.assertTrue(rel_ok["requires_release_gatekeeper"])
        with self.assertRaises(ValueError):
            evaluate_peer_equality_and_release_gate(action="unknown_action", actor_seat="worker-a")

        # 2) topology-check: forbid cross-domain proxy on multi-project non-hub hosts
        bad_top = evaluate_host_project_lead_topology(
            host_id="node-b",
            independent_projects=["domain-a", "domain-b"],
            active_host_proxy_seat="00-node-b-proxy",
            direct_project_leads=["lead-a", "lead-b"],
        )
        self.assertFalse(bad_top["ok"])
        self.assertTrue(any("cross_project_proxy_forbidden" in x for x in bad_top["issues"]))
        good_top = evaluate_host_project_lead_topology(
            host_id="node-b",
            independent_projects=["domain-a", "domain-b"],
            active_host_proxy_seat="00-node-b-proxy",
            retired_proxy_seats=["00-node-b-proxy"],
            direct_project_leads=["lead-a", "lead-b"],
        )
        self.assertTrue(good_top["ok"])
        self.assertEqual(good_top["mode"], "direct_project_leads")

        # 3) handoff-check: 5-element sliced packet passes; raw transcript dumps fail closed
        valid_pkt = {
            "schema": "diffquorum-scoped-handoff/v1",
            "goal": "Implement deterministic release checklist across domain leads",
            "owner_lead": "domain-lead-1",
            "ssot_pointers": ["docs/ARCHITECTURE.md", "CHANGELOG.md"],
            "hard_guardrails": ["zero-delete", "no-secret-leak"],
            "approval_anchor": {
                "conv_id": "-".join(("11111111", "1111", "4111", "8111", "111111111111")),
                "step_index": 42,
                "timestamp": "2026-11-29T12:00:00Z",
            },
        }
        self.assertTrue(validate_scoped_handoff(valid_pkt, require_approval=True)["ok"])
        dump_pkt = dict(valid_pkt, goal="Dump <USER_REQUEST> raw transcript.jsonl log here")
        dump_res = validate_scoped_handoff(dump_pkt)
        self.assertFalse(dump_res["ok"])
        self.assertIn("raw_transcript_dump_forbidden", dump_res["issues"])
        # UTF-8 byte cap (>4096 bytes even if <4096 chars), escaped-quote transcript dump, Windows literal paths & U+2028
        utf8_big = dict(valid_pkt, ssot_pointers=["中" * 1500])
        self.assertTrue(any("payload_too_large" in i for i in validate_scoped_handoff(utf8_big)["issues"]))
        cr_many = dict(valid_pkt, ssot_pointers=["a" + "\r" * 45 + "b"])
        self.assertTrue(any("too_many_lines" in i for i in validate_scoped_handoff(cr_many)["issues"]))
        u2028_many = dict(valid_pkt, ssot_pointers=["a" + "\u2028" * 45 + "b"])
        self.assertTrue(any("too_many_lines" in i for i in validate_scoped_handoff(u2028_many)["issues"]))
        escaped_dump = dict(valid_pkt, goal='Pasted {"tool_calls": [], "truncated_fields": []} snippet')
        self.assertIn("raw_transcript_dump_forbidden", validate_scoped_handoff(escaped_dump)["issues"])
        win_paths = dict(valid_pkt, ssot_pointers=[r"C:\new\release\notes\r1\n2" * 5])
        self.assertTrue(validate_scoped_handoff(win_paths)["ok"])

        # 4) retrospective protocol: RIGHT -> SFT only; WRONG -> SFT + contrastive DPO + crash-retry/symlink/auto-ID guards
        with tempfile.TemporaryDirectory() as td:
            ldir = pathlib.Path(td) / "retro"
            o1 = open_decision_retrospective(
                ldir, title="Use direct domain leads", proposal="Retire host proxy and connect hub directly to leads", domain="topology", dec_id="DEC-001"
            )
            self.assertTrue(o1["ok"])
            r1 = review_decision_retrospective(ldir, dec_id="DEC-001", verdict="RIGHT", retrospective="Eliminated relay context bleed")
            self.assertTrue(r1["sft_exported"] and not r1["dpo_exported"])
            # Re-reviewing an already closed decision MUST fail closed (no duplicate/contradictory training samples)
            with self.assertRaises(ValueError):
                review_decision_retrospective(ldir, dec_id="DEC-001", verdict="WRONG", retrospective="Duplicate attempt", correct_way="Other")

            o2 = open_decision_retrospective(
                ldir, title="Use unquoted =session in zsh", proposal="Pass shlex.quote('=sess') directly to zsh", domain="shell", dec_id="DEC-002"
            )
            self.assertTrue(o2["ok"])
            r2 = review_decision_retrospective(
                ldir,
                dec_id="DEC-002",
                verdict="WRONG",
                correct_way="Wrap exact tmux targets in literal single quotes '=sess'",
                retrospective="zsh EQUALS option expanded unquoted =sess into command path lookup",
            )
            self.assertTrue(r2["sft_exported"] and r2["dpo_exported"])
            dpo_lines = (ldir / "dpo_contrast.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(dpo_lines), 1)
            dpo_obj = json.loads(dpo_lines[0])
            self.assertIn("literal single quotes", dpo_obj["chosen"])
            self.assertIn("shlex.quote", dpo_obj["rejected"])

            # Auto-ID collision avoidance when explicit custom DEC-YYYYMMDD-002 occupies slot
            import datetime as _dt
            today_tag = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d")
            ldir_auto = pathlib.Path(td) / "retro_auto"
            open_decision_retrospective(
                ldir_auto, title="Reserve slot 002", proposal="Pre-book explicit id", dec_id=f"DEC-{today_tag}-002"
            )
            auto_rec = open_decision_retrospective(ldir_auto, title="Auto assign next free slot", proposal="Skip occupied 002")
            self.assertEqual(auto_rec["decision"]["dec_id"], f"DEC-{today_tag}-003")

            # Symlink DPO pre-check MUST abort before mutating SFT (zero orphaned SFT export)
            ldir_sym = pathlib.Path(td) / "retro_sym"
            open_decision_retrospective(ldir_sym, title="Symlink DPO test", proposal="Initial proposal", dec_id="DEC-SYM")
            (ldir_sym / "dpo_contrast.jsonl").symlink_to(pathlib.Path(td) / "escape.jsonl")
            with self.assertRaises(ValueError):
                review_decision_retrospective(
                    ldir_sym, dec_id="DEC-SYM", verdict="WRONG", correct_way="Safe path", retrospective="Blocked symlink"
                )
            self.assertFalse((ldir_sym / "sft_train.jsonl").exists())

            # Crash-retry verdict conflict MUST fail closed
            ldir_crash = pathlib.Path(td) / "retro_crash"
            open_decision_retrospective(ldir_crash, title="Crash retry test", proposal="Initial proposal", dec_id="DEC-CR")
            (ldir_crash / "sft_train.jsonl").write_text(
                json.dumps({"dec_id": "DEC-CR", "verdict": "RIGHT", "messages": []}) + "\n", encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                review_decision_retrospective(
                    ldir_crash, dec_id="DEC-CR", verdict="WRONG", correct_way="Other way", retrospective="Conflicting retry"
                )

            ls = list_decision_retrospectives(ldir)
            self.assertEqual(ls["counts"], {"total": 2, "open": 0, "right": 1, "wrong": 1})

            # End-to-end CLI smoke across all 4 new commands
            p_pg = self.run_cli("peer-gate-check", "--action", "daily_coding", "--actor-seat", "worker-a")
            self.assertTrue(json.loads(p_pg.stdout.decode("utf-8"))["ok"])
            p_tp = self.run_cli(
                "topology-check", "--host", "node-b", "--project", "a", "--project", "b",
                "--direct-lead", "lead-a", "--direct-lead", "lead-b",
            )
            self.assertTrue(json.loads(p_tp.stdout.decode("utf-8"))["ok"])
            pkt_p = pathlib.Path(td) / "handoff.json"
            pkt_p.write_text(json.dumps(valid_pkt), encoding="utf-8")
            p_ho = self.run_cli("handoff-check", "--packet", str(pkt_p), "--require-approval")
            self.assertTrue(json.loads(p_ho.stdout.decode("utf-8"))["ok"])
            p_rl = self.run_cli("retrospective", "list", "--ledger-dir", str(ldir))
            self.assertEqual(json.loads(p_rl.stdout.decode("utf-8"))["counts"]["total"], 2)

    def test_evaluate_ticket_close_safety_anti_sweep_5_scenarios(self) -> None:
        from diffquorum.wake_gates import evaluate_ticket_close_safety

        # 1) Unread close rejected
        r_unread = evaluate_ticket_close_safety(
            title="Implement PLN-20261130-010 feature",
            body="Actionable handoff",
            current_status="PENDING",
            first_seen_epoch=None,
            now_epoch=100.0,
            resolution_summary="Completed PLN-20261130-010",
        )
        self.assertFalse(r_unread["ok"])
        self.assertIn("unread_ticket_close_rejected", r_unread["issues"])

        # Invalid force_read_ack rejected
        r_bad_ack = evaluate_ticket_close_safety(
            title="Implement PLN-20261130-010 feature",
            first_seen_epoch=None,
            now_epoch=100.0,
            force_read_ack="WrongAck",
        )
        self.assertFalse(r_bad_ack["ok"])
        self.assertIn("invalid_force_read_ack", r_bad_ack["issues"])

        # 2) <5s sweep on actionable PENDING ticket rejected
        r_sweep = evaluate_ticket_close_safety(
            title="Implement PLN-20261130-010 feature",
            current_status="PENDING",
            first_seen_epoch=98.0,
            now_epoch=100.0,
            resolution_summary="Completed PLN-20261130-010",
        )
        self.assertFalse(r_sweep["ok"])
        self.assertIn("pending_actionable_anti_sweep_rejected", r_sweep["issues"])

        # 3) Disjoint PLN IDs rejected even after IN_PROGRESS
        r_pln = evaluate_ticket_close_safety(
            title="Implement PLN-20261130-010 feature",
            current_status="IN_PROGRESS",
            history_statuses=("PENDING", "IN_PROGRESS"),
            first_seen_epoch=50.0,
            now_epoch=100.0,
            resolution_summary="Completed PLN-20261130-012",
        )
        self.assertFalse(r_pln["ok"])
        self.assertIn("disjoint_plan_id_mismatch", r_pln["issues"])

        # 4) No-reply notice closes immediately once read
        r_notice = evaluate_ticket_close_safety(
            title="[INFO-SYNC] Status sync",
            current_status="PENDING",
            first_seen_epoch=99.9,
            now_epoch=100.0,
            resolution_summary="Read",
        )
        self.assertTrue(r_notice["ok"])
        self.assertTrue(r_notice["is_no_reply_notice"])

        # 5) Valid IN_PROGRESS actionable ticket with matching PLN passes
        r_ok = evaluate_ticket_close_safety(
            title="Implement PLN-20261130-010 feature",
            current_status="IN_PROGRESS",
            history_statuses=("PENDING", "IN_PROGRESS"),
            first_seen_epoch=99.5,
            now_epoch=100.0,
            resolution_summary="Completed PLN-20261130-010 cleanly",
        )
        self.assertTrue(r_ok["ok"])
        self.assertTrue(r_ok["entered_working_state"])

        # Validation error branches
        for bad_kw in (
            {"now_epoch": True},
            {"first_seen_epoch": float("nan")},
            {"min_sweep_seconds": -1.0},
        ):
            with self.assertRaises(ValueError):
                evaluate_ticket_close_safety(title="Test", **bad_kw)

    def test_v040_deck_topologies_pipeline_wake_and_doctor_comms(self) -> None:
        import fcntl as _fcntl
        import os
        from diffquorum.deck_topologies import (
            CANONICAL_7_DECK_FAMILIES,
            VALID_DECK_TOPOLOGIES,
            audit_foundry_workspace_purity,
            build_default_deck_manifest,
            compute_deck_manifest_sha256,
            evaluate_pipeline_handoff,
            validate_deck_manifest,
            validate_foundry_gpu_lease,
        )
        from diffquorum.wake_gates import probe_watcher_daemon_provenance

        self.assertEqual(len(CANONICAL_7_DECK_FAMILIES), 7)
        self.assertEqual(len(VALID_DECK_TOPOLOGIES), 8)

        with tempfile.TemporaryDirectory() as td:
            troot = pathlib.Path(td)
            # 1) All 8 topologies + multi-deck bundle pass SHA-256 verification & CLI deck-check
            cases = [
                ("squad", "prod-squad", "ProductSquad", "alpha-lead", ["alpha-fe", "alpha-be"]),
                ("hub_spoke", "suite-hub", "SuiteHub", "hub-lead", ["spoke-a", "spoke-b"]),
                ("pipeline", "etl-pipe", "ETLPipe", "stage-1", ["stage-2", "stage-3"]),
                ("foundry", "model-foundry", "ModelFoundry", "foundry-lead", ["foundry-train"]),
                ("overwatch", "fleet-watch", "FleetWatch", "watch-lead", []),
                ("solo", "solo-bench", "SoloBench", "solo-craft", []),
                ("red_blue", "twin-arena", "TwinArena", "gen-red", ["crit-blue"]),
                ("vault", "cold-vault", "ColdVault", "sentinel-vault", []),
            ]
            built: list[dict] = []
            for topo, did, dlbl, lead, members in cases:
                m = build_default_deck_manifest(
                    topology=topo,
                    deck_id=did,
                    deck_label=dlbl,
                    lead_seat=lead,
                    member_seats=members,
                )
                self.assertTrue(validate_deck_manifest(m, verify_sha256=True, check_filesystem=False)["ok"])
                built.append(m)

            bundle = {
                "schema_version": "0.4.0",
                "bundle_id": "twin-and-vault",
                "family": "red_blue_vault",
                "decks": [built[-2], built[-1]],
            }
            bundle["manifest_sha256"] = compute_deck_manifest_sha256(bundle)
            bpath = troot / "bundle.json"
            bpath.write_text(json.dumps(bundle), encoding="utf-8")
            r_dk = self.run_cli("deck-check", "--manifest", str(bpath), "--verify-sha256")
            self.assertEqual(r_dk.returncode, 0, r_dk.stdout)

            # Tampered SHA-256 fails closed
            bad_m = dict(built[0], deck_label="Tampered")
            self.assertFalse(validate_deck_manifest(bad_m, verify_sha256=True)["ok"])

            # 2) Foundry commercial Web/SaaS impurity detection & monotonic GPU lease
            self.assertFalse(audit_foundry_workspace_purity("")["ok"])
            self.assertFalse(audit_foundry_workspace_purity(troot / "missing_foundry_dir")["ok"])
            dangling_ws = troot / "dangling_foundry_link"
            dangling_ws.symlink_to(troot / "nonexistent_target")
            self.assertFalse(audit_foundry_workspace_purity(dangling_ws)["ok"])

            f_ws = troot / "foundry_ws"
            f_ws.mkdir()
            (f_ws / "next.config.mjs").write_text("export default {}\n", encoding="utf-8")
            (f_ws / "package.json").write_text(json.dumps({"dependencies": [], "devDependencies": {"next": "15.0.0", "stripe": "16.0.0"}}), encoding="utf-8")
            pur = audit_foundry_workspace_purity(f_ws)
            self.assertFalse(pur["ok"])
            self.assertEqual(len(pur["violations"]), 3)

            f_ws_sym = troot / "foundry_ws_sym"
            f_ws_sym.mkdir()
            ext_pkg = troot / "external_pkg.json"
            ext_pkg.write_text("{}", encoding="utf-8")
            (f_ws_sym / "package.json").symlink_to(ext_pkg)
            pur_sym = audit_foundry_workspace_purity(f_ws_sym)
            self.assertFalse(pur_sym["ok"])
            self.assertTrue(any("symlinked_foundry_package_json" in v for v in pur_sym["violations"]))

            self.assertTrue(validate_foundry_gpu_lease({"holder_seat": "foundry-train", "lease_epoch": 3, "expires_at_epoch": 500.0}, now_epoch=100.0, previous_lease_epoch=2)["ok"])
            self.assertFalse(validate_foundry_gpu_lease({"holder_seat": "foundry-train", "lease_epoch": 2, "expires_at_epoch": 500.0}, now_epoch=100.0, previous_lease_epoch=2)["ok"])
            for nonfinite in (float("nan"), float("inf"), float("-inf")):
                nf_res = validate_foundry_gpu_lease({"holder_seat": "foundry-train", "lease_epoch": 3, "expires_at_epoch": nonfinite}, now_epoch=100.0, previous_lease_epoch=2)
                self.assertFalse(nf_res["ok"])
                self.assertIn("missing_or_nonfinite_gpu_lease_expiry", nf_res["issues"])
                with self.assertRaises(ValueError):
                    validate_foundry_gpu_lease({"holder_seat": "foundry-train", "lease_epoch": 3, "expires_at_epoch": 500.0}, now_epoch=nonfinite, previous_lease_epoch=2)

            # 3) Pipeline DAG stage relay & 1-hop bounce + CLI pipeline-check
            sha_ok = "b" * 64
            self.assertTrue(evaluate_pipeline_handoff(stages=["s1", "s2", "s3"], from_seat="s1", to_seat="s2", direction="forward", artifact_sha256=sha_ok)["ok"])
            padded_replay = evaluate_pipeline_handoff(
                stages=["s1", "s2", "s3"],
                from_seat="s1",
                to_seat="s2",
                direction="forward",
                artifact_sha256=f"  {sha_ok.upper()}\n",
                seen_stage_shas={sha_ok},
            )
            self.assertFalse(padded_replay["ok"])
            self.assertIn("duplicate_stale_artifact_sha256_replay", padded_replay["issues"])
            self.assertFalse(evaluate_pipeline_handoff(stages=["s1", "s2", "s3"], from_seat="s1", to_seat="s3", direction="forward", artifact_sha256=sha_ok)["ok"])
            self.assertFalse(evaluate_pipeline_handoff(stages=["s1", "s2", "s3"], from_seat="s1", to_seat="s0", direction="bounce", bounce_count=1)["ok"])
            self.assertTrue(evaluate_pipeline_handoff(stages=["s1", "s2", "s3"], from_seat="s2", to_seat="s1", direction="bounce", bounce_count=2, max_bounce_count=3)["ok"])
            self.assertFalse(evaluate_pipeline_handoff(stages=["s1", "s2", "s3"], from_seat="s2", to_seat="s1", direction="bounce", bounce_count=4, max_bounce_count=3)["ok"])
            self.assertFalse(evaluate_pipeline_handoff(stages=["s1", "s2", "s3"], from_seat="s2", to_seat="s1", direction="bounce", bounce_count=1, max_bounce_count=0)["ok"])
            self.assertFalse(evaluate_pipeline_handoff(stages=["s1", "s2", "s3"], from_seat="s2", to_seat="s1", direction="bounce", bounce_count=1, max_bounce_count=True)["ok"])
            r_pl = self.run_cli("pipeline-check", "--stages", "s1,s2,s3", "--from-seat", "s1", "--to-seat", "s2", "--direction", "forward", "--artifact-sha256", sha_ok)
            self.assertEqual(r_pl.returncode, 0, r_pl.stdout)

            # 4) dispatch --wake writes <400B wake envelope & .wake.json marker
            ws = troot / "dq_ws"
            self.assertEqual(self.run_cli("init", "--root", str(ws)).returncode, 0)
            r_dp = self.run_cli("dispatch", "--root", str(ws), "--from", "lead", "--to", "builder", "--summary", "Fast wake task", "--wake")
            self.assertEqual(r_dp.returncode, 0, r_dp.stdout)
            dp_doc = json.loads(r_dp.stdout.decode("utf-8"))
            self.assertTrue(dp_doc["wake_requested"])
            self.assertLess(dp_doc["pointer_bytes"], 400)
            self.assertTrue((ws / ".diffquorum" / "inbox" / "builder.wake.json").is_file())

            # 5) Live daemon provenance gate (doctor-comms): symlink to canonical script passes; unlinked file fails closed
            canon_watcher = troot / "canonical_watcher.py"
            canon_watcher.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            sym_watcher = troot / "edge-bus-watcher"
            sym_watcher.symlink_to(canon_watcher)
            rogue_watcher = troot / "legacy_watcher.py"
            rogue_watcher.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            lock_p = troot / "watcher.lock"
            state_p = troot / "watcher_state.json"
            state_p.write_text(json.dumps({"heartbeat_epoch": 990.0, "native_event_cursor_seq": 42}), encoding="utf-8")

            lfd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                _fcntl.flock(lfd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                os.write(lfd, json.dumps({"pid": os.getpid(), "script_realpath": os.path.realpath(str(canon_watcher))}).encode("utf-8"))

                ok_res = probe_watcher_daemon_provenance(
                    lock_path=lock_p,
                    state_path=state_p,
                    trusted_script_paths=[canon_watcher],
                    now_ts=1000.0,
                    ps_cmdline_resolver=lambda _pid: f"python3 {sym_watcher}",
                )
                self.assertTrue(ok_res["ok"], ok_res)

                bad_res = probe_watcher_daemon_provenance(
                    lock_path=lock_p,
                    state_path=state_p,
                    trusted_script_paths=[canon_watcher],
                    now_ts=1000.0,
                    ps_cmdline_resolver=lambda _pid: f"python3 {rogue_watcher}",
                )
                self.assertFalse(bad_res["ok"])
                self.assertTrue(any("rogue_or_unlinked_watcher_script" in x for x in bad_res["issues"]))

                # Never trust self-attested lockfile script_realpath if live argv cannot be read
                unverified_res = probe_watcher_daemon_provenance(
                    lock_path=lock_p,
                    state_path=state_p,
                    trusted_script_paths=[canon_watcher],
                    now_ts=1000.0,
                    ps_cmdline_resolver=lambda _pid: "",
                )
                self.assertFalse(unverified_res["ok"])
                self.assertFalse(unverified_res["canonical_watcher_verified"])

                # Reject IEEE 754 NaN heartbeat_epoch and non-finite now_ts
                nan_state_p = troot / "watcher_state_nan.json"
                nan_state_p.write_text('{"heartbeat_epoch": NaN, "native_event_cursor_seq": 42}', encoding="utf-8")
                nan_res = probe_watcher_daemon_provenance(
                    lock_path=lock_p,
                    state_path=nan_state_p,
                    trusted_script_paths=[canon_watcher],
                    now_ts=1000.0,
                    ps_cmdline_resolver=lambda _pid: f"python3 {sym_watcher}",
                )
                self.assertFalse(nan_res["ok"])
                self.assertIn("missing_or_nonfinite_heartbeat_epoch", nan_res["issues"])
                with self.assertRaises(ValueError):
                    probe_watcher_daemon_provenance(
                        lock_path=lock_p,
                        state_path=state_p,
                        trusted_script_paths=[canon_watcher],
                        now_ts=float("inf"),
                        ps_cmdline_resolver=lambda _pid: f"python3 {sym_watcher}",
                    )
            finally:
                _fcntl.flock(lfd, _fcntl.LOCK_UN)
                os.close(lfd)

    def test_38_seat_approval_sovereignty_and_fail_closed_followup_caution(self) -> None:
        from diffquorum.deck_topologies import build_default_deck_manifest
        from diffquorum.plan_lock import open_pending_plan
        from diffquorum.wake_gates import is_explicit_approval_text

        self.assertTrue(
            is_explicit_approval_text("approve。\n\n而且以后如果我又新开一些项目，到时候别又是这个问题哦。")
        )
        self.assertTrue(is_explicit_approval_text("Approve，今后如果再扩容新项目，记得别漏了门禁。"))
        for must_block in (
            "approve。别提交。",
            "approve。别修改配置。",
            "approve。别关闭服务。",
            "approve。以后如果报错就停。",
        ):
            self.assertFalse(is_explicit_approval_text(must_block), msg=must_block)

        m = build_default_deck_manifest(
            topology="squad",
            deck_id="alpha-squad",
            deck_label="AlphaSquad",
            lead_seat="alpha-lead",
            member_seats=["alpha-rag", "alpha-ui"],
        )
        self.assertEqual(m["approval_owner"], "alpha-lead")

        owners = {"alpha-lead": "alpha-lead", "alpha-rag": "alpha-lead"}
        with tempfile.TemporaryDirectory() as td:
            pfile = pathlib.Path(td) / "pending_plans.json"
            opened = open_pending_plan(
                pfile,
                seat="alpha-rag",
                scope="idx-v1",
                title="Index V1",
                seat_approval_owners=owners,
            )
            self.assertEqual(opened["plan"]["owner_seat"], "alpha-lead")
            with self.assertRaises(PermissionError):
                open_pending_plan(
                    pfile,
                    seat="alpha-rag",
                    scope="idx-hijack",
                    title="Hijack",
                    owner_seat="alpha-rag",
                    seat_approval_owners=owners,
                )

    def test_39_subseat_plan_open_wakeup_and_colloquial_stop_gate(self) -> None:
        from diffquorum.plan_lock import evaluate_stop_consistency_gate
        from diffquorum.wake_gates import is_explicit_approval_text, scan_subseat_plan_events_cursor

        # Colloquial Stop wait detection vs past-tense completion
        r_wait = evaluate_stop_consistency_gate(
            response_text="方案已整理完毕。请回复「开干」或「同意」，我即刻进入 Step 2: EXECUTE。",
            own_waiting_count=0,
            peer_waiting_count=0,
        )
        self.assertEqual(r_wait["decision"], "continue")
        self.assertEqual(r_wait["inferred_kind"], "PLAN")

        r_done = evaluate_stop_consistency_gate(
            response_text="满足直通条件，已直接进入 Step 2: EXECUTE 并完成交付；主理人已回复同意。",
            own_waiting_count=0,
            peer_waiting_count=0,
        )
        self.assertEqual(r_done["decision"], "allow")

        self.assertTrue(is_explicit_approval_text("开干"))
        self.assertTrue(is_explicit_approval_text("开干，顺便跑一下冒烟测试。"))
        self.assertFalse(is_explicit_approval_text("开干，但先别合入主干。"))

        evs = [
            {"seq": 1, "event": "OTHER_EVENT"},
            {"seq": 2, "event": "SUBSEAT_PLAN_OPENED", "plan_id": "PLN-20261201-001", "seat": "alpha-lead", "owner_seat": "alpha-lead", "ts_epoch": 100.0},
            {"seq": 3, "event": "SUBSEAT_PLAN_OPENED", "plan_id": "PLN-20261201-002", "seat": "alpha-rag", "owner_seat": "alpha-lead", "reopen_count": 0, "dedup_key": "PLN-20261201-002:r0", "ts_epoch": 100.0},
            {"seq": 4, "event": "SUBSEAT_PLAN_OPENED", "plan_id": "PLN-20261201-003", "seat": "alpha-rag", "owner_seat": "alpha-lead", "reopen_count": 0, "dedup_key": "PLN-20261201-003:r0", "ts_epoch": 100.0},
            {"seq": 5, "event": "SUBSEAT_PLAN_OPENED", "plan_id": "PLN-20261201-004", "seat": "alpha-rag", "owner_seat": "alpha-lead", "reopen_count": 0, "dedup_key": "PLN-20261201-004:r0", "ts_epoch": 100.0},
        ]
        reg = {"alpha-lead", "alpha-rag"}
        early = scan_subseat_plan_events_cursor(
            evs,
            cursor_seq=0,
            now_ts=100.5,
            registered_seats=reg,
            active_waiting_plan_ids={"PLN-20261201-002", "PLN-20261201-004"},
            injected_keys_by_seat={"alpha-lead": {"subseat_plan:PLN-20261201-004:r0"}},
        )
        self.assertEqual(early["ready_by_owner"], {})
        self.assertIn("alpha-lead", early["rescan_owners"])
        self.assertEqual(early["new_cursor_seq"], 2)

        ready = scan_subseat_plan_events_cursor(
            evs,
            cursor_seq=0,
            now_ts=103.0,
            registered_seats=reg,
            active_waiting_plan_ids={"PLN-20261201-002", "PLN-20261201-004"},
            injected_keys_by_seat={"alpha-lead": {"subseat_plan:PLN-20261201-004:r0"}},
        )
        self.assertEqual(ready["ready_by_owner"]["alpha-lead"], [("PLN-20261201-002:r0", 100.0)])
        self.assertIn("PLN-20261201-003:r0", ready["auto_settled_keys"])
        self.assertIn("PLN-20261201-004:r0", ready["auto_settled_keys"])

        after_wake = scan_subseat_plan_events_cursor(
            evs,
            cursor_seq=0,
            now_ts=106.0,
            registered_seats=reg,
            active_waiting_plan_ids={"PLN-20261201-002"},
            woken_keys={"PLN-20261201-002:r0", *ready["auto_settled_keys"]},
        )
        self.assertEqual(after_wake["ready_by_owner"], {})
        self.assertEqual(after_wake["new_cursor_seq"], 5)

    def test_v050_host_local_chores_buried_radar_wrapped_errors_fragment_cap_and_cjk_approval(self) -> None:
        """v0.5.0 clean-room primitives: host_local_chores topology, anti-burial radar, wrapped error IDs, #fragment capability crypto & CJK approval parsing."""
        from diffquorum import __version__
        from diffquorum.ops import (
            compute_fragment_client_mac,
            mint_fragment_capability_link,
            verify_fragment_capability_submission,
        )
        from diffquorum.policy import evaluate_host_project_lead_topology
        from diffquorum.wake_gates import (
            extract_wrapped_error_ids,
            is_explicit_approval_text,
            scan_buried_approvals,
        )

        self.assertIn(__version__, ("0.5.0", "0.6.0"))

        # 1) Orthogonal host_local_chores topology validation
        ok_top = evaluate_host_project_lead_topology(
            host_id="edge-laptop",
            independent_projects=["proj-a", "proj-b"],
            direct_project_leads=["10-a-lead", "20-b-lead"],
            retired_proxy_seats=["00-edge-dispatcher"],
            host_local_chores_seat="00-edge",
            host_local_chores_approval_owner="00-edge",
        )
        self.assertTrue(ok_top["ok"], ok_top)
        self.assertEqual(ok_top["host_local_chores_scope"], "host_local_chores")

        for kwargs, expected_prefix in (
            (
                dict(host_id="edge", independent_projects=["a", "b"], direct_project_leads=["10-a", "20-b"],
                     host_local_chores_seat="00-edge", host_local_chores_approval_owner="00-edge",
                     host_local_chores_delegated_projects=["a"]),
                "host_local_chores_cross_project_bleed",
            ),
            (
                dict(host_id="edge", independent_projects=["a"], direct_project_leads=["10-a"],
                     host_local_chores_seat="00-edge", host_local_chores_approval_owner="hub-00"),
                "host_local_chores_owner_mismatch",
            ),
            (
                dict(host_id="edge", independent_projects=["a", "b"], direct_project_leads=["10-a", "20-b"],
                     host_local_chores_seat="10-a", host_local_chores_approval_owner="10-a"),
                "host_local_chores_overlaps_project_lead",
            ),
            (
                dict(host_id="edge", independent_projects=["a", "b"], direct_project_leads=["10-a", "20-b"],
                     retired_proxy_seats=["00-edge-dispatcher"],
                     host_local_chores_seat="00-edge-dispatcher", host_local_chores_approval_owner="00-edge-dispatcher"),
                "host_local_chores_reuses_retired_proxy",
            ),
            (
                dict(host_id="edge", independent_projects=["a", "b"], direct_project_leads=["10-a", "20-b"],
                     active_host_proxy_seat="00-edge-dispatcher",
                     host_local_chores_seat="00-edge-dispatcher", host_local_chores_approval_owner="00-edge-dispatcher"),
                "host_local_chores_cannot_be_cross_project_proxy",
            ),
            (
                dict(host_id="edge", independent_projects=["a", "b"], direct_project_leads=["10-a", "20-b"],
                     host_local_chores_seat="", host_local_chores_approval_owner="00-edge"),
                "host_local_chores_missing_seat",
            ),
        ):
            bad = evaluate_host_project_lead_topology(**kwargs)
            self.assertFalse(bad["ok"], bad)
            self.assertTrue(any(i.startswith(expected_prefix) for i in bad["issues"]), bad)

        # 2) Space-split & CJK compound-noun approval parsing (fail-closed on questions, preconditions & bare 只要)
        for ok_txt in (
            "approve 现在同步字典并推进。",
            "approve 一个小细节 又有一些更新 主要是短命令的称呼。",
            "approve 重要的是同步字典。",
            "approve 摘要是v0.5.0。",
        ):
            self.assertTrue(is_explicit_approval_text(ok_txt), ok_txt)
        for bad_txt in (
            "approve 只要是报错就停",
            "approve 要是报错就别推",
            "approve 主要是别执行推送",
            "approve 吗？",
            "approve 了吗？",
            "批准 了吗？",
            "同意 吗？",
            "approve 的话会触发上线吗？",
            "approve 之前先检查一下风险",
            "approve 只要测试通过再合并",
            "approve，只要改A文件就行",
        ):
            self.assertFalse(is_explicit_approval_text(bad_txt), bad_txt)

        # 3) Narrow-screen ANSI + soft-wrapped error ID extraction (zero footer/prose/adjacent-ID false gluing)
        wrapped_pane = (
            "\x1b[31mAPI Error: NOT_FOUND (code\n"
            "404): Requested entity was not found.\x1b[0m\n"
            "Error ID: req-abc123-\n"
            "20989\n"
            "Error ID: req-split1-\n"
            "Gemini 4 · /tasks\n"
            "Error ID: req-split2-\n"
            "Error ID: req-def456\n"
            "Error ID: 9988776655\n"
            "404 Not Found\n"
            "Error ID: 1122334455\n"
            "auto\n"
        )
        ex = extract_wrapped_error_ids(wrapped_pane, error_code="404")
        self.assertTrue(ex["ok"] and ex["matched"])
        self.assertEqual(ex["error_ids"], ["req-abc123-20989", "req-split1-", "req-split2-", "req-def456", "9988776655", "1122334455"])
        self.assertFalse(extract_wrapped_error_ids("All systems healthy", error_code="404")["matched"])
        self.assertFalse(extract_wrapped_error_ids(wrapped_pane, error_code="")["ok"])
        self.assertFalse(extract_wrapped_error_ids(wrapped_pane, error_code="bad")["ok"])

        # 4) Anti-burial missed-approval scanner (vault exclusion, colloquial Step-1 prompt, active owner match, causal resolved_ts >= ask_ts)
        now_t = 1796250000.0
        base_turns = [
            {"role": "model", "source": "MODEL", "ts_epoch": now_t - 600.0, "has_tool_calls": False,
             "content": "参考旧单 PLN-20261201-001，新方案请先审核上面的计划。回复“Approve”后我再开始执行。"},
            {"role": "user", "source": "USER_EXPLICIT", "ts_epoch": now_t - 300.0, "content": "[BUS-WAKE]"},
            {"role": "model", "source": "MODEL", "ts_epoch": now_t - 290.0, "has_tool_calls": False, "content": "已收到通知。"},
        ]
        # Colloquial Step-1 prompt mentioning future "我即刻进入 Step 2: EXECUTE" must be detected as buried, NOT execution_progressed
        colloq_turns = [
            {"role": "model", "source": "MODEL", "ts_epoch": now_t - 500.0, "has_tool_calls": False,
             "content": "请回复「开干」或「同意」，我即刻进入 Step 2: EXECUTE。"},
            {"role": "user", "source": "USER_EXPLICIT", "ts_epoch": now_t - 200.0, "content": "[BUS-WAKE]"},
        ]
        self.assertTrue(scan_buried_approvals(seat_id="worker-b", turns=colloq_turns, now_ts=now_t)["buried"])
        # Human prose merely mentioning "[BUS-WAKE]" mid-sentence is a human reply, not a synthetic wake
        prose_mention = [
            {"role": "model", "source": "MODEL", "ts_epoch": now_t - 500.0, "has_tool_calls": False, "content": "请先审核上面的计划。"},
            {"role": "user", "source": "USER_EXPLICIT", "ts_epoch": now_t - 200.0, "content": "为什么今天一直收到 [BUS-WAKE] 提示？"},
        ]
        self.assertEqual(scan_buried_approvals(seat_id="worker-b", turns=prose_mention, now_ts=now_t)["reason"], "human_replied_after_prompt")
        # Bare string collection parameters & bool max_age_sec fail closed
        self.assertFalse(scan_buried_approvals(seat_id="vault-09", turns=base_turns, excluded_seats="vault-09", now_ts=now_t)["ok"])  # type: ignore[arg-type]
        self.assertFalse(scan_buried_approvals(seat_id="worker-a", turns=base_turns, max_age_sec=True, now_ts=now_t)["ok"])  # type: ignore[arg-type]
        self.assertFalse(scan_buried_approvals(seat_id="worker-a", turns="not-a-list", now_ts=now_t)["ok"])  # type: ignore[arg-type]
        # Vault / excluded seat skipped at source
        self.assertFalse(scan_buried_approvals(seat_id="vault-09", turns=base_turns, excluded_seats={"vault-09"}, now_ts=now_t)["buried"])
        # Old closed plan (resolved before ask_ts) must NOT suppress fresh buried prompt
        old_closed = [{"plan_id": "PLN-20261201-001", "seat": "worker-a", "resolved_ts_epoch": now_t - 7200.0}]
        r_buried = scan_buried_approvals(seat_id="worker-a", turns=base_turns, closed_plans=old_closed, now_ts=now_t)
        self.assertTrue(r_buried["ok"] and r_buried["buried"], r_buried)
        self.assertEqual(r_buried["intervening_wake_turns"], 1)
        # Active plan owned via approval_owner suppresses buried duplicate
        r_active = scan_buried_approvals(
            seat_id="lead-a",
            turns=base_turns,
            active_plans=[{"plan_id": "PLN-20261203-099", "seat": "worker-a", "approval_owner": "lead-a", "status": "WAITING_APPROVE"}],
            now_ts=now_t,
        )
        self.assertFalse(r_active["buried"])
        self.assertEqual(r_active["reason"], "tracked_by_active_plan")
        # Closed plan resolved at or after ask_ts suppresses buried prompt
        fresh_closed = [{"plan_id": "PLN-20261201-001", "seat": "worker-a", "resolved_ts_epoch": now_t - 100.0}]
        r_resolved = scan_buried_approvals(seat_id="worker-a", turns=base_turns, closed_plans=fresh_closed, now_ts=now_t)
        self.assertFalse(r_resolved["buried"])
        self.assertEqual(r_resolved["reason"], "resolved_at_or_after_ask")
        # Genuine human reply after prompt suppresses
        turns_replied = base_turns + [{"role": "user", "source": "USER_EXPLICIT", "ts_epoch": now_t - 50.0, "content": "收到先等等"}]
        self.assertEqual(scan_buried_approvals(seat_id="worker-a", turns=turns_replied, now_ts=now_t)["reason"], "human_replied_after_prompt")
        # Execution progressed suppresses
        turns_prog = base_turns + [{"role": "model", "source": "MODEL", "ts_epoch": now_t - 50.0, "has_tool_calls": True, "content": "已直接进入 Step 2: EXECUTE"}]
        self.assertEqual(scan_buried_approvals(seat_id="worker-a", turns=turns_prog, now_ts=now_t)["reason"], "execution_progressed")

        # 5) Zero-trust #fragment capability link signing & triple verification (incl. URL encoding, NaN/inf skew, non-ASCII, huge ints, float ts, bare strings)
        master_k = "unit-test-master-hmac-key"
        link_k = "ephemeral+secret/999=&frag"
        pin = "246810"
        payload = {"jti": "jti-001", "seat": "builder", "kind": "PLAN", "exp": int(now_t + 3600)}
        minted = mint_fragment_capability_link(
            base_url="https://relay.example.invalid/approve",
            payload=payload,
            master_key=master_k,
            link_secret=link_k,
        )
        self.assertTrue(minted["ok"] and minted["fragment_only_secret"])
        pre_frag, frag = minted["url"].split("#", 1)
        self.assertNotIn(link_k, pre_frag)
        self.assertNotIn("ephemeral", pre_frag)
        self.assertIn("%2B", frag)
        self.assertIn("%26", frag)

        mac_ok = compute_fragment_client_mac(link_secret=link_k, user_factor=pin, jti="jti-001", action="approve", ts=int(now_t), note="ok")
        ver_ok = verify_fragment_capability_submission(
            p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t),
            client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, note="ok", now_ts=now_t,
        )
        self.assertTrue(ver_ok["ok"], ver_ok)

        # Replay, wrong PIN, blocked CIRCUIT_BREAKER, blocked vault seat, NaN/inf skew, non-ASCII, 10**400 int, fractional float ts, bare string sets all fail closed
        for bad_kw in (
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, used_jtis={"jti-001"}, note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor="000000", note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=float("nan"), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t) + 0.9, client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=10**400, client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, max_skew_sec=float("nan"), note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, max_skew_sec=float("inf"), note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, max_skew_sec=-1.0, note="ok", now_ts=now_t),
            dict(p_b64="非ASCII负载", sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig="非ASCII签名", action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac="非ASCII校验码", master_key=master_k, link_secret=link_k, user_factor=pin, note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, used_jtis="jti-001", note="ok", now_ts=now_t),
            dict(p_b64=minted["p_b64"], sig=minted["sig"], action="approve", ts=int(now_t), client_mac=mac_ok, master_key=master_k, link_secret=link_k, user_factor=pin, blocked_seats={"builder"}, note="ok", now_ts=now_t),
        ):
            self.assertFalse(verify_fragment_capability_submission(**bad_kw)["ok"], bad_kw)

        cb_minted = mint_fragment_capability_link(
            base_url="https://relay.example.invalid/approve",
            payload={"jti": "jti-cb", "seat": "builder", "kind": "CIRCUIT_BREAKER", "exp": int(now_t + 3600)},
            master_key=master_k, link_secret=link_k,
        )
        cb_mac = compute_fragment_client_mac(link_secret=link_k, user_factor=pin, jti="jti-cb", action="approve", ts=int(now_t))
        self.assertFalse(verify_fragment_capability_submission(
            p_b64=cb_minted["p_b64"], sig=cb_minted["sig"], action="approve", ts=int(now_t),
            client_mac=cb_mac, master_key=master_k, link_secret=link_k, user_factor=pin, now_ts=now_t,
        )["ok"])

        # 6) CLI subcommands for v0.5.0 (including symlink rejection on extract-error-ids & NaN skew rejection on capability-verify)
        import io
        from contextlib import redirect_stdout
        from diffquorum import cli

        with tempfile.TemporaryDirectory(prefix="dq_v050_") as td:
            root = pathlib.Path(td)
            pane_f = root / "pane.txt"
            pane_f.write_text(wrapped_pane, encoding="utf-8")
            pane_sym = root / "pane_link.txt"
            pane_sym.symlink_to(pane_f)
            buried_f = root / "buried.json"
            buried_f.write_text(json.dumps({"seat_id": "worker-a", "turns": base_turns, "closed_plans": old_closed, "now_ts": now_t}), encoding="utf-8")
            cap_f = root / "cap.json"
            cap_f.write_text(json.dumps({
                "p_b64": minted["p_b64"], "sig": minted["sig"], "action": "approve",
                "ts": int(now_t), "client_mac": mac_ok, "master_key": master_k,
                "link_secret": link_k, "user_factor": pin, "note": "ok", "now_ts": now_t,
            }), encoding="utf-8")
            cap_nan_f = root / "cap_nan.json"
            cap_nan_f.write_text(json.dumps({
                "p_b64": minted["p_b64"], "sig": minted["sig"], "action": "approve",
                "ts": int(now_t), "client_mac": mac_ok, "master_key": master_k,
                "link_secret": link_k, "user_factor": pin, "max_skew_sec": "nan", "note": "ok", "now_ts": now_t,
            }), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main([
                    "topology-check", "--host", "edge", "--project", "a", "--project", "b",
                    "--direct-lead", "10-a", "--direct-lead", "20-b",
                    "--host-local-chores-seat", "00-edge", "--host-local-chores-owner", "00-edge",
                ]), 0)
                self.assertEqual(cli.main(["buried-check", "--packet", str(buried_f)]), 0)
                self.assertEqual(cli.main(["extract-error-ids", "--file", str(pane_f), "--code", "404"]), 0)
                self.assertEqual(cli.main(["extract-error-ids", "--file", str(pane_sym), "--code", "404"]), 2)
                self.assertEqual(cli.main(["capability-verify", "--packet", str(cap_f)]), 0)
                self.assertEqual(cli.main(["capability-verify", "--packet", str(cap_nan_f)]), 2)

    def test_41_v060_eval_calibration_isolation_and_cross_host_anchors(self) -> None:
        """v0.6.0: judge calibration, Wilson+Rogan-Gladen estimator, vault isolation & HMAC cross-host approval anchors."""
        from contextlib import redirect_stdout
        import hashlib
        import io
        import os
        from diffquorum import __version__
        import diffquorum.cli as cli

        self.assertEqual(__version__, "0.6.0")
        from diffquorum.eval_calibration import (
            CROSS_HOST_APPROVAL_SCHEMA,
            calibrate_judge_binary,
            evaluate_trainer_examiner_isolation,
            mint_cross_host_approval_anchor,
            rogan_gladen_true_rate,
            strict_binary_label,
            verify_cross_host_approval_anchor,
        )

        # 1) Strict binary parsing (no bool('false') == True bug)
        self.assertTrue(strict_binary_label(True, "x"))
        self.assertFalse(strict_binary_label(False, "x"))
        self.assertTrue(strict_binary_label(1, "x"))
        self.assertFalse(strict_binary_label(0, "x"))
        self.assertTrue(strict_binary_label("PASS", "x"))
        self.assertFalse(strict_binary_label("false", "x"))
        for bad in (2, -1, "yes", "", None, 1.0):
            with self.assertRaises(ValueError):
                strict_binary_label(bad, "x")

        # 2) Binary judge calibration (Se, Sp, Youden's J, Cohen's Kappa)
        golden = [{"id": f"q{i:02d}", "expected_pass": (i < 15)} for i in range(30)]
        preds_ok = {f"q{i:02d}": (i < 15) for i in range(30)}
        preds_ok["q00"] = False  # 1 FN -> Se = 14/15 = 0.9333
        preds_ok["q29"] = True   # 1 FP -> Sp = 14/15 = 0.9333, J = 0.8667, agr = 28/30 = 0.9333
        rep_cal = calibrate_judge_binary(golden, preds_ok)
        self.assertTrue(rep_cal["ok"], rep_cal)
        self.assertTrue(rep_cal["calibrated"])
        self.assertEqual((rep_cal["tp"], rep_cal["tn"], rep_cal["fp"], rep_cal["fn"]), (14, 14, 1, 1))
        self.assertAlmostEqual(rep_cal["youden_j"], 0.8667, places=4)
        self.assertGreater(rep_cal["cohens_kappa"], 0.85)

        # Fail-closed cases: too small, single class, bad drift, duplicate id, missing pred, NaN floor, bool min_items
        self.assertFalse(calibrate_judge_binary(golden[:10], preds_ok)["ok"])
        self.assertFalse(calibrate_judge_binary([{"id": f"p{i}", "expected_pass": True} for i in range(30)], {f"p{i}": True for i in range(30)})["ok"])
        preds_weak = {f"q{i:02d}": (i % 2 == 0) for i in range(30)}
        self.assertFalse(calibrate_judge_binary(golden, preds_weak)["ok"])
        self.assertFalse(calibrate_judge_binary(golden + [golden[0]], preds_ok)["ok"])
        self.assertFalse(calibrate_judge_binary(golden, {k: v for k, v in preds_ok.items() if k != "q05"})["ok"])
        self.assertFalse(calibrate_judge_binary(golden, preds_ok, min_items=True)["ok"])  # type: ignore[arg-type]
        self.assertFalse(calibrate_judge_binary(golden, preds_ok, min_agreement=float("nan"))["ok"])

        # 3) Wilson + Rogan-Gladen true pass rate (including boundary k=0 and k=n)
        rg = rogan_gladen_true_rate(observed_passes=80, total_evaluated=100, sensitivity=0.95, specificity=0.90)
        self.assertTrue(rg["ok"], rg)
        self.assertEqual(rg["ci_method"], "wilson_rogan_gladen")
        self.assertAlmostEqual(rg["true_pass_rate_estimate"], (0.80 + 0.90 - 1.0) / 0.85, places=4)
        self.assertLessEqual(rg["ci95_low"], rg["true_pass_rate_estimate"])
        self.assertGreaterEqual(rg["ci95_high"], rg["true_pass_rate_estimate"])
        rg0 = rogan_gladen_true_rate(observed_passes=0, total_evaluated=20, sensitivity=0.95, specificity=0.95)
        self.assertTrue(rg0["ok"] and rg0["clamped"] and rg0["true_pass_rate_estimate"] == 0.0 and rg0["ci95_high"] > 0.0)
        rg1 = rogan_gladen_true_rate(observed_passes=20, total_evaluated=20, sensitivity=0.95, specificity=0.95)
        self.assertTrue(rg1["ok"] and rg1["clamped"] and rg1["true_pass_rate_estimate"] == 1.0 and rg1["ci95_low"] < 1.0)
        self.assertFalse(rogan_gladen_true_rate(observed_passes=10, total_evaluated=20, sensitivity=0.55, specificity=0.55)["ok"])
        self.assertFalse(rogan_gladen_true_rate(observed_passes=21, total_evaluated=20, sensitivity=0.95, specificity=0.95)["ok"])
        self.assertFalse(rogan_gladen_true_rate(observed_passes=True, total_evaluated=20, sensitivity=0.95, specificity=0.95)["ok"])  # type: ignore[arg-type]
        rg_big = rogan_gladen_true_rate(observed_passes=10**400, total_evaluated=10**400, sensitivity=0.95, specificity=0.95)
        self.assertFalse(rg_big["ok"])
        self.assertTrue(any("integer_overflow" in x for x in rg_big["issues"]), rg_big)
        self.assertFalse(rogan_gladen_true_rate(observed_passes=1, total_evaluated=10, sensitivity=10**400, specificity=0.95)["ok"])

        # 4) Trainer-examiner physical vault isolation & ID decontamination
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            tr = root / "trainer"
            ev = root / "vault"
            ev2 = root / "vault2"
            tr.mkdir()
            ev.mkdir()
            ev2.mkdir()
            sym = root / "sym_vault"
            sym.symlink_to(ev)
            ev_sub = ev / "x"
            ev_sub.mkdir()
            tr_link = tr / "link"
            tr_link.symlink_to(ev_sub)

            iso_ok = evaluate_trainer_examiner_isolation(
                trainer_workspace=str(tr),
                exam_vault_path=str(ev),
                trainer_extra_dirs=[str(ev2)],  # sibling prefix must NOT false-trigger!
                exam_item_ids=["ex-1", "ex-2"],
                trainer_corpus_ids=["tr-1", "tr-2"],
                judge_ids=["Judge-A", "judge-b"],
                min_judges=2,
            )
            self.assertTrue(iso_ok["ok"], iso_ok)
            self.assertEqual(iso_ok["contamination_count"], 0)
            # Parent/child overlap, symlink escape, symlink+`..` traversal (no abspath before realpath!), missing dir, case-insensitive APFS alias
            self.assertFalse(evaluate_trainer_examiner_isolation(trainer_workspace=str(root), exam_vault_path=str(ev), judge_ids=["a", "b"])["ok"])
            self.assertFalse(evaluate_trainer_examiner_isolation(trainer_workspace=str(tr), exam_vault_path=str(sym), judge_ids=["a", "b"])["ok"])
            iso_dotdot = evaluate_trainer_examiner_isolation(
                trainer_workspace=os.path.join(str(tr_link), ".."), exam_vault_path=str(ev), judge_ids=["a", "b"],
            )
            self.assertFalse(iso_dotdot["ok"], iso_dotdot)
            self.assertFalse(evaluate_trainer_examiner_isolation(trainer_workspace=str(root / "missing_tr"), exam_vault_path=str(ev), judge_ids=["a", "b"])["ok"])
            self.assertTrue(evaluate_trainer_examiner_isolation(trainer_workspace=str(root / "missing_tr"), exam_vault_path=str(root / "missing_ev"), judge_ids=["a", "b"], check_filesystem=False)["ok"])
            self.assertFalse(evaluate_trainer_examiner_isolation(trainer_workspace=str(tr), exam_vault_path=str(ev), judge_ids=["a", "b"], check_filesystem="no")["ok"])  # type: ignore[arg-type]
            ev_upper = root / "VAULT"
            if ev_upper.exists() and os.path.samefile(ev, ev_upper):
                iso_case = evaluate_trainer_examiner_isolation(trainer_workspace=str(ev_upper), exam_vault_path=str(ev), judge_ids=["a", "b"])
                self.assertFalse(iso_case["ok"], iso_case)
                self.assertTrue(any("overlap" in x for x in iso_case["issues"]), iso_case)
            if sys.platform in ("darwin", "win32"):
                iso_cf = evaluate_trainer_examiner_isolation(
                    trainer_workspace=str(root / "NOEXIST_V"), exam_vault_path=str(root / "noexist_v"),
                    judge_ids=["a", "b"], check_filesystem=False,
                )
                self.assertFalse(iso_cf["ok"], iso_cf)
                self.assertTrue(any("vault_casefold_overlap" in x for x in iso_cf["issues"]), iso_cf)
            iso_leak = evaluate_trainer_examiner_isolation(
                trainer_workspace=str(tr), exam_vault_path=str(ev),
                exam_item_ids=["ex-1", "shared-9"], trainer_corpus_ids=["shared-9"], judge_ids=["a", "b"],
            )
            self.assertFalse(iso_leak["ok"])
            self.assertEqual(iso_leak["contamination_sample"], ["shared-9"])
            self.assertFalse(evaluate_trainer_examiner_isolation(trainer_workspace=str(tr), exam_vault_path=str(ev), judge_ids=["Judge-A", "judge-a"])["ok"])
            self.assertFalse(evaluate_trainer_examiner_isolation(trainer_workspace=str(tr), exam_vault_path=str(ev), exam_item_ids="ex-1", judge_ids=["a", "b"])["ok"])

            # 5) Cross-host HMAC approval anchor minting & fail-closed verification
            secret_k = "0123456789abcdef0123456789abcdef"
            ts_str = "2026-12-07T10:24:44+08:00"
            now_ep = 1796610500.0  # ~216s after 2026-12-07T10:24:44+08:00
            csha = hashlib.sha256(b"approve").hexdigest()
            minted = mint_cross_host_approval_anchor(
                origin_host="hub-a",
                seat="00-coord",
                conv_id="-".join(("11111111", "0000", "4000", "8000", "000000000001")),
                step_index=25093,
                timestamp=ts_str,
                content_sha256=csha,
                to_seat="90-worker",
                title="Release v0.6.0 (full)",
                shared_hmac_key=secret_k,
                plan_id="PLN-20261207-004",
            )
            self.assertEqual(minted["schema"], CROSS_HOST_APPROVAL_SCHEMA)
            # Direct title & [MESH:...] bridged title both pass
            for t_cand in ("Release v0.6.0 (full)", "[MESH:hub-a:EXEC-APPROVED] Release v0.6.0 (full)"):
                vr = verify_cross_host_approval_anchor(
                    minted,
                    local_host="node-b",
                    ticket_from="mesh-relay",
                    ticket_to="90-worker",
                    title=t_cand,
                    trusted_hosts=["hub-a", "node-b"],
                    trusted_coordinators=["00-coord"],
                    trusted_relay_senders=["mesh-relay", "00-coord"],
                    shared_hmac_key=secret_k,
                    ticket_created_at="2026-12-07T10:25:00+08:00",
                    now_ts=now_ep,
                )
                self.assertTrue(vr["ok"], (t_cand, vr))
                self.assertEqual(vr["verified_via"], "cross_host_hmac")

            # Tampered title, same-host spoof, wrong key, expired, future skew, require_hmac default
            self.assertFalse(verify_cross_host_approval_anchor(minted, local_host="hub-a", ticket_from="mesh-relay", ticket_to="90-worker", title="Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"], trusted_relay_senders=["mesh-relay"], shared_hmac_key=secret_k, now_ts=now_ep)["ok"])
            self.assertFalse(verify_cross_host_approval_anchor(minted, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker", title="[EVIL] Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"], trusted_relay_senders=["mesh-relay"], shared_hmac_key=secret_k, now_ts=now_ep)["ok"])
            self.assertFalse(verify_cross_host_approval_anchor(minted, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker", title="Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"], trusted_relay_senders=["mesh-relay"], shared_hmac_key="fedcba9876543210fedcba9876543210", now_ts=now_ep)["ok"])
            self.assertFalse(verify_cross_host_approval_anchor(minted, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker", title="Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"], trusted_relay_senders=["mesh-relay"], shared_hmac_key=None, now_ts=now_ep)["ok"])
            self.assertFalse(verify_cross_host_approval_anchor(minted, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker", title="Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"], trusted_relay_senders=["mesh-relay"], shared_hmac_key=secret_k, now_ts=now_ep + 99999.0)["ok"])
            self.assertFalse(verify_cross_host_approval_anchor(minted, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker", title="Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"], trusted_relay_senders=["mesh-relay"], shared_hmac_key=secret_k, require_hmac="false", now_ts=now_ep)["ok"])  # type: ignore[arg-type]

            # Unsigned SSH-transport-only mode works strictly when require_hmac=False and no hmac_sha256 field
            unsigned = {k: v for k, v in minted.items() if k != "hmac_sha256"}
            unsigned["verified_via"] = "ssh_mesh_origin_anchor"
            vr_u = verify_cross_host_approval_anchor(
                unsigned, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker",
                title="Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"],
                trusted_relay_senders=["mesh-relay"], require_hmac=False, now_ts=now_ep,
            )
            self.assertTrue(vr_u["ok"], vr_u)
            self.assertFalse(verify_cross_host_approval_anchor(
                minted, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker",
                title="Release v0.6.0 (full)", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"],
                trusted_relay_senders=["mesh-relay"], require_hmac=False, now_ts=now_ep,
            )["ok"])

            # Arabic-Indic plan_id rejected (ASCII [0-9] only), lone UTF-16 surrogate rejected, sub-second timestamp tamper rejected
            with self.assertRaises(ValueError):
                mint_cross_host_approval_anchor(
                    origin_host="hub-a", seat="00-coord",
                    conv_id="-".join(("11111111", "0000", "4000", "8000", "000000000001")),
                    step_index=1, timestamp=ts_str, content_sha256=csha,
                    to_seat="90-worker", title="T", shared_hmac_key=secret_k,
                    plan_id="PLN-\u0662\u0660\u0662\u0666\u0661\u0662\u0660\u0667-\u0660\u0660\u0661",
                )
            with self.assertRaises(ValueError):
                mint_cross_host_approval_anchor(
                    origin_host="hub-a", seat="00-coord",
                    conv_id="-".join(("11111111", "0000", "4000", "8000", "000000000001")),
                    step_index=1, timestamp=ts_str, content_sha256=csha,
                    to_seat="90-worker", title="bad\ud800title", shared_hmac_key=secret_k,
                )
            vr_sur = verify_cross_host_approval_anchor(
                {**minted, "origin_title": "bad\ud800title"},
                local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker",
                title="bad\ud800title", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"],
                trusted_relay_senders=["mesh-relay"], shared_hmac_key=secret_k, now_ts=now_ep,
            )
            self.assertFalse(vr_sur["ok"])
            self.assertTrue(any("invalid_utf8_surrogate" in x for x in vr_sur["issues"]), vr_sur)
            minted_us = mint_cross_host_approval_anchor(
                origin_host="hub-a", seat="00-coord",
                conv_id="-".join(("11111111", "0000", "4000", "8000", "000000000001")),
                step_index=25093, timestamp="2026-12-07T10:24:44.123456+08:00",
                content_sha256=csha, to_seat="90-worker", title="Subsec",
                shared_hmac_key=secret_k,
            )
            self.assertTrue(verify_cross_host_approval_anchor(
                minted_us, local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker",
                title="Subsec", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"],
                trusted_relay_senders=["mesh-relay"], shared_hmac_key=secret_k, now_ts=now_ep,
            )["ok"])
            self.assertFalse(verify_cross_host_approval_anchor(
                {**minted_us, "timestamp": "2026-12-07T10:24:44.000000+08:00"},
                local_host="node-b", ticket_from="mesh-relay", ticket_to="90-worker",
                title="Subsec", trusted_hosts=["hub-a"], trusted_coordinators=["00-coord"],
                trusted_relay_senders=["mesh-relay"], shared_hmac_key=secret_k, now_ts=now_ep,
            )["ok"])

            # 6) CLI subcommands round-trip (including --skip-fs, --key-file, symlinked --key-file rejection)
            jc_p = root / "jc.json"
            jc_p.write_text(json.dumps({"golden_items": golden, "judge_predictions": preds_ok}), encoding="utf-8")
            ei_p = root / "ei.json"
            ei_p.write_text(json.dumps({"trainer_workspace": str(tr), "exam_vault_path": str(ev), "judge_ids": ["j1", "j2"]}), encoding="utf-8")
            ei_nf = root / "ei_nf.json"
            ei_nf.write_text(json.dumps({"trainer_workspace": str(root / "no_tr"), "exam_vault_path": str(root / "no_ev"), "judge_ids": ["j1", "j2"]}), encoding="utf-8")
            key_f = root / "mesh.key"
            key_f.write_text(secret_k + "\n", encoding="utf-8")
            key_sym = root / "mesh_sym.key"
            key_sym.symlink_to(key_f)
            av_p = root / "av.json"
            av_p.write_text(json.dumps({
                "anchor": minted, "local_host": "node-b", "ticket_from": "mesh-relay",
                "ticket_to": "90-worker", "title": "[MESH:hub-a:EXEC] Release v0.6.0 (full)",
                "trusted_hosts": ["hub-a"], "trusted_coordinators": ["00-coord"],
                "trusted_relay_senders": ["mesh-relay"], "shared_hmac_key": "wrong-packet-key-must-be-overridden", "now_ts": now_ep,
            }), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["judge-calibrate", "--packet", str(jc_p)]), 0)
                self.assertEqual(cli.main(["rogan-gladen", "--observed-passes", "80", "--total", "100", "--sensitivity", "0.95", "--specificity", "0.90"]), 0)
                self.assertEqual(cli.main(["rogan-gladen", "--observed-passes", "10", "--total", "20", "--sensitivity", "0.55", "--specificity", "0.55"]), 2)
                self.assertEqual(cli.main(["exam-isolation", "--packet", str(ei_p)]), 0)
                self.assertEqual(cli.main(["exam-isolation", "--packet", str(ei_nf)]), 2)
                self.assertEqual(cli.main(["exam-isolation", "--packet", str(ei_nf), "--skip-fs"]), 0)
                self.assertEqual(cli.main(["anchor-verify", "--packet", str(av_p)]), 2)
                self.assertEqual(cli.main(["anchor-verify", "--packet", str(av_p), "--key-file", str(key_f)]), 0)
                self.assertEqual(cli.main(["anchor-verify", "--packet", str(av_p), "--key-file", str(key_sym)]), 2)
                # Regression: ensure top-level --help & all v0.6.0 subcommand --help never crash on unescaped '%'
                for help_argv in (
                    ["--help"],
                    ["judge-calibrate", "--help"],
                    ["rogan-gladen", "--help"],
                    ["exam-isolation", "--help"],
                    ["anchor-verify", "--help"],
                ):
                    with self.assertRaises(SystemExit) as cm:
                        cli.main(help_argv)
                    self.assertEqual(cm.exception.code, 0, help_argv)


if __name__ == "__main__":
    unittest.main()
