#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 DiffQuorum Contributors
# SPDX-License-Identifier: MIT
"""
Declarative Multi-Agent Deck Topologies, Foundry Purity Scanner & Pipeline Relay Contracts (v0.4.0).

Zero third-party dependencies (Python 3.10+ stdlib only). Replaces brittle seat-name prefix
heuristics with hash-sealed `DECK_MANIFEST.json` contracts across 7 canonical topology families:
  1. `squad`      — Coupled Product Squad (Gate-2 lead [no business-code writes] + horizontal peers + shared NOW.md)
  2. `hub_spoke`  — Hub + Zero-Coupling Parallel Delivery Workshops (shared dictionary hub + N isolated spokes)
  3. `pipeline`   — Directed Stage Relay Pipeline (Stage 1 -> Stage 2 -> ... -> Stage K SHA-256 handoff & 1-hop bounce)
  4. `foundry`    — Heavy-Compute Domain-Model Foundry (corpus hygiene + eval harness + monotonic GPU lease + svc-* gateway; Fail-Closed on mixed commercial Web/SaaS code)
  5. `overwatch`  — Fleet Coordinator Butler (federated daily brief + inbox triage + channel deconfliction; zero heavy business code)
  6. `solo`       — Single-Operator Full-Stack Closed-Loop (1-window minimal memory + mandatory pre-release stateless blind review)
  7. `red_blue` / `vault` — Adversarial Zero-Context Twin (`generator` x `critic` wall) & Sealed On-Demand Vault (`vault`: peer-redacted, default-hibernated, zero external egress)
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import pathlib
import re
import stat
from typing import Any

CANONICAL_7_DECK_FAMILIES: tuple[str, ...] = (
    "squad",
    "hub_spoke",
    "pipeline",
    "foundry",
    "overwatch",
    "solo",
    "red_blue_vault",
)

VALID_DECK_TOPOLOGIES: tuple[str, ...] = (
    "squad",
    "hub_spoke",
    "pipeline",
    "foundry",
    "overwatch",
    "solo",
    "red_blue",
    "vault",
)

DECK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
SEAT_ID_RE = re.compile(r"^(?:[a-z][a-z0-9_-]{1,39}|[0-9]{2}-[a-z0-9][a-z0-9_-]{1,40})$")
SVC_SESSION_RE = re.compile(r"^svc-[a-z0-9][a-z0-9_-]{1,40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

ALLOWED_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "deck_id",
        "deck_label",
        "topology",
        "lead_seat",
        "approval_owner",
        "seats",
        "shared_now_board",
        "lead_business_code_write",
        "horizontal_peer_comms",
        "cross_spoke_write",
        "horizontal_coupling",
        "stages",
        "max_bounce_count",
        "corpus_hygiene_verified",
        "corpus_hygiene_pf061",
        "eval_harness_bound",
        "gpu_lease_lock_required",
        "gpu_lease_path",
        "resident_svc_gateway",
        "commercial_web_app_dev_mixed",
        "workspace_root",
        "heavy_business_code_write",
        "federated_brief_enabled",
        "channel_deconfliction_enabled",
        "pre_release_blind_review_required",
        "pre_release_star_consult_required",
        "generator_seat",
        "critic_seat",
        "leaked_generator_context",
        "shared_mutable_bus_between_twins",
        "redacted_to_peers",
        "default_hibernated",
        "external_egress_allowed",
        "manifest_sha256",
    }
)

COMMERCIAL_WEBAPP_CONFIG_MARKERS: tuple[str, ...] = (
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "nuxt.config.ts",
    "nuxt.config.js",
    "remix.config.js",
    "svelte.config.js",
    "shopify.app.toml",
    "vercel.json",
)

COMMERCIAL_WEBAPP_PKG_DEPS: frozenset[str] = frozenset(
    {
        "next",
        "nuxt",
        "@remix-run/react",
        "@sveltejs/kit",
        "stripe",
        "@clerk/nextjs",
        "next-auth",
    }
)

DECK_TOPOLOGY_SPECS: dict[str, dict[str, Any]] = {
    "squad": {
        "family": "squad",
        "min_seats": 3,
        "max_seats": 8,
        "lead_report_scope": "line",
        "member_report_scope": "self",
        "hook_role_profile": "multidir_global_hook",
        "summary": "Coupled Product Squad: Gate-2 lead (zero business-code writes) + horizontal peers + shared NOW.md.",
    },
    "hub_spoke": {
        "family": "hub_spoke",
        "min_seats": 2,
        "max_seats": 12,
        "lead_report_scope": "line",
        "member_report_scope": "self",
        "hook_role_profile": "cleanroom_line",
        "summary": "Hub + Zero-Coupling Parallel Workshops: dictionary/roadmap hub + N isolated delivery spokes.",
    },
    "pipeline": {
        "family": "pipeline",
        "min_seats": 2,
        "max_seats": 10,
        "lead_report_scope": "line",
        "member_report_scope": "self",
        "hook_role_profile": "cleanroom_line",
        "summary": "Directed Stage Relay Pipeline: Stage 1 -> Stage 2 -> ... -> Stage K SHA-256 handoff with 1-hop bounce.",
    },
    "foundry": {
        "family": "foundry",
        "min_seats": 1,
        "max_seats": 6,
        "lead_report_scope": "line",
        "member_report_scope": "self",
        "hook_role_profile": "cleanroom_line",
        "summary": "Heavy-Compute Domain-Model Foundry: corpus hygiene + eval harness + monotonic GPU lease + svc-* gateway (zero commercial Web/SaaS mixing).",
    },
    "overwatch": {
        "family": "overwatch",
        "min_seats": 1,
        "max_seats": 2,
        "lead_report_scope": "fleet",
        "member_report_scope": "self",
        "hook_role_profile": "platform_hub",
        "summary": "Fleet Coordinator Butler: federated daily brief + inbox triage + channel deconfliction, zero heavy business code.",
    },
    "solo": {
        "family": "solo",
        "min_seats": 1,
        "max_seats": 1,
        "lead_report_scope": "self",
        "member_report_scope": "self",
        "hook_role_profile": "isolated_guard",
        "summary": "Single-Operator Full-Stack Closed-Loop: 1-window minimal memory + mandatory pre-release stateless blind review.",
    },
    "red_blue": {
        "family": "red_blue_vault",
        "min_seats": 2,
        "max_seats": 2,
        "lead_report_scope": "self",
        "member_report_scope": "self",
        "hook_role_profile": "isolated_guard",
        "summary": "Adversarial Twin: Generator x Zero-Context Critic with strict CoT/scratch isolation.",
    },
    "vault": {
        "family": "red_blue_vault",
        "min_seats": 1,
        "max_seats": 1,
        "lead_report_scope": "self",
        "member_report_scope": "self",
        "hook_role_profile": "isolated_guard",
        "summary": "High-Sensitivity Sealed On-Demand Vault: peer-redacted, default-hibernated, zero external egress.",
    },
}


def get_deck_topology_spec(topology: str) -> dict[str, Any]:
    key = str(topology or "").strip().lower()
    if key not in DECK_TOPOLOGY_SPECS:
        raise ValueError(f"Unsupported deck topology {topology!r}; expected one of {VALID_DECK_TOPOLOGIES}")
    return dict(DECK_TOPOLOGY_SPECS[key])


def compute_deck_manifest_sha256(manifest: dict[str, Any]) -> str:
    """Computes deterministic SHA-256 over canonical manifest JSON (excluding `manifest_sha256` itself)."""
    clean = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    canonical = json.dumps(clean, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def audit_foundry_workspace_purity(workspace_root: str | pathlib.Path) -> dict[str, Any]:
    """Scans a `foundry` root (up to depth 3, followlinks=False) to catch mixed commercial Web/SaaS app code (Fail-Closed)."""
    raw_ws = str(workspace_root or "").strip()
    if not raw_ws:
        return {"ok": False, "checked": True, "violations": ["missing_foundry_workspace_root"]}
    root = pathlib.Path(raw_ws).expanduser()
    violations: list[str] = []
    if root.is_symlink() or not root.exists() or not root.is_dir():
        return {"ok": False, "checked": True, "violations": [f"invalid_or_missing_foundry_root:{root}"]}

    root_real = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        rel_dir = pathlib.Path(dirpath).relative_to(root_real)
        depth = len(rel_dir.parts)
        dirnames[:] = [
            d for d in dirnames
            if d not in {".git", "__pycache__", "node_modules", ".venv", "venv"} and depth < 3
        ]
        for fn in sorted(filenames):
            low = fn.lower()
            rel_file = (rel_dir / fn).as_posix() if rel_dir.parts else fn
            if low in COMMERCIAL_WEBAPP_CONFIG_MARKERS:
                violations.append(f"commercial_webapp_marker:{rel_file}")
            elif low == "package.json":
                fp = pathlib.Path(dirpath) / fn
                if fp.is_symlink():
                    violations.append(f"symlinked_foundry_package_json:{rel_file}")
                    continue
                try:
                    fd = os.open(str(fp), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    try:
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode) or st.st_size > 262144:
                            violations.append(f"invalid_or_oversized_foundry_package_json:{rel_file}")
                            continue
                        raw_pkg = os.read(fd, 262145)
                    finally:
                        os.close(fd)
                    pkg = json.loads(raw_pkg.decode("utf-8"))
                    if not isinstance(pkg, dict):
                        violations.append(f"malformed_foundry_package_json:{rel_file}")
                    else:
                        d_prod = pkg.get("dependencies")
                        d_dev = pkg.get("devDependencies")
                        deps: set[str] = set()
                        if isinstance(d_prod, dict):
                            deps.update(str(k) for k in d_prod.keys())
                        elif d_prod is not None:
                            violations.append(f"malformed_foundry_package_deps:{rel_file}")
                        if isinstance(d_dev, dict):
                            deps.update(str(k) for k in d_dev.keys())
                        elif d_dev is not None:
                            violations.append(f"malformed_foundry_package_devdeps:{rel_file}")
                        hit = sorted(deps & COMMERCIAL_WEBAPP_PKG_DEPS)
                        if hit:
                            violations.append(f"commercial_webapp_pkg_deps:{rel_file}:{','.join(hit)}")
                except Exception:
                    violations.append(f"unreadable_or_corrupt_foundry_package_json:{rel_file}")
    return {"ok": len(violations) == 0, "checked": True, "violations": violations}


def validate_foundry_gpu_lease(
    lease_doc: dict[str, Any],
    *,
    now_epoch: float,
    previous_lease_epoch: int = 0,
) -> dict[str, Any]:
    """Validates a `foundry` GPU/VRAM lease lock with monotonic `lease_epoch` and TTL crash recovery."""
    if not isinstance(lease_doc, dict):
        return {"ok": False, "holder_seat": "", "lease_epoch": -1, "expired": False, "issues": ["lease_doc_not_dict"]}
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, (int, float)) or not math.isfinite(float(now_epoch)):
        raise ValueError("now_epoch must be a finite number")
    if isinstance(previous_lease_epoch, bool) or not isinstance(previous_lease_epoch, int):
        raise ValueError("previous_lease_epoch must be an integer")

    issues: list[str] = []
    holder = str(lease_doc.get("holder_seat") or "").strip()
    gen = lease_doc.get("lease_epoch")
    exp = lease_doc.get("expires_at_epoch")
    if not holder or not SEAT_ID_RE.fullmatch(holder):
        issues.append("invalid_gpu_lease_holder")
    if isinstance(gen, bool) or not isinstance(gen, int) or gen <= previous_lease_epoch:
        issues.append(f"non_monotonic_gpu_lease_epoch:{gen}<={previous_lease_epoch}")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(float(exp)):
        issues.append("missing_or_nonfinite_gpu_lease_expiry")
    elif float(exp) <= float(now_epoch):
        issues.append("expired_gpu_lease_recoverable")
    return {
        "ok": len(issues) == 0,
        "holder_seat": holder,
        "lease_epoch": gen if isinstance(gen, int) and not isinstance(gen, bool) else -1,
        "expired": "expired_gpu_lease_recoverable" in issues,
        "issues": issues,
    }


def evaluate_pipeline_handoff(
    *,
    stages: list[str] | tuple[str, ...],
    from_seat: str,
    to_seat: str,
    direction: str,
    artifact_sha256: str = "",
    bounce_count: int = 0,
    max_bounce_count: int = 3,
    seen_stage_shas: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Enforces strict DAG stage transitions (`i -> i+1` forward or `i -> i-1` bounce) for `pipeline` decks."""
    ordered = [str(s).strip() for s in stages if str(s).strip()]
    issues: list[str] = []
    if len(ordered) < 2 or len(set(ordered)) != len(ordered):
        return {"ok": False, "issues": ["invalid_pipeline_stages"]}
    if from_seat not in ordered:
        issues.append(f"unknown_pipeline_source:{from_seat}")
        return {"ok": False, "issues": issues}

    src_idx = ordered.index(from_seat)
    mode = str(direction or "").strip().lower()
    if mode == "forward":
        if src_idx == len(ordered) - 1:
            if to_seat and to_seat != "TERMINAL_DELIVERY":
                issues.append("terminal_stage_must_deliver_not_relay")
        else:
            expected_next = ordered[src_idx + 1]
            if to_seat != expected_next:
                issues.append(f"pipeline_stage_skip_or_wrong_target:{from_seat}->{to_seat}(expected:{expected_next})")
        norm_sha = str(artifact_sha256 or "").strip().lower()
        if not SHA256_HEX_RE.fullmatch(norm_sha):
            issues.append("missing_or_invalid_artifact_sha256")
        elif seen_stage_shas and norm_sha in {str(x).strip().lower() for x in seen_stage_shas}:
            issues.append("duplicate_stale_artifact_sha256_replay")
    elif mode == "bounce":
        if src_idx == 0:
            issues.append("stage1_cannot_bounce_back_must_block_to_owner")
        else:
            expected_prev = ordered[src_idx - 1]
            if to_seat != expected_prev:
                issues.append(f"invalid_bounce_target:{from_seat}->{to_seat}(expected:{expected_prev})")
        if isinstance(max_bounce_count, bool) or not isinstance(max_bounce_count, int) or max_bounce_count < 1:
            issues.append("invalid_max_bounce_count")
        elif isinstance(bounce_count, bool) or not isinstance(bounce_count, int) or bounce_count < 1:
            issues.append("invalid_bounce_count")
        elif bounce_count > max_bounce_count:
            issues.append(f"pipeline_bounce_limit_exceeded:{bounce_count}>{max_bounce_count}")
    else:
        issues.append(f"unsupported_pipeline_direction:{direction!r}")

    return {
        "ok": len(issues) == 0,
        "direction": mode,
        "from_stage_index": src_idx + 1,
        "from_seat": from_seat,
        "to_seat": to_seat,
        "issues": issues,
    }


def validate_deck_manifest(
    manifest: dict[str, Any],
    *,
    verify_sha256: bool = False,
    check_filesystem: bool = True,
) -> dict[str, Any]:
    """Fail-Closed declarative validation of a `DECK_MANIFEST.json` (or multi-deck `decks` bundle) contract."""
    if not isinstance(manifest, dict):
        return {"ok": False, "issues": ["manifest_not_dict"]}

    if "decks" in manifest:
        b_issues: list[str] = []
        allowed_bundle = {"schema_version", "bundle_id", "family", "decks", "manifest_sha256"}
        unk_b = sorted(set(manifest.keys()) - allowed_bundle)
        if unk_b:
            b_issues.append(f"unknown_bundle_fields:{','.join(unk_b)}")
        raw_decks = manifest.get("decks")
        if not isinstance(raw_decks, list) or not raw_decks:
            return {"ok": False, "issues": [*b_issues, "empty_or_invalid_decks_bundle"]}
        sub_results: list[dict[str, Any]] = []
        for idx, sub in enumerate(raw_decks):
            res = validate_deck_manifest(sub, verify_sha256=verify_sha256, check_filesystem=check_filesystem)
            sub_results.append(res)
            if not res.get("ok"):
                for iss in res.get("issues") or []:
                    b_issues.append(f"decks[{idx}]:{iss}")
        b_comp_sha = compute_deck_manifest_sha256(manifest)
        b_decl_sha = str(manifest.get("manifest_sha256") or "").strip()
        if verify_sha256 or b_decl_sha:
            if b_decl_sha != b_comp_sha:
                b_issues.append(f"manifest_sha256_mismatch:declared={b_decl_sha[:12]}!=computed={b_comp_sha[:12]}")
        return {
            "ok": len(b_issues) == 0,
            "bundle_id": str(manifest.get("bundle_id") or ""),
            "deck_count": len(raw_decks),
            "decks": sub_results,
            "manifest_sha256": b_comp_sha,
            "issues": b_issues,
        }

    issues: list[str] = []
    unknown_keys = sorted(set(manifest.keys()) - ALLOWED_MANIFEST_KEYS)
    if unknown_keys:
        issues.append(f"unknown_manifest_fields:{','.join(unknown_keys)}")

    deck_id = str(manifest.get("deck_id") or "").strip()
    if not DECK_ID_RE.fullmatch(deck_id):
        issues.append(f"invalid_deck_id:{deck_id!r}")

    topo = str(manifest.get("topology") or "").strip().lower()
    if topo not in DECK_TOPOLOGY_SPECS:
        issues.append(f"invalid_or_missing_topology:{topo!r}")
        return {"ok": False, "deck_id": deck_id, "topology": topo, "issues": issues}

    spec = DECK_TOPOLOGY_SPECS[topo]
    raw_seats = manifest.get("seats")
    if not isinstance(raw_seats, list) or not raw_seats:
        issues.append("missing_seats_list")
        seats: list[str] = []
    else:
        seats = [str(s.get("id") if isinstance(s, dict) else s).strip() for s in raw_seats]
        for sid in seats:
            if not SEAT_ID_RE.fullmatch(sid):
                issues.append(f"invalid_seat_id:{sid!r}")
        if len(set(seats)) != len(seats):
            issues.append("duplicate_seat_ids")
        if len(seats) < spec["min_seats"] or len(seats) > spec["max_seats"]:
            issues.append(f"seat_count_out_of_bounds:{len(seats)}(expected:{spec['min_seats']}..{spec['max_seats']})")

    lead_seat = str(manifest.get("lead_seat") or "").strip()
    if seats and lead_seat and lead_seat not in seats:
        issues.append(f"lead_seat_not_in_seats:{lead_seat}")

    if topo == "squad":
        if not lead_seat:
            issues.append("squad_missing_lead_seat")
        if manifest.get("lead_business_code_write") is not False:
            issues.append("squad_lead_business_code_write_must_be_false")
        if manifest.get("horizontal_peer_comms") is not True:
            issues.append("squad_horizontal_peer_comms_required")
        now_board = str(manifest.get("shared_now_board") or "").strip()
        if not now_board.endswith("NOW.md"):
            issues.append("squad_missing_shared_now_md")

    elif topo == "hub_spoke":
        if not lead_seat:
            issues.append("hub_spoke_missing_hub_seat")
        if manifest.get("cross_spoke_write") is not False:
            issues.append("hub_spoke_cross_spoke_write_forbidden")
        if manifest.get("horizontal_coupling") is not False:
            issues.append("hub_spoke_horizontal_coupling_forbidden")

    elif topo == "pipeline":
        stages = manifest.get("stages")
        if not isinstance(stages, list) or len(stages) < 2:
            issues.append("pipeline_requires_at_least_2_ordered_stages")
        elif [str(x).strip() for x in stages] != seats:
            issues.append("pipeline_stages_must_match_ordered_seats")
        max_b = manifest.get("max_bounce_count", 3)
        if isinstance(max_b, bool) or not isinstance(max_b, int) or not (1 <= max_b <= 10):
            issues.append("pipeline_invalid_max_bounce_count")

    elif topo == "foundry":
        if manifest.get("commercial_web_app_dev_mixed") is not False:
            issues.append("foundry_commercial_webapp_mix_forbidden")
        hygiene_ok = (manifest.get("corpus_hygiene_verified") is True) or (manifest.get("corpus_hygiene_pf061") is True)
        if not hygiene_ok:
            issues.append("foundry_missing_corpus_hygiene_gate")
        if manifest.get("eval_harness_bound") is not True:
            issues.append("foundry_missing_eval_harness")
        if manifest.get("gpu_lease_lock_required") is not True:
            issues.append("foundry_missing_gpu_lease_lock")
        svc = str(manifest.get("resident_svc_gateway") or "").strip()
        if not SVC_SESSION_RE.fullmatch(svc):
            issues.append(f"foundry_invalid_resident_svc_gateway:{svc!r}")
        ws_root = str(manifest.get("workspace_root") or "").strip()
        if check_filesystem:
            if not ws_root:
                issues.append("foundry_missing_workspace_root_for_fs_purity_check")
            else:
                purity = audit_foundry_workspace_purity(ws_root)
                if not purity["ok"]:
                    issues.extend(purity["violations"])

    elif topo == "overwatch":
        if manifest.get("heavy_business_code_write") is not False:
            issues.append("overwatch_heavy_business_code_forbidden")
        if manifest.get("federated_brief_enabled") is not True:
            issues.append("overwatch_missing_federated_brief")
        if manifest.get("channel_deconfliction_enabled") is not True:
            issues.append("overwatch_missing_channel_deconfliction")

    elif topo == "solo":
        blind_ok = (manifest.get("pre_release_blind_review_required") is True) or (manifest.get("pre_release_star_consult_required") is True)
        if not blind_ok:
            issues.append("solo_missing_pre_release_blind_review_gate")
        if manifest.get("external_egress_allowed") is False:
            issues.append("solo_blind_review_conflicts_with_zero_egress_use_vault")

    elif topo == "red_blue":
        gen_s = str(manifest.get("generator_seat") or "").strip()
        crit_s = str(manifest.get("critic_seat") or "").strip()
        if not gen_s or not crit_s or gen_s == crit_s or {gen_s, crit_s} != set(seats):
            issues.append("red_blue_requires_distinct_generator_and_critic_seats")
        if manifest.get("leaked_generator_context") is not False:
            issues.append("red_blue_generator_context_leak_forbidden")
        if manifest.get("shared_mutable_bus_between_twins") is not False:
            issues.append("red_blue_shared_mutable_scratch_forbidden")

    elif topo == "vault":
        if manifest.get("redacted_to_peers") is not True:
            issues.append("vault_requires_peer_redaction")
        if manifest.get("default_hibernated") is not True:
            issues.append("vault_requires_default_hibernation")
        if manifest.get("external_egress_allowed") is not False:
            issues.append("vault_external_egress_forbidden")

    computed_sha = compute_deck_manifest_sha256(manifest)
    declared_sha = str(manifest.get("manifest_sha256") or "").strip()
    if verify_sha256 or declared_sha:
        if declared_sha != computed_sha:
            issues.append(f"manifest_sha256_mismatch:declared={declared_sha[:12]}!=computed={computed_sha[:12]}")

    return {
        "ok": len(issues) == 0,
        "deck_id": deck_id,
        "topology": topo,
        "family": spec["family"],
        "seat_count": len(seats),
        "manifest_sha256": computed_sha,
        "issues": issues,
    }


def build_default_deck_manifest(
    *,
    topology: str,
    deck_id: str,
    deck_label: str,
    lead_seat: str,
    member_seats: list[str] | tuple[str, ...] = (),
    workspace_root: str = "",
    resident_svc_gateway: str = "",
) -> dict[str, Any]:
    """Constructs a canonical, hash-sealed `DECK_MANIFEST.json` contract."""
    topo = str(topology or "").strip().lower()
    spec = get_deck_topology_spec(topo)
    all_seats = [lead_seat, *[s for s in member_seats if s]]
    doc: dict[str, Any] = {
        "schema_version": "0.4.0",
        "deck_id": deck_id,
        "deck_label": deck_label,
        "topology": topo,
        "lead_seat": lead_seat,
        "approval_owner": lead_seat,
        "seats": all_seats,
    }
    if workspace_root:
        doc["workspace_root"] = workspace_root

    if topo == "squad":
        doc["lead_business_code_write"] = False
        doc["horizontal_peer_comms"] = True
        doc["shared_now_board"] = "NOW.md"
    elif topo == "hub_spoke":
        doc["cross_spoke_write"] = False
        doc["horizontal_coupling"] = False
    elif topo == "pipeline":
        doc["stages"] = list(all_seats)
        doc["max_bounce_count"] = 3
    elif topo == "foundry":
        doc["commercial_web_app_dev_mixed"] = False
        doc["corpus_hygiene_verified"] = True
        doc["eval_harness_bound"] = True
        doc["gpu_lease_lock_required"] = True
        doc["resident_svc_gateway"] = resident_svc_gateway or f"svc-{deck_id}-infer"
    elif topo == "overwatch":
        doc["heavy_business_code_write"] = False
        doc["federated_brief_enabled"] = True
        doc["channel_deconfliction_enabled"] = True
    elif topo == "solo":
        doc["pre_release_blind_review_required"] = True
        doc["external_egress_allowed"] = True
    elif topo == "red_blue":
        doc["generator_seat"] = all_seats[0] if len(all_seats) >= 1 else ""
        doc["critic_seat"] = all_seats[1] if len(all_seats) >= 2 else ""
        doc["leaked_generator_context"] = False
        doc["shared_mutable_bus_between_twins"] = False
    elif topo == "vault":
        doc["redacted_to_peers"] = True
        doc["default_hibernated"] = True
        doc["external_egress_allowed"] = False

    doc["manifest_sha256"] = compute_deck_manifest_sha256(doc)
    chk = validate_deck_manifest(doc, verify_sha256=True, check_filesystem=False)
    if not chk["ok"]:
        raise ValueError(f"Invalid deck configuration for topology '{topo}' ({spec['summary']}): {chk['issues']}")
    return doc
