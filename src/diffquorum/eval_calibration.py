# SPDX-FileCopyrightText: 2026 DiffQuorum Contributors
# SPDX-License-Identifier: MIT
"""Clean-room evaluation calibration, trainer-examiner isolation & cross-host approval anchors (v0.6.0).

Pure Python 3.10+ stdlib only, zero third-party dependencies, zero network I/O.
Provides three fail-closed governance primitives:
  1. Binary judge calibration (`Se`, `Sp`, `Youden's J`, `Cohen's Kappa`) & Wilson-interval
     Rogan-Gladen true pass-rate estimation (`calibrate_judge_binary`, `rogan_gladen_true_rate`).
  2. Physical trainer-examiner vault isolation & ID/hash decontamination verifier
     (`evaluate_trainer_examiner_isolation`).
  3. Deterministic, HMAC-bound cross-node V2.3 approval anchor minting & verification
     (`mint_cross_host_approval_anchor`, `verify_cross_host_approval_anchor`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
from typing import Any, Iterable, Mapping, Sequence

CROSS_HOST_APPROVAL_SCHEMA = "diffquorum-cross-host-approval/v1"
DEFAULT_DISPATCH_TTL_SEC = 14400.0
DEFAULT_INBOX_TTL_SEC = 86400.0
DEFAULT_MAX_FUTURE_SKEW_SEC = 60.0
MIN_HMAC_KEY_BYTES = 16

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PLAN_ID_RE = re.compile(r"^PLN-[0-9]{8}-[0-9]{3,}$")
_MESH_PREFIX_RE = re.compile(r"^(?:【[^】\r\n]{1,48}】)?\[MESH:[A-Za-z0-9._:-]{1,64}\]\s*")
_FLOAT_EPS = 1e-12
_WILSON_Z_95 = 1.959963984540054


def _strict_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{field_name} must be a strict int (not bool), got {type(val).__name__}")
    return val


def _strict_finite_float(val: Any, field_name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{field_name} must be a finite number (not bool), got {type(val).__name__}")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise ValueError(f"{field_name} exceeds finite IEEE 754 float range") from exc
    if not math.isfinite(fval):
        raise ValueError(f"{field_name} must be finite, got {val!r}")
    return fval


def strict_binary_label(val: Any, field_name: str, *, allow_strings: bool = True) -> bool:
    """Strictly parse binary pass/fail flags without Python truthiness coercion (`bool('false') == True`)."""
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val in (0, 1):
            return bool(val)
        raise ValueError(f"{field_name} int must be 0 or 1, got {val!r}")
    if allow_strings and isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "pass", "1"):
            return True
        if low in ("false", "fail", "0"):
            return False
    raise ValueError(f"{field_name} must be bool/0/1/pass/fail, got {val!r}")


def _parse_aware_iso_timestamp(raw: Any, field_name: str) -> dt.datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 string")
    s = raw.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field_name} must include explicit timezone offset")
    return parsed


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid_utf8_surrogate: {exc}") from exc


# ---------------------------------------------------------------------------
# 1. Binary Judge Calibration & Wilson + Rogan-Gladen True Pass-Rate Estimator
# ---------------------------------------------------------------------------
def calibrate_judge_binary(
    golden_items: Sequence[Mapping[str, Any]],
    judge_predictions: Mapping[str, Any],
    *,
    min_items: int = 30,
    min_agreement: float = 0.90,
    min_youden_j: float = 0.80,
) -> dict[str, Any]:
    """Calibrate an LLM/automated judge against dual-class human golden labels (`Se`, `Sp`, `Youden's J`, `Cohen's Kappa`)."""
    issues: list[str] = []
    try:
        req_min = _strict_int(min_items, "min_items")
        min_ag = _strict_finite_float(min_agreement, "min_agreement")
        min_yj = _strict_finite_float(min_youden_j, "min_youden_j")
    except ValueError as exc:
        return {"ok": False, "calibrated": False, "issues": [str(exc)]}

    if req_min < 2:
        issues.append(f"invalid_min_items: {req_min} < 2")
    if not (0.0 < min_ag <= 1.0):
        issues.append(f"invalid_min_agreement: {min_ag} not in (0, 1]")
    if not (0.0 < min_yj <= 1.0):
        issues.append(f"invalid_min_youden_j: {min_yj} not in (0, 1]")
    if not isinstance(golden_items, (list, tuple)):
        issues.append("golden_items must be a list of objects")
    if not isinstance(judge_predictions, Mapping):
        issues.append("judge_predictions must be an object mapping item id -> binary label")
    if issues:
        return {"ok": False, "calibrated": False, "issues": issues}

    if len(golden_items) < req_min:
        return {
            "ok": False,
            "calibrated": False,
            "total": len(golden_items),
            "min_items": req_min,
            "issues": [f"insufficient_golden_items: {len(golden_items)} < {req_min}"],
        }

    seen_ids: set[str] = set()
    tp = tn = fp = fn = 0
    for idx, row in enumerate(golden_items, start=1):
        if not isinstance(row, Mapping):
            return {"ok": False, "calibrated": False, "issues": [f"golden row #{idx} must be an object"]}
        raw_id = row.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return {"ok": False, "calibrated": False, "issues": [f"golden row #{idx} missing non-empty string id"]}
        cid = raw_id.strip()
        if cid in seen_ids:
            return {"ok": False, "calibrated": False, "issues": [f"duplicate_golden_id: {cid}"]}
        seen_ids.add(cid)
        if cid not in judge_predictions:
            return {"ok": False, "calibrated": False, "issues": [f"missing_judge_prediction: {cid}"]}
        if "expected_pass" not in row or row["expected_pass"] is None:
            return {"ok": False, "calibrated": False, "issues": [f"missing_expected_pass: {cid}"]}
        try:
            exp = strict_binary_label(row["expected_pass"], f"golden[{cid}].expected_pass")
            pred = strict_binary_label(judge_predictions[cid], f"predictions[{cid}]")
        except ValueError as exc:
            return {"ok": False, "calibrated": False, "issues": [str(exc)]}
        if exp and pred:
            tp += 1
        elif (not exp) and (not pred):
            tn += 1
        elif (not exp) and pred:
            fp += 1
        else:
            fn += 1

    if (tp + fn) == 0 or (tn + fp) == 0:
        return {
            "ok": False,
            "calibrated": False,
            "total": tp + tn + fp + fn,
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "issues": ["single_class_golden_set: both positive and negative examples are required"],
        }

    total = tp + tn + fp + fn
    se = tp / (tp + fn)
    sp = tn / (tn + fp)
    youden_j = se + sp - 1.0
    agreement = (tp + tn) / total
    p_yes_gold = (tp + fn) / total
    p_yes_judge = (tp + fp) / total
    p_chance = p_yes_gold * p_yes_judge + (1.0 - p_yes_gold) * (1.0 - p_yes_judge)
    denom = 1.0 - p_chance
    kappa = (1.0 if abs(agreement - 1.0) <= _FLOAT_EPS else 0.0) if denom <= _FLOAT_EPS else (agreement - p_chance) / denom

    if agreement + _FLOAT_EPS < min_ag:
        issues.append(f"agreement_below_floor: {agreement:.4f} < {min_ag:.4f}")
    if youden_j + _FLOAT_EPS < min_yj:
        issues.append(f"youden_j_below_floor: {youden_j:.4f} < {min_yj:.4f}")

    ok = len(issues) == 0
    return {
        "ok": ok,
        "calibrated": ok,
        "total": total,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "agreement_rate": round(agreement, 4),
        "sensitivity_tpr": round(se, 4),
        "specificity_tnr": round(sp, 4),
        "youden_j": round(youden_j, 4),
        "cohens_kappa": round(kappa, 4),
        "issues": issues,
    }


def rogan_gladen_true_rate(
    *,
    observed_passes: int,
    total_evaluated: int,
    sensitivity: float,
    specificity: float,
    min_youden_j: float = 0.20,
) -> dict[str, Any]:
    """Estimate de-biased true pass rate via Rogan-Gladen with asymptotic 95% Wilson CI (fixed Se/Sp)."""
    try:
        k = _strict_int(observed_passes, "observed_passes")
        n = _strict_int(total_evaluated, "total_evaluated")
        se = _strict_finite_float(sensitivity, "sensitivity")
        sp = _strict_finite_float(specificity, "specificity")
        min_j = _strict_finite_float(min_youden_j, "min_youden_j")
    except ValueError as exc:
        return {"ok": False, "issues": [str(exc)]}

    issues: list[str] = []
    if n <= 0 or k < 0 or k > n:
        issues.append(f"invalid_counts: observed_passes={k}, total_evaluated={n}")
    if not (0.0 <= se <= 1.0 and 0.0 <= sp <= 1.0):
        issues.append(f"sensitivity_specificity_out_of_bounds: se={se}, sp={sp}")
    if not (0.0 < min_j < 1.0):
        issues.append(f"invalid_min_youden_j: {min_j} not in (0, 1)")
    try:
        n_f = float(n)
        k_f = float(k)
        if not (math.isfinite(n_f) and math.isfinite(k_f)):
            issues.append("integer_overflow: observed_passes/total_evaluated exceed IEEE 754 float range")
    except OverflowError:
        issues.append("integer_overflow: observed_passes/total_evaluated exceed IEEE 754 float range")
    if issues:
        return {"ok": False, "issues": issues}

    j = se + sp - 1.0
    if j <= min_j + _FLOAT_EPS:
        return {
            "ok": False,
            "youden_j": round(j, 4),
            "issues": [f"uninformative_judge: youden_j={j:.4f} <= {min_j:.4f}"],
        }

    q = k_f / n_f
    raw_theta = (q + sp - 1.0) / j
    clamped = raw_theta < 0.0 or raw_theta > 1.0
    theta = max(0.0, min(1.0, raw_theta))

    # Map asymptotic 95% Wilson score interval for q through the affine Rogan-Gladen transform (treating Se/Sp as fixed)
    z2 = _WILSON_Z_95 * _WILSON_Z_95
    w_denom = 1.0 + z2 / n_f
    w_center = (q + z2 / (2.0 * n_f)) / w_denom
    w_rad = (_WILSON_Z_95 * math.sqrt((q * (1.0 - q) + z2 / (4.0 * n_f)) / n_f)) / w_denom
    q_lo = max(0.0, w_center - w_rad)
    q_hi = min(1.0, w_center + w_rad)
    ci_lo = max(0.0, min(1.0, (q_lo + sp - 1.0) / j))
    ci_hi = max(0.0, min(1.0, (q_hi + sp - 1.0) / j))

    return {
        "ok": True,
        "observed_passes": k,
        "total_evaluated": n,
        "observed_pass_rate": round(q, 4),
        "raw_estimate": round(raw_theta, 4),
        "true_pass_rate_estimate": round(theta, 4),
        "clamped": clamped,
        "ci95_low": round(ci_lo, 4),
        "ci95_high": round(ci_hi, 4),
        "ci_method": "wilson_rogan_gladen",
        "youden_j": round(j, 4),
        "issues": [],
    }


# ---------------------------------------------------------------------------
# 2. Trainer-Examiner Physical Vault Isolation & Decontamination Gate
# ---------------------------------------------------------------------------
def _validate_clean_dir_path(
    raw: Any,
    label: str,
    *,
    check_filesystem: bool = True,
) -> tuple[pathlib.Path | None, str | None]:
    if not isinstance(raw, str) or not raw.strip():
        return None, f"{label}: must be a non-empty path string"
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        return None, f"{label}: contains forbidden control character"
    # Never call os.path.abspath() before os.path.realpath(): abspath collapses `..` lexically
    # BEFORE resolving symlinks, letting `/trainer/link_into_vault/..` bypass overlap detection!
    raw_exp = os.path.expanduser(raw.strip())
    raw_trimmed = raw_exp.rstrip(os.sep) or raw_exp
    try:
        if os.path.islink(raw_trimmed):
            return None, f"{label}: symlinked path rejected ({raw_trimmed})"
        real = pathlib.Path(os.path.realpath(raw_exp))
        if check_filesystem and not real.is_dir():
            return None, f"{label}: directory does not exist or is not a directory ({real})"
    except OSError as exc:
        return None, f"{label}: filesystem check failed ({exc})"
    return real, None


def _ancestor_inodes(p: pathlib.Path) -> tuple[tuple[int, int], set[tuple[int, int]]] | None:
    """Return `(self_dev_ino, all_ancestor_dev_inos)` via `os.stat`, immune to case-insensitive FS & NFC/NFD."""
    try:
        st_self = os.stat(p)
    except OSError:
        return None
    self_id = (st_self.st_dev, st_self.st_ino)
    anc: set[tuple[int, int]] = {self_id}
    for par in p.parents:
        try:
            st_p = os.stat(par)
            anc.add((st_p.st_dev, st_p.st_ino))
        except OSError:
            return None
    return self_id, anc


def _paths_overlap_physical(a: pathlib.Path, b: pathlib.Path, *, check_filesystem: bool = True) -> tuple[bool, str]:
    if a == b or a.is_relative_to(b) or b.is_relative_to(a):
        return True, "vault_path_overlap"
    if check_filesystem:
        ia = _ancestor_inodes(a)
        ib = _ancestor_inodes(b)
        if ia is None or ib is None:
            return True, "vault_inode_stat_failed"
        if ia[0] in ib[1] or ib[0] in ia[1]:
            return True, "vault_inode_overlap"
    else:
        import sys as _sys
        import unicodedata as _ud
        if _sys.platform in ("darwin", "win32"):
            af = pathlib.PurePath(*[_ud.normalize("NFC", part).casefold() for part in a.parts])
            bf = pathlib.PurePath(*[_ud.normalize("NFC", part).casefold() for part in b.parts])
            if af == bf or af.is_relative_to(bf) or bf.is_relative_to(af):
                return True, "vault_casefold_overlap"
    return False, ""


def evaluate_trainer_examiner_isolation(
    *,
    trainer_workspace: str,
    exam_vault_path: str,
    trainer_extra_dirs: Sequence[str] = (),
    exam_item_ids: Iterable[str] = (),
    trainer_corpus_ids: Iterable[str] = (),
    judge_ids: Sequence[str] = (),
    min_judges: int = 2,
    check_filesystem: bool = True,
) -> dict[str, Any]:
    """Verify physical filesystem disjointness (realpath + (st_dev, st_ino) ancestor walk), zero ID leakage & >=min_judges."""
    issues: list[str] = []
    if not isinstance(check_filesystem, bool):
        return {"ok": False, "issues": ["check_filesystem must be a strict bool"]}
    try:
        req_judges = _strict_int(min_judges, "min_judges")
    except ValueError as exc:
        return {"ok": False, "issues": [str(exc)]}
    if req_judges < 1:
        issues.append(f"invalid_min_judges: {req_judges} < 1")

    tr_real, tr_err = _validate_clean_dir_path(trainer_workspace, "trainer_workspace", check_filesystem=check_filesystem)
    ev_real, ev_err = _validate_clean_dir_path(exam_vault_path, "exam_vault_path", check_filesystem=check_filesystem)
    if tr_err:
        issues.append(tr_err)
    if ev_err:
        issues.append(ev_err)

    all_trainer_dirs: list[tuple[str, pathlib.Path]] = []
    if tr_real is not None:
        all_trainer_dirs.append(("trainer_workspace", tr_real))
    if not isinstance(trainer_extra_dirs, (list, tuple)):
        issues.append("trainer_extra_dirs must be a sequence of path strings")
    else:
        for idx, extra in enumerate(trainer_extra_dirs):
            ex_real, ex_err = _validate_clean_dir_path(extra, f"trainer_extra_dirs[{idx}]", check_filesystem=check_filesystem)
            if ex_err:
                issues.append(ex_err)
            elif ex_real is not None:
                all_trainer_dirs.append((f"trainer_extra_dirs[{idx}]", ex_real))

    if ev_real is not None:
        for lbl, td in all_trainer_dirs:
            hit, reason = _paths_overlap_physical(ev_real, td, check_filesystem=check_filesystem)
            if hit:
                issues.append(f"{reason}: {lbl} overlaps exam_vault_path")

    exam_set: set[str] = set()
    if isinstance(exam_item_ids, (str, bytes)) or not isinstance(exam_item_ids, (list, tuple, set, frozenset)):
        issues.append("exam_item_ids must be a sequence or set of non-empty strings")
    else:
        for item in exam_item_ids:
            if not isinstance(item, str) or not item.strip():
                issues.append("invalid_exam_item_id: expected non-empty string")
                break
            exam_set.add(item.strip())

    corpus_set: set[str] = set()
    if isinstance(trainer_corpus_ids, (str, bytes)) or not isinstance(trainer_corpus_ids, (list, tuple, set, frozenset)):
        issues.append("trainer_corpus_ids must be a sequence or set of non-empty strings")
    else:
        for item in trainer_corpus_ids:
            if not isinstance(item, str) or not item.strip():
                issues.append("invalid_trainer_corpus_id: expected non-empty string")
                break
            corpus_set.add(item.strip())

    overlap = sorted(exam_set & corpus_set)
    if overlap:
        issues.append(f"corpus_exam_contamination: {len(overlap)} overlapping item ID(s)")

    unique_judges: list[str] = []
    seen_j: set[str] = set()
    if not isinstance(judge_ids, (list, tuple)):
        issues.append("judge_ids must be a sequence of judge identifiers")
    else:
        for jid in judge_ids:
            if not isinstance(jid, str) or not jid.strip():
                issues.append("invalid_judge_id: expected non-empty string")
                break
            norm_j = jid.strip().lower()
            if norm_j not in seen_j:
                seen_j.add(norm_j)
                unique_judges.append(norm_j)
        if len(unique_judges) < req_judges:
            issues.append(f"insufficient_distinct_judges: {len(unique_judges)} < {req_judges}")

    return {
        "ok": len(issues) == 0,
        "trainer_dirs_checked": len(all_trainer_dirs),
        "exam_items_count": len(exam_set),
        "trainer_corpus_count": len(corpus_set),
        "contamination_count": len(overlap),
        "contamination_sample": overlap[:20],
        "distinct_judges": unique_judges,
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# 3. Deterministic Cross-Host Approval Anchor Minting & Verification
# ---------------------------------------------------------------------------
def _coerce_hmac_key(raw_key: str | bytes | None) -> bytes | None:
    if raw_key is None:
        return None
    if isinstance(raw_key, bytes):
        kb = raw_key.strip()
    elif isinstance(raw_key, str):
        kb = raw_key.strip().encode("utf-8")
    else:
        raise ValueError("shared_hmac_key must be str, bytes, or None")
    if not kb:
        return None
    if len(kb) < MIN_HMAC_KEY_BYTES:
        raise ValueError(f"shared_hmac_key must be >= {MIN_HMAC_KEY_BYTES} bytes")
    return kb


def _compute_anchor_mac(anchor: Mapping[str, Any], *, to_seat: str, title: str, key_bytes: bytes) -> str:
    payload = {
        "schema": CROSS_HOST_APPROVAL_SCHEMA,
        "origin_host": str(anchor.get("origin_host") or "").strip().lower(),
        "seat": str(anchor.get("seat") or "").strip(),
        "conv_id": str(anchor.get("conv_id") or "").strip().lower(),
        "step_index": int(anchor["step_index"]),
        "timestamp": str(anchor.get("timestamp") or "").strip(),
        "content_sha256": str(anchor.get("content_sha256") or "").strip().lower(),
        "plan_id": str(anchor.get("plan_id") or "").strip().upper(),
        "relayed_by": str(anchor.get("relayed_by") or "").strip(),
        "to_seat": to_seat.strip(),
        "title": title.strip(),
    }
    return hmac.new(key_bytes, _canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def mint_cross_host_approval_anchor(
    *,
    origin_host: str,
    seat: str,
    conv_id: str,
    step_index: int,
    timestamp: str,
    content_sha256: str,
    to_seat: str,
    title: str,
    shared_hmac_key: str | bytes,
    plan_id: str = "",
    relayed_by: str = "",
) -> dict[str, Any]:
    """Mint a canonical HMAC-SHA256-signed `diffquorum-cross-host-approval/v1` anchor."""
    kb = _coerce_hmac_key(shared_hmac_key)
    if kb is None:
        raise ValueError("shared_hmac_key is required to mint a signed cross-host anchor")
    oh = origin_host.strip().lower()
    st = seat.strip()
    ts_seat = to_seat.strip()
    if not _SAFE_ID_RE.fullmatch(oh) or not _SAFE_ID_RE.fullmatch(st) or not _SAFE_ID_RE.fullmatch(ts_seat):
        raise ValueError("origin_host, seat, and to_seat must match safe identifier pattern")
    if st == ts_seat:
        raise ValueError("seat cannot self-approve a ticket addressed to itself")
    cid = conv_id.strip().lower()
    if not _UUID_RE.fullmatch(cid):
        raise ValueError("conv_id must be a canonical lowercase UUID")
    sidx = _strict_int(step_index, "step_index")
    if sidx < 0:
        raise ValueError("step_index must be >= 0")
    csha = content_sha256.strip().lower()
    if not _HEX64_RE.fullmatch(csha):
        raise ValueError("content_sha256 must be 64 lowercase hex characters")
    parsed_ts = _parse_aware_iso_timestamp(timestamp, "timestamp")
    norm_title = title.strip()
    if not norm_title:
        raise ValueError("title must be non-empty")

    doc: dict[str, Any] = {
        "schema": CROSS_HOST_APPROVAL_SCHEMA,
        "cross_host": True,
        "origin_host": oh,
        "seat": st,
        "conv_id": cid,
        "step_index": sidx,
        "timestamp": parsed_ts.isoformat(),
        "content_sha256": csha,
        "origin_title": norm_title,
        "verified_on_origin": True,
        "verified_via": "cross_host_hmac",
    }
    pid = plan_id.strip().upper()
    if pid:
        if not _PLAN_ID_RE.fullmatch(pid):
            raise ValueError(f"invalid plan_id: {pid!r}")
        doc["plan_id"] = pid
    rb = relayed_by.strip()
    if rb:
        if not _SAFE_ID_RE.fullmatch(rb):
            raise ValueError(f"invalid relayed_by: {rb!r}")
        doc["relayed_by"] = rb
    doc["hmac_sha256"] = _compute_anchor_mac(doc, to_seat=ts_seat, title=norm_title, key_bytes=kb)
    return doc


def verify_cross_host_approval_anchor(
    anchor: Mapping[str, Any],
    *,
    local_host: str,
    ticket_from: str,
    ticket_to: str,
    title: str,
    trusted_hosts: Iterable[str],
    trusted_coordinators: Iterable[str],
    trusted_relay_senders: Iterable[str],
    shared_hmac_key: str | bytes | None = None,
    require_hmac: bool = True,
    mode: str = "dispatch",
    ticket_created_at: str = "",
    now_ts: float | None = None,
    ttl_sec: float | None = None,
    max_future_skew_sec: float = DEFAULT_MAX_FUTURE_SKEW_SEC,
) -> dict[str, Any]:
    """Fail-closed verifier for cross-host V2.3 user approval anchors across federated mesh relays."""
    if not isinstance(anchor, Mapping):
        return {"ok": False, "issues": ["anchor must be a JSON object"]}

    try:
        kb = _coerce_hmac_key(shared_hmac_key)
        skew = _strict_finite_float(max_future_skew_sec, "max_future_skew_sec")
        now_ep = (
            dt.datetime.now(dt.timezone.utc).timestamp()
            if now_ts is None
            else _strict_finite_float(now_ts, "now_ts")
        )
        default_ttl = DEFAULT_DISPATCH_TTL_SEC if mode == "dispatch" else DEFAULT_INBOX_TTL_SEC
        eff_ttl = default_ttl if ttl_sec is None else _strict_finite_float(ttl_sec, "ttl_sec")
    except ValueError as exc:
        return {"ok": False, "issues": [str(exc)]}

    if not isinstance(require_hmac, bool):
        return {"ok": False, "issues": ["require_hmac must be a strict bool"]}
    for cname, cval in (
        ("trusted_hosts", trusted_hosts),
        ("trusted_coordinators", trusted_coordinators),
        ("trusted_relay_senders", trusted_relay_senders),
    ):
        if isinstance(cval, (str, bytes)) or not isinstance(cval, (list, tuple, set, frozenset)):
            return {"ok": False, "issues": [f"{cname} must be a sequence or set of strings"]}
    if mode not in ("dispatch", "inbox"):
        return {"ok": False, "issues": [f"invalid_mode: {mode!r}"]}
    if eff_ttl <= 0.0 or skew < 0.0:
        return {"ok": False, "issues": ["ttl_sec must be > 0 and max_future_skew_sec must be >= 0"]}

    t_hosts = {str(h).strip().lower() for h in trusted_hosts if str(h).strip()}
    t_coords = {str(c).strip() for c in trusted_coordinators if str(c).strip()}
    t_relays = {str(s).strip() for s in trusted_relay_senders if str(s).strip()}
    lhost = str(local_host or "").strip().lower()
    t_from = str(ticket_from or "").strip()
    t_to = str(ticket_to or "").strip()
    t_title = str(title or "").strip()

    issues: list[str] = []
    if str(anchor.get("schema") or "").strip() != CROSS_HOST_APPROVAL_SCHEMA:
        issues.append("unsupported_schema")
    if anchor.get("cross_host") is not True:
        issues.append("missing_cross_host_true")
    if anchor.get("verified_on_origin") is not True:
        issues.append("missing_verified_on_origin_true")

    origin_host = str(anchor.get("origin_host") or "").strip().lower()
    if not origin_host or origin_host not in t_hosts:
        issues.append(f"untrusted_origin_host: {origin_host!r}")
    if not lhost or origin_host == lhost:
        issues.append("same_host_or_empty_local_host")
    if t_from not in t_relays:
        issues.append(f"untrusted_relay_sender: {t_from!r}")

    seat = str(anchor.get("seat") or "").strip()
    relayed_by = str(anchor.get("relayed_by") or "").strip()
    if not _SAFE_ID_RE.fullmatch(seat):
        issues.append("invalid_seat")
    if relayed_by and not _SAFE_ID_RE.fullmatch(relayed_by):
        issues.append("invalid_relayed_by")
    if seat not in t_coords and relayed_by not in t_coords:
        issues.append("missing_trusted_coordinator_authority")
    if not _SAFE_ID_RE.fullmatch(t_to) or seat == t_to:
        issues.append("self_approval_or_invalid_recipient")

    conv_id = str(anchor.get("conv_id") or "").strip().lower()
    if not _UUID_RE.fullmatch(conv_id):
        issues.append("invalid_conv_id")

    step_idx = anchor.get("step_index")
    if isinstance(step_idx, bool) or not isinstance(step_idx, int) or step_idx < 0:
        issues.append("invalid_step_index")

    csha = str(anchor.get("content_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(csha):
        issues.append("invalid_content_sha256")

    pid = str(anchor.get("plan_id") or "").strip().upper()
    if pid and not _PLAN_ID_RE.fullmatch(pid):
        issues.append("invalid_plan_id")

    parsed_ts: dt.datetime | None = None
    try:
        parsed_ts = _parse_aware_iso_timestamp(anchor.get("timestamp"), "timestamp")
        age = now_ep - parsed_ts.timestamp()
        if age < -skew:
            issues.append(f"timestamp_in_future: {age:.1f}s")
        elif age > eff_ttl:
            issues.append(f"anchor_expired: {age:.1f}s > {eff_ttl:.1f}s")
        if ticket_created_at:
            ct_dt = _parse_aware_iso_timestamp(ticket_created_at, "ticket_created_at")
            if (ct_dt.timestamp() - parsed_ts.timestamp()) < -5.0:
                issues.append("ticket_predates_approval")
    except ValueError as exc:
        issues.append(str(exc))

    origin_title = str(anchor.get("origin_title") or "").strip()
    stripped_title = _MESH_PREFIX_RE.sub("", t_title).strip()
    if not t_title:
        issues.append("missing_title")
    elif origin_title and t_title != origin_title and stripped_title != origin_title:
        issues.append("origin_title_mismatch")

    raw_mac = str(anchor.get("hmac_sha256") or "").strip().lower()
    via_raw = str(anchor.get("verified_via") or "").strip()
    verified_via = ""

    if kb is not None:
        if not _HEX64_RE.fullmatch(raw_mac):
            issues.append("missing_or_malformed_hmac")
        elif not issues and parsed_ts is not None:
            norm_for_mac = {
                "origin_host": origin_host,
                "seat": seat,
                "conv_id": conv_id,
                "step_index": step_idx,
                "timestamp": parsed_ts.isoformat(),
                "content_sha256": csha,
                "plan_id": pid,
                "relayed_by": relayed_by,
            }
            try:
                expected_mac = _compute_anchor_mac(
                    norm_for_mac, to_seat=t_to, title=origin_title or t_title, key_bytes=kb
                )
            except ValueError as exc:
                issues.append(str(exc))
            else:
                if not hmac.compare_digest(raw_mac, expected_mac):
                    issues.append("hmac_signature_mismatch")
                else:
                    verified_via = "cross_host_hmac"
    elif require_hmac:
        issues.append("missing_shared_hmac_key")
    else:
        if raw_mac or via_raw == "cross_host_hmac":
            issues.append("hmac_present_without_local_key")
        elif via_raw not in ("ssh_mesh_origin_anchor", "dispatch_origin_verified"):
            issues.append(f"invalid_verified_via: {via_raw!r}")
        else:
            verified_via = via_raw

    return {
        "ok": len(issues) == 0,
        "verified_via": verified_via if not issues else "",
        "origin_host": origin_host,
        "seat": seat,
        "plan_id": pid,
        "issues": issues,
    }
