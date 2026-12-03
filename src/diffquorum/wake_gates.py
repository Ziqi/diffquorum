#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 DiffQuorum Contributors
# SPDX-License-Identifier: MIT
"""Six-gate 0-Token idle wakeup state machine (`[BUS-WAKE]`) for tmux + AI CLI panes."""

from __future__ import annotations

import fcntl
import json
import math
import os
import pathlib
import re
import shlex
import stat
import subprocess
import time
from typing import Any, Callable, Sequence

WAKE_TOKEN = "[BUS-WAKE]"
MIN_CLIENT_IDLE_SECONDS = 15.0
MAX_WAKE_ATTEMPTS_PER_MSG = 2
RATE_LIMIT_WINDOW_SECONDS = 120.0
RATE_LIMIT_MAX_WAKES = 2
RETRY_COOLDOWN_SECONDS = 30.0
MAX_MESSAGE_WAKE_AGE_SECONDS = 7200.0   # PF-021: 2h cap for plain chat messages
MAX_TICKET_WAKE_AGE_SECONDS = 86400.0   # PF-021: 24h cap for blocked PENDING tickets
COLD_INTERRUPTED_QUIESCENCE_SECONDS = 30.0
STALE_BG_TASK_UNBLOCK_SECONDS = 180.0

SILENT_FIRST_LINE_PREFIXES = ("【TERMINAL-ACK】", "【INFO-SYNC")
SUPPORTED_AGENT_COMMANDS = frozenset({"agy", "antigravity", "claude", "codex", "opencode"})

# Cursor-to-column-1 sequences mark real visual line breaks before CSI stripping
_LINE_START_CSI_RE = re.compile(r"\x1b\[(?:1?G|\d*A|\d*E|\d+;1H)")
_FORWARD_CURSOR_CSI_RE = re.compile(r"\x1b\[\d*[GC]")
_CSI_RE = re.compile(r"(\x9B|\x1B\[)[0-?]*[ -/]*[@-~]")
_OSC_RE = re.compile("\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f\x80-\x9a\x9c-\x9f]")

BUSY_SPINNER_RE = re.compile(
    r"^\s*(?:[\u2800-\u28ff✦✻*•✢✳]\s+)?(?:Working|Thinking|Generating|Running|Cultivating)(?:\.{1,3}|…)?(?:\s*\(.*\))?\s*$"
)
PANE_BUSY_CHROME_RE = re.compile(
    r"(?:esc\s+to\s+(?:cancel|interrupt)|[\u2800-\u28ff]|(?:Working|Thinking|Generating|Cultivating)(?:\.{2,3}|…))",
    re.IGNORECASE,
)
# PF-018: narrow mobile terminal idle status bar when `? for shortcuts` is truncated on the left
NARROW_IDLE_FOOTER_RE = re.compile(
    r"^(?:"
    r"(?:auto|ask|plan|safe|default|fast)\s*[·•|]\s*(?:Gemini|Claude|Opus|Sonnet|GPT|Grok|Kimi|\S.*?\s*[·•|]\s*/tasks\b)"
    r"|(?:Gemini|Claude|Opus|Sonnet|GPT|Grok|Kimi)\b.*?[·•|]\s*/tasks\s*$"
    r")",
    re.IGNORECASE,
)
# PF-023: fail-closed conservative multilingual approval & cross-seat revocation scoping
EXPLICIT_APPROVAL_SENTENCE_RE = re.compile(
    r"^(?:(?:好(?:的|吧|嘞)?|行|可以|没问题|ok|okay)[\s,，:：—-]*)?"
    r"(?:"
    r"(?:按(?:照)?(?:你(?:的)?|上述|上面(?:的)?|这个|该|本)?(?:推荐|建议|方案|计划)(?:的)?[\s,，:：—-]*)?"
    r"(?:我(?:们)?[\s,，]*)?"
    r"(?:(?:其他|其它|其余|剩下(?:的)?|剩余(?:的)?|余下(?:的)?)[\s,，:：—-]*)?"
    r"(?:(?:一起|一并|一块|全部|全都|全|都)[\s,，:：—-]*)?"
    r"(?:approve(?:d)?|同意(?:执行|了)?|批准(?:执行|了)?|确认执行|通过|可以|开干(?:吧)?)"
    r"(?:[\s,，:：—-]+"
    r"(?:please|go\s+ahead|proceed|(?:请)?(?:按(?:照)?(?:你(?:的)?|上述|上面(?:的)?|这个|该|本)?(?:推荐|建议|方案|计划))?(?:一起|一并)?(?:开始|继续|直接|立即)?执行(?:吧)?|开始(?:执行)?(?:吧)?))?"
    r"|(?:请)?(?:按(?:照)?|照)(?:这个|该|本|上述|上面(?:的)?|你(?:的)?)(?:推荐|建议|方案|计划)?(?:一起|一并)?(?:直接|立即|开始)?执行(?:吧|了)?"
    r")"
    r"[~～]*$",
    re.IGNORECASE,
)
TRAILING_REST_APPROVAL_SPLIT_RE = re.compile(
    r"^(.+?)[\s,，]+((?:其他|其它|其余|剩下(?:的)?|剩余(?:的)?|余下(?:的)?)[\s,，:：—-]*"
    r"(?:(?:一起|一并|一块|全部|全都|全|都)[\s,，:：—-]*)?"
    r"(?:approve(?:d)?|同意(?:执行|了)?|批准(?:执行|了)?|确认执行|通过|可以|开干(?:吧)?)"
    r"(?:[\s,，:：—-]+(?:please|go\s+ahead|proceed|(?:请)?(?:直接|立即|开始|继续)?执行(?:吧)?))?[~～]*)$",
    re.IGNORECASE,
)
REMAINDER_APPROVAL_PREFIX_RE = re.compile(r"^(?:其他|其它|其余|剩下(?:的)?|剩余(?:的)?|余下(?:的)?)")
LEADING_STANDALONE_APPROVAL_SPLIT_RE = re.compile(
    r"^(approve(?:d)?|批准(?:执行)?|同意(?:执行)?|审批通过|审核通过|确认执行|开干(?:吧)?)"
    r"(?:(?P<punct>\s*[，,。\.；;！!：:\n]\s*)|(?P<space>[ \t\u3000]+)(?=[\u4e00-\u9fff]))(.+)$",
    re.IGNORECASE | re.DOTALL,
)
_SPACE_SPLIT_NON_APPROVAL_PREFIX_RE = re.compile(
    r"^(?:吗|呢|吧|了吗|的话|之前|前|是不是|是否|会不会|能不能|可不可以|还是|或者|再说|先别|再议)",
    re.IGNORECASE,
)
SPLIT_PREFIX_NEGATION_RE = re.compile(
    r"(?:不(?!错)|别|勿|未(?:通过|批准|确认|同意|就绪|完成)|没(?:通过|批准|确认|同意|完)|"
    r"只(?:选|要|用|留|做|改)|仅(?:做|改|选|留|用)|暂缓|缓一缓|待定|有问题|先等等|再看看)",
    re.IGNORECASE,
)
NEGATED_OR_QUESTION_APPROVAL_RE = re.compile(
    r"(?:\b(?:not|no|never|don'?t|do\s+not|cannot|can'?t|disapprov\w*|unapprov\w*|cancel\w*|abort\w*|revoke\w*|but|however|except|unless|only|wait|hold|stop|pause)\b"
    r"|不(?:同意|批准|准|予批准|通过|要|行|可以|能)|暂不(?:同意|批准|通过|执行)?|先不(?:批|同意|通过|执行)|拒绝|驳回|但是|但|不过|除非|除了|只改|只做|[?？])",
    re.IGNORECASE,
)
HARD_FOLLOWUP_RESTRICTION_RE = re.compile(
    r"(?:\b(?:not|no|never|don'?t|do\s+not|no\s+need|disapprov\w*|unapprov\w*|cancel\w*|abort\w*|revoke\w*|except|unless|only|if|assuming|wait|hold|stop|pause|instead|skip|exclude)\b"
    r"|不(?:同意|批准|准|予批准|(?:要|用|必|需)(?:再)?(?:执行|改|动|做|跑|继续|推进|弄|搞|了))"
    r"|(?<![特区识分告差级类性个甄鉴阔临派])别(?!的|人|处|墅|针|致|扭|名|称|号|(?:漏|忘|忘记)(?:了|掉|记)?|(?:又是|再出现|再发生|再出|再有)(?:这个|这种|这类|同样|类似)?(?:问题|情况|毛病|坑|故障|错误))"
    r"|勿|免了|暂不|先不|暂缓|等等|等一下|慢着|算了|就停|先停|除非|除了"
    r"|(?:(?<!以后)(?<!今后)(?<!将来)(?<!后续)(?<!下次)(?<!日后)(?<!往后)(?:如果|假如|(?<![主重必次纲纪摘])要是)|(?:如果|假如|(?<![主重必次纲纪摘])要是)(?![^。.!！?？;；\n]{0,24}(?:新开|新增|新建|扩容|扩席|加席|开新|再开|新项目|新席位)))"
    r"|要不|只要|只选|只用|只留|只改|只做|只批|只允许|只执行|仅批|仅限|仅做|先改|先做|改成|换成|跳过|拒绝|驳回|(?:还要|要不要)(?:再)?(?:改|做|动|跑|执行)[^。.!！;；\n]*[?？])",
    re.IGNORECASE,
)
BARE_CONTRAST_RE = re.compile(r"(?:\b(?:but|however)\b|但是|但|不过)", re.IGNORECASE)
FOLLOWUP_RESTRICTION_RE = re.compile(
    r"(?:\b(?:not|no|never|don'?t|do\s+not|no\s+need|disapprov\w*|unapprov\w*|cancel\w*|abort\w*|revoke\w*|but|however|except|unless|only|wait|hold|stop|pause|instead|skip|exclude)\b"
    r"|不(?:同意|批准|准|予批准|(?:要|用|必|需)(?:再)?(?:执行|改|动|做|跑|继续|推进|弄|搞|了))"
    r"|(?<![特区识分告差级类性个甄鉴阔临派])别(?!的|人|处|墅|针|致|扭|名|称|号|(?:漏|忘|忘记)(?:了|掉|记)?|(?:又是|再出现|再发生|再出|再有)(?:这个|这种|这类|同样|类似)?(?:问题|情况|毛病|坑|故障|错误))"
    r"|勿|免了|暂不|先不|暂缓|等等|等一下|慢着|算了|就停|先停|但是|不过|除非|除了|只改|只做|只批|只允许|只执行|仅批|仅限|仅做|先改|先做|跳过|拒绝|驳回)",
    re.IGNORECASE,
)
REVOCATION_RE = re.compile(
    r"(?:\b(?:abort\w*|cancel\w*|revok\w*|rescind\w*|withdraw\w*|veto\w*|reject\w*|refus\w*|"
    r"disapprov\w*|unapprov\w*|stop\w*|halt\w*|paus\w*|hold|wait|never\s*mind|no\s+need(?:\s+to)?|"
    r"(?:do\s+not|don'?t|not|no|never)\s+(?:approve\w*|allow\w*|execut\w*|run\w*|proceed\w*|start\w*|continu\w*|do\b))\b"
    r"|(?:撤回|撤销|作废|收回)(?:批准|审批|授权|同意|决定|指令)?"
    r"|取消(?:执行|任务|计划|授权|审批|批准)?|停止(?:执行)?|停下"
    r"|(?:不用|不必|无需)(?:再)?(?:执行|做|跑|改|动|继续|推进|弄|搞|管|处理|操作|了)"
    r"|(?:不要|别|先别|勿)(?:再)?(?:执行|做|跑|改|动|继续|推进|弄|搞)"
    r"|暂不(?:同意|批准|执行)?|先不(?:批|同意|执行)|暂停(?:执行)?|中止(?:执行)?|终止(?:执行)?"
    r"|不(?:同意|批准|准|批|予批准)|拒绝|驳回|否决|叫停|暂缓|免了|等等|等一下|慢着|算了)",
    re.IGNORECASE,
)
GLOBAL_SCOPE_REVOCATION_RE = re.compile(
    r"(?:\b(?:all|every\w*|other\w*|both)\b|全部|所有|全线|全停|全体|其它|其他|别的|其余|剩下|剩余|全都|一起|统统|一律)",
    re.IGNORECASE,
)
UNIT_SUFFIX_GUARD = r"(?!\s*[%天个元秒分时年月日轮次条步行页批波列]|[-./_0-9a-zA-Z])"
BUSY_UI_MARKERS = (
    "Working...",
    "Working…",
    "Thinking...",
    "Thinking…",
    "Generating...",
    "Generating…",
    "esc to interrupt",
    "esc to cancel",
    "Esc to cancel",
)
# Blocking interactive modals can render ABOVE `? for shortcuts`; check before idle prompts.
WAITING_MODAL_RE = re.compile(
    r"(?:Yes,\s*I trust this folder"
    r"|requires permission to read,\s*edit"
    r"|How'?s the CLI experience so far"
    r"|↑/↓\s*(?:to\s*)?[Nn]avigate"
    r"|enter\s+(?:Toggle|Confirm)"
    r"|Allow once|Always allow|Allow always|BypassSandbox"
    r"|Do you want to (?:allow|run|proceed)"
    r"|\[y/n\]|\(y/n\))",
    re.IGNORECASE,
)
# Supports bare `>`, Codex `›`, and fresh-session placeholder hints such as `>   Ask anything...`
IDLE_PROMPT_LINE_RE = re.compile(r"^\s*[>›]\s*(?:$|Ask\b|Try\b|Type\b)")

# PF-016: standing timers & cron schedules are background daemons and must not block idle wakeups.
SCHEDULE_TASK_DESC_RE = re.compile(
    r"(?:^cron\s*\(|\btimer\s+running\b|^timer\s*:|\bone-shot\s+timer\b|\bscheduled\s+timer\b)",
    re.IGNORECASE,
)

# PF-017: runtime trailing XML metadata wrappers appended after </USER_REQUEST>.
_USER_REQ_OPEN_RE = re.compile(r"<USER_REQUEST>", re.IGNORECASE)
_USER_REQ_CLOSE_RE = re.compile(r"</USER_REQUEST>", re.IGNORECASE)
_USER_REQ_BODY_RE = re.compile(r"<USER_REQUEST>(.*?)</USER_REQUEST>", re.IGNORECASE | re.DOTALL)
_TRAILING_META_RE = re.compile(
    r"<(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>.*?</(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>",
    re.IGNORECASE | re.DOTALL,
)

# Gate 4 stale awaiting-human-approval markers (can be bypassed only by a strictly newer ready ticket).
AWAITING_APPROVE_MARKERS = (
    "请先审核上面的计划",
    "回复“approve”",
    '回复"approve"',
    "awaiting human approval",
    'reply "approve"',
)


def extract_user_request_text(raw: str) -> str:
    """Unwraps <USER_REQUEST> safely while stripping trailing runtime XML metadata and blocking nested tags (PF-017)."""
    text = str(raw or "")
    opens = len(_USER_REQ_OPEN_RE.findall(text))
    closes = len(_USER_REQ_CLOSE_RE.findall(text))
    if opens > 1 or closes > 1 or opens != closes:
        raise ValueError("NESTED_OR_UNBALANCED_USER_REQUEST_TAG")
    if opens == 1:
        match = _USER_REQ_BODY_RE.search(text)
        if not match:
            raise ValueError("NESTED_OR_UNBALANCED_USER_REQUEST_TAG")
        return match.group(1).strip()
    cleaned = _TRAILING_META_RE.sub("", text)
    return cleaned.strip()


def is_awaiting_human_approve(text: str) -> bool:
    """Detects whether a transcript tail is parked waiting for explicit human plan approval."""
    low = str(text or "").lower()
    return any(marker in low for marker in AWAITING_APPROVE_MARKERS)


def strip_terminal_escapes(text: str) -> str:
    """Strips ANSI CSI/OSC escapes and normalizes terminal cursor moves cleanly."""
    normalized = _LINE_START_CSI_RE.sub("\n", str(text or ""))
    normalized = _FORWARD_CURSOR_CSI_RE.sub(" ", normalized)
    normalized = _OSC_RE.sub("", normalized)
    normalized = _CSI_RE.sub("", normalized)
    normalized = _CTRL_CHARS_RE.sub("", normalized)
    return normalized.replace("\r\n", "\n").replace("\r", "\n")


def is_silent_sync_message(text: str, *, priority: str = "P2") -> bool:
    """Matches terminal/info-sync prefixes ONLY at start of first non-empty line; P0 is never silent (PF-036)."""
    if str(priority or "").strip().upper() == "P0":
        return False
    for line in str(text or "").splitlines():
        s = line.strip()
        if s:
            return bool(SILENT_LEADING_PREFIX_RE.match(s))
    return False


def is_idle_cli_footer(footer: str) -> bool:
    """Returns True for valid idle CLI footers including wide `? for shortcuts` and narrow mobile bars (PF-018)."""
    s = strip_terminal_escapes(footer).strip()
    if not s:
        return False
    if any(m in s for m in BUSY_UI_MARKERS) or WAITING_MODAL_RE.search(s):
        return False
    if "? for shortcuts" in s or PARTIAL_SHORTCUTS_FOOTER_RE.search(s):
        return True
    return bool(NARROW_IDLE_FOOTER_RE.match(s) or ULTRA_NARROW_FOOTER_RE.match(s))


def is_pane_tail_busy(capture_lines: list[str] | str) -> bool:
    """Detects live busy/deep-thinking CLI chrome in the last 8 non-empty lines without prose false positives (PF-025)."""
    raw_lines = capture_lines.splitlines() if isinstance(capture_lines, str) else list(capture_lines or [])
    tail = [strip_terminal_escapes(ln).rstrip() for ln in raw_lines if strip_terminal_escapes(ln).strip()][-8:]
    for ln in tail:
        if PANE_BUSY_CHROME_RE.search(ln) or BUSY_SPINNER_RE.match(ln):
            return True
    return False


def classify_seat_state(
    *,
    online: bool,
    is_daemon: bool = False,
    pane_busy: bool = False,
    awaiting_approve: bool = False,
    transcript_busy: bool = False,
    copy_mode: bool = False,
) -> str:
    """Returns an exact <=8-char seat state tag preserving dual copy-mode states (PF-022 & PF-025)."""
    if not online:
        return "OFFLINE"
    if is_daemon:
        return "DAEMON"
    if pane_busy:
        return "WORK+CPY" if copy_mode else "WORKING"
    if awaiting_approve:
        return "WAIT+CPY" if copy_mode else "WAIT_APP"
    if transcript_busy:
        return "WORK+CPY" if copy_mode else "WORKING"
    if copy_mode:
        return "COPY-MOD"
    return "IDLE"


def is_explicit_approval_text(text: str) -> bool:
    """Fail-closed check supporting leading, trailing, sentence-0 critique, and `<selection> 其他/其余 approve`."""
    cleaned = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip().strip("\"'“”‘’`").strip()
    if not cleaned or len(cleaned) > 900:
        return False
    if REVOCATION_RE.search(cleaned):
        return False
    raw_sentences = [
        s.strip().strip("\"'“”‘’`").strip()
        for s in re.findall(r"[^。.!！?？;；\n]+[?？]*", cleaned)
        if s.strip().strip("\"'“”‘’`").strip()
    ]
    if not raw_sentences:
        return False
    sentences: list[str] = []
    space_only_split_s0 = False
    for raw_idx, sent in enumerate(raw_sentences):
        if not NEGATED_OR_QUESTION_APPROVAL_RE.search(sent) and EXPLICIT_APPROVAL_SENTENCE_RE.fullmatch(sent):
            sentences.append(sent)
            continue
        if raw_idx == 0:
            m_lead = LEADING_STANDALONE_APPROVAL_SPLIT_RE.fullmatch(sent)
            if m_lead:
                tail_s0 = m_lead.group(4).strip()
                if m_lead.group("space") and not m_lead.group("punct"):
                    if _SPACE_SPLIT_NON_APPROVAL_PREFIX_RE.match(tail_s0):
                        return False
                    space_only_split_s0 = True
                sentences.append(m_lead.group(1).strip())
                sentences.append(tail_s0)
                continue
        m_split = TRAILING_REST_APPROVAL_SPLIT_RE.fullmatch(sent)
        if m_split:
            prefix_clause = m_split.group(1).strip()
            tail_clause = m_split.group(2).strip()
            if SPLIT_PREFIX_NEGATION_RE.search(prefix_clause):
                return False
            sentences.append(prefix_clause)
            sentences.append(tail_clause)
        else:
            sentences.append(sent)
    approval_indices = [
        idx
        for idx, sent in enumerate(sentences)
        if not NEGATED_OR_QUESTION_APPROVAL_RE.search(sent) and EXPLICIT_APPROVAL_SENTENCE_RE.fullmatch(sent)
    ]
    if not approval_indices:
        return False
    first_idx = approval_indices[0]
    has_remainder_app = any(REMAINDER_APPROVAL_PREFIX_RE.match(sentences[i]) for i in approval_indices)
    app_set = set(approval_indices)
    standalone_s0 = (
        first_idx == 0
        and not space_only_split_s0
        and bool(
            re.fullmatch(
                r"(?:approve(?:d)?|批准(?:执行)?|同意(?:执行)?|审批通过|审核通过|确认执行)",
                sentences[0],
                re.IGNORECASE,
            )
        )
    )
    for idx, sent in enumerate(sentences):
        if idx in app_set:
            continue
        if HARD_FOLLOWUP_RESTRICTION_RE.search(sent):
            return False
        is_post_confirm_q = idx > first_idx and bool(POST_APPROVAL_CONFIRM_Q_RE.search(sent))
        is_post_standalone_critique = standalone_s0 and idx > 0
        if BARE_CONTRAST_RE.search(sent) and not (is_post_confirm_q or is_post_standalone_critique):
            return False
        if idx < first_idx and NEGATED_OR_QUESTION_APPROVAL_RE.search(sent):
            return False
        if has_remainder_app and idx < first_idx and SPLIT_PREFIX_NEGATION_RE.search(sent):
            return False
        if idx > first_idx and ("?" in sent or "？" in sent) and not (is_post_confirm_q or is_post_standalone_critique):
            return False
    return True


def _extract_clause_seats(clause: str, known_seats: dict[str, tuple[str, ...]]) -> set[str]:
    mentioned: set[str] = set()
    for canon, aliases in known_seats.items():
        for alias in aliases:
            tok = alias.strip()
            if not tok:
                continue
            if tok.isdigit():
                pat = re.compile(rf"(?<![0-9a-zA-Z./\-_第]){re.escape(tok)}{UNIT_SUFFIX_GUARD}")
            else:
                pat = re.compile(rf"(?<![0-9a-zA-Z_-]){re.escape(tok)}(?![0-9a-zA-Z_-])", re.IGNORECASE)
            if pat.search(clause):
                mentioned.add(canon)
                break
    return mentioned


def revocation_applies_to_scope(
    text: str,
    *,
    from_seat: str,
    to_seat: str,
    known_seats: dict[str, tuple[str, ...]],
) -> bool:
    """Fail-closed revocation check: revokes unless EVERY revocation clause explicitly names ONLY unrelated seats (PF-023)."""
    if not REVOCATION_RE.search(text):
        return False
    clauses = [c.strip() for c in re.split(r"[。.!！?？;\n；，,]+", text) if c.strip()]
    matched_any = False
    for clause in clauses:
        if not REVOCATION_RE.search(clause):
            continue
        matched_any = True
        if GLOBAL_SCOPE_REVOCATION_RE.search(clause):
            return True
        mentioned = _extract_clause_seats(clause, known_seats)
        if not mentioned or to_seat in mentioned or from_seat in mentioned:
            return True
    return not matched_any


def is_bare_idle_prompt(capture_lines: list[str], cursor_x: int | None = None) -> bool:
    cleaned = [strip_terminal_escapes(ln).rstrip() for ln in capture_lines]
    tail = [ln for ln in cleaned if ln.strip()][-10:]
    if not tail:
        return False
    joined = "\n".join(tail)
    if WAITING_MODAL_RE.search(joined):
        return False
    if any(m in joined for m in BUSY_UI_MARKERS) or is_pane_tail_busy(tail):
        return False
    if cursor_x is not None and cursor_x < 2:
        return False
    if any(IDLE_PROMPT_LINE_RE.match(ln) for ln in tail):
        return True
    return is_idle_cli_footer(tail[-1])


def _has_active_foreground_tasks(tasks: list[dict[str, Any]]) -> bool:
    for t in tasks:
        if not isinstance(t, dict):
            continue
        raw_daemon = t.get("isDaemon")
        if raw_daemon is True or str(raw_daemon or "").strip().lower() == "true":
            continue
        if str(t.get("kind") or "").strip().lower() in ("timer", "cron", "schedule", "daemon"):
            continue
        desc = str(t.get("description") or "").strip()
        out_tail = str(t.get("output_tail") or "")
        if SCHEDULE_TASK_DESC_RE.search(desc) or DAEMON_READY_OUTPUT_RE.search(out_tail):
            continue
        if str(t.get("status") or "").lower() in ("running", "in_progress", "pending"):
            return True
    return False


def is_stale_bg_quiescent_for_unblock(
    *,
    transcript_age_sec: float | None,
    task_log_ages_sec: list[float] | tuple[float, ...] = (),
    threshold_sec: float = STALE_BG_TASK_UNBLOCK_SECONDS,
) -> bool:
    """
    Exempts hung non-daemon background commands (e.g. a silent `ssh ... tail -f`) from
    permanently deadlocking Gate 3/4 wakeups ONLY when BOTH the transcript AND every
    background task log/metadata file have had zero writes for `>= threshold_sec` (default 180s).
    """
    if isinstance(threshold_sec, bool) or not isinstance(threshold_sec, (int, float)):
        return False
    try:
        thresh = float(threshold_sec)
    except OverflowError:
        return False
    if not math.isfinite(thresh) or thresh <= 0.0:
        return False
    if transcript_age_sec is None or isinstance(transcript_age_sec, bool) or not isinstance(transcript_age_sec, (int, float)):
        return False
    try:
        tx_a = float(transcript_age_sec)
    except OverflowError:
        return False
    if not math.isfinite(tx_a) or tx_a < thresh:
        return False
    if not isinstance(task_log_ages_sec, (list, tuple)):
        return False
    for raw_age in task_log_ages_sec:
        if isinstance(raw_age, bool) or not isinstance(raw_age, (int, float)):
            return False
        try:
            age_f = float(raw_age)
        except OverflowError:
            return False
        if not math.isfinite(age_f) or age_f < thresh:
            return False
    return True


def is_cold_interrupted_idle(
    last_type: str,
    last_status: str,
    transcript_age_sec: float | None,
) -> bool:
    """Allows safe auto-recovery when a stream disconnect (`ERROR_MESSAGE`) or cold restart settles >=30s."""
    if transcript_age_sec is None or float(transcript_age_sec) < COLD_INTERRUPTED_QUIESCENCE_SECONDS:
        return False
    t_up = str(last_type or "").strip().upper()
    s_up = str(last_status or "").strip().upper()
    if s_up in ("CANCELED", "CANCELLED", "INTERRUPTED", "ABORTED", "ERROR", "FAILED"):
        return True
    if t_up in ("GENERIC", "USER_INPUT", "SYSTEM_MESSAGE", "ERROR_MESSAGE") and s_up == "DONE":
        return True
    return False


def evaluate_six_gates(snapshot: dict[str, Any], now_ts: float | None = None) -> dict[str, Any]:
    """Evaluates all 6 fail-closed wakeup safety gates against a pane + transcript snapshot."""
    if now_ts is not None and (isinstance(now_ts, bool) or not isinstance(now_ts, (int, float)) or not math.isfinite(float(now_ts))):
        raise ValueError("now_ts must be None or a finite number")
    now_ep = time.time() if now_ts is None else float(now_ts)
    msg_text = str(snapshot.get("msg_text") or "")
    msg_status = str(snapshot.get("msg_status") or "PENDING").upper()
    priority = str(snapshot.get("priority") or "P2").strip().upper()
    item_kind = str(snapshot.get("item_kind") or "msg").strip().lower()

    if is_silent_sync_message(msg_text, priority=priority):
        return {"wake": False, "gate": "prefix", "reason": "SILENT_FIRST_LINE_PREFIX"}

    if msg_status == "SEEN_AWAITING_HUMAN":
        return {"wake": False, "gate": "human_wait", "reason": "SEEN_AWAITING_HUMAN"}

    # PF-021: decoupled wakeup TTL (2h for plain chat messages, 24h for blocked PENDING tickets)
    item_age_raw = snapshot.get("item_age_sec")
    if item_age_raw is not None:
        item_kind = str(snapshot.get("item_kind") or "msg").strip().lower()
        max_age = MAX_TICKET_WAKE_AGE_SECONDS if item_kind == "ticket" else MAX_MESSAGE_WAKE_AGE_SECONDS
        if float(item_age_raw) > max_age:
            reason = "TICKET_WAKE_TTL_EXPIRED" if item_kind == "ticket" else "MESSAGE_WAKE_TTL_EXPIRED"
            return {"wake": False, "gate": "ttl", "reason": reason}

    # Gate 1: tmux not in copy-mode and foreground is live AI CLI
    if int(snapshot.get("pane_in_mode", 0)) != 0:
        return {"wake": False, "gate": "gate1", "reason": "PANE_IN_COPY_MODE"}
    pane_fg = str(snapshot.get("pane_fg") or "").strip().lower()
    agent_in_tree = bool(snapshot.get("agy_in_tree") or snapshot.get("agent_in_tree"))
    if pane_fg not in SUPPORTED_AGENT_COMMANDS and not agent_in_tree:
        return {"wake": False, "gate": "gate1", "reason": "NO_LIVE_AGENT_IN_PANE"}

    # Gate 2: Real human keyboard idle >= 15s (uses client_activity, protects CJK IME composition)
    client_act = float(snapshot.get("client_activity_ts") or 0.0)
    if (now_ep - client_act) < MIN_CLIENT_IDLE_SECONDS:
        return {"wake": False, "gate": "gate2", "reason": "CLIENT_TYPING_ACTIVE"}

    # Gate 3: Idle bare `>` prompt (cursor_x >= 2), no modals, no busy spinners
    cap_lines = list(snapshot.get("capture_lines") or [])
    cleaned_tail = "\n".join(strip_terminal_escapes(ln) for ln in cap_lines[-10:])
    if WAITING_MODAL_RE.search(cleaned_tail):
        return {"wake": False, "gate": "gate3", "reason": "WAITING_USER_ANSWER"}
    cx = snapshot.get("cursor_x")
    if not is_bare_idle_prompt(cap_lines, cursor_x=int(cx) if cx is not None else None):
        return {"wake": False, "gate": "gate3", "reason": "PROMPT_BUSY_OR_MISSING"}

    # Gate 4: Transcript last step idle PLANNER_RESPONSE (or quiescent interrupted/ERROR_MESSAGE) & no non-daemon tasks
    last_type = str(snapshot.get("transcript_last_type") or "")
    last_status = str(snapshot.get("transcript_last_status") or "")
    tx_mtime_val = snapshot.get("transcript_mtime_ts")
    tx_age = (now_ep - float(tx_mtime_val)) if tx_mtime_val is not None else snapshot.get("transcript_age_sec")
    normal_idle = (
        last_type == "PLANNER_RESPONSE"
        and last_status == "DONE"
        and not bool(snapshot.get("transcript_has_tool_calls"))
    )
    if not normal_idle and not is_cold_interrupted_idle(last_type, last_status, tx_age):
        return {"wake": False, "gate": "gate4", "reason": "TRANSCRIPT_NOT_IDLE"}
    if _has_active_foreground_tasks(list(snapshot.get("running_tasks") or [])):
        stale_unblock = False
        if snapshot.get("allow_stale_bg_unblock") is True and "task_log_ages_sec" in snapshot:
            thresh_val = snapshot.get("stale_bg_threshold_sec", STALE_BG_TASK_UNBLOCK_SECONDS)
            stale_unblock = is_stale_bg_quiescent_for_unblock(
                transcript_age_sec=tx_age,
                task_log_ages_sec=snapshot.get("task_log_ages_sec"),
                threshold_sec=thresh_val,
            )
        if not stale_unblock:
            return {"wake": False, "gate": "gate4", "reason": "NON_DAEMON_TASK_RUNNING"}
    awaiting_approve = bool(snapshot.get("transcript_awaiting_human_approve")) or is_awaiting_human_approve(
        str(snapshot.get("transcript_last_text") or "")
    )
    has_pending_plan = bool(snapshot.get("has_waiting_pending_plan"))
    if awaiting_approve or has_pending_plan:
        try:
            tx_mtime = float(snapshot.get("transcript_mtime_ts") or 0.0)
            plan_ts = float(snapshot.get("pending_plan_updated_ts") or 0.0)
            newest_ticket_ts = float(snapshot.get("newest_ready_ticket_ts") or 0.0)
        except (TypeError, ValueError, OverflowError):
            return {"wake": False, "gate": "gate4", "reason": "AWAITING_HUMAN_APPROVE"}
        if not (math.isfinite(tx_mtime) and math.isfinite(plan_ts) and math.isfinite(newest_ticket_ts)):
            return {"wake": False, "gate": "gate4", "reason": "AWAITING_HUMAN_APPROVE"}
        guard_ts = max(tx_mtime if awaiting_approve else 0.0, plan_ts if has_pending_plan else 0.0)
        if newest_ticket_ts <= 0.0 or newest_ticket_ts <= guard_ts:
            return {"wake": False, "gate": "gate4", "reason": "AWAITING_HUMAN_APPROVE"}

    # Gate 5: Per-seat sliding 120s rate limit
    recent_wakes = [
        float(t) for t in (snapshot.get("recent_seat_wakes") or []) if (now_ep - float(t)) <= RATE_LIMIT_WINDOW_SECONDS
    ]
    if len(recent_wakes) >= RATE_LIMIT_MAX_WAKES:
        return {"wake": False, "gate": "gate5", "reason": "SEAT_RATE_LIMIT_REACHED"}

    # Gate 6: Per-message retry cap + P0/P1 ticket backoff + report-no-reply single-wake cap (PF-030 & PF-036)
    attempts = int(snapshot.get("msg_attempts") or 0)
    last_ts = float(snapshot.get("last_attempt_ts") or 0.0)
    is_high_prio_tkt = item_kind == "ticket" and priority in ("P0", "P1")
    max_attempts = 1 if (bool(snapshot.get("is_report_no_reply")) or is_report_no_reply_message(msg_text)) else MAX_WAKE_ATTEMPTS_PER_MSG
    if is_high_prio_tkt:
        cooldown_req = compute_high_prio_ticket_backoff(attempts)
        if attempts >= 1 and (now_ep - last_ts) < cooldown_req:
            return {"wake": False, "gate": "gate6", "reason": "RETRY_COOLDOWN_ACTIVE"}
    else:
        if attempts >= max_attempts:
            return {
                "wake": False,
                "gate": "gate6",
                "reason": "MAX_ATTEMPTS_SEEN_AWAITING_HUMAN",
                "next_msg_status": "SEEN_AWAITING_HUMAN",
            }
        if attempts >= 1 and (now_ep - last_ts) < RETRY_COOLDOWN_SECONDS:
            return {"wake": False, "gate": "gate6", "reason": "RETRY_COOLDOWN_ACTIVE"}

    return {
        "wake": True,
        "gate": "all_6_passed",
        "reason": "READY_FOR_SPLIT_FRAME_WAKE",
        "frames": [WAKE_TOKEN, "Enter"],
        "split_delay_ms": 90,
    }


def apply_wake_attempt(
    state: dict[str, Any],
    *,
    seat: str,
    msg_id: str,
    frame1_ok: bool,
    frame2_ok: bool,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Records wake outcome idempotently; emits exact BSpace rollback keys if Enter fails."""
    if now_ts is not None and (isinstance(now_ts, bool) or not isinstance(now_ts, (int, float)) or not math.isfinite(float(now_ts))):
        raise ValueError("now_ts must be None or a finite number")
    now_ep = time.time() if now_ts is None else float(now_ts)
    messages = state.setdefault("messages", {})
    seat_wakes = state.setdefault("seat_wakes", {})

    key = f"{seat}:{msg_id}"
    rec = messages.setdefault(key, {"attempts": 0, "last_ts": 0.0, "status": "PENDING"})

    cleanup_keys: list[str] = []
    if frame1_ok:
        rec["attempts"] = int(rec.get("attempts") or 0) + 1
        rec["last_ts"] = now_ep
        hist = [float(t) for t in seat_wakes.get(seat, []) if (now_ep - float(t)) <= RATE_LIMIT_WINDOW_SECONDS]
        hist.append(now_ep)
        seat_wakes[seat] = hist

        if not frame2_ok:
            cleanup_keys = ["BSpace"] * len(WAKE_TOKEN)
            rec["last_error"] = "FRAME2_ENTER_FAILED_BSPACE_CLEANUP"
        elif rec["attempts"] >= MAX_WAKE_ATTEMPTS_PER_MSG:
            rec["status"] = "SEEN_AWAITING_HUMAN"

    return {
        "key": key,
        "attempts": rec["attempts"],
        "status": rec["status"],
        "cooldown_until": (now_ep + RETRY_COOLDOWN_SECONDS) if frame1_ok else 0.0,
        "cleanup_keys": cleanup_keys,
    }


# --- v0.3 Wave C: Anti-Stall, Orthogonal Report-No-Reply, Receipt Wake & Cache Guards ---
HIGH_PRIO_BACKOFF_SCHEDULE = (30.0, 60.0, 180.0)
STALE_COPY_MODE_AUTO_EXIT_SECONDS = 180.0
HUMAN_REPLY_SCROLL_GUARD_SECONDS = 300.0
HOST_APPROVAL_CACHE_MAX_AGE_SECONDS = 30.0

SILENT_LEADING_PREFIX_RE = re.compile(
    r"^\s*(?:【TERMINAL-ACK】|【INFO-SYNC\b|\[TERMINAL-ACK\]|\[INFO-SYNC\b)",
    re.IGNORECASE,
)
REPORT_NO_REPLY_PREFIX_RE = re.compile(
    r"^\s*(?:【交卷免回】|【REPORT-NO-REPLY】|\[REPORT-NO-REPLY\])",
    re.IGNORECASE,
)
PARTIAL_SHORTCUTS_FOOTER_RE = re.compile(
    r"(?:\?\s+for\s+short\w*|(?:…|\.{2,3})\s*for\s+shortcuts\b)",
    re.IGNORECASE,
)
ULTRA_NARROW_FOOTER_RE = re.compile(
    r"^(?:[⏵▸▶>]+\s*)?(?:"
    r"(?:auto|ask|plan|safe|default|fast)(?:\s+mode)?(?:\s*$|\s*(?:…|\.{2,3})\s*$|\s*[·•|—-]\s*\S.*$)"
    r"|(?:…|\.{2,3}|\S.*?)?\s*[·•|]\s*/tasks(?:\s*\(\d+\)|\s*(?:…|\.{2,3}))?\s*$"
    r")",
    re.IGNORECASE,
)
DAEMON_READY_OUTPUT_RE = re.compile(
    r"(?:Ready\s+on\s+https?://|Listening\s+on\s+https?://|serving\s+at\s+https?://)",
    re.IGNORECASE,
)
POST_APPROVAL_CONFIRM_Q_RE = re.compile(
    r"(?:对吧|是吧|好吧|行吧|没问题吧|可以吧|\bright\s*\?)[?？]*$",
    re.IGNORECASE,
)


def is_report_no_reply_message(text: str) -> bool:
    """Returns True when the first non-empty line carries orthogonal `【交卷免回】` / `【REPORT-NO-REPLY】`."""
    for line in str(text or "").splitlines():
        s = line.strip()
        if s:
            return bool(REPORT_NO_REPLY_PREFIX_RE.match(s))
    return False


def compute_high_prio_ticket_backoff(attempts: int) -> float:
    """Returns bounded exponential retry cooldown `(30s, 60s, 180s)` for `P0/P1` tickets without 2-attempt death."""
    if attempts <= 0:
        return 0.0
    idx = min(int(attempts) - 1, len(HIGH_PRIO_BACKOFF_SCHEDULE) - 1)
    return HIGH_PRIO_BACKOFF_SCHEDULE[idx]


def should_auto_exit_stale_copy_mode(
    *,
    pane_in_mode: bool,
    min_client_idle_sec: float,
    threshold_sec: float = STALE_COPY_MODE_AUTO_EXIT_SECONDS,
    protected_session: bool = False,
) -> bool:
    """Safely clears forgotten tmux `copy-mode` only when session is unprotected and all clients are idle >= threshold."""
    if not pane_in_mode or protected_session:
        return False
    return float(min_client_idle_sec) >= float(threshold_sec)


def classify_wake_block_code(reason: str) -> str:
    """Maps a low-level gate rejection reason string into a compact observable HUD diagnostic code."""
    r = str(reason or "").lower()
    if "copy_mode" in r or "copy-mode" in r:
        return "COPY_MODE"
    if "client" in r or "typing" in r:
        return "CLIENT_ACTIVE"
    if "modal" in r or "user_answer" in r:
        return "MODAL_WAIT"
    if "spinner" in r or "chrome_busy" in r:
        return "SPINNER_ACTIVE"
    if "footer" in r or "prompt" in r:
        return "PROMPT_OR_FOOTER"
    if "awaiting_human_approve" in r:
        return "WAIT_APPROVE"
    if "daemon" in r or "task_running" in r:
        return "FG_TASK_BUSY"
    if "transcript" in r:
        return "TRANSCRIPT_BUSY"
    if "rate_limit" in r:
        return "RATE_LIMIT"
    return "GATE_BLOCKED"


def should_defer_low_priority_wake(
    *,
    human_reply_age_sec: float | None,
    priority: str = "P2",
    approved_passthrough: bool = False,
    primary_seat_sender: bool = False,
    window_sec: float = HUMAN_REPLY_SCROLL_GUARD_SECONDS,
) -> bool:
    """Defers P2/P3 background wakes within `window_sec` of a fresh reply to the user to prevent scroll-off."""
    if human_reply_age_sec is None or float(human_reply_age_sec) < 0.0:
        return False
    prio = str(priority or "P2").strip().upper()
    if prio in ("P0", "P1") or approved_passthrough or primary_seat_sender:
        return False
    return float(human_reply_age_sec) < float(window_sec)


def collect_terminal_ticket_receipts(
    tickets: list[dict[str, Any]],
    woken_receipts: dict[str, float],
    *,
    watermark_ts: float = 0.0,
) -> list[dict[str, str]]:
    """Returns orthogonal single-shot receipt wakeups `(ticket_id, status)` for `WAITING_REVIEW | DONE | BLOCKED`."""
    ready: list[dict[str, str]] = []
    for tdoc in tickets:
        if not isinstance(tdoc, dict):
            continue
        tid = str(tdoc.get("ticket_id") or "").strip()
        status = str(tdoc.get("status") or "").strip().upper()
        from_seat = str(tdoc.get("from_seat") or "").strip()
        updated_ts = float(tdoc.get("updated_epoch") or 0.0)
        if not tid or not from_seat or status not in ("WAITING_REVIEW", "DONE", "BLOCKED"):
            continue
        if bool(tdoc.get("receipt_notified_to_sender")):
            continue
        if watermark_ts > 0.0 and updated_ts > 0.0 and updated_ts < watermark_ts:
            continue
        rkey = f"{tid}:{status}"
        if rkey in woken_receipts:
            continue
        ready.append({"receipt_key": rkey, "ticket_id": tid, "status": status, "to_seat": from_seat})
    return ready


def verify_cached_host_approval(
    cache_doc: dict[str, Any] | None,
    anchor: dict[str, Any] | None,
    *,
    now_ts: float,
    max_age_sec: float = HOST_APPROVAL_CACHE_MAX_AGE_SECONDS,
) -> tuple[bool, str]:
    """Fail-closed verifier for host-side pre-verified approval cache (protects sandboxed seats)."""
    if not isinstance(cache_doc, dict) or not isinstance(anchor, dict):
        return False, "MISSING_CACHE_OR_ANCHOR"
    if cache_doc.get("ok") is not True:
        return False, "CACHE_NOT_OK"
    verified_ep = float(cache_doc.get("verified_epoch") or 0.0)
    age = float(now_ts) - verified_ep
    if verified_ep <= 0.0 or age < -5.0 or age > float(max_age_sec):
        return False, "CACHE_STALE"
    for field in ("conv_id", "step_index", "content_sha256"):
        if cache_doc.get(field) != anchor.get(field):
            return False, f"ANCHOR_MISMATCH_{field.upper()}"
    return True, "VERIFIED_HOST_CACHE"


NATIVE_EVENT_DEBOUNCE_SECONDS = 5.5
MAX_NATIVE_EVENT_WAKE_AGE_SECONDS = 86400.0
_MAX_NATIVE_BURST_COALESCE_SECONDS = 30.0


def _parse_event_epoch(ev: dict[str, Any]) -> float | None:
    raw_ep = ev.get("ts_epoch")
    if isinstance(raw_ep, (int, float)) and not isinstance(raw_ep, bool) and math.isfinite(float(raw_ep)):
        return float(raw_ep)
    raw_ts = str(ev.get("ts") or "").strip()
    if not raw_ts:
        return None
    try:
        from datetime import datetime

        return datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def scan_native_message_events_cursor(
    events: list[dict[str, Any]],
    *,
    seat_registry: set[str] | frozenset[str] | dict[str, Any],
    cursor_seq: int = 0,
    woken_seqs: set[int] | frozenset[int] | dict[str, Any] = frozenset(),
    now_ts: float | None = None,
    debounce_sec: float = NATIVE_EVENT_DEBOUNCE_SECONDS,
    max_age_sec: float = MAX_NATIVE_EVENT_WAKE_AGE_SECONDS,
    recipient_last_active_ts: dict[str, float] | None = None,
    recipient_unread_senders: dict[str, set[str] | frozenset[str]] | None = None,
) -> dict[str, Any]:
    """
    Persistent-cursor debounced bridge for native peer `send_message` events (`NATIVE_SEND_MESSAGE`).

    Solves top-level CLI agent dormancy when independent tmux processes do not receive parent/child
    reactive wakeups or when peer messages exceed the 2h plain-chat TTL while blocked by a modal:
      - Skips `is_silent == True` (unless orthogonal `is_report_no_reply == True`), self-sends,
        unknown recipients, already-woken seqs, expired (`> max_age_sec`, default 24h) events,
        and events already consumed by a newer recipient turn without unread mail from `from_seat`;
      - Coalesces bursts to the same seat until `debounce_sec` (default 5.5s) elapses after the
        newest actionable event (bounded by 30s so continuous bursts cannot starve a seat);
      - Advances `next_cursor_seq` strictly across contiguous resolved sequence numbers so blocked
        or debouncing events are never silently dropped on restart.
    """
    if isinstance(debounce_sec, bool) or not isinstance(debounce_sec, (int, float)) or not math.isfinite(float(debounce_sec)) or float(debounce_sec) < 0.0:
        raise ValueError("debounce_sec must be a finite non-negative number")
    if isinstance(max_age_sec, bool) or not isinstance(max_age_sec, (int, float)) or not math.isfinite(float(max_age_sec)) or float(max_age_sec) <= 0.0:
        raise ValueError("max_age_sec must be a finite positive number")

    if now_ts is not None and (isinstance(now_ts, bool) or not isinstance(now_ts, (int, float)) or not math.isfinite(float(now_ts))):
        raise ValueError("now_ts must be None or a finite number")
    now_ep = time.time() if now_ts is None else float(now_ts)
    base_cursor = max(0, int(cursor_seq))
    known_seats = set(seat_registry.keys()) if isinstance(seat_registry, dict) else {str(s) for s in seat_registry}
    woken_set: set[int] = set()
    if isinstance(woken_seqs, dict):
        for k in woken_seqs:
            try:
                woken_set.add(int(k))
            except (TypeError, ValueError):
                continue
    else:
        for item in woken_seqs:
            if isinstance(item, int) and not isinstance(item, bool):
                woken_set.add(item)

    active_map = recipient_last_active_ts or {}
    unread_map = recipient_unread_senders or {}

    ordered: list[tuple[int, dict[str, Any]]] = []
    for ev in events or ():
        if not isinstance(ev, dict):
            continue
        raw_seq = ev.get("seq")
        if not isinstance(raw_seq, int) or isinstance(raw_seq, bool) or raw_seq <= base_cursor:
            continue
        ordered.append((raw_seq, ev))
    ordered.sort(key=lambda pair: pair[0])

    resolved_seqs: set[int] = set()
    consumed_seqs: list[int] = []
    skipped_seqs: list[int] = []
    actionable_by_seat: dict[str, list[dict[str, Any]]] = {}

    for seq, ev in ordered:
        if str(ev.get("event") or "").strip().upper() != "NATIVE_SEND_MESSAGE":
            resolved_seqs.add(seq)
            continue
        if seq in woken_set:
            resolved_seqs.add(seq)
            skipped_seqs.append(seq)
            continue

        from_seat = str(ev.get("from_seat") or "").strip()
        to_seat = str(ev.get("to_seat") or "").strip()
        is_report = bool(ev.get("is_report_no_reply"))
        is_silent = bool(ev.get("is_silent")) and not is_report

        if is_silent or not to_seat or to_seat not in known_seats or (from_seat and from_seat == to_seat):
            resolved_seqs.add(seq)
            skipped_seqs.append(seq)
            continue

        ev_ts = _parse_event_epoch(ev)
        if ev_ts is None:
            resolved_seqs.add(seq)
            skipped_seqs.append(seq)
            continue

        age = now_ep - ev_ts
        if age < -300.0 or age > float(max_age_sec):
            resolved_seqs.add(seq)
            skipped_seqs.append(seq)
            continue

        last_act = active_map.get(to_seat)
        unread_senders = unread_map.get(to_seat)
        still_unread = bool(unread_senders and from_seat and from_seat in unread_senders)
        if last_act is not None and float(last_act) > ev_ts and not still_unread:
            resolved_seqs.add(seq)
            consumed_seqs.append(seq)
            continue

        actionable_by_seat.setdefault(to_seat, []).append(
            {
                "seq": seq,
                "from_seat": from_seat,
                "to_seat": to_seat,
                "ts_epoch": ev_ts,
                "is_report_no_reply": is_report,
            }
        )

    ready_by_seat: dict[str, list[dict[str, Any]]] = {}
    pending_debounce_seats: list[str] = []
    coalesce_cap = max(float(debounce_sec) * 5.0, _MAX_NATIVE_BURST_COALESCE_SECONDS)
    for seat, items in sorted(actionable_by_seat.items()):
        newest_ts = max(float(it["ts_epoch"]) for it in items)
        oldest_ts = min(float(it["ts_epoch"]) for it in items)
        if (now_ep - newest_ts) < float(debounce_sec) and (now_ep - oldest_ts) < coalesce_cap:
            pending_debounce_seats.append(seat)
        else:
            ready_by_seat[seat] = items

    next_cursor = base_cursor
    for seq, _ev in ordered:
        if seq in resolved_seqs:
            next_cursor = seq
        else:
            break

    return {
        "ready_by_seat": ready_by_seat,
        "pending_debounce_seats": pending_debounce_seats,
        "consumed_seqs": consumed_seqs,
        "skipped_seqs": skipped_seqs,
        "next_cursor_seq": next_cursor,
    }


NATIVE_SEND_MESSAGE_DEDUP_WINDOW_SECONDS = 2.0


def classify_native_message_flags(message_text: str) -> tuple[bool, bool]:
    """
    Pure leading-prefix classifier returning `(is_silent, is_report_no_reply)` with zero prose stored.
    Orthogonal `REPORT-NO-REPLY` always takes precedence over silent prefixes.
    """
    first_non_empty = next((ln for ln in str(message_text or "").splitlines() if ln.strip()), "")
    if not first_non_empty:
        return False, False
    is_report_nr = bool(REPORT_NO_REPLY_PREFIX_RE.match(first_non_empty))
    is_silent = bool(not is_report_nr and SILENT_LEADING_PREFIX_RE.match(first_non_empty))
    return is_silent, is_report_nr


def should_dedup_native_message_event(
    recent_events: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *,
    from_conv_id: str,
    recipient: str,
    msg_sha256_12: str,
    msg_len: int,
    now_ts: float,
    window_sec: float = NATIVE_SEND_MESSAGE_DEDUP_WINDOW_SECONDS,
) -> int | None:
    """
    Cross-hook idempotency check for `NATIVE_SEND_MESSAGE` audit logs.
    Returns the existing `seq` when both a workspace guard and a global `PreToolUse(send_message)`
    hook observe the same `(from_conv_id, recipient, msg_sha256_12, msg_len)` within `window_sec`.
    """
    if isinstance(window_sec, bool) or not isinstance(window_sec, (int, float)) or not math.isfinite(float(window_sec)) or float(window_sec) < 0.0:
        raise ValueError("window_sec must be a finite non-negative number")
    if isinstance(now_ts, bool) or not isinstance(now_ts, (int, float)) or not math.isfinite(float(now_ts)):
        raise ValueError("now_ts must be a finite number")

    norm_from = str(from_conv_id or "").strip()
    norm_to = str(recipient or "").strip()
    norm_sha = str(msg_sha256_12 or "").strip()
    now_f = float(now_ts)
    win_f = float(window_sec)

    for rec in reversed(list(recent_events or ())):
        if not isinstance(rec, dict):
            continue
        if str(rec.get("event") or "").strip().upper() != "NATIVE_SEND_MESSAGE":
            continue
        if (
            str(rec.get("from_conv_id") or "").strip() == norm_from
            and str(rec.get("recipient") or "").strip() == norm_to
            and str(rec.get("msg_sha256_12") or "").strip() == norm_sha
            and rec.get("msg_len") == msg_len
        ):
            rec_ep = _parse_event_epoch(rec)
            if rec_ep is not None and abs(now_f - rec_ep) <= win_f:
                raw_seq = rec.get("seq")
                if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq > 0:
                    return raw_seq
    return None


ANTI_SWEEP_NOTICE_TAGS: tuple[str, ...] = (
    "【INFO-SYNC",
    "【交卷免回】",
    "【REPORT-NO-REPLY】",
    "【TERMINAL-ACK】",
    "【DIRECTIVE-ACK】",
    "[INFO-SYNC]",
    "[REPORT-NO-REPLY]",
    "[TERMINAL-ACK]",
    "[DIRECTIVE-ACK]",
)
ANTI_SWEEP_PLAN_ID_RE = re.compile(r"\bPLN-\d{8}-\d{3,}\b")
DEFAULT_ANTI_SWEEP_MIN_SECONDS = 5.0


def evaluate_ticket_close_safety(
    *,
    title: str,
    body: str = "",
    current_status: str = "PENDING",
    history_statuses: Sequence[str] = (),
    first_seen_epoch: float | None = None,
    now_epoch: float = 0.0,
    resolution_summary: str = "",
    force_read_ack: str = "",
    min_sweep_seconds: float = DEFAULT_ANTI_SWEEP_MIN_SECONDS,
) -> dict[str, Any]:
    """
    Deterministic 3-gate anti-sweep validator preventing cleanup loops from blindly closing
    unread or unrelated `PENDING` tickets:
      1. `unread_ticket_close_rejected`: `first_seen_epoch` is `None` (never read via `inbox`)
         and `force_read_ack` does not match the leading 8 characters of `title`.
      2. `disjoint_plan_id_mismatch`: actionable ticket `PLN-YYYYMMDD-NNN` tokens and
         `resolution_summary` `PLN-YYYYMMDD-NNN` tokens are both non-empty and disjoint.
      3. `pending_actionable_anti_sweep_rejected`: actionable ticket never entered
         `IN_PROGRESS`/`WAITING_REVIEW` and `now_epoch - first_seen_epoch < min_sweep_seconds`.
    """
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, (int, float)) or not math.isfinite(float(now_epoch)):
        raise ValueError("now_epoch must be a finite number")
    if first_seen_epoch is not None and (
        isinstance(first_seen_epoch, bool)
        or not isinstance(first_seen_epoch, (int, float))
        or not math.isfinite(float(first_seen_epoch))
    ):
        raise ValueError("first_seen_epoch must be None or a finite number")
    if (
        isinstance(min_sweep_seconds, bool)
        or not isinstance(min_sweep_seconds, (int, float))
        or not math.isfinite(float(min_sweep_seconds))
        or float(min_sweep_seconds) < 0.0
    ):
        raise ValueError("min_sweep_seconds must be a finite non-negative number")

    clean_title = str(title or "").strip()
    raw_body = str(body or "")
    first_body_line = next((ln.strip() for ln in raw_body.splitlines() if ln.strip()), "")
    is_notice = any(tag.upper() in f"{clean_title}\n{first_body_line}".upper() for tag in ANTI_SWEEP_NOTICE_TAGS)

    cur_u = str(current_status or "PENDING").strip().upper()
    entered_working = cur_u in {"IN_PROGRESS", "WAITING_REVIEW"} or any(
        str(st or "").strip().upper() in {"IN_PROGRESS", "WAITING_REVIEW"} for st in (history_statuses or ())
    )

    raw_ack = str(force_read_ack or "").strip()
    expected_ack = clean_title[:8]
    has_valid_ack = bool(raw_ack and expected_ack and raw_ack == expected_ack)

    issues: list[str] = []
    if raw_ack and not has_valid_ack:
        issues.append("invalid_force_read_ack")
    if first_seen_epoch is None and not has_valid_ack:
        issues.append("unread_ticket_close_rejected")

    if not is_notice:
        t_plns = set(ANTI_SWEEP_PLAN_ID_RE.findall(f"{clean_title}\n{raw_body}"))
        s_plns = set(ANTI_SWEEP_PLAN_ID_RE.findall(str(resolution_summary or "")))
        if t_plns and s_plns and t_plns.isdisjoint(s_plns):
            issues.append("disjoint_plan_id_mismatch")
        if first_seen_epoch is not None and not entered_working and not has_valid_ack:
            elapsed = float(now_epoch) - float(first_seen_epoch)
            if elapsed < float(min_sweep_seconds):
                issues.append("pending_actionable_anti_sweep_rejected")

    return {
        "ok": len(issues) == 0,
        "is_no_reply_notice": is_notice,
        "entered_working_state": entered_working,
        "issues": issues,
    }


def _extract_watcher_script_token(cmdline: str) -> str:
    try:
        tokens = shlex.split(cmdline, posix=True)
    except ValueError:
        tokens = cmdline.split()
    for tok in tokens:
        if tok.startswith("-"):
            continue
        bname = os.path.basename(tok)
        if tok.endswith(".py") or "watcher" in bname:
            return tok
    return ""


def probe_watcher_daemon_provenance(
    *,
    lock_path: str | pathlib.Path,
    state_path: str | pathlib.Path,
    trusted_script_paths: Sequence[str | pathlib.Path],
    max_heartbeat_age_sec: float = 30.0,
    now_ts: float | None = None,
    ps_cmdline_resolver: Callable[[int], str] | None = None,
) -> dict[str, Any]:
    """
    Live wakeup-daemon provenance & cursor health gate (`doctor-comms`):
      1. Verifies `lock_path` (`O_NOFOLLOW`) is actively held via `fcntl.flock(LOCK_SH | LOCK_NB)`.
      2. Verifies lock-holder `pid` process argv resolves (`os.path.samefile` / `os.path.realpath`)
         to one of `trusted_script_paths` (catching unlinked/hand-rolled legacy watcher scripts).
      3. Verifies `state_path` (`O_NOFOLLOW`) has `heartbeat_epoch` within `max_heartbeat_age_sec`
         and an online integer `native_event_cursor_seq >= 0`.
    """
    if (
        isinstance(max_heartbeat_age_sec, bool)
        or not isinstance(max_heartbeat_age_sec, (int, float))
        or not math.isfinite(float(max_heartbeat_age_sec))
        or float(max_heartbeat_age_sec) <= 0.0
    ):
        raise ValueError("max_heartbeat_age_sec must be a finite positive number")

    lock_file = pathlib.Path(lock_path).expanduser()
    state_file = pathlib.Path(state_path).expanduser()
    trusted_list = [pathlib.Path(p).expanduser() for p in (trusted_script_paths or ()) if str(p).strip()]
    if not trusted_list:
        raise ValueError("trusted_script_paths must contain at least one canonical watcher script path")
    trusted_existing = [p for p in trusted_list if p.exists()]
    trusted_reals = {os.path.realpath(str(p)) for p in trusted_list}

    if now_ts is not None and (isinstance(now_ts, bool) or not isinstance(now_ts, (int, float)) or not math.isfinite(float(now_ts))):
        raise ValueError("now_ts must be None or a finite number")
    now_ep = time.time() if now_ts is None else float(now_ts)
    issues: list[str] = []
    running = False
    holder_meta: dict[str, Any] = {}

    if lock_file.is_symlink():
        issues.append("symlinked_watcher_lock")
    elif not lock_file.exists():
        issues.append("watcher_lock_missing")
    else:
        try:
            fd = os.open(str(lock_file), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                issues.append("watcher_lock_not_held")
            except BlockingIOError:
                running = True
                raw = os.pread(fd, 4096, 0).decode("utf-8", errors="replace").strip()
                if raw.startswith("{"):
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        holder_meta = parsed
            finally:
                os.close(fd)
        except Exception as exc:
            issues.append(f"watcher_lock_probe_error:{exc}")

    pid = holder_meta.get("pid")
    proc_cmdline = ""
    proc_script_real = ""
    canonical_match = False
    if running:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            issues.append(f"invalid_watcher_pid:{pid!r}")
        else:
            if ps_cmdline_resolver is not None:
                proc_cmdline = ps_cmdline_resolver(pid)
            else:
                try:
                    p = subprocess.run(
                        ["/bin/ps", "-p", str(pid), "-o", "command="],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=3.0,
                        check=False,
                    )
                    if p.returncode == 0:
                        proc_cmdline = (p.stdout or "").strip()
                except PermissionError:
                    issues.append("ps_probe_permission_denied")
                except Exception as exc:
                    issues.append(f"ps_probe_error:{exc}")

            if not proc_cmdline:
                issues.append(f"watcher_pid_not_running:{pid}")
            else:
                tok = _extract_watcher_script_token(proc_cmdline)
                if not tok:
                    issues.append(f"watcher_script_token_not_found:{proc_cmdline[:120]}")
                else:
                    tok_exp = os.path.expanduser(tok)
                    proc_script_real = os.path.realpath(tok_exp)
                    if os.path.exists(tok_exp):
                        for tp in trusted_existing:
                            try:
                                if os.path.samefile(tok_exp, str(tp)):
                                    canonical_match = True
                                    break
                            except OSError:
                                continue
                    if not canonical_match and proc_script_real in trusted_reals:
                        canonical_match = True
                    if not canonical_match:
                        issues.append(f"rogue_or_unlinked_watcher_script:{proc_script_real}")

    hb_age: float | None = None
    cursor_online = False
    cursor_seq: int | None = None
    if state_file.is_symlink():
        issues.append("symlinked_watcher_state")
    elif not state_file.exists():
        issues.append("watcher_state_missing")
    else:
        try:
            sfd = os.open(str(state_file), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(sfd, "rb") as sf:
                st = os.fstat(sf.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
                    issues.append("invalid_watcher_state_file")
                else:
                    sdoc = json.loads(sf.read().decode("utf-8"))
                    if not isinstance(sdoc, dict):
                        issues.append("malformed_watcher_state_json")
                    else:
                        hb_ep = sdoc.get("heartbeat_epoch")
                        if isinstance(hb_ep, (int, float)) and not isinstance(hb_ep, bool) and math.isfinite(float(hb_ep)):
                            hb_age = round(now_ep - float(hb_ep), 2)
                            if hb_age > float(max_heartbeat_age_sec) or hb_age < -5.0:
                                issues.append(f"stale_watcher_heartbeat:{hb_age}s>{max_heartbeat_age_sec}s")
                        else:
                            issues.append("missing_or_nonfinite_heartbeat_epoch")
                        raw_cur = sdoc.get("native_event_cursor_seq")
                        if isinstance(raw_cur, int) and not isinstance(raw_cur, bool) and raw_cur >= 0:
                            cursor_online = True
                            cursor_seq = int(raw_cur)
                        else:
                            issues.append("missing_native_event_cursor_seq")
        except Exception as exc:
            issues.append(f"watcher_state_read_error:{exc}")

    return {
        "ok": running and canonical_match and cursor_online and len(issues) == 0,
        "running": running,
        "pid": pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
        "proc_script_realpath": proc_script_real,
        "canonical_watcher_verified": canonical_match,
        "heartbeat_age_sec": hb_age,
        "native_event_cursor_online": cursor_online,
        "native_event_cursor_seq": cursor_seq,
        "issues": issues,
    }


def scan_subseat_plan_events_cursor(
    events: list[dict[str, Any]],
    *,
    cursor_seq: int,
    now_ts: float,
    registered_seats: set[str] | frozenset[str],
    active_waiting_plan_ids: set[str] | frozenset[str] | None = None,
    woken_keys: set[str] | frozenset[str] | None = None,
    injected_keys_by_seat: dict[str, set[str]] | None = None,
    debounce_sec: float = 1.5,
    max_age_sec: float = 86400.0,
) -> dict[str, Any]:
    """
    Incremental cursor scanner over `SUBSEAT_PLAN_OPENED` events (`<=5.5s` line-lead auto-wakeup).

    Enforces 3 anti-ping-pong invariants:
      1. Skips plans no longer in `active_waiting_plan_ids` (`WAITING_APPROVE`);
      2. Skips plans already recorded in `woken_keys` or `injected_keys_by_seat[owner]` (`subseat_plan:<PLN>:r<N>`);
      3. Holds back events within `debounce_sec` (`1.5s`) without advancing `new_cursor_seq` past deferred items.
    """
    cur = max(0, int(cursor_seq))
    now_ep = float(now_ts)
    woken = set(woken_keys or ())
    inj_map = injected_keys_by_seat or {}
    ready_by_owner: dict[str, list[tuple[str, float]]] = {}
    rescan_owners: set[str] = set()
    auto_settled_keys: list[str] = []
    new_cursor = cur
    blocked_cursor = False

    ordered = sorted(
        (e for e in events if isinstance(e, dict)),
        key=lambda o: int(o["seq"]) if isinstance(o.get("seq"), int) and not isinstance(o.get("seq"), bool) else 0,
    )
    for obj in ordered:
        raw_seq = obj.get("seq")
        if isinstance(raw_seq, bool) or not isinstance(raw_seq, int) or raw_seq <= cur:
            continue
        seq = raw_seq
        if obj.get("event") != "SUBSEAT_PLAN_OPENED":
            if not blocked_cursor:
                new_cursor = max(new_cursor, seq)
            continue
        pid = str(obj.get("plan_id") or "").strip()
        rcnt = int(obj.get("reopen_count") or 0) if isinstance(obj.get("reopen_count"), int) and not isinstance(obj.get("reopen_count"), bool) else 0
        dkey = str(obj.get("dedup_key") or "").strip() or (f"{pid}:r{rcnt}" if pid else f"seq:{seq}")
        if dkey in woken:
            if not blocked_cursor:
                new_cursor = max(new_cursor, seq)
            continue
        sub_seat = str(obj.get("seat") or "").strip()
        owner_seat = str(obj.get("owner_seat") or "").strip()
        raw_ep = obj.get("ts_epoch")
        ev_ep = float(raw_ep) if isinstance(raw_ep, (int, float)) and not isinstance(raw_ep, bool) and math.isfinite(float(raw_ep)) else 0.0
        if not pid or not sub_seat or not owner_seat or sub_seat == owner_seat or owner_seat not in registered_seats or ev_ep <= 0.0:
            if not blocked_cursor:
                new_cursor = max(new_cursor, seq)
            continue
        age = now_ep - ev_ep
        if age < -300.0 or age > float(max_age_sec):
            if not blocked_cursor:
                new_cursor = max(new_cursor, seq)
            continue
        if active_waiting_plan_ids is not None and pid not in active_waiting_plan_ids:
            auto_settled_keys.append(dkey)
            if not blocked_cursor:
                new_cursor = max(new_cursor, seq)
            continue
        if f"subseat_plan:{pid}:r{rcnt}" in (inj_map.get(owner_seat) or set()):
            auto_settled_keys.append(dkey)
            if not blocked_cursor:
                new_cursor = max(new_cursor, seq)
            continue
        if age < float(debounce_sec):
            rescan_owners.add(owner_seat)
            blocked_cursor = True
            continue
        ready_by_owner.setdefault(owner_seat, []).append((dkey, ev_ep))
        rescan_owners.add(owner_seat)
        blocked_cursor = True

    return {
        "ready_by_owner": ready_by_owner,
        "rescan_owners": rescan_owners,
        "auto_settled_keys": auto_settled_keys,
        "new_cursor_seq": new_cursor,
    }


_SYNTHETIC_WAKE_TURN_RE = re.compile(
    r"^(?:<USER_REQUEST>\s*)?(?:\[\s*BUS-WAKE\s*\]|【\s*(?:INFO-SYNC|TERMINAL-ACK|REPORT-NO-REPLY|交卷免回)|\[\s*(?:INFO-SYNC|TERMINAL-ACK|REPORT-NO-REPLY))",
    re.IGNORECASE,
)
_BURIED_EXECUTION_PROGRESS_RE = re.compile(
    r"(?:已直接进入\s*Step\s*2|(?<!即刻)(?<!立即)(?<!马上)(?<!再)(?<!后)(?<!将)(?<!会)进入\s*Step\s*2\s*:\s*EXECUTE|Step\s*3\s*:\s*VERIFY|execution\s+complete|verified\s+and\s+closed)",
    re.IGNORECASE,
)
_BURIED_WAIT_APPROVAL_RE = re.compile(
    r"(?:请回复[「“\"']?\s*(?:Approve|批准|同意|开干)|回复[「“\"']?\s*(?:Approve|批准|同意|开干)\s*[」”\"']?后|请先审核上面的计划|待你拍板|等待(?:你|主理人)?(?:审批|拍板|确认)|reply\s+[\"']?approve[\"']?\s+to\s+proceed|waiting\s+for\s+(?:explicit\s+)?approval)",
    re.IGNORECASE,
)
_PLN_ID_MENTION_RE = re.compile(r"\bPLN-\d{8}-\d{3,}\b")
_WRAPPED_ERROR_ID_RE = re.compile(
    r"Error\s*ID\s*:\s*([A-Za-z0-9][A-Za-z0-9._-]{3,80})(?:[ \t]*(?=\n[ \t]*([A-Za-z0-9._-]{1,40})[ \t]*(?:\n|$)))?",
    re.IGNORECASE,
)
_FOOTER_NON_ID_TOKENS = frozenset(
    {
        "auto", "default", "ask", "safe", "fast", "model", "shortcuts", "tasks",
        "context", "press", "esc", "working", "thinking", "waiting", "plan", "mode",
        "gemini", "claude", "opus", "sonnet", "gpt", "grok", "kimi", "error",
    }
)


def extract_wrapped_error_ids(pane_text: str, *, error_code: str = "404") -> dict[str, Any]:
    """Extracts transient upstream error banners and stitches soft-wrapped Error IDs from narrow terminal panes."""
    clean_code = error_code.strip() if isinstance(error_code, str) else ""
    if not clean_code or not re.fullmatch(r"[0-9]{3}", clean_code):
        return {"ok": False, "matched": False, "error_code": clean_code, "error_ids": [], "issues": ["invalid_error_code"]}
    text = strip_terminal_escapes(str(pane_text or ""))
    banner_re = re.compile(
        rf"(?:NOT_FOUND\s*\(\s*code|HTTP(?:/\d(?:\.\d)?)?|status(?:\s+code)?|error(?:\s+code)?)\s*[:(\s\n]*{re.escape(clean_code)}\b",
        re.IGNORECASE,
    )
    matched = bool(banner_re.search(text))
    ids: list[str] = []
    seen: set[str] = set()
    if matched:
        for m in _WRAPPED_ERROR_ID_RE.finditer(text):
            head = m.group(1).strip()
            tail = (m.group(2) or "").strip()
            full_id = head
            if tail and tail.lower() not in _FOOTER_NON_ID_TOKENS:
                looks_cont = head.endswith("-") or (
                    len(head) >= 8 and bool(re.fullmatch(r"[0-9a-fA-F]{2,32}|[0-9]{2,16}|[A-Za-z0-9]+-[A-Za-z0-9-]+", tail))
                )
                if looks_cont:
                    full_id = head + tail
            if full_id and full_id not in seen:
                seen.add(full_id)
                ids.append(full_id)
    return {"ok": True, "matched": matched, "error_code": clean_code, "error_ids": ids, "issues": []}


def _finite_epoch(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        f = float(value)
    except OverflowError:
        return None
    return f if math.isfinite(f) and f > 0.0 else None


def _is_valid_collection(val: Any) -> bool:
    return isinstance(val, (list, tuple, set, frozenset))


def scan_buried_approvals(
    *,
    seat_id: str,
    turns: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    active_plans: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    closed_plans: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    excluded_seats: set[str] | frozenset[str] | tuple[str, ...] = (),
    min_intervening_wake_turns: int = 1,
    max_age_sec: float = 86400.0,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Pure fail-closed time-window scanner detecting tool-less approval prompts buried by intervening synthetic wake turns."""
    seat = str(seat_id or "").strip()
    if not (_is_valid_collection(turns) and _is_valid_collection(active_plans) and _is_valid_collection(closed_plans) and _is_valid_collection(excluded_seats)):
        return {"ok": False, "buried": False, "reason": "invalid_collection_type", "seat_id": seat, "intervening_wake_turns": 0}
    excl = {str(s).strip().lower() for s in excluded_seats if str(s).strip()}
    if not seat or seat.lower() in excl:
        return {"ok": True, "buried": False, "reason": "excluded_or_empty_seat", "seat_id": seat, "intervening_wake_turns": 0}
    now_ep = time.time() if now_ts is None else _finite_epoch(now_ts)
    max_age_val = _finite_epoch(max_age_sec)
    if now_ep is None or max_age_val is None or isinstance(min_intervening_wake_turns, bool) or not isinstance(min_intervening_wake_turns, int) or min_intervening_wake_turns < 1:
        return {"ok": False, "buried": False, "reason": "invalid_time_window", "seat_id": seat, "intervening_wake_turns": 0}
    min_wakes = min_intervening_wake_turns

    intervening_wakes = 0
    for turn in reversed(list(turns)):
        if not isinstance(turn, dict):
            continue
        role = str(turn.get("role") or turn.get("type") or "").strip().lower()
        source = str(turn.get("source") or "").strip().upper()
        content = str(turn.get("content") or "").strip()
        has_tools = bool(turn.get("has_tool_calls", False))

        is_user = role in {"user", "user_input"} or source == "USER_EXPLICIT"
        is_system = role in {"system", "system_message"} or source == "SYSTEM_SDK"
        is_model = role in {"model", "assistant", "planner_response"} or source == "MODEL"

        if is_system or (is_user and _SYNTHETIC_WAKE_TURN_RE.match(content)):
            intervening_wakes += 1
            continue
        if is_user:
            if content:
                return {"ok": True, "buried": False, "reason": "human_replied_after_prompt", "seat_id": seat, "intervening_wake_turns": intervening_wakes}
            continue
        if not is_model:
            continue
        if has_tools:
            return {"ok": True, "buried": False, "reason": "execution_progressed", "seat_id": seat, "intervening_wake_turns": intervening_wakes}
        is_wait_prompt = bool(_BURIED_WAIT_APPROVAL_RE.search(content))
        if not is_wait_prompt and _BURIED_EXECUTION_PROGRESS_RE.search(content):
            return {"ok": True, "buried": False, "reason": "execution_progressed", "seat_id": seat, "intervening_wake_turns": intervening_wakes}
        if not is_wait_prompt:
            continue

        ask_ts = _finite_epoch(turn.get("ts_epoch"))
        if ask_ts is None:
            return {"ok": True, "buried": False, "reason": "missing_or_invalid_ask_ts", "seat_id": seat, "intervening_wake_turns": intervening_wakes}
        age = now_ep - ask_ts
        if age < -300.0 or age > max_age_val:
            return {"ok": True, "buried": False, "reason": "outside_time_window", "seat_id": seat, "ask_ts": ask_ts, "intervening_wake_turns": intervening_wakes}
        if intervening_wakes < min_wakes:
            return {"ok": True, "buried": False, "reason": "not_buried_still_top", "seat_id": seat, "ask_ts": ask_ts, "intervening_wake_turns": intervening_wakes}

        mentioned_plns = sorted(set(_PLN_ID_MENTION_RE.findall(content)))
        mentioned_set = set(mentioned_plns)
        for p in active_plans:
            if not isinstance(p, dict):
                continue
            p_status = str(p.get("status") or "WAITING_APPROVE").strip().upper()
            if p_status != "WAITING_APPROVE":
                continue
            p_seats = {str(p.get(k) or "").strip() for k in ("seat", "owner_seat", "approval_owner") if str(p.get(k) or "").strip()}
            p_id = str(p.get("plan_id") or "").strip()
            if seat in p_seats or (p_id and p_id in mentioned_set):
                return {"ok": True, "buried": False, "reason": "tracked_by_active_plan", "seat_id": seat, "ask_ts": ask_ts, "intervening_wake_turns": intervening_wakes}

        for p in closed_plans:
            if not isinstance(p, dict):
                continue
            resolved_ts = _finite_epoch(p.get("resolved_ts_epoch"))
            if resolved_ts is None or resolved_ts < ask_ts:
                continue
            p_seats = {str(p.get(k) or "").strip() for k in ("seat", "owner_seat", "approval_owner") if str(p.get(k) or "").strip()}
            p_id = str(p.get("plan_id") or "").strip()
            if seat in p_seats or (p_id and p_id in mentioned_set):
                return {"ok": True, "buried": False, "reason": "resolved_at_or_after_ask", "seat_id": seat, "ask_ts": ask_ts, "intervening_wake_turns": intervening_wakes}

        snippet = re.sub(r"\s+", " ", content).strip()[:200]
        return {
            "ok": True,
            "buried": True,
            "reason": "buried_untracked_approval",
            "seat_id": seat,
            "ask_ts": ask_ts,
            "intervening_wake_turns": intervening_wakes,
            "mentioned_plan_ids": mentioned_plns,
            "snippet": snippet,
        }

    return {"ok": True, "buried": False, "reason": "no_untracked_approval_prompt", "seat_id": seat, "intervening_wake_turns": intervening_wakes}
