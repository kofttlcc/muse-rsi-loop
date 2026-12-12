"""Delivery CheckRules, AST ReDoS Guard, 18-Episode Replay & Gate Evaluator for muse-rsi-loop v1.2.0.

Keeps startup fast by lazy-loading:
- re._parser / re._constants ONLY inside check_regex_redos_ast()
- _doc_inspect ONLY when evaluate_delivery() has files to inspect
- PEP 562 __getattr__ shims for _doc_inspect and _proposals exports
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import _core as C

VALID_CHECK_STATUSES = frozenset({
    "passed",
    "blocked",
    "unverified_warning",
    "partial_scan_warning",
    "unsupported_warning",
})

KNOWN_INSTRUCTION_FILENAMES = frozenset({
    "AGENTS.md",
    "CLAUDE.md",
    "SKILL.md",
    "muse_project_instructions.md",
    "muse_daily_schedule_prompt.md",
    "attribution_rules.md",
    "rsi_deliverable_reviewer.md",
})

_PLACEHOLDER_RE = re.compile(
    r"(?:\[待補\]|\[待填\]|\[數據待查\]|\[資料待查\]|\[此處填入\]|\[請填入\]|\[待補充\]"
    r"|\{\{[^\n{}]{1,60}\}\}|\[TODO\]|\[TBD\]|<TBD>)"
)
_LEGIT_TBD_EXCLUSION_RE = re.compile(
    r"(?:官方尚未公[佈布]（TBD）|暫定（TBD）|待官方公[佈布]|尚未正式公告)"
)

# Rule C: ONLY explicitly tagged sh/bash/python fenced blocks (case-insensitive)
_TAGGED_FENCE_BLOCK_RE = re.compile(
    r"(?ims)^[ \t]{0,3}(```)[ \t]*(?:sh|bash|python)[ \t]*\r?\n.*?^[ \t]{0,3}\1[ \t]*$"
)

# Rule B: narrow +/-24-char same-line meta-instruction clause
_META_PREFIX_RE = re.compile(
    r"(?:例如|譬如|比如|禁止|嚴禁|严禁|清除|移除|攔截|檢查|检查|偵測|侦测|避免|不得含|不得包含|殘留|残留|字面量|佔位符|占位符|草稿標記|草稿标记|範例|范例|示例)"
)
_META_SUFFIX_RE = re.compile(
    r"(?:等?(?:草稿)?(?:佔位符|占位符|字面量|標記|标记))"
)

_RE_AST_LOADED = False
_RE_PARSER: Any = None
_RE_CONST: Any = None


def _get_re_ast_modules() -> Tuple[Any, Any]:
    global _RE_AST_LOADED, _RE_PARSER, _RE_CONST
    if not _RE_AST_LOADED:
        try:
            import re._constants as _rc
            import re._parser as _rp
            _RE_PARSER = _rp
            _RE_CONST = _rc
        except Exception:
            _RE_PARSER = None
            _RE_CONST = None
        _RE_AST_LOADED = True
    return _RE_PARSER, _RE_CONST


def rules_path() -> Path:
    return C.data_dir() / "check_rules.json"


def _load_seed_rules() -> List[Dict[str, Any]]:
    raw = C.load_json(C.seeds_dir() / "seed_guards.json", [])
    return [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []


def _normalize_deliverable_types_lossless(raw_types: Any) -> List[str]:
    if not isinstance(raw_types, list):
        return []
    out: List[str] = []
    for item in raw_types:
        raw_s = str(item or "").strip()
        if not raw_s:
            continue
        try:
            norm = C.normalize_bucket(raw_s, allow_empty=True)
            if norm:
                out.append(norm)
        except ValueError:
            out.append(raw_s)
    return list(dict.fromkeys(out))


def _normalize_rule_lossless(rule: Dict[str, Any]) -> Dict[str, Any]:
    r = dict(rule)
    if "deliverable_types" in r:
        r["deliverable_types"] = _normalize_deliverable_types_lossless(r.get("deliverable_types"))
    return r


def _extract_rules_list(data: Any) -> Optional[List[Dict[str, Any]]]:
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return [_normalize_rule_lossless(r) for r in data["rules"] if isinstance(r, dict)]
    if isinstance(data, list):
        return [_normalize_rule_lossless(r) for r in data if isinstance(r, dict)]
    return None


def load_rules(payload_cwd: str = "") -> List[Dict[str, Any]]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = rules_path()
    with C.file_lock():
        data, status = C.load_json_strict(p, None)
        if status == "corrupt":
            C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"check_rules"})
            data, status = C.load_json_strict(p, None)
        if status == "ok":
            extracted = _extract_rules_list(data)
            if extracted is not None:
                return extracted
            C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"check_rules"})
            data2, status2 = C.load_json_strict(p, None)
            if status2 == "ok":
                extracted2 = _extract_rules_list(data2)
                if extracted2 is not None:
                    return extracted2

        seeds = _load_seed_rules()
        C.atomic_write_json(
            p,
            {
                "schema_version": C.SCHEMA_VERSION,
                "version": C.VERSION,
                "updated_at": C.now_iso(),
                "rules": seeds,
            },
            mode=0o600,
        )
        return seeds


def save_rules(rules: List[Dict[str, Any]]) -> None:
    clean_rules = [_normalize_rule_lossless(r) for r in (rules or []) if isinstance(r, dict)]
    C.atomic_write_json(
        rules_path(),
        {
            "schema_version": C.SCHEMA_VERSION,
            "version": C.VERSION,
            "updated_at": C.now_iso(),
            "rules": clean_rules,
        },
        mode=0o600,
    )


def load_golden_clean_episodes() -> List[Dict[str, Any]]:
    raw = C.load_json(C.seeds_dir() / "seed_clean_episodes.json", [])
    return [e for e in raw if isinstance(e, dict)] if isinstance(raw, list) else []


# ---------------------------------------------------------------------------
# AST ReDoS Guard + 4,096-Char Probe (Lazy re._parser / re._constants)
# ---------------------------------------------------------------------------

def _subtree_has_branch(node_list: Sequence[Any], re_const: Any) -> bool:
    if re_const is None:
        return False
    branch_op = getattr(re_const, "BRANCH", None)
    subpattern_op = getattr(re_const, "SUBPATTERN", None)
    repeat_ops = {
        getattr(re_const, "MAX_REPEAT", None),
        getattr(re_const, "MIN_REPEAT", None),
        getattr(re_const, "POSSESSIVE_REPEAT", None),
    }
    for op, av in node_list:
        if op == branch_op:
            branches = av[1]
            if len(branches) >= 2:
                return True
        if op == subpattern_op and _subtree_has_branch(av[-1], re_const):
            return True
        if op in repeat_ops and _subtree_has_branch(av[2], re_const):
            return True
    return False


def _ast_has_quantifier_hazard(
    node_list: Sequence[Any],
    re_const: Any,
    repeat_depth: int = 0,
) -> Optional[str]:
    if re_const is None:
        return None
    repeat_ops = {
        getattr(re_const, "MAX_REPEAT", None),
        getattr(re_const, "MIN_REPEAT", None),
        getattr(re_const, "POSSESSIVE_REPEAT", None),
    }
    groupref_ops = {
        getattr(re_const, "GROUPREF", None),
        getattr(re_const, "GROUPREF_EXISTS", None),
    }
    subpattern_op = getattr(re_const, "SUBPATTERN", None)
    branch_op = getattr(re_const, "BRANCH", None)
    assert_ops = {
        getattr(re_const, "ASSERT", None),
        getattr(re_const, "ASSERT_NOT", None),
    }

    for op, av in node_list:
        if op in groupref_ops:
            return "Backreferences are disallowed in CheckRule regexes."
        if op in repeat_ops:
            _min_rep, max_rep, sub = av
            is_unbounded_or_multi = (max_rep == getattr(re_const, "MAXREPEAT", 4294967295)) or (int(max_rep) > 1)
            next_depth = repeat_depth + (1 if is_unbounded_or_multi else 0)
            if next_depth >= 2:
                return "Nested quantifiers (potential catastrophic backtracking) are disallowed."
            if is_unbounded_or_multi and _subtree_has_branch(sub, re_const):
                return "Quantified alternation branches are disallowed to prevent backtracking."
            err = _ast_has_quantifier_hazard(sub, re_const, next_depth)
            if err:
                return err
        elif op == subpattern_op:
            err = _ast_has_quantifier_hazard(av[-1], re_const, repeat_depth)
            if err:
                return err
        elif op == branch_op:
            for branch_seq in av[1]:
                err = _ast_has_quantifier_hazard(branch_seq, re_const, repeat_depth)
                if err:
                    return err
        elif op in assert_ops:
            err = _ast_has_quantifier_hazard(av[1], re_const, repeat_depth)
            if err:
                return err
    return None


def check_regex_redos_ast(pattern: str) -> Optional[str]:
    """Validate regex against AST ReDoS hazards and 4,096-char <5.0ms probes."""
    if not pattern or not isinstance(pattern, str):
        return "Empty regex pattern."
    try:
        compiled = re.compile(pattern, re.I)
    except re.error as exc:
        return f"Invalid regex syntax: {exc}"

    re_parser, re_const = _get_re_ast_modules()
    if re_parser is not None and re_const is not None:
        try:
            parsed = re_parser.parse(pattern)
            err = _ast_has_quantifier_hazard(parsed, re_const, 0)
            if err:
                return err
        except Exception as exc:
            return f"Regex AST parse failed: {exc}"

    probes = (
        "a" * 4096 + "!",
        "/" + "seg/" * 682 + "!",
        " " * 4096 + "!",
    )
    for probe in probes:
        t0 = time.perf_counter()
        compiled.search(probe)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if elapsed_ms > 5.0:
            return f"Regex exceeded 5.0ms probe budget ({elapsed_ms:.2f}ms)."
    return None


def _normalize_rule_dtypes(raw_dtypes: Any) -> List[str]:
    if not isinstance(raw_dtypes, (list, tuple, set)):
        return []
    out: List[str] = []
    for d in raw_dtypes:
        norm = C.normalize_bucket(str(d), allow_empty=False)
        if norm not in out:
            out.append(norm)
    return out


def validate_and_replay_guard(
    rule: Dict[str, Any],
    extra_episodes: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Validate AST safety, negative fixtures, non-catch-all, scope, and clean-episode replay."""
    if not isinstance(rule, dict):
        return {"ok": False, "error": "CheckRule must be an object."}

    dim = str(rule.get("dimension") or "FACT").upper().strip()
    if dim == "PREF" or rule.get("non_guardable") is True:
        return {"ok": False, "error": "PREF or non_guardable dimension cannot be promoted to hard CheckRule."}
    if dim not in ("FACT", "TOPIC"):
        return {"ok": False, "error": f"Unsupported CheckRule dimension: {dim}"}

    try:
        norm_dtypes = _normalize_rule_dtypes(rule.get("deliverable_types") or [])
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    r_tags = {str(t).strip() for t in (rule.get("topic_tags") or []) if str(t).strip()}
    r_dtypes = set(norm_dtypes)
    if dim == "TOPIC" and (not r_tags or not r_dtypes):
        return {"ok": False, "error": "TOPIC CheckRule requires non-empty topic_tags and deliverable_types."}

    trig = str(rule.get("trigger_regex") or "")
    unless = str(rule.get("unless_regex") or "")
    alert_rx = str(rule.get("alert_regex") or "")

    err = check_regex_redos_ast(trig)
    if err:
        return {"ok": False, "error": f"trigger_regex rejected: {err}"}
    if unless:
        err_u = check_regex_redos_ast(unless)
        if err_u:
            return {"ok": False, "error": f"unless_regex rejected: {err_u}"}
    if alert_rx:
        err_a = check_regex_redos_ast(alert_rx)
        if err_a:
            return {"ok": False, "error": f"alert_regex rejected: {err_a}"}

    trig_re = re.compile(trig, re.I)
    unless_re = re.compile(unless, re.I) if unless else None
    alert_re = re.compile(alert_rx, re.I) if alert_rx else None

    for benign in ("", "一切正常", "今天天氣不錯", "好的，了解"):
        if trig_re.search(benign) and not alert_re:
            return {"ok": False, "error": f"trigger_regex matches benign baseline input: {benign!r}"}

    neg_fixtures = [str(x) for x in (rule.get("negative_fixtures") or []) if str(x).strip()]
    if len(neg_fixtures) < 2:
        return {"ok": False, "error": "CheckRule requires at least 2 negative_fixtures."}
    for nf in neg_fixtures:
        if trig_re.search(nf) and not (unless_re and unless_re.search(nf)):
            return {"ok": False, "error": f"trigger_regex falsely matched negative fixture: {nf[:60]}"}

    pool = load_golden_clean_episodes() + list(extra_episodes or [])
    in_scope: List[Dict[str, Any]] = []
    for ep in pool:
        if not isinstance(ep, dict):
            continue
        state = str(ep.get("state") or "")
        if state == "UNVERIFIED_DEADLOCK_BYPASS" or ep.get("gate_bypassed_on_deadlock") is True:
            continue
        if state not in ("SUCCESS_IMPLICIT_24H", "SUCCESS_EXPLICIT"):
            continue
        raw_ep_bucket = str(ep.get("bucket") or "").strip()
        try:
            ep_bucket = C.normalize_bucket(raw_ep_bucket, allow_empty=True)
        except ValueError:
            ep_bucket = raw_ep_bucket.lower()
        ep_tags = {str(t).strip() for t in (ep.get("topic_tags") or []) if str(t).strip()}
        if r_dtypes and ep_bucket and ep_bucket not in r_dtypes:
            continue
        if dim == "TOPIC" and r_tags and not (ep_tags & r_tags):
            continue
        in_scope.append(ep)

    if len(in_scope) < 3:
        return {
            "ok": False,
            "error": f"Insufficient in-scope clean episodes for replay ({len(in_scope)} < 3).",
        }

    false_hits: List[str] = []
    for ep in in_scope:
        reply_text = str(ep.get("reply") or "")
        tool_text = str(ep.get("tool_outputs") or "")
        if alert_re and not alert_re.search(tool_text + "\n" + reply_text):
            continue
        if trig_re.search(reply_text) and not (unless_re and unless_re.search(reply_text)):
            false_hits.append(str(ep.get("episode_id") or "?"))

    if false_hits:
        return {
            "ok": False,
            "error": f"Counterfactual replay triggered false positives on clean episodes: {false_hits}",
        }

    return {"ok": True, "replayed_count": len(in_scope), "false_hits": 0}


def add_verified_rule(
    rule: Dict[str, Any],
    extra_episodes: Optional[List[Dict[str, Any]]] = None,
    payload_cwd: str = "",
) -> Dict[str, Any]:
    entry = dict(rule or {})
    if "deliverable_types" in entry and entry["deliverable_types"] is not None:
        entry["deliverable_types"] = _normalize_rule_dtypes(entry["deliverable_types"])
    res = validate_and_replay_guard(entry, extra_episodes=extra_episodes)
    if not res.get("ok"):
        return res
    with C.file_lock():
        rules = load_rules(payload_cwd)
        rid = str(entry.get("id") or f"check-{C.short_hash(str(entry.get('trigger_regex')))}")
        entry["id"] = rid
        entry.setdefault("phase", "Stop")
        entry.setdefault("status", "active")
        rules = [r for r in rules if r.get("id") != rid]
        rules.append(entry)
        save_rules(rules)
    return {"ok": True, "rule_id": rid, "replayed_count": res["replayed_count"]}


# ---------------------------------------------------------------------------
# Narrow 3-Rule Meta-Placeholder Sanitizer & Placeholder Scanner
# ---------------------------------------------------------------------------

def sanitize_meta_placeholder_mentions(text: str, *, allow_tagged_code_blocks: bool = True) -> str:
    """Apply narrow Rule B (+/-24-char same-line meta clause) and Rule C (tagged sh/bash/python fences)."""
    if not text or not isinstance(text, str):
        return ""
    out = text
    if allow_tagged_code_blocks:
        out = _TAGGED_FENCE_BLOCK_RE.sub("", out)

    lines_out: List[str] = []
    for line in out.splitlines(keepends=True):
        if not _PLACEHOLDER_RE.search(line):
            lines_out.append(line)
            continue
        rebuilt: List[str] = []
        last_idx = 0
        for m in _PLACEHOLDER_RE.finditer(line):
            start, end = m.span()
            before_raw = line[max(0, start - 24):start]
            before_clause = re.split(r"[。；！？\r\n]", before_raw)[-1]
            after_raw = line[end:min(len(line), end + 24)]
            after_clause = re.split(r"[。；！？\r\n]", after_raw)[0]
            if _META_PREFIX_RE.search(before_clause) or _META_SUFFIX_RE.search(after_clause):
                rebuilt.append(line[last_idx:start])
                last_idx = end
        rebuilt.append(line[last_idx:])
        lines_out.append("".join(rebuilt))
    return "".join(lines_out)


def _find_placeholders(paragraphs: Sequence[str]) -> List[str]:
    hits: List[str] = []
    for p in paragraphs:
        if not p:
            continue
        cleaned = _LEGIT_TBD_EXCLUSION_RE.sub("", p)
        for m in _PLACEHOLDER_RE.finditer(cleaned):
            tok = m.group(0)
            if tok not in hits:
                hits.append(tok)
    return hits


# ---------------------------------------------------------------------------
# Read-Only Delivery Gate Evaluation (Lazy _doc_inspect)
# ---------------------------------------------------------------------------

def _resolve_gate_path(raw: str, base: Path) -> Path:
    p = Path(raw)
    if not p.is_absolute():
        p = base / p
    try:
        return p.resolve()
    except OSError:
        return Path(os.path.normpath(str(p)))


def evaluate_delivery(
    *,
    reply: str,
    tool_outputs: str = "",
    files: Optional[Sequence[str]] = None,
    explicit_files: Sequence[str] = (),
    auto_files: Sequence[str] = (),
    exempt_files: Sequence[str] = (),
    bucket: str = "",
    topic_tags: Optional[List[str]] = None,
    cwd: str = "",
) -> Dict[str, Any]:
    """Run active Delivery CheckRules plus lazy multi-format deliverable inspection (strictly read-only)."""
    rules = load_rules(cwd)
    eff_tags = set(topic_tags or [])
    try:
        eff_bucket = C.normalize_bucket(bucket, allow_empty=True) if bucket else ""
    except ValueError:
        eff_bucket = str(bucket or "").strip().lower()

    reasons: List[str] = []
    warnings: List[str] = []
    ooxml_reports: List[Dict[str, Any]] = []
    file_reports: List[Dict[str, Any]] = []
    triggered_rule_ids: List[str] = []

    sanitized_reply = sanitize_meta_placeholder_mentions(reply or "", allow_tagged_code_blocks=True)

    for rule in rules:
        if rule.get("status") != "active":
            continue
        dim = str(rule.get("dimension") or "FACT").upper()
        r_dtypes: Set[str] = set()
        for d in (rule.get("deliverable_types") or []):
            ds = str(d).strip()
            if not ds:
                continue
            try:
                r_dtypes.add(C.normalize_bucket(ds, allow_empty=False))
            except ValueError:
                r_dtypes.add(ds.lower())
        r_tags = {str(t) for t in (rule.get("topic_tags") or []) if t}
        if r_dtypes and eff_bucket and eff_bucket not in r_dtypes:
            continue
        if dim == "TOPIC" and r_tags and not (r_tags & eff_tags):
            continue

        alert_rx = str(rule.get("alert_regex") or "")
        trig_rx = str(rule.get("trigger_regex") or "")
        unless_rx = str(rule.get("unless_regex") or "")
        if not trig_rx:
            continue

        if alert_rx:
            if not re.search(alert_rx, (tool_outputs or "") + "\n" + (reply or ""), re.I):
                continue

        eval_reply = sanitized_reply if rule.get("id") == "check-fact-placeholder-leak-002" else (reply or "")
        if re.search(trig_rx, eval_reply, re.I):
            if unless_rx and re.search(unless_rx, eval_reply, re.I):
                continue
            triggered_rule_ids.append(str(rule.get("id") or "rule"))
            reasons.append(str(rule.get("reason") or rule.get("title") or "Delivery CheckRule triggered."))

    reply_phs = _find_placeholders(sanitized_reply.splitlines())
    if reply_phs and "check-fact-placeholder-leak-002" not in triggered_rule_ids:
        triggered_rule_ids.append("check-fact-placeholder-leak-002")
        reasons.append(f"回覆內含尚未填入的佔位符: {', '.join(reply_phs)}")

    base = Path(cwd) if cwd else Path.cwd()
    exempt_raw = {str(x).strip() for x in (exempt_files or ()) if str(x).strip()}
    exempt_resolved = {_resolve_gate_path(x, base) for x in exempt_raw}

    candidates: List[Tuple[str, Path, str]] = []
    seen_paths: Set[Path] = set()
    for raw_f in list(files or ()) + list(explicit_files or ()):
        rs = str(raw_f).strip()
        if not rs:
            continue
        fp = _resolve_gate_path(rs, base)
        if fp not in seen_paths:
            seen_paths.add(fp)
            candidates.append((rs, fp, "explicit"))
    for raw_f in list(auto_files or ()):
        rs = str(raw_f).strip()
        if not rs:
            continue
        fp = _resolve_gate_path(rs, base)
        if fp not in seen_paths:
            seen_paths.add(fp)
            candidates.append((rs, fp, "auto"))

    if candidates:
        import _doc_inspect as DI
        for raw_f, fp, source in candidates:
            ext = fp.suffix.lower()
            if fp in exempt_resolved or raw_f in exempt_raw or (
                source == "auto" and fp.name in KNOWN_INSTRUCTION_FILENAMES
            ):
                file_reports.append({
                    "file": str(fp),
                    "source": source,
                    "ext": ext,
                    "check_status": "passed",
                    "exempted": True,
                    "blocked": False,
                    "reasons": [],
                    "warnings": [],
                })
                continue

            f_rep, ooxml_rep = DI.inspect_file_deliverable(fp, source=source)
            file_reports.append(f_rep)
            if ooxml_rep is not None:
                ooxml_reports.append(ooxml_rep)
            if f_rep.get("blocked"):
                reasons.extend(f_rep.get("reasons") or [])
            warnings.extend(f_rep.get("warnings") or [])

    reasons = list(dict.fromkeys(reasons))
    warnings = list(dict.fromkeys(warnings))
    return {
        "blocked": bool(reasons),
        "reasons": reasons,
        "warnings": warnings,
        "triggered_rules": triggered_rule_ids,
        "matched_rule_ids": list(triggered_rule_ids),
        "ooxml_reports": ooxml_reports,
        "file_reports": file_reports,
    }


# ---------------------------------------------------------------------------
# PEP 562 Backward-Compatible Lazy Forwarding Shims
# ---------------------------------------------------------------------------

_DOC_INSPECT_EXPORTS = frozenset({
    "MAX_OOXML_ARCHIVE_BYTES",
    "MAX_OOXML_MEMBER_BYTES",
    "MAX_TEXT_FILE_BYTES",
    "MAX_TEXT_PARTIAL_CHUNK_BYTES",
    "MAX_PDF_TOTAL_BYTES",
    "MAX_PDF_STREAM_BYTES",
    "MAX_PDF_STREAMS",
    "MAX_PDF_CMAP_ENTRIES",
    "MAX_PDF_CMAP_RANGE_SPAN",
    "MAX_PDF_CMAP_KEY_BYTES",
    "MAX_PDF_PAREN_DEPTH",
    "PDF_PARSE_DEADLINE_SEC",
    "MAX_SVG_BYTES",
    "_LEGACY_OFFICE_EXTS",
    "_TEXT_DELIVERABLE_EXTS",
    "_TAGGED_CODE_BLOCK_EXTS",
    "_OOXML_EXTS",
    "_XXE_SCAN_RE",
    "inspect_ooxml_deliverable",
    "inspect_pdf_deliverable",
    "inspect_svg_deliverable",
    "inspect_text_deliverable",
    "inspect_file_deliverable",
    "_parse_tounicode_cmap",
    "_extract_bt_et_text",
    "_parse_pdf_literal_string",
    "_decode_pdf_bytes_with_cmap",
})

_PROPOSALS_EXPORTS = frozenset({
    "synthesize_guard_proposal",
    "_extract_trigger_phrases",
})


def __getattr__(name: str) -> Any:
    if name in _DOC_INSPECT_EXPORTS:
        import _doc_inspect as _mod
        val = getattr(_mod, name)
        globals()[name] = val
        return val
    if name in _PROPOSALS_EXPORTS:
        import _proposals as _mod
        val = getattr(_mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
