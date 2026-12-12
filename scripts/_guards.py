"""Delivery CheckRules, AST ReDoS Guard, 18-Episode Replay & Multi-Format Deliverable Inspector."""

from __future__ import annotations

import math
import os
import re
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import re._parser as _re_parser  # Python 3.11+ stdlib
    import re._constants as _re_const
except Exception:  # pragma: no cover
    _re_parser = None
    _re_const = None

import _core as C

MAX_OOXML_ARCHIVE_BYTES = 64 * 1024 * 1024  # 64 MB OOXML archive cap
MAX_OOXML_MEMBER_BYTES = 4 * 1024 * 1024    # 4 MB per XML member
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024       # 2 MB full text scan cap
MAX_TEXT_PARTIAL_CHUNK_BYTES = 512 * 1024   # 512 KB head + 512 KB tail for >2 MB text
MAX_PDF_TOTAL_BYTES = 16 * 1024 * 1024      # 16 MB cumulative PDF cap
MAX_PDF_STREAM_BYTES = 4 * 1024 * 1024      # 4 MB per PDF stream cap
MAX_SVG_BYTES = 4 * 1024 * 1024             # 4 MB SVG cap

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

_LEGACY_OFFICE_EXTS = frozenset({".ppt", ".doc", ".xls"})
_TEXT_DELIVERABLE_EXTS = frozenset({".md", ".markdown", ".html", ".htm", ".txt", ".csv"})
_TAGGED_CODE_BLOCK_EXTS = frozenset({".md", ".markdown", ".txt"})
_OOXML_EXTS = frozenset({".pptx", ".docx", ".xlsx"})

_PLACEHOLDER_RE = re.compile(
    r"(?:\[待補\]|\[待填\]|\[數據待查\]|\[資料待查\]|\[此處填入\]|\[請填入\]|\[待補充\]"
    r"|\{\{[^\n{}]{1,60}\}\}|\[TODO\]|\[TBD\]|<TBD>)"
)
_LEGIT_TBD_EXCLUSION_RE = re.compile(
    r"(?:官方尚未公[佈布]（TBD）|暫定（TBD）|待官方公[佈布]|尚未正式公告)"
)
_XXE_SCAN_RE = re.compile(rb"<!(?:ENTITY|DOCTYPE)\b", re.I)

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
            # Preserve unrecognized legacy strings verbatim during v1.0->v1.1 load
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
            # Existing file has invalid structure -> treat as corrupt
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
# AST ReDoS Guard + 4,096-Char Probe
# ---------------------------------------------------------------------------

def _ast_has_quantifier_hazard(node_list: Sequence[Any], repeat_depth: int = 0) -> Optional[str]:
    if _re_const is None:
        return None
    repeat_ops = {
        getattr(_re_const, "MAX_REPEAT", None),
        getattr(_re_const, "MIN_REPEAT", None),
        getattr(_re_const, "POSSESSIVE_REPEAT", None),
    }
    groupref_ops = {
        getattr(_re_const, "GROUPREF", None),
        getattr(_re_const, "GROUPREF_EXISTS", None),
    }
    subpattern_op = getattr(_re_const, "SUBPATTERN", None)
    branch_op = getattr(_re_const, "BRANCH", None)
    assert_ops = {
        getattr(_re_const, "ASSERT", None),
        getattr(_re_const, "ASSERT_NOT", None),
    }

    for op, av in node_list:
        if op in groupref_ops:
            return "Backreferences are disallowed in CheckRule regexes."
        if op in repeat_ops:
            _min_rep, max_rep, sub = av
            is_unbounded_or_multi = (max_rep == getattr(_re_const, "MAXREPEAT", 4294967295)) or (int(max_rep) > 1)
            next_depth = repeat_depth + (1 if is_unbounded_or_multi else 0)
            if next_depth >= 2:
                return "Nested quantifiers (potential catastrophic backtracking) are disallowed."
            if is_unbounded_or_multi and _subtree_has_branch(sub):
                return "Quantified alternation branches are disallowed to prevent backtracking."
            err = _ast_has_quantifier_hazard(sub, next_depth)
            if err:
                return err
        elif op == subpattern_op:
            sub = av[-1]
            err = _ast_has_quantifier_hazard(sub, repeat_depth)
            if err:
                return err
        elif op == branch_op:
            for branch_seq in av[1]:
                err = _ast_has_quantifier_hazard(branch_seq, repeat_depth)
                if err:
                    return err
        elif op in assert_ops:
            err = _ast_has_quantifier_hazard(av[1], repeat_depth)
            if err:
                return err
    return None


def _subtree_has_branch(node_list: Sequence[Any]) -> bool:
    if _re_const is None:
        return False
    branch_op = getattr(_re_const, "BRANCH", None)
    subpattern_op = getattr(_re_const, "SUBPATTERN", None)
    repeat_ops = {
        getattr(_re_const, "MAX_REPEAT", None),
        getattr(_re_const, "MIN_REPEAT", None),
        getattr(_re_const, "POSSESSIVE_REPEAT", None),
    }
    for op, av in node_list:
        if op == branch_op:
            branches = av[1]
            if len(branches) >= 2:
                return True
        if op == subpattern_op and _subtree_has_branch(av[-1]):
            return True
        if op in repeat_ops and _subtree_has_branch(av[2]):
            return True
    return False


def check_regex_redos_ast(pattern: str) -> Optional[str]:
    """Validate regex against AST ReDoS hazards and 4,096-char <5.0ms probes."""
    if not pattern or not isinstance(pattern, str):
        return "Empty regex pattern."
    try:
        compiled = re.compile(pattern, re.I)
    except re.error as exc:
        return f"Invalid regex syntax: {exc}"

    if _re_parser is not None:
        try:
            parsed = _re_parser.parse(pattern)
            err = _ast_has_quantifier_hazard(parsed, 0)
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

    # Reject catch-all patterns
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
# Narrow 3-Rule Meta-Placeholder Sanitizer (CRITICAL-2)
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


# ---------------------------------------------------------------------------
# XXE-Safe Paragraph-Concatenated OOXML Checker
# ---------------------------------------------------------------------------

def _read_zip_xml_safe(zf: zipfile.ZipFile, member: str) -> Tuple[Optional[ET.Element], Optional[str]]:
    """Read an OOXML XML member safely (<4MB, reject <!ENTITY/<!DOCTYPE before parsing)."""
    try:
        info = zf.getinfo(member)
    except KeyError:
        return None, None
    if info.file_size > MAX_OOXML_MEMBER_BYTES:
        return None, f"{member}: XML exceeds 4MB safety limit ({info.file_size} bytes)"
    with zf.open(info, "r") as fh:
        raw = fh.read(MAX_OOXML_MEMBER_BYTES + 1)
    if len(raw) > MAX_OOXML_MEMBER_BYTES:
        return None, f"{member}: decompressed XML exceeds 4MB safety limit"
    if _XXE_SCAN_RE.search(raw):
        return None, f"{member}: blocked forbidden <!ENTITY or <!DOCTYPE declaration (XXE guard)"
    try:
        root = ET.fromstring(raw)
        return root, None
    except ET.ParseError as exc:
        return None, f"{member}: malformed XML ({exc})"


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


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


def _concat_paragraphs(root: ET.Element, para_local: str, text_local: str) -> List[str]:
    paragraphs: List[str] = []
    for elem in root.iter():
        if _local_name(elem.tag) == para_local:
            parts: List[str] = []
            for sub in elem.iter():
                ln = _local_name(sub.tag)
                if ln == text_local and sub.text:
                    parts.append(sub.text)
                elif ln == "tab":
                    parts.append(" ")
                elif ln == "br":
                    parts.append("\n")
            joined = "".join(parts).strip()
            if joined:
                paragraphs.append(joined)
    return paragraphs


def _extract_sp_bbox_with_text(sp: ET.Element) -> Optional[Tuple[int, int, int, int]]:
    has_text = False
    for sub in sp.iter():
        if _local_name(sub.tag) == "t" and sub.text and sub.text.strip():
            has_text = True
            break
    if not has_text:
        return None
    for sub in sp.iter():
        if _local_name(sub.tag) == "xfrm":
            off_x = off_y = ext_cx = ext_cy = None
            for ch in sub:
                cln = _local_name(ch.tag)
                if cln == "off":
                    try:
                        off_x = int(ch.attrib.get("x", ""))
                        off_y = int(ch.attrib.get("y", ""))
                    except ValueError:
                        return None
                elif cln == "ext":
                    try:
                        ext_cx = int(ch.attrib.get("cx", ""))
                        ext_cy = int(ch.attrib.get("cy", ""))
                    except ValueError:
                        return None
            if None not in (off_x, off_y, ext_cx, ext_cy) and ext_cx > 0 and ext_cy > 0:
                return (off_x, off_y, off_x + ext_cx, off_y + ext_cy)
    return None


def _detect_slide_overlaps(slide_root: ET.Element, slide_num: int) -> List[str]:
    warnings: List[str] = []
    for container in slide_root.iter():
        if _local_name(container.tag) in ("spTree", "grpSp"):
            boxes: List[Tuple[int, int, int, int]] = []
            for child in list(container):
                if _local_name(child.tag) == "sp":
                    bb = _extract_sp_bbox_with_text(child)
                    if bb is not None:
                        boxes.append(bb)
            for i in range(len(boxes)):
                ax1, ay1, ax2, ay2 = boxes[i]
                area_a = max(1, (ax2 - ax1) * (ay2 - ay1))
                for j in range(i + 1, len(boxes)):
                    bx1, by1, bx2, by2 = boxes[j]
                    area_b = max(1, (bx2 - bx1) * (by2 - by1))
                    ix1, iy1 = max(ax1, bx1), max(ay1, by1)
                    ix2, iy2 = min(ax2, bx2), min(ay2, by2)
                    if ix2 > ix1 and iy2 > iy1:
                        inter = (ix2 - ix1) * (iy2 - iy1)
                        ratio = inter / float(min(area_a, area_b))
                        if ratio > 0.35:
                            warnings.append(
                                f"投影片第 {slide_num} 頁偵測到同容器文字框重疊（重疊比 {ratio:.0%} > 35%）"
                            )
    return warnings


def inspect_ooxml_deliverable(path: Path, *, source: str = "explicit") -> Dict[str, Any]:
    """Inspect .pptx / .docx / .xlsx with XXE protection and paragraph concatenation."""
    ext = path.suffix.lower()
    report: Dict[str, Any] = {
        "file": str(path),
        "ext": ext,
        "check_status": "passed",
        "blocked": False,
        "reasons": [],
        "warnings": [],
        "placeholders": [],
    }
    if ext not in _OOXML_EXTS or not path.is_file():
        return report

    try:
        file_size = path.stat().st_size
    except OSError as exc:
        if source == "explicit":
            msg = f"{path.name}: 無法讀取 OOXML 檔案 ({exc})"
            report["blocked"] = True
            report["check_status"] = "blocked"
            report["reasons"].append(msg)
        else:
            report["check_status"] = "unverified_warning"
            report["warnings"].append(f"{path.name}: 無法讀取 OOXML 檔案 ({exc})")
        return report

    if file_size > MAX_OOXML_ARCHIVE_BYTES:
        report["check_status"] = "unverified_warning"
        report["warnings"].append(
            f"{path.name}: OOXML 檔案超過 64 MB 上限 ({file_size} bytes)，未執行完整解析，請人工確認交付品質"
        )
        return report

    try:
        zf = zipfile.ZipFile(path, "r")
    except Exception as exc:
        msg = f"{path.name}: 無法以 OOXML 開啟 ({exc})"
        report["warnings"].append(msg)
        if source == "explicit":
            report["blocked"] = True
            report["check_status"] = "blocked"
            report["reasons"].append(msg)
        else:
            report["check_status"] = "unverified_warning"
        return report

    with zf:
        names = [n for n in zf.namelist() if "/media/" not in n.lower() and not n.lower().startswith("media/")]

        if ext == ".docx":
            targets = [
                n for n in names
                if n == "word/document.xml"
                or re.match(r"^word/(?:header|footer|footnotes|endnotes)\d*\.xml$", n)
            ]
            all_ph: List[str] = []
            for member in sorted(targets):
                root, err = _read_zip_xml_safe(zf, member)
                if err:
                    report["blocked"] = True
                    report["check_status"] = "blocked"
                    report["reasons"].append(err)
                    continue
                if root is not None:
                    paras = _concat_paragraphs(root, "p", "t")
                    all_ph.extend(_find_placeholders(paras))
            if all_ph:
                uniq = list(dict.fromkeys(all_ph))
                report["blocked"] = True
                report["check_status"] = "blocked"
                report["placeholders"] = uniq
                report["reasons"].append(f"{path.name} 內含未填佔位符: {', '.join(uniq)}")
            return report

        if ext == ".xlsx":
            targets = [n for n in names if n == "xl/sharedStrings.xml"]
            targets.extend(sorted(n for n in names if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)))
            all_ph = []
            for member in targets:
                root, err = _read_zip_xml_safe(zf, member)
                if err:
                    report["blocked"] = True
                    report["check_status"] = "blocked"
                    report["reasons"].append(err)
                    continue
                if root is not None:
                    paras = _concat_paragraphs(root, "si", "t") + _concat_paragraphs(root, "is", "t")
                    all_ph.extend(_find_placeholders(paras))
            if all_ph:
                uniq = list(dict.fromkeys(all_ph))
                report["blocked"] = True
                report["check_status"] = "blocked"
                report["placeholders"] = uniq
                report["reasons"].append(f"{path.name} 試算表內含未填佔位符: {', '.join(uniq)}")
            return report

        # .pptx inspection
        slide_entries: List[Tuple[int, str]] = []
        for n in names:
            m = re.match(r"^ppt/slides/slide(\d+)\.xml$", n)
            if m:
                slide_entries.append((int(m.group(1)), n))
        slide_entries.sort(key=lambda x: x[0])

        notes_entries = sorted(n for n in names if re.match(r"^ppt/notesSlides/notesSlide\d+\.xml$", n))
        for nm in notes_entries:
            root, err = _read_zip_xml_safe(zf, nm)
            if err:
                report["blocked"] = True
                report["check_status"] = "blocked"
                report["reasons"].append(err)
            elif root is not None:
                phs = _find_placeholders(_concat_paragraphs(root, "p", "t"))
                if phs:
                    report["placeholders"].extend(phs)

        slide_stats: List[Dict[str, Any]] = []
        for idx, (s_num, s_member) in enumerate(slide_entries):
            root, err = _read_zip_xml_safe(zf, s_member)
            if err:
                report["blocked"] = True
                report["check_status"] = "blocked"
                report["reasons"].append(err)
                continue
            if root is None:
                continue

            paras = _concat_paragraphs(root, "p", "t")
            phs = _find_placeholders(paras)
            if phs:
                report["placeholders"].extend(phs)

            editable_text = " ".join(paras)
            editable_chars = len(re.sub(r"\s+", "", editable_text))
            pic_count = sum(1 for e in root.iter() if _local_name(e.tag) == "pic")
            table_count = sum(1 for e in root.iter() if _local_name(e.tag) == "tbl")

            # Inspect slideN.xml.rels for native charts and SmartArt diagrams
            rels_member = f"ppt/slides/_rels/slide{s_num}.xml.rels"
            chart_count = 0
            smartart_count = 0
            rels_root, rels_err = _read_zip_xml_safe(zf, rels_member)
            if rels_err:
                report["blocked"] = True
                report["check_status"] = "blocked"
                report["reasons"].append(rels_err)
            elif rels_root is not None:
                for rel in rels_root.iter():
                    if _local_name(rel.tag) == "Relationship":
                        r_type = str(rel.attrib.get("Type") or "").lower()
                        r_target = str(rel.attrib.get("Target") or "").lower()
                        if "charts/chart" in r_target or r_type.endswith("/chart"):
                            chart_count += 1
                        if "diagrams/data" in r_target or "diagramdata" in r_type:
                            smartart_count += 1

            has_native_chart_or_table = (chart_count + smartart_count + table_count) > 0
            report["warnings"].extend(_detect_slide_overlaps(root, s_num))

            slide_stats.append({
                "idx": idx,
                "slide_num": s_num,
                "editable_chars": editable_chars,
                "paragraph_count": len(paras),
                "pic_count": pic_count,
                "has_native_chart_or_table": has_native_chart_or_table,
            })

        if report["placeholders"]:
            uniq = list(dict.fromkeys(report["placeholders"]))
            report["placeholders"] = uniq
            report["blocked"] = True
            report["check_status"] = "blocked"
            report["reasons"].append(f"{path.name} 簡報內含未填佔位符: {', '.join(uniq)}")

        # Pure-image zero-text zero-chart check
        pure_image_slides = [
            s["slide_num"] for s in slide_stats
            if s["pic_count"] > 0 and s["editable_chars"] == 0 and not s["has_native_chart_or_table"]
        ]
        if len(pure_image_slides) >= 2:
            report["blocked"] = True
            report["check_status"] = "blocked"
            report["reasons"].append(
                f"{path.name} 出現 {len(pure_image_slides)} 頁純圖片無字且無圖表頁面（頁碼 {pure_image_slides}），請改用原生可編輯文字框與圖表。"
            )

        # >= 3 slides content dead-image formula
        total_slides = len(slide_stats)
        if total_slides >= 3:
            exempt_quota = max(2, math.ceil(total_slides * 0.35))
            exempted_indices: Set[int] = set()
            for s in slide_stats:
                if len(exempted_indices) >= exempt_quota:
                    break
                is_short_title = 2 <= s["editable_chars"] <= 28 and not s["has_native_chart_or_table"]
                is_structural = (
                    s["idx"] == 0
                    or s["idx"] == total_slides - 1
                    or s["paragraph_count"] <= 2
                )
                if is_short_title and is_structural:
                    exempted_indices.add(s["idx"])

            remaining = [s for s in slide_stats if s["idx"] not in exempted_indices]
            if remaining:
                dead_flags = [
                    (s["pic_count"] > 0 and not s["has_native_chart_or_table"] and s["editable_chars"] < 18)
                    for s in remaining
                ]
                dead_count = sum(1 for f in dead_flags if f)
                dead_ratio = dead_count / float(len(remaining))
                two_consecutive = any(dead_flags[i] and dead_flags[i + 1] for i in range(len(dead_flags) - 1))
                if dead_ratio >= 0.40 or two_consecutive:
                    dead_nums = [remaining[i]["slide_num"] for i, f in enumerate(dead_flags) if f]
                    report["blocked"] = True
                    report["check_status"] = "blocked"
                    report["reasons"].append(
                        f"{path.name} 內容頁疑似整頁燒成死圖（頁碼 {dead_nums} 僅含圖片且可編輯文字 < 18 字、無原生圖表或表格），請改為原生可編輯簡報。"
                    )

    if report["blocked"]:
        report["check_status"] = "blocked"
    return report


# ---------------------------------------------------------------------------
# Bounded Pure-Stdlib PDF Inspector (HIGH-5)
# ---------------------------------------------------------------------------

def _decode_pdf_cmap_dst(dst_bytes: bytes) -> str:
    if len(dst_bytes) >= 2 and len(dst_bytes) % 2 == 0:
        try:
            return dst_bytes.decode("utf-16-be")
        except UnicodeDecodeError:
            pass
    try:
        return dst_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return dst_bytes.decode("latin-1", errors="replace")


def _parse_tounicode_cmap(data: bytes, cmap: Dict[bytes, str]) -> None:
    if b"beginbfchar" not in data and b"beginbfrange" not in data:
        return
    # beginbfchar ... endbfchar
    for blk in re.finditer(rb"beginbfchar\s*(.*?)\s*endbfchar", data, re.S):
        for pair in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", blk.group(1)):
            sh = pair.group(1).decode("ascii")
            dh = pair.group(2).decode("ascii")
            if len(sh) % 2:
                sh = "0" + sh
            if len(dh) % 2:
                dh = "0" + dh
            try:
                cmap[bytes.fromhex(sh)] = _decode_pdf_cmap_dst(bytes.fromhex(dh))
            except ValueError:
                continue

    # beginbfrange ... endbfrange
    for blk in re.finditer(rb"beginbfrange\s*(.*?)\s*endbfrange", data, re.S):
        body = blk.group(1)
        pos = 0
        # Match `<start> <end> <dst>` or `<start> <end> [<d1> <d2> ...]`
        pat = re.compile(
            rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(?:\[(.*?)\]|<([0-9A-Fa-f]+)>)",
            re.S,
        )
        for m in pat.finditer(body, pos):
            s_hex = m.group(1).decode("ascii")
            e_hex = m.group(2).decode("ascii")
            if len(s_hex) % 2:
                s_hex = "0" + s_hex
            if len(e_hex) % 2:
                e_hex = "0" + e_hex
            try:
                s_int = int(s_hex, 16)
                e_int = int(e_hex, 16)
            except ValueError:
                continue
            if e_int < s_int or (e_int - s_int) > 4096:
                continue
            key_len = max(1, len(s_hex) // 2)
            if m.group(3) is not None:
                arr_items = re.findall(rb"<([0-9A-Fa-f]+)>", m.group(3))
                for offset, d_raw in enumerate(arr_items):
                    if s_int + offset > e_int:
                        break
                    dh = d_raw.decode("ascii")
                    if len(dh) % 2:
                        dh = "0" + dh
                    try:
                        k_bytes = (s_int + offset).to_bytes(key_len, "big")
                        cmap[k_bytes] = _decode_pdf_cmap_dst(bytes.fromhex(dh))
                    except (ValueError, OverflowError):
                        continue
            elif m.group(4) is not None:
                dh = m.group(4).decode("ascii")
                if len(dh) % 2:
                    dh = "0" + dh
                try:
                    d_len = max(1, len(dh) // 2)
                    d_int = int(dh, 16)
                except ValueError:
                    continue
                for offset in range(e_int - s_int + 1):
                    try:
                        k_bytes = (s_int + offset).to_bytes(key_len, "big")
                        v_bytes = (d_int + offset).to_bytes(d_len, "big")
                        cmap[k_bytes] = _decode_pdf_cmap_dst(v_bytes)
                    except OverflowError:
                        break


def _decode_pdf_bytes_with_cmap(raw_bytes: bytes, cmap: Dict[bytes, str], key_sizes: Tuple[int, ...]) -> str:
    if not raw_bytes:
        return ""
    if cmap and key_sizes:
        out_chars: List[str] = []
        i = 0
        n = len(raw_bytes)
        matched_any = False
        while i < n:
            hit = None
            for ks in key_sizes:
                if i + ks <= n:
                    chunk = raw_bytes[i:i + ks]
                    if chunk in cmap:
                        hit = (ks, cmap[chunk])
                        break
            if hit is not None:
                out_chars.append(hit[1])
                i += hit[0]
                matched_any = True
            else:
                b = raw_bytes[i:i + 1]
                out_chars.append(b.decode("latin-1"))
                i += 1
        if matched_any:
            return "".join(out_chars)

    if raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes[2:].decode("utf-16-be", errors="replace")
    if len(raw_bytes) >= 2 and len(raw_bytes) % 2 == 0 and raw_bytes[0] == 0 and b"\x00" in raw_bytes[::2]:
        try:
            return raw_bytes.decode("utf-16-be")
        except UnicodeDecodeError:
            pass
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1", errors="replace")


def _parse_pdf_literal_string(buf: bytes, start: int) -> Tuple[bytes, int]:
    """Parse PDF (...) literal string starting right after '(', returning (bytes, next_idx)."""
    out = bytearray()
    depth = 1
    i = start
    n = len(buf)
    while i < n and depth > 0:
        ch = buf[i]
        if ch == ord("\\"):
            i += 1
            if i >= n:
                break
            esc = buf[i]
            if esc == ord("n"):
                out.append(0x0A)
                i += 1
            elif esc == ord("r"):
                out.append(0x0D)
                i += 1
            elif esc == ord("t"):
                out.append(0x09)
                i += 1
            elif esc == ord("b"):
                out.append(0x08)
                i += 1
            elif esc == ord("f"):
                out.append(0x0C)
                i += 1
            elif esc in (ord("("), ord(")"), ord("\\")):
                out.append(esc)
                i += 1
            elif esc in (0x0A, 0x0D):
                if esc == 0x0D and i + 1 < n and buf[i + 1] == 0x0A:
                    i += 2
                else:
                    i += 1
            elif ord("0") <= esc <= ord("7"):
                oct_digits = bytes([esc])
                i += 1
                for _ in range(2):
                    if i < n and ord("0") <= buf[i] <= ord("7"):
                        oct_digits += bytes([buf[i]])
                        i += 1
                    else:
                        break
                out.append(int(oct_digits, 8) & 0xFF)
            else:
                out.append(esc)
                i += 1
        elif ch == ord("("):
            depth += 1
            out.append(ch)
            i += 1
        elif ch == ord(")"):
            depth -= 1
            if depth == 0:
                i += 1
                break
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return bytes(out), i


def _extract_bt_et_text(stream_data: bytes, cmap: Dict[bytes, str], key_sizes: Tuple[int, ...]) -> List[str]:
    lines: List[str] = []
    if b"BT" not in stream_data:
        return lines
    for blk in re.finditer(rb"(?<![A-Za-z0-9_])BT(?![A-Za-z0-9_])(.*?)(?<![A-Za-z0-9_])ET(?![A-Za-z0-9_])", stream_data, re.S):
        content = blk.group(1)
        cur_parts: List[str] = []
        i = 0
        n = len(content)
        while i < n:
            ch = content[i]
            if ch == ord("%"):
                # Skip PDF comment to end of line
                nl = content.find(b"\n", i)
                i = n if nl < 0 else nl + 1
            elif ch == ord("("):
                raw_lit, i = _parse_pdf_literal_string(content, i + 1)
                cur_parts.append(_decode_pdf_bytes_with_cmap(raw_lit, cmap, key_sizes))
            elif ch == ord("<") and (i + 1 < n and content[i + 1] != ord("<")):
                end_hex = content.find(b">", i + 1)
                if end_hex < 0:
                    break
                hex_body = re.sub(rb"\s+", b"", content[i + 1:end_hex]).decode("ascii", errors="ignore")
                if len(hex_body) % 2:
                    hex_body += "0"
                try:
                    raw_hex = bytes.fromhex(hex_body)
                    cur_parts.append(_decode_pdf_bytes_with_cmap(raw_hex, cmap, key_sizes))
                except ValueError:
                    pass
                i = end_hex + 1
            elif ch == ord("T") and i + 1 < n and content[i + 1] in (ord("d"), ord("D"), ord("*")):
                if cur_parts:
                    joined = "".join(cur_parts).strip()
                    if joined:
                        lines.append(joined)
                    cur_parts = []
                i += 2
            elif ch in (ord("'"), ord('"')):
                if cur_parts:
                    joined = "".join(cur_parts).strip()
                    if joined:
                        lines.append(joined)
                    cur_parts = []
                i += 1
            else:
                i += 1
        if cur_parts:
            joined = "".join(cur_parts).strip()
            if joined:
                lines.append(joined)
    return lines


def inspect_pdf_deliverable(path: Path) -> Dict[str, Any]:
    """Bounded pure-stdlib PDF inspector with /FlateDecode, /Encrypt, /ToUnicode CMap, and BT...ET extraction."""
    report: Dict[str, Any] = {
        "file": str(path),
        "ext": ".pdf",
        "check_status": "unverified_warning",
        "blocked": False,
        "reasons": [],
        "warnings": [],
        "placeholders": [],
        "decoded_chars": 0,
        "truncated_or_stream_error": False,
    }
    if not path.is_file():
        return report

    try:
        file_size = path.stat().st_size
    except OSError as exc:
        report["warnings"].append(f"{path.name}: 無法讀取 PDF 檔案 ({exc})")
        return report

    if file_size > MAX_PDF_TOTAL_BYTES:
        report["warnings"].append(
            f"{path.name}: PDF 超過 16 MB 上限 ({file_size} bytes)，未執行完整解析，請人工確認無佔位符殘留"
        )
        return report

    try:
        raw = path.read_bytes()
    except OSError as exc:
        report["warnings"].append(f"{path.name}: 無法讀取 PDF 內容 ({exc})")
        return report

    truncated_or_stream_error = bool(re.search(rb"/Encrypt\b", raw))
    decoded_streams: List[bytes] = []
    total_decompressed = 0

    for m in re.finditer(rb"(?<![A-Za-z0-9_])stream(\r\n|\n|\r)", raw):
        data_start = m.end()
        dict_window_start = max(0, m.start() - 1024)
        dict_slice = raw[dict_window_start:m.start()]
        # Trim back to the last 'obj' or 'endstream' boundary if present
        for marker in (b"endstream", b"endobj"):
            idx = dict_slice.rfind(marker)
            if idx >= 0:
                dict_slice = dict_slice[idx + len(marker):]

        end_idx = -1
        len_m = re.findall(rb"/Length\s+(\d+)\b(?!\s+\d+\s+R)", dict_slice)
        if len_m:
            try:
                declared_len = int(len_m[-1])
                cand_end = data_start + declared_len
                if 0 <= declared_len <= MAX_PDF_TOTAL_BYTES and cand_end <= len(raw):
                    # Verify 'endstream' follows within optional EOL whitespace
                    tail_check = raw[cand_end:cand_end + 16]
                    if re.match(rb"^\s*endstream\b", tail_check):
                        end_idx = cand_end
            except ValueError:
                pass
        if end_idx < 0:
            end_idx = raw.find(b"endstream", data_start)
        if end_idx < 0:
            truncated_or_stream_error = True
            break

        stream_bytes = raw[data_start:end_idx]
        # Strip trailing single EOL right before endstream if not declared via /Length
        if not len_m:
            if stream_bytes.endswith(b"\r\n"):
                stream_bytes = stream_bytes[:-2]
            elif stream_bytes.endswith((b"\n", b"\r")):
                stream_bytes = stream_bytes[:-1]

        is_flate = b"/FlateDecode" in dict_slice
        is_image_or_other_filter = bool(re.search(rb"/Filter\b", dict_slice)) and not is_flate
        if is_image_or_other_filter:
            continue

        if is_flate:
            remaining_total = MAX_PDF_TOTAL_BYTES - total_decompressed
            if remaining_total <= 0:
                truncated_or_stream_error = True
                break
            stream_cap = min(MAX_PDF_STREAM_BYTES, remaining_total)
            try:
                decomp = zlib.decompressobj()
                out = decomp.decompress(stream_bytes, stream_cap + 1)
                if len(out) > stream_cap or bool(decomp.unconsumed_tail):
                    truncated_or_stream_error = True
                    out = out[:stream_cap]
                else:
                    flushed = decomp.flush(max(1, stream_cap - len(out) + 1))
                    if len(out) + len(flushed) > stream_cap:
                        truncated_or_stream_error = True
                        out = (out + flushed)[:stream_cap]
                    else:
                        out = out + flushed
                        if not decomp.eof:
                            truncated_or_stream_error = True
                total_decompressed += len(out)
                decoded_streams.append(out)
            except zlib.error:
                truncated_or_stream_error = True
        else:
            remaining_total = MAX_PDF_TOTAL_BYTES - total_decompressed
            if remaining_total <= 0:
                truncated_or_stream_error = True
                break
            stream_cap = min(MAX_PDF_STREAM_BYTES, remaining_total)
            if len(stream_bytes) > stream_cap:
                truncated_or_stream_error = True
                stream_bytes = stream_bytes[:stream_cap]
            total_decompressed += len(stream_bytes)
            decoded_streams.append(stream_bytes)

    cmap: Dict[bytes, str] = {}
    for st_data in decoded_streams:
        _parse_tounicode_cmap(st_data, cmap)
    key_sizes = tuple(sorted({len(k) for k in cmap.keys()}, reverse=True))

    extracted_lines: List[str] = []
    for st_data in decoded_streams:
        extracted_lines.extend(_extract_bt_et_text(st_data, cmap, key_sizes))

    full_text = "\n".join(extracted_lines)
    decoded_chars = len(re.sub(r"\s+", "", full_text))
    report["decoded_chars"] = decoded_chars
    report["truncated_or_stream_error"] = truncated_or_stream_error

    phs = _find_placeholders(extracted_lines) if extracted_lines else []
    if phs:
        report["blocked"] = True
        report["check_status"] = "blocked"
        report["placeholders"] = phs
        report["reasons"].append(f"{path.name} PDF 內含未填佔位符: {', '.join(phs)}")
        return report

    if truncated_or_stream_error or decoded_chars < 4:
        report["blocked"] = False
        report["check_status"] = "unverified_warning"
        report["warnings"].append(
            f"{path.name}: PDF 無可解析文字層、加密或串流超過解壓上限，請人工確認無佔位符殘留"
        )
        return report

    report["blocked"] = False
    report["check_status"] = "passed"
    return report


# ---------------------------------------------------------------------------
# SVG & Text / Markdown / HTML / CSV Inspectors
# ---------------------------------------------------------------------------

def inspect_svg_deliverable(path: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "file": str(path),
        "ext": ".svg",
        "check_status": "passed",
        "blocked": False,
        "reasons": [],
        "warnings": [],
    }
    if not path.is_file():
        return res
    try:
        size = path.stat().st_size
    except OSError as exc:
        res["blocked"] = True
        res["check_status"] = "blocked"
        res["reasons"].append(f"{path.name}: 無法讀取 SVG 檔案 ({exc})")
        return res

    if size > MAX_SVG_BYTES:
        res["check_status"] = "unverified_warning"
        res["warnings"].append(
            f"{path.name}: SVG 超過 4 MB 上限 ({size} bytes)，未執行完整解析，請人工確認無佔位符殘留"
        )
        return res

    try:
        raw = path.read_bytes()
    except OSError as exc:
        res["blocked"] = True
        res["check_status"] = "blocked"
        res["reasons"].append(f"{path.name}: 無法讀取 SVG 內容 ({exc})")
        return res

    if _XXE_SCAN_RE.search(raw):
        res["blocked"] = True
        res["check_status"] = "blocked"
        res["reasons"].append(f"{path.name}: blocked forbidden <!ENTITY or <!DOCTYPE declaration (XXE guard)")
        return res

    text = raw.decode("utf-8", errors="replace")
    phs = _find_placeholders(text.splitlines())
    if phs:
        res["blocked"] = True
        res["check_status"] = "blocked"
        res["reasons"].append(f"{path.name} SVG 內含未填佔位符: {', '.join(phs)}")
    return res


def inspect_text_deliverable(path: Path) -> Dict[str, Any]:
    ext = path.suffix.lower()
    res: Dict[str, Any] = {
        "file": str(path),
        "ext": ext,
        "check_status": "passed",
        "blocked": False,
        "reasons": [],
        "warnings": [],
    }
    if ext not in _TEXT_DELIVERABLE_EXTS or not path.is_file():
        return res
    is_md_txt = ext in _TAGGED_CODE_BLOCK_EXTS
    try:
        size = path.stat().st_size
    except OSError as exc:
        res["blocked"] = True
        res["check_status"] = "blocked"
        res["reasons"].append(f"{path.name}: 無法讀取檔案 ({exc})")
        return res

    if size > MAX_TEXT_FILE_BYTES:
        try:
            with path.open("rb") as fh:
                head_raw = fh.read(MAX_TEXT_PARTIAL_CHUNK_BYTES)
                fh.seek(max(0, size - MAX_TEXT_PARTIAL_CHUNK_BYTES))
                tail_raw = fh.read(MAX_TEXT_PARTIAL_CHUNK_BYTES)
        except OSError as exc:
            res["blocked"] = True
            res["check_status"] = "blocked"
            res["reasons"].append(f"{path.name}: 無法讀取檔案 ({exc})")
            return res

        phs: List[str] = []
        for chunk_raw in (head_raw, tail_raw):
            chunk_txt = chunk_raw.decode("utf-8", errors="replace")
            sanitized = sanitize_meta_placeholder_mentions(chunk_txt, allow_tagged_code_blocks=is_md_txt)
            phs.extend(_find_placeholders(sanitized.splitlines()))
        if phs:
            uniq = list(dict.fromkeys(phs))
            res["blocked"] = True
            res["check_status"] = "blocked"
            res["reasons"].append(f"{path.name} 內含未填佔位符: {', '.join(uniq)}")
        else:
            res["check_status"] = "partial_scan_warning"
            res["warnings"].append(
                f"{path.name}: 檔案超過 2 MB 上限，僅抽檢首尾各 512 KB（已通過部分掃描，其餘區段未檢查）"
            )
        return res

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        res["blocked"] = True
        res["check_status"] = "blocked"
        res["reasons"].append(f"{path.name}: 無法讀取檔案 ({exc})")
        return res

    sanitized = sanitize_meta_placeholder_mentions(text, allow_tagged_code_blocks=is_md_txt)
    phs = _find_placeholders(sanitized.splitlines())
    if phs:
        res["blocked"] = True
        res["check_status"] = "blocked"
        res["reasons"].append(f"{path.name} 內含未填佔位符: {', '.join(phs)}")
    return res


# ---------------------------------------------------------------------------
# Delivery Gate Evaluation (P0-4, HIGH-5, CRITICAL-2)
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
    """Run all active Delivery CheckRules plus complete multi-format deliverable checks."""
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

    # Also catch raw placeholder leaks directly in sanitized assistant reply text
    reply_phs = _find_placeholders(sanitized_reply.splitlines())
    if reply_phs and "check-fact-placeholder-leak-002" not in triggered_rule_ids:
        triggered_rule_ids.append("check-fact-placeholder-leak-002")
        reasons.append(f"回覆內含尚未填入的佔位符: {', '.join(reply_phs)}")

    # Build deduplicated (raw_str, resolved_path, source) list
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

    for raw_f, fp, source in candidates:
        ext = fp.suffix.lower()

        # Rule A / --exempt-files check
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

        # Existence, directory, and readability checks
        accessible = False
        try:
            if fp.exists() and fp.is_file() and not fp.is_dir():
                with fp.open("rb"):
                    pass
                accessible = True
        except OSError:
            accessible = False

        if not accessible:
            if source == "explicit":
                msg = f"交付檔案不存在或無法讀取: {fp}"
                reasons.append(msg)
                file_reports.append({
                    "file": str(fp),
                    "source": source,
                    "ext": ext,
                    "check_status": "blocked",
                    "blocked": True,
                    "reasons": [msg],
                    "warnings": [],
                })
            else:
                warn = f"自動偵測檔案已消失，未完成檢查: {fp}"
                warnings.append(warn)
                file_reports.append({
                    "file": str(fp),
                    "source": source,
                    "ext": ext,
                    "check_status": "unverified_warning",
                    "blocked": False,
                    "reasons": [],
                    "warnings": [warn],
                })
            continue

        if ext in _OOXML_EXTS:
            rep = inspect_ooxml_deliverable(fp, source=source)
            ooxml_reports.append(rep)
            f_rep = {
                "file": str(fp),
                "source": source,
                "ext": ext,
                "check_status": rep.get("check_status", "passed"),
                "blocked": bool(rep.get("blocked")),
                "reasons": list(rep.get("reasons") or []),
                "warnings": list(rep.get("warnings") or []),
            }
            file_reports.append(f_rep)
            if rep.get("blocked"):
                reasons.extend(rep.get("reasons") or [])
            warnings.extend(rep.get("warnings") or [])
        elif ext in _LEGACY_OFFICE_EXTS:
            warn = (
                f"舊版二進位格式 ({ext}) 無法進行內容解析，建議轉存為現代格式 (.pptx/.docx/.xlsx) 或人工確認無佔位符殘留: {fp.name}"
            )
            warnings.append(warn)
            file_reports.append({
                "file": str(fp),
                "source": source,
                "ext": ext,
                "check_status": "unsupported_warning",
                "blocked": False,
                "reasons": [],
                "warnings": [warn],
            })
        elif ext == ".pdf":
            prep = inspect_pdf_deliverable(fp)
            f_rep = {
                "file": str(fp),
                "source": source,
                "ext": ext,
                "check_status": prep["check_status"],
                "blocked": bool(prep["blocked"]),
                "reasons": list(prep.get("reasons") or []),
                "warnings": list(prep.get("warnings") or []),
            }
            file_reports.append(f_rep)
            if prep.get("blocked"):
                reasons.extend(prep.get("reasons") or [])
            warnings.extend(prep.get("warnings") or [])
        elif ext == ".svg":
            srep = inspect_svg_deliverable(fp)
            f_rep = {
                "file": str(fp),
                "source": source,
                "ext": ext,
                "check_status": srep["check_status"],
                "blocked": bool(srep["blocked"]),
                "reasons": list(srep.get("reasons") or []),
                "warnings": list(srep.get("warnings") or []),
            }
            file_reports.append(f_rep)
            if srep.get("blocked"):
                reasons.extend(srep.get("reasons") or [])
            warnings.extend(srep.get("warnings") or [])
        elif ext in _TEXT_DELIVERABLE_EXTS:
            trep = inspect_text_deliverable(fp)
            f_rep = {
                "file": str(fp),
                "source": source,
                "ext": ext,
                "check_status": trep["check_status"],
                "blocked": bool(trep["blocked"]),
                "reasons": list(trep.get("reasons") or []),
                "warnings": list(trep.get("warnings") or []),
            }
            file_reports.append(f_rep)
            if trep.get("blocked"):
                reasons.extend(trep.get("reasons") or [])
            warnings.extend(trep.get("warnings") or [])
        else:
            warn = f"不支援內容掃描的檔案格式 ({ext or '無副檔名'})，請人工確認交付品質: {fp.name}"
            warnings.append(warn)
            file_reports.append({
                "file": str(fp),
                "source": source,
                "ext": ext,
                "check_status": "unsupported_warning",
                "blocked": False,
                "reasons": [],
                "warnings": [warn],
            })

    reasons = list(dict.fromkeys(reasons))
    warnings = list(dict.fromkeys(warnings))
    return {
        "blocked": bool(reasons),
        "reasons": reasons,
        "warnings": warnings,
        "triggered_rules": triggered_rule_ids,
        "ooxml_reports": ooxml_reports,
        "file_reports": file_reports,
    }


# ---------------------------------------------------------------------------
# Semi-Automated Guard Draft Proposal Synthesizer (P1-4 + HIGH-6)
# ---------------------------------------------------------------------------

_SYNTH_STOP_PHRASES = frozenset({
    "今天天氣不錯", "好的", "了解", "一切正常", "完成", "簡報", "報告", "資料", "數據", "市場",
})

_QUOTED_PHRASE_RE = re.compile(r"[「『\"']([^「」『』\"'\n]{2,40})[」』\"']")
_CJK_PHRASE_RE = re.compile(r"[\u4e00-\u9fff]{3,16}")
_ASCII_PHRASE_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_.-]{3,32}\b")


def _extract_trigger_phrases(
    card: Dict[str, Any],
    failed_eps: List[Dict[str, Any]],
    clean_replies: List[str],
) -> List[str]:
    candidates: List[str] = []

    def _add(phrase: str) -> None:
        p = phrase.strip()
        if len(p) < 2 or len(p) > 48:
            return
        if p in _SYNTH_STOP_PHRASES:
            return
        if p not in candidates:
            candidates.append(p)

    # 1. Explicit quoted phrases in feedback notes / replies of failed episodes
    for ep in failed_eps:
        note = str(ep.get("feedback_note") or "")
        reply = str(ep.get("reply") or "")
        for src in (note, reply):
            for qm in _QUOTED_PHRASE_RE.finditer(src):
                _add(qm.group(1))

    # 2. Alert/completeness archetypes from failed episodes if present
    for ep in failed_eps:
        reply = str(ep.get("reply") or "")
        for pat in (C.COMPLETENESS_CLAIM_RE, _PLACEHOLDER_RE):
            for m in pat.finditer(reply):
                _add(m.group(0))

    # 3. Distinctive ASCII or CJK phrases from failed replies absent from clean replies
    clean_joined = "\n".join(clean_replies).lower()
    for ep in failed_eps:
        reply = str(ep.get("reply") or "")
        for m in _ASCII_PHRASE_RE.finditer(reply):
            tok = m.group(0)
            if tok.lower() not in clean_joined:
                _add(tok)
        for m in _CJK_PHRASE_RE.finditer(reply):
            tok = m.group(0)
            if tok not in clean_joined:
                _add(tok)

    # 4. Card keywords fallback (longest specific keywords first)
    kws = sorted(
        [str(k).strip() for k in (card.get("keywords") or []) if len(str(k).strip()) >= 2],
        key=len,
        reverse=True,
    )
    if not candidates:
        for kw in kws:
            if kw.lower() not in clean_joined:
                _add(kw)
    if not candidates:
        for kw in kws:
            _add(kw)
    if not candidates and str(card.get("title") or "").strip():
        _add(str(card.get("title") or "").strip()[:32])

    return candidates[:4]


def synthesize_guard_proposal(
    card: Dict[str, Any],
    episodes: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Synthesize and replay-test a CheckRule draft proposal for an escalated FACT/TOPIC card."""
    if not isinstance(card, dict):
        return {"ok": False, "error": "Card must be a dict.", "ready_to_approve": False}

    dim = str(card.get("dimension") or "").upper().strip()
    if dim == "PREF" or card.get("non_guardable") is True:
        return {
            "ok": False,
            "error": "PREF or non_guardable cards cannot be converted into hard CheckRule proposals.",
            "ready_to_approve": False,
        }
    if dim not in ("FACT", "TOPIC"):
        return {
            "ok": False,
            "error": f"Unsupported dimension for guard synthesis: {dim}",
            "ready_to_approve": False,
        }

    card_id = str(card.get("id") or "")
    c_tags = [str(t).strip() for t in (card.get("topic_tags") or []) if str(t).strip()]
    try:
        c_dtypes = _normalize_rule_dtypes(card.get("deliverable_types") or [])
    except ValueError:
        c_dtypes = []
    if not c_dtypes:
        c_dtypes = list(C.FIVE_BUCKETS)

    all_eps = [e for e in (episodes or []) if isinstance(e, dict)]
    failed_eps: List[Dict[str, Any]] = []
    for ep in all_eps:
        if ep.get("state") != "ACCURACY_PUSHBACK":
            continue
        inj = set(str(x) for x in (ep.get("injected_card_ids") or []))
        ep_tags = set(str(t) for t in (ep.get("topic_tags") or []))
        if card_id and card_id in inj:
            failed_eps.append(ep)
        elif dim == "TOPIC" and c_tags and (ep_tags & set(c_tags)):
            failed_eps.append(ep)
        elif any(
            str(kw).lower() in (str(ep.get("feedback_note") or "") + "\n" + str(ep.get("reply") or "")).lower()
            for kw in (card.get("keywords") or []) if str(kw).strip()
        ):
            failed_eps.append(ep)

    if not failed_eps:
        failed_eps = [
            ep for ep in all_eps
            if ep.get("state") == "ACCURACY_PUSHBACK"
            and (not c_dtypes or str(ep.get("bucket") or "") in c_dtypes)
        ]

    clean_pool = load_golden_clean_episodes() + [
        ep for ep in all_eps
        if ep.get("state") in ("SUCCESS_IMPLICIT_24H", "SUCCESS_EXPLICIT")
        and ep.get("gate_bypassed_on_deadlock") is not True
    ]
    clean_replies = [str(ep.get("reply") or "") for ep in clean_pool]

    phrases = _extract_trigger_phrases(card, failed_eps, clean_replies)
    escaped = [re.escape(p) for p in phrases if p]
    trig_regex = f"(?:{'|'.join(escaped)})" if escaped else re.escape(card_id or "UNVERIFIED_GUARD_TOKEN")

    unless_regex = r"(?:已核實|來源時間戳|尚未驗證|未取得|無法存取|待確認清單|未核實／待確認)"
    alert_regex = ""
    if any(C.has_external_alert(str(ep.get("tool_outputs") or "")) for ep in failed_eps):
        alert_regex = C.EXTERNAL_ALERT_RE.pattern

    nf_1 = "本報告所有數據均已標註一手官方來源與查詢時間戳，推估與未核實項目已獨立拆列於待確認清單。"
    nf_2 = "已完成公開市場資料核對與結構比較表，所有數字均附來源與日期。"
    try:
        t_re = re.compile(trig_regex, re.I)
        u_re = re.compile(unless_regex, re.I)
        if t_re.search(nf_2) and not u_re.search(nf_2):
            nf_2 = "針對本次觀察項目，已核實來源時間戳並於文末清楚標註未取得或尚未驗證部分。"
    except re.error:
        pass

    draft_rule: Dict[str, Any] = {
        "id": f"check-{dim.lower()}-{C.short_hash(card_id + ':' + trig_regex)}",
        "dimension": dim,
        "phase": "Stop",
        "status": "active",
        "source_card_id": card_id,
        "title": f"{card.get('title', '經驗守衛')}（自動建議草案）",
        "description": str(card.get("rule") or "")[:240],
        "trigger_regex": trig_regex,
        "unless_regex": unless_regex,
        "alert_regex": alert_regex,
        "topic_tags": c_tags,
        "deliverable_types": c_dtypes,
        "negative_fixtures": [nf_1, nf_2],
        "reason": f"觸發經驗守衛（{card.get('title', card_id)}）：{str(card.get('rule') or '')[:160]}",
    }

    replay_report = validate_and_replay_guard(draft_rule, extra_episodes=all_eps)
    ready = bool(replay_report.get("ok"))
    prop_id = f"prop-guard-{C.short_hash(card_id + ':' + trig_regex)}"
    return {
        "ok": True,
        "id": prop_id,
        "type": "guard_draft",
        "status": "pending",
        "created_at": C.now_iso(),
        "source_card_ids": [card_id] if card_id else [],
        "ready_to_approve": ready,
        "replay_report": replay_report,
        "payload": draft_rule,
    }
