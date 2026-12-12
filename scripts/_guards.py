"""Delivery CheckRules, AST ReDoS Guard, 18-Episode Replay & XXE-Safe OOXML Inspector."""

from __future__ import annotations

import math
import re
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import re._parser as _re_parser  # Python 3.11+ stdlib
    import re._constants as _re_const
except Exception:  # pragma: no cover
    _re_parser = None
    _re_const = None

import _core as C

MAX_OOXML_MEMBER_BYTES = 4 * 1024 * 1024  # 4 MB per XML member
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024

_PLACEHOLDER_RE = re.compile(
    r"(?:\[待補\]|\[待填\]|\[數據待查\]|\[資料待查\]|\[此處填入\]|\[請填入\]|\[待補充\]"
    r"|\{\{[^\n{}]{1,60}\}\}|\[TODO\]|\[TBD\]|<TBD>)"
)
_LEGIT_TBD_EXCLUSION_RE = re.compile(
    r"(?:官方尚未公[佈布]（TBD）|暫定（TBD）|待官方公[佈布]|尚未正式公告)"
)
_XXE_SCAN_RE = re.compile(rb"<!(?:ENTITY|DOCTYPE)\b", re.I)


def rules_path() -> Path:
    return C.data_dir() / "check_rules.json"


def _load_seed_rules() -> List[Dict[str, Any]]:
    raw = C.load_json(C.seeds_dir() / "seed_guards.json", [])
    return [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []


def load_rules(payload_cwd: str = "") -> List[Dict[str, Any]]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = rules_path()
    with C.file_lock():
        if p.exists():
            data = C.load_json(p, None)
            if isinstance(data, dict) and isinstance(data.get("rules"), list):
                return data["rules"]
            if isinstance(data, list):
                return data
        seeds = _load_seed_rules()
        C.atomic_write_json(p, {"version": C.VERSION, "updated_at": C.now_iso(), "rules": seeds}, mode=0o600)
        return seeds


def save_rules(rules: List[Dict[str, Any]]) -> None:
    C.atomic_write_json(
        rules_path(),
        {"version": C.VERSION, "updated_at": C.now_iso(), "rules": rules},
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
            # Check if quantified sub-expression contains an alternation branch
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
            # Check if branches are potentially overlapping (not trivially disjoint single literals)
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


def validate_and_replay_guard(
    rule: Dict[str, Any],
    extra_episodes: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Validate AST safety, negative fixtures, non-catch-all, and 18-episode replay."""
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

    dim = str(rule.get("dimension") or "FACT").upper()
    if dim == "PREF":
        return {"ok": False, "error": "PREF dimension cannot be promoted to hard CheckRule."}

    r_tags = set(str(t) for t in (rule.get("topic_tags") or []) if t)
    r_dtypes = set(str(d) for d in (rule.get("deliverable_types") or []) if d)
    if dim == "TOPIC" and (not r_tags or not r_dtypes):
        return {"ok": False, "error": "TOPIC CheckRule requires non-empty topic_tags and deliverable_types."}

    pool = load_golden_clean_episodes() + list(extra_episodes or [])
    in_scope: List[Dict[str, Any]] = []
    for ep in pool:
        if str(ep.get("state") or "") not in ("SUCCESS_IMPLICIT_24H", "SUCCESS_EXPLICIT"):
            continue
        ep_bucket = str(ep.get("bucket") or "")
        ep_tags = set(str(t) for t in (ep.get("topic_tags") or []))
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


def add_verified_rule(rule: Dict[str, Any], extra_episodes: Optional[List[Dict[str, Any]]] = None, payload_cwd: str = "") -> Dict[str, Any]:
    res = validate_and_replay_guard(rule, extra_episodes=extra_episodes)
    if not res.get("ok"):
        return res
    with C.file_lock():
        rules = load_rules(payload_cwd)
        rid = str(rule.get("id") or f"check-{C.short_hash(str(rule.get('trigger_regex')))}")
        entry = dict(rule)
        entry["id"] = rid
        entry.setdefault("phase", "Stop")
        entry.setdefault("status", "active")
        rules = [r for r in rules if r.get("id") != rid]
        rules.append(entry)
        save_rules(rules)
    return {"ok": True, "rule_id": rid, "replayed_count": res["replayed_count"]}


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


def inspect_ooxml_deliverable(path: Path) -> Dict[str, Any]:
    """Inspect .pptx / .docx / .xlsx with XXE protection and paragraph concatenation."""
    ext = path.suffix.lower()
    report: Dict[str, Any] = {
        "file": str(path),
        "ext": ext,
        "blocked": False,
        "reasons": [],
        "warnings": [],
        "placeholders": [],
    }
    if ext not in (".pptx", ".docx", ".xlsx") or not path.is_file():
        return report

    try:
        zf = zipfile.ZipFile(path, "r")
    except Exception as exc:
        report["warnings"].append(f"{path.name}: 無法以 OOXML 開啟 ({exc})")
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
                    report["reasons"].append(err)
                    continue
                if root is not None:
                    paras = _concat_paragraphs(root, "p", "t")
                    all_ph.extend(_find_placeholders(paras))
            if all_ph:
                uniq = list(dict.fromkeys(all_ph))
                report["blocked"] = True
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
                    report["reasons"].append(err)
                    continue
                if root is not None:
                    paras = _concat_paragraphs(root, "si", "t") + _concat_paragraphs(root, "is", "t")
                    all_ph.extend(_find_placeholders(paras))
            if all_ph:
                uniq = list(dict.fromkeys(all_ph))
                report["blocked"] = True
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
            report["reasons"].append(f"{path.name} 簡報內含未填佔位符: {', '.join(uniq)}")

        # Pure-image zero-text zero-chart check
        pure_image_slides = [
            s["slide_num"] for s in slide_stats
            if s["pic_count"] > 0 and s["editable_chars"] == 0 and not s["has_native_chart_or_table"]
        ]
        if len(pure_image_slides) >= 2:
            report["blocked"] = True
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
                    report["reasons"].append(
                        f"{path.name} 內容頁疑似整頁燒成死圖（頁碼 {dead_nums} 僅含圖片且可編輯文字 < 18 字、無原生圖表或表格），請改為原生可編輯簡報。"
                    )

    return report


def inspect_text_deliverable(path: Path) -> Dict[str, Any]:
    res = {"file": str(path), "blocked": False, "reasons": []}
    if path.suffix.lower() not in (".md", ".markdown", ".html", ".htm", ".txt", ".csv") or not path.is_file():
        return res
    try:
        if path.stat().st_size > MAX_TEXT_FILE_BYTES:
            return res
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return res
    phs = _find_placeholders(text.splitlines())
    if phs:
        res["blocked"] = True
        res["reasons"].append(f"{path.name} 內含未填佔位符: {', '.join(phs)}")
    return res


def evaluate_delivery(
    *,
    reply: str,
    tool_outputs: str = "",
    files: Optional[List[str]] = None,
    bucket: str = "",
    topic_tags: Optional[List[str]] = None,
    cwd: str = "",
) -> Dict[str, Any]:
    """Run all active Delivery CheckRules plus OOXML & text deliverable checks."""
    rules = load_rules(cwd)
    eff_tags = set(topic_tags or [])
    reasons: List[str] = []
    warnings: List[str] = []
    ooxml_reports: List[Dict[str, Any]] = []
    triggered_rule_ids: List[str] = []

    for rule in rules:
        if rule.get("status") != "active":
            continue
        dim = str(rule.get("dimension") or "FACT").upper()
        r_dtypes = set(str(d) for d in (rule.get("deliverable_types") or []) if d)
        r_tags = set(str(t) for t in (rule.get("topic_tags") or []) if t)
        if r_dtypes and bucket and bucket not in r_dtypes:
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

        if re.search(trig_rx, reply or "", re.I):
            if unless_rx and re.search(unless_rx, reply or "", re.I):
                continue
            triggered_rule_ids.append(str(rule.get("id") or "rule"))
            reasons.append(str(rule.get("reason") or rule.get("title") or "Delivery CheckRule triggered."))

    # Also catch raw placeholder leaks directly in assistant reply text
    reply_phs = _find_placeholders((reply or "").splitlines())
    if reply_phs and "check-fact-placeholder-leak-002" not in triggered_rule_ids:
        triggered_rule_ids.append("check-fact-placeholder-leak-002")
        reasons.append(f"回覆內含尚未填入的佔位符: {', '.join(reply_phs)}")

    # Inspect new/modified deliverable files
    base = Path(cwd) if cwd else Path.cwd()
    for raw_f in (files or []):
        fp = Path(raw_f)
        if not fp.is_absolute():
            fp = (base / fp).resolve()
        if fp.suffix.lower() in (".pptx", ".docx", ".xlsx"):
            rep = inspect_ooxml_deliverable(fp)
            ooxml_reports.append(rep)
            if rep.get("blocked"):
                reasons.extend(rep["reasons"])
            warnings.extend(rep.get("warnings") or [])
        else:
            trep = inspect_text_deliverable(fp)
            if trep.get("blocked"):
                reasons.extend(trep["reasons"])

    reasons = list(dict.fromkeys(reasons))
    warnings = list(dict.fromkeys(warnings))
    return {
        "blocked": bool(reasons),
        "reasons": reasons,
        "warnings": warnings,
        "triggered_rules": triggered_rule_ids,
        "ooxml_reports": ooxml_reports,
    }
