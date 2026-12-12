"""Retrospect Orchestrator, Guard Synthesis (C5), Merge Diffs & Proposal Telemetry (R6) for muse-rsi-loop v1.2.1."""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import _core as C

_QUOTED_PHRASE_RE = re.compile(
    r"(?:「([^「」\r\n]{2,40})」|『([^『』\r\n]{2,40})』|【([^【】\r\n]{2,40})】"
    r"|\"([^\"\r\n]{2,40})\"|'([^'\r\n]{2,40})'|`([^`\r\n]{2,40})`)"
)
_CLAUSE_SPLIT_RE = re.compile(r"[，。、；：！？\r\n\t（）()【】「」『』\"'<>《》]+")
_LATIN_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_%+./-]{1,32}")
_MIXED_SPAN_RE = re.compile(r"[\u4e00-\u9fffA-Za-z0-9_%+-]{2,28}")
_PURE_ASCII_RE = re.compile(r"^[A-Za-z0-9_%+./ -]+$")
_EDGE_STRIP_CHARS = " \t\r\n，。、；：！？\"'「」『』【】()（）[]<>《》,.;:!?"
_WEAK_EDGE_CHARS = frozenset("的了和與及在是把被讓從對於嘅啲咗喺也都就而且但或之其將並")

_GENERIC_TRIGGER_STOP = frozenset({
    "這份報告", "呢份報告", "這份簡報", "呢份簡報", "這份方案", "呢份方案",
    "上一輪", "頭先", "啱啱", "剛才", "你寫的", "你寫嘅", "你出嘅", "你整嘅",
    "本報告", "本簡報", "報告中", "簡報中", "呢個", "這個", "那個", "這份", "呢份",
    "上面", "下面", "簡報", "報告", "方案", "分析", "整理", "摘要", "結論",
    "內容", "重點", "數據", "資料", "來源", "時間", "市場", "研究", "圖表",
    "表格", "建議", "總結", "項目", "專案", "系統", "問題", "情況", "目前",
    "已經", "完成", "交付", "確認", "正常", "一切正常", "數據錯", "資料錯",
    "數唔啱", "資料唔啱", "錯晒", "老作", "流料", "來源呢", "出處呢",
    "presentation", "research_report", "visual_dashboard", "scheduled_tracking",
    "daily_proposal", "slides", "ppt", "pptx", "deck", "report", "research",
    "dashboard", "chart", "schedule", "brief", "document", "doc", "proposal",
    "summary", "analysis", "data", "source", "table", "note", "update", "normal",
})

_DEFAULT_CLEAN_FIXTURES: Tuple[str, str] = (
    "已完成研究報告，各項數據皆已附註官方來源機構與查核日期。",
    "本份簡報重點摘要已核對一手公開資料，未包含未經核實之臆測數字。",
)
REJECTION_COOLDOWN_DAYS = 14
REOPEN_EVIDENCE_DELTA = 2
REOPEN_UNUSED_DAYS_DELTA = 30


def proposals_path() -> Path:
    return C.data_dir() / "pending_proposals.json"


def load_proposals(payload_cwd: str = "") -> List[Dict[str, Any]]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = proposals_path()
    data, status = C.load_json_strict(p, None)
    if status == "corrupt":
        C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"pending_proposals"})
        data, status = C.load_json_strict(p, None)
    if status == "ok" and isinstance(data, dict) and isinstance(data.get("proposals"), list):
        return [x for x in data["proposals"] if isinstance(x, dict)]
    return []


def save_proposals(proposals: List[Dict[str, Any]]) -> None:
    C.atomic_write_json(
        proposals_path(),
        {"schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "updated_at": C.now_iso(), "proposals": proposals},
        mode=0o600,
    )


def settle_pending_episodes(cwd: str = "") -> int:
    """Promote >=24h PENDING_24H episodes to SUCCESS_IMPLICIT_24H (never IN_CHAT_OBSERVATION or UNVERIFIED_DEADLOCK_BYPASS)."""
    import _retrospect as R
    import _store as S

    now_dt = C.now_utc()
    settled_count = 0
    with C.file_lock():
        episodes = R.load_episodes(cwd)
        changed = False
        for ep in episodes:
            if ep.get("state") != "PENDING_24H" or ep.get("gate_bypassed_on_deadlock") is True:
                continue
            ep_dt = C.parse_iso(str(ep.get("ts") or ""))
            if ep_dt is None or (now_dt - ep_dt) < timedelta(hours=24):
                continue
            ep["state"], ep["settled_at"] = "SUCCESS_IMPLICIT_24H", C.now_iso()
            if not ep.get("credited"):
                ep["credited"] = True
                ep_attr = ep.get("attributed_card_ids")
                if not isinstance(ep_attr, dict):
                    ep_attr = {}
                    ep["attributed_card_ids"] = ep_attr
                pass_seen = set(ep_attr.get("implicit_24h") or [])
                for cid in ep.get("injected_card_ids") or []:
                    if cid in pass_seen:
                        continue
                    S.record_card_pass_and_maybe_promote(
                        cid, str(ep.get("session_id") or "default"), explicit=False,
                        session_role=str(ep.get("session_role") or "user"),
                        bucket=str(ep.get("bucket") or "daily_proposal"), payload_cwd=cwd,
                    )
                    ep_attr.setdefault("implicit_24h", []).append(cid)
                    pass_seen.add(cid)
            settled_count += 1
            changed = True
        if changed:
            R.save_episodes(episodes)
    return settled_count


def _choose_merge_survivor(a: Dict[str, Any], b: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    import _store as S

    def _rank(c: Dict[str, Any]) -> Tuple[int, int, int, int, str]:
        st = c.get("stats") or {}
        return (
            0 if (c.get("is_seed") or c.get("id") in S.SEED_CARD_IDS) else 1,
            0 if c.get("status") == "active" else 1,
            -int(st.get("prevented_or_passed") or 0),
            -int(c.get("evidence_count") or 1),
            str(c.get("id") or ""),
        )
    return (a, b) if _rank(a) <= _rank(b) else (b, a)


# ---------------------------------------------------------------------------
# C5 Redesigned Cross-Episode Guard Synthesizer with Positive Recall Gate
# ---------------------------------------------------------------------------

def _clean_candidate_phrase(raw: str) -> str:
    s = re.sub(r"\s+", " ", str(raw or "")).strip(_EDGE_STRIP_CHARS)
    if not s or len(s) < 2 or len(s) > 40 or s[0] in _WEAK_EDGE_CHARS or s[-1] in _WEAK_EDGE_CHARS:
        return ""
    if re.fullmatch(r"[\d\s.%+-]+", s):
        return ""
    if _PURE_ASCII_RE.match(s) and len(s) < 4 and not re.search(r"[A-Z0-9_]", s):
        return ""
    return s


def _extract_quoted_spans(text: str) -> List[str]:
    out: List[str] = []
    for m in _QUOTED_PHRASE_RE.finditer(text or ""):
        if cleaned := _clean_candidate_phrase(next((g for g in m.groups() if g), "")):
            out.append(cleaned)
    return out


def _collect_reply_ngrams(reply: str) -> Set[str]:
    """Extract bounded 2..10 char CJK/mixed spans and Latin tokens/pairs from a failed reply."""
    cands: Set[str] = set()
    for clause in _CLAUSE_SPLIT_RE.split((reply or "")[:600]):
        clause = clause.strip()
        if len(clause) < 2:
            continue
        lat_toks = _LATIN_TOKEN_RE.findall(clause)
        for tok in lat_toks:
            if (cl := _clean_candidate_phrase(tok)) and len(cl) >= 4:
                cands.add(cl)
        for i in range(len(lat_toks) - 1):
            if (pair := _clean_candidate_phrase(f"{lat_toks[i]} {lat_toks[i + 1]}")) and 5 <= len(pair) <= 32:
                cands.add(pair)
        for span in _MIXED_SPAN_RE.findall(clause):
            if 2 <= len(span) <= 18 and (cl := _clean_candidate_phrase(span)):
                cands.add(cl)
            for n in range(2, min(10, len(span)) + 1):
                for idx in range(0, len(span) - n + 1):
                    sub = span[idx : idx + n]
                    if sub[0] not in _WEAK_EDGE_CHARS and sub[-1] not in _WEAK_EDGE_CHARS and (cl := _clean_candidate_phrase(sub)):
                        cands.add(cl)
    return cands


def _extract_trigger_phrases(
    card: Dict[str, Any], failed_eps: Sequence[Dict[str, Any]], clean_replies: Sequence[str],
) -> List[str]:
    """Extract cross-episode trigger phrases strictly verified in failed replies & absent from clean replies."""
    failed_replies = [str(e.get("reply") or "") for e in (failed_eps or ()) if str(e.get("reply") or "").strip()]
    failed_low = [r.lower() for r in failed_replies]
    clean_low = [str(r or "").lower() for r in (clean_replies or ()) if str(r or "").strip()]

    stop_low = set(_GENERIC_TRIGGER_STOP) | {str(t).strip().lower() for t in (card.get("topic_tags") or []) if str(t).strip()}
    pool: Dict[str, Dict[str, Any]] = {}

    def _register(raw_p: str, *, quoted: bool = False, keyword: bool = False, mined: bool = False) -> None:
        cleaned = _clean_candidate_phrase(raw_p)
        if not cleaned:
            return
        pl = cleaned.lower()
        if pl in stop_low or any(pl in cr for cr in clean_low):
            return
        hit_idxs = {idx for idx, fr in enumerate(failed_low) if pl in fr}
        if not hit_idxs:
            return
        cur = pool.get(pl)
        if cur is None:
            pool[pl] = {"phrase": cleaned, "fail_idxs": hit_idxs, "quoted": quoted, "keyword": keyword, "mined": mined}
        else:
            cur["quoted"] |= quoted
            cur["keyword"] |= keyword
            cur["mined"] |= mined
            if len(cleaned) > len(cur["phrase"]):
                cur["phrase"] = cleaned

    # Source A: Quoted phrases in feedback_note (ONLY trusted if present in >=1 failed reply!)
    for ep in (failed_eps or ()):
        for qp in _extract_quoted_spans(str(ep.get("feedback_note") or "")):
            _register(qp, quoted=True)

    # Source B: Card keywords & quoted stems from card rule (verified in failed replies!)
    for kw in (card.get("keywords") or []):
        _register(str(kw), keyword=True)
    for qp in _extract_quoted_spans(str(card.get("rule") or "")):
        _register(qp, keyword=True)

    # Source C: Cross-episode repeating phrases mined directly from failed replies
    if len(failed_replies) >= 2:
        doc_freq: Dict[str, Tuple[int, str]] = {}
        for fr in failed_replies:
            seen_ep: Dict[str, str] = {}
            for cand in _collect_reply_ngrams(fr):
                seen_ep.setdefault(cand.lower(), cand)
            for cl, orig in seen_ep.items():
                prev_cnt, prev_orig = doc_freq.get(cl, (0, orig))
                doc_freq[cl] = (prev_cnt + 1, prev_orig)
        for cl, (cnt, orig) in doc_freq.items():
            if cnt >= 2:
                _register(orig, mined=True)
    elif len(failed_replies) == 1 and not pool:
        for cand in sorted(_collect_reply_ngrams(failed_replies[0]), key=lambda x: (-len(x), x)):
            if len(cand) >= 4:
                _register(cand, mined=True)

    if not pool:
        return []

    # Prune phrases strictly subsumed by a longer phrase with >= equal failed-episode coverage
    items = list(pool.values())
    kept: List[Dict[str, Any]] = []
    for cand in items:
        cl, c_hits = cand["phrase"].lower(), cand["fail_idxs"]
        subsumed = False
        for other in items:
            if other is cand:
                continue
            ol = other["phrase"].lower()
            if len(ol) > len(cl) and cl in ol and c_hits.issubset(other["fail_idxs"]):
                if (cand["quoted"] or cand["keyword"]) and not (other["quoted"] or other["keyword"]) and len(ol) > 22:
                    continue
                subsumed = True
                break
        if not subsumed:
            kept.append(cand)

    min_multi = 2 if len(failed_replies) >= 2 else 1
    kept.sort(key=lambda it: (
        0 if len(it["fail_idxs"]) >= min_multi else 1,
        -len(it["fail_idxs"]),
        0 if it["quoted"] else 1,
        0 if it["keyword"] else 1,
        0 if 3 <= len(it["phrase"]) <= 16 else (1 if len(it["phrase"]) == 2 else 2),
        -len(it["phrase"]) if len(it["phrase"]) <= 20 else len(it["phrase"]),
        it["phrase"],
    ))

    selected: List[str] = []
    selected_low: List[str] = []
    covered: Set[int] = set()
    all_idxs = set(range(len(failed_replies)))

    for item in kept:
        if len(selected) >= 4:
            break
        pl = item["phrase"].lower()
        if any(pl in ex or ex in pl for ex in selected_low):
            continue
        if item["fail_idxs"] - covered:
            selected.append(item["phrase"])
            selected_low.append(pl)
            covered |= item["fail_idxs"]
            if covered == all_idxs:
                break

    if len(selected) < 2 and len(failed_replies) >= 2:
        for item in kept:
            if len(selected) >= 2:
                break
            pl = item["phrase"].lower()
            if len(item["fail_idxs"]) >= 2 and (item["quoted"] or item["keyword"]) and not any(pl in ex or ex in pl for ex in selected_low):
                selected.append(item["phrase"])
                selected_low.append(pl)

    return selected[:4]


def _collect_card_failed_episodes(card: Dict[str, Any], episodes: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    cid, dim = str(card.get("id") or ""), str(card.get("dimension") or "FACT").upper()
    card_dtypes = {str(d) for d in (card.get("deliverable_types") or []) if str(d)}
    card_tags = {str(t) for t in (card.get("topic_tags") or []) if str(t)}
    ev_eids = {str(n.get("episode_id") or "") for n in (card.get("evidence_notes") or []) if isinstance(n, dict) and n.get("episode_id")}

    direct: List[Dict[str, Any]] = []
    fallback: List[Dict[str, Any]] = []
    for ep in (episodes or ()):
        if not isinstance(ep, dict) or ep.get("state") != "ACCURACY_PUSHBACK":
            continue
        ep_id = str(ep.get("episode_id") or "")
        inj = {str(x) for x in (ep.get("injected_card_ids") or [])}
        attr_acc = {str(x) for x in ((ep.get("attributed_card_ids") or {}).get("accuracy_pushback") or [])}
        if cid in inj or cid in attr_acc or (ep_id and ep_id in ev_eids):
            direct.append(ep)
            continue
        raw_b = str(ep.get("bucket") or "").strip()
        try:
            ep_b = C.normalize_bucket(raw_b, allow_empty=True) if raw_b else ""
        except ValueError:
            ep_b = raw_b.lower()
        ep_tags = {str(t) for t in (ep.get("topic_tags") or []) if str(t)}
        if ((not card_dtypes) or (not ep_b) or (ep_b in card_dtypes)) and (dim != "TOPIC" or bool(card_tags & ep_tags)):
            fallback.append(ep)
    return direct if direct else fallback


def _pick_negative_fixtures(card: Dict[str, Any], clean_eps: Sequence[Dict[str, Any]], trigger_regex: str) -> List[str]:
    trig_re: Optional[re.Pattern[str]] = None
    if trigger_regex:
        try:
            trig_re = re.compile(trigger_regex, re.I)
        except re.error:
            trig_re = None
    card_dtypes = {str(d) for d in (card.get("deliverable_types") or []) if str(d)}
    card_tags = {str(t) for t in (card.get("topic_tags") or []) if str(t)}
    dim = str(card.get("dimension") or "FACT").upper()

    preferred: List[str] = []
    others: List[str] = []
    seen: Set[str] = set()
    for ep in clean_eps:
        reply = re.sub(r"\s+", " ", str(ep.get("reply") or "")).strip()[:120]
        if len(reply) < 8 or reply in seen or (trig_re is not None and trig_re.search(reply)):
            continue
        seen.add(reply)
        raw_b = str(ep.get("bucket") or "").strip()
        try:
            ep_b = C.normalize_bucket(raw_b, allow_empty=True) if raw_b else ""
        except ValueError:
            ep_b = raw_b.lower()
        ep_tags = {str(t) for t in (ep.get("topic_tags") or []) if str(t)}
        if ((not card_dtypes) or (ep_b in card_dtypes)) and (dim != "TOPIC" or bool(card_tags & ep_tags)):
            preferred.append(reply)
        else:
            others.append(reply)

    fixtures = (preferred + others)[:3]
    for dflt in _DEFAULT_CLEAN_FIXTURES:
        if len(fixtures) >= 2:
            break
        if dflt not in fixtures and (trig_re is None or not trig_re.search(dflt)):
            fixtures.append(dflt)
    return fixtures[:3]


def _compute_failed_recall(payload: Dict[str, Any], failed_eps: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    trig_rx = str(payload.get("trigger_regex") or "")
    unless_rx = str(payload.get("unless_regex") or "")
    alert_rx = str(payload.get("alert_regex") or "")
    matched_cnt = 0
    if failed_eps and trig_rx:
        try:
            trig_re = re.compile(trig_rx, re.I)
            unless_re = re.compile(unless_rx, re.I) if unless_rx else None
            alert_re = re.compile(alert_rx, re.I) if alert_rx else None
            for ep in failed_eps:
                reply = str(ep.get("reply") or "")
                if not trig_re.search(reply):
                    continue
                if unless_re is not None and unless_re.search(reply):
                    continue
                if alert_re is not None and not (alert_re.search(str(ep.get("tool_outputs") or "")) or alert_re.search(reply)):
                    continue
                matched_cnt += 1
        except re.error:
            matched_cnt = 0
    total_failed = len(failed_eps)
    return {"matched": matched_cnt, "total": total_failed, "rate": round(matched_cnt / total_failed, 4) if total_failed > 0 else 0.0}


def synthesize_guard_proposal(card: Dict[str, Any], episodes: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Synthesize a human-approvable CheckRule draft with cross-episode phrase ranking & positive recall gate."""
    import _guards as G

    if not isinstance(card, dict):
        return {"ok": False, "error": "Card must be a JSON object."}
    dim = str(card.get("dimension") or "").upper().strip()
    if dim == "PREF" or card.get("non_guardable") is True:
        return {"ok": False, "error": "PREF or non_guardable cards cannot synthesize CheckRules."}
    if dim not in ("FACT", "TOPIC"):
        return {"ok": False, "error": f"Unsupported dimension for guard synthesis: {dim}"}

    cid = str(card.get("id") or "")
    failed_eps = _collect_card_failed_episodes(card, episodes)
    settled_clean = [
        ep for ep in (episodes or ())
        if isinstance(ep, dict) and ep.get("state") in ("SUCCESS_IMPLICIT_24H", "SUCCESS_EXPLICIT") and ep.get("gate_bypassed_on_deadlock") is not True
    ]
    all_clean_eps = G.load_golden_clean_episodes() + settled_clean
    clean_replies = [str(e.get("reply") or "") for e in all_clean_eps if str(e.get("reply") or "").strip()]

    phrases = _extract_trigger_phrases(card, failed_eps, clean_replies)
    trigger_regex = (
        "(?:" + "|".join(re.escape(p) for p in phrases) + ")"
        if len(phrases) > 1
        else (re.escape(phrases[0]) if phrases else "")
    )
    neg_fixtures = _pick_negative_fixtures(card, all_clean_eps, trigger_regex)
    sample_ep_ids = [str(e.get("episode_id") or "") for e in failed_eps[-5:] if e.get("episode_id")]
    evidence_cnt = max(int(card.get("evidence_count") or 0), len(failed_eps), 1)

    draft_rule: Dict[str, Any] = {
        "id": f"check-{dim.lower()}-{C.short_hash(cid + ':' + (trigger_regex or 'draft'))}",
        "dimension": dim, "phase": "Stop", "status": "active", "source_card_id": cid,
        "title": str(card.get("title") or "自動演化守衛規則"),
        "topic_tags": list(card.get("topic_tags") or []),
        "deliverable_types": list(card.get("deliverable_types") or []),
        "trigger_regex": trigger_regex, "unless_regex": "", "alert_regex": "",
        "negative_fixtures": neg_fixtures,
        "reason": f"觸發規則「{card.get('title') or cid}」：{str(card.get('rule') or '')[:140]}",
        "source_evidence_count": evidence_cnt, "sample_failed_episode_ids": sample_ep_ids,
    }

    replay_report = dict(G.validate_and_replay_guard(draft_rule, extra_episodes=list(episodes or ())))
    fr = _compute_failed_recall(draft_rule, failed_eps)
    replay_report["failed_recall"] = fr
    matched_cnt, total_failed, recall_rate = fr["matched"], fr["total"], fr["rate"]

    recall_ok = bool(failed_eps) and matched_cnt >= min(2, total_failed) and recall_rate >= 0.5
    ready = bool(replay_report.get("ok")) and recall_ok
    if not ready:
        if not replay_report.get("ok"):
            replay_report["review_reason"] = str(replay_report.get("error") or "Guard validation/replay failed.")
        elif not failed_eps:
            replay_report["review_reason"] = "No linked failed episodes for positive recall verification; manual regex review required."
        else:
            replay_report["review_reason"] = f"Positive recall below threshold ({matched_cnt}/{total_failed}, rate={recall_rate}); manual trigger_regex review required."

    return {
        "ok": True, "id": f"prop-guard-{C.short_hash(cid)}", "type": "guard_draft", "status": "pending",
        "created_at": C.now_iso(), "source_card_ids": [cid], "ready_to_approve": ready,
        "needs_human_regex_review": not ready, "replay_report": replay_report,
        "source_evidence_count": evidence_cnt, "sample_failed_episode_ids": sample_ep_ids, "payload": draft_rule,
    }


# ---------------------------------------------------------------------------
# Retrospect Orchestrator & Enriched Merge / Retire Proposals
# ---------------------------------------------------------------------------

def _build_merge_proposal(ca: Dict[str, Any], cb: Dict[str, Any], pair_ids: Tuple[str, ...]) -> Dict[str, Any]:
    import _store as S

    survivor, duplicate = _choose_merge_survivor(ca, cb)
    sim_basis = S.explain_card_similarity(survivor, duplicate)
    sim_score = float(sim_basis.get("score") or 0.0)
    surv_kws = [str(k).strip() for k in (survivor.get("keywords") or []) if str(k).strip()]
    dup_kws = [str(k).strip() for k in (duplicate.get("keywords") or []) if str(k).strip()]
    surv_low, dup_low = {k.lower() for k in surv_kws}, {k.lower() for k in dup_kws}
    sst, dst = survivor.get("stats") or {}, duplicate.get("stats") or {}

    info_diff = {
        "survivor_only_keywords": [k for k in surv_kws if k.lower() not in dup_low],
        "duplicate_only_keywords_preserved": [k for k in dup_kws if k.lower() not in surv_low],
        "duplicate_rule_text_archived_as_evidence": str(duplicate.get("rule") or ""),
        "duplicate_title_retired": str(duplicate.get("title") or ""),
        "stats_combined": {
            "survivor_passes": int(sst.get("prevented_or_passed") or 0),
            "duplicate_passes": int(dst.get("prevented_or_passed") or 0),
            "combined_evidence_count": int(survivor.get("evidence_count") or 1) + int(duplicate.get("evidence_count") or 1),
        },
    }
    return {
        "id": f"prop-merge-{C.short_hash(':'.join(pair_ids))}", "type": "merge_cards", "status": "pending",
        "created_at": C.now_iso(), "source_card_ids": list(pair_ids), "ready_to_approve": True,
        "similarity_basis": sim_basis, "information_diff": info_diff,
        "replay_report": {"similarity": sim_score, "similarity_basis": sim_basis},
        "payload": {
            "survivor_id": survivor["id"], "duplicate_id": duplicate["id"], "similarity": sim_score,
            "dimension": ca["dimension"], "similarity_basis": sim_basis, "information_diff": info_diff,
        },
    }


def _current_proposal_evidence(
    ptype: str, source_card_ids: Sequence[str], card_map: Dict[str, Dict[str, Any]], now_dt: Any,
) -> int:
    if ptype == "guard_draft":
        c = card_map.get(source_card_ids[0]) if source_card_ids else None
        return (int(c.get("evidence_count") or 0) + int((c.get("stats") or {}).get("recurred_despite_injection") or 0)) if c else 0
    if ptype == "merge_cards":
        return sum(int((card_map.get(cid) or {}).get("evidence_count") or 1) for cid in source_card_ids if cid in card_map)
    if ptype == "retire_card":
        c = card_map.get(source_card_ids[0]) if source_card_ids else None
        ref_dt = C.parse_iso(str(c.get("last_triggered_at") or "")) if c else None
        return max(0, (now_dt - ref_dt).days) if ref_dt is not None else 0
    return 0


def _should_block_or_reopen(
    ptype: str, sids: Tuple[str, ...], proposals: Sequence[Dict[str, Any]], current_evidence: int, now_dt: Any,
) -> Tuple[bool, Optional[Dict[str, Any]], int]:
    matching = [p for p in proposals if str(p.get("type") or "") == ptype and tuple(sorted(str(x) for x in (p.get("source_card_ids") or []))) == sids]
    if any(p.get("status") in ("pending", "approved") for p in matching): return True, None, 0
    rejected_list = [p for p in matching if p.get("status") == "rejected"]
    if not rejected_list: return False, None, 0
    _rej_dt = lambda p: C.parse_iso(str(p.get("decided_at") or p.get("rejected_at") or p.get("created_at") or ""))
    latest = max(rejected_list, key=lambda p: dt.timestamp() if (dt := _rej_dt(p)) is not None else 0.0)
    if (latest_dt := _rej_dt(latest)) is None: return True, None, 0
    age_days = (now_dt - latest_dt).total_seconds() / 86400.0
    req_delta = REOPEN_UNUSED_DAYS_DELTA if ptype == "retire_card" else REOPEN_EVIDENCE_DELTA
    if age_days >= REJECTION_COOLDOWN_DAYS and (current_evidence - int(latest.get("evidence_at_decision") or 0)) >= req_delta:
        return False, latest, len(rejected_list)
    return True, None, 0


def _stamp_reopen(prop: Dict[str, Any], latest_rej: Optional[Dict[str, Any]], rej_count: int, current_evidence: int) -> None:
    if latest_rej is None: return
    prop.update({
        "id": f"{prop['id']}-r{rej_count + 1}", "reopened_from": str(latest_rej.get("id") or ""),
        "reopen_count": rej_count, "evidence_delta_since_rejection": current_evidence - int(latest_rej.get("evidence_at_decision") or 0),
    })


def run_retrospect(*, auto: bool = False, cwd: str = "") -> Dict[str, Any]:
    import _guards as G, _retrospect as R, _store as S

    C.ensure_engine_bootstrapped(); C.restore_from_snapshot_if_needed(cwd); S.ensure_seeded(cwd); G.load_rules(cwd)
    expired_probation_ids, settled = S.retire_expired_probation_cards(cwd), settle_pending_episodes(cwd)

    with C.file_lock():
        cards, rules, episodes, proposals = S.list_cards(payload_cwd=cwd), G.load_rules(cwd), R.load_episodes(cwd), load_proposals(cwd)
        now_dt, new_proposals = C.now_utc(), 0
        card_map = {str(c.get("id") or ""): c for c in cards if isinstance(c, dict)}
        active_rule_cards = {str(r.get("source_card_id") or "") for r in rules if r.get("status") == "active" and r.get("source_card_id")}

        # 1. guard_draft for escalated or repeated FACT/TOPIC cards (PREF excluded)
        for c in cards:
            if c.get("status") not in ("active", "auto_probation") or c.get("dimension") not in ("FACT", "TOPIC") or c.get("non_guardable"):
                continue
            if not (c.get("needs_escalation") or int(c.get("evidence_count") or 1) >= 2) or (cid := str(c.get("id") or "")) in active_rule_cards:
                continue
            cur_ev = _current_proposal_evidence("guard_draft", (cid,), card_map, now_dt)
            blocked, latest_rej, rej_count = _should_block_or_reopen("guard_draft", (cid,), proposals, cur_ev, now_dt)
            if not blocked and (prop := synthesize_guard_proposal(c, episodes)).get("ok"):
                _stamp_reopen(prop, latest_rej, rej_count, cur_ev)
                proposals.append(prop); new_proposals += 1

        # 2. merge_cards for similar same-dimension cards (similarity >= 0.35)
        eligible_merge = [c for c in cards if c.get("status") in ("active", "auto_probation")]
        for i, ca in enumerate(eligible_merge):
            for cb in eligible_merge[i + 1:]:
                if ca.get("dimension") != cb.get("dimension"): continue
                pair_ids = tuple(sorted([str(ca["id"]), str(cb["id"])]))
                cur_ev = _current_proposal_evidence("merge_cards", pair_ids, card_map, now_dt)
                blocked, latest_rej, rej_count = _should_block_or_reopen("merge_cards", pair_ids, proposals, cur_ev, now_dt)
                if not blocked and S.compute_card_similarity(ca, cb) >= 0.35:
                    mprop = _build_merge_proposal(ca, cb, pair_ids)
                    _stamp_reopen(mprop, latest_rej, rej_count, cur_ev)
                    proposals.append(mprop); new_proposals += 1

        # 3. retire_card for active non-seed cards unused > 90 days
        for c in cards:
            if c.get("status") != "active" or c.get("is_seed") or c.get("id") in S.SEED_CARD_IDS or c.get("source") == "seed":
                continue
            st_c = c.get("stats") or {}
            if int(st_c.get("injected_count") or 0) > 0 and int(st_c.get("prevented_or_passed") or 0) > 0: continue
            ref_dt = C.parse_iso(str(c.get("last_triggered_at") or ""))
            if ref_dt is None or (unused_days := (now_dt - ref_dt).days) <= 90: continue
            cid = str(c.get("id") or "")
            blocked, latest_rej, rej_count = _should_block_or_reopen("retire_card", (cid,), proposals, unused_days, now_dt)
            if not blocked:
                rprop = {
                    "id": f"prop-retire-{C.short_hash(cid)}", "type": "retire_card", "status": "pending",
                    "created_at": C.now_iso(), "source_card_ids": [cid], "ready_to_approve": True,
                    "replay_report": {"unused_days": unused_days}, "payload": {"card_id": cid, "title": str(c.get("title") or "")},
                }
                _stamp_reopen(rprop, latest_rej, rej_count, unused_days)
                proposals.append(rprop); new_proposals += 1

        save_proposals(proposals)
        st = R.load_state(cwd)
        R.prune_expired_sessions(st)
        if R.expire_stale_pending_confirmations(st, episodes) > 0: R.save_episodes(episodes)
        st["last_retrospect_at"], st["last_retrospect_auto"] = C.now_iso(), bool(auto)
        R.save_state(st)

    escalation_candidates = [
        {"id": c["id"], "dimension": c["dimension"], "title": c["title"]}
        for c in cards if c.get("needs_escalation") and not c.get("non_guardable") and c.get("dimension") in ("FACT", "TOPIC")
    ]
    snap = C.sync_snapshot(cwd)
    return {
        "ok": True, "auto": bool(auto), "settled_24h_count": settled,
        "expired_probation_ids": expired_probation_ids, "proposals_generated": new_proposals,
        "pending_proposals_count": sum(1 for p in proposals if p.get("status") == "pending"),
        "proposal_metrics": compute_proposal_metrics(proposals, st),
        "active_cards": {
            "PREF": sum(1 for c in cards if c["dimension"] == "PREF" and c["status"] == "active"),
            "FACT": sum(1 for c in cards if c["dimension"] == "FACT" and c["status"] == "active"),
            "TOPIC": sum(1 for c in cards if c["dimension"] == "TOPIC" and c["status"] == "active"),
            "probation": sum(1 for c in cards if c["status"] == "auto_probation"),
        },
        "active_rules": sum(1 for r in rules if r.get("status") == "active"),
        "episodes_total": len(episodes), "escalation_candidates": escalation_candidates, "snapshot": snap,
    }


# ---------------------------------------------------------------------------
# Proposal Review, Telemetry & False-Block Reporting (R6)
# ---------------------------------------------------------------------------

def list_proposals(cwd: str = "", status: str = "") -> List[Dict[str, Any]]:
    C.ensure_engine_bootstrapped()
    proposals = load_proposals(cwd)
    return [p for p in proposals if p.get("status") == status] if status else proposals


def compute_proposal_metrics(proposals: Sequence[Dict[str, Any]], state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return C.compute_proposal_metrics(proposals, state)


def proposals_report(cwd: str = "", status: str = "") -> Dict[str, Any]:
    import _retrospect as R

    C.ensure_engine_bootstrapped()
    all_props = load_proposals(cwd)
    filtered = [p for p in all_props if p.get("status") == status] if status else list(all_props)
    return {
        "ok": True, "proposals": filtered, "count": len(filtered),
        "proposal_metrics": compute_proposal_metrics(all_props, R.load_state(cwd)),
    }


def approve_proposal(
    prop_id: str, cwd: str = "", *, trigger_regex: str = "", unless_regex: str = "",
    alert_regex: str = "", negative_fixtures: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    import _guards as G
    import _retrospect as R
    import _store as S

    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)

    with C.file_lock():
        proposals = load_proposals(cwd)
        target = next((p for p in proposals if p.get("id") == prop_id), None)
        if target is None:
            return {"ok": False, "error": f"Proposal not found: {prop_id}"}
        if target.get("status") != "pending":
            return {"ok": False, "error": f"Proposal {prop_id} is already {target.get('status')}"}

        now_str, ptype = C.now_iso(), str(target.get("type") or "")
        if ptype == "guard_draft":
            payload = target.get("payload")
            if not isinstance(payload, dict):
                return {"ok": False, "error": "Invalid guard_draft payload."}
            for k, val in (("trigger_regex", trigger_regex), ("unless_regex", unless_regex), ("alert_regex", alert_regex)):
                if val:
                    payload[k] = str(val)
            if negative_fixtures:
                clean_nf = [str(x).strip() for x in negative_fixtures if str(x).strip()]
                if clean_nf:
                    payload["negative_fixtures"] = clean_nf

            regex_overridden = bool(trigger_regex or unless_regex or alert_regex)
            episodes = R.load_episodes(cwd)
            verdict = dict(G.validate_and_replay_guard(payload, extra_episodes=episodes))
            if regex_overridden:
                src_cid = str(payload.get("source_card_id") or ((target.get("source_card_ids") or [""])[0]))
                src_card = next((c for c in S.list_cards(payload_cwd=cwd) if str(c.get("id") or "") == src_cid), None)
                if src_card is not None:
                    failed_eps = _collect_card_failed_episodes(src_card, episodes)
                else:
                    samp_ids = {str(x) for x in (target.get("sample_failed_episode_ids") or []) if x}
                    failed_eps = [e for e in episodes if str(e.get("episode_id") or "") in samp_ids]
                verdict["failed_recall"] = _compute_failed_recall(payload, failed_eps)
            elif isinstance(target.get("replay_report"), dict) and "failed_recall" in target["replay_report"]:
                verdict["failed_recall"] = target["replay_report"]["failed_recall"]
            target["replay_report"], target["ready_to_approve"] = verdict, bool(verdict.get("ok"))
            if not verdict.get("ok"):
                save_proposals(proposals)
                return {"ok": False, "error": str(verdict.get("error") or "Guard replay validation failed"), "replay_report": verdict, "proposal": target}
            add_res = G.add_verified_rule(payload, extra_episodes=episodes, payload_cwd=cwd)
            if not add_res.get("ok"):
                return {"ok": False, "error": str(add_res.get("error") or "Failed to add rule")}

            target.update({"status": "approved", "approved_at": now_str, "decided_at": now_str, "needs_human_regex_review": False})
            save_proposals(proposals)

            if rid := str(add_res.get("rule_id") or payload.get("id") or ""):
                st = R.load_state(cwd)
                C.update_rule_metric_entry(st, rid, activated_at=now_str, proposal_id=prop_id)
                R.save_state(st)

        elif ptype == "merge_cards":
            payload = target.get("payload") or {}
            surv_id, dup_id = str(payload.get("survivor_id") or ""), str(payload.get("duplicate_id") or "")
            db = S.load_db(cwd)
            cmap = {c["id"]: c for c in db["cards"]}
            surv, dup = cmap.get(surv_id), cmap.get(dup_id)
            if surv is None or dup is None:
                return {"ok": False, "error": "Source card missing for merge_cards proposal."}
            if surv.get("dimension") != dup.get("dimension"):
                return {"ok": False, "error": "Cannot merge cards across different dimensions."}

            for k in ("keywords", "deliverable_types", "topic_tags"):
                surv[k] = list(dict.fromkeys(list(surv.get(k) or []) + list(dup.get(k) or [])))
            surv["evidence_count"] = int(surv.get("evidence_count") or 1) + int(dup.get("evidence_count") or 1)
            merged_notes = list(surv.get("evidence_notes") or []) + list(dup.get("evidence_notes") or [])
            dup_rule = str(dup.get("rule") or "").strip()
            if dup_rule and not any(isinstance(n, dict) and n.get("note") == dup_rule for n in merged_notes):
                merged_notes.append({"note": dup_rule[:240], "at": now_str, "episode_id": f"merged:{dup_id}"})
            surv["evidence_notes"] = merged_notes[-5:]
            sst, dst = surv["stats"], dup["stats"]
            for k in ("injected_count", "prevented_or_passed", "recurred_despite_injection", "baseline_recurrences"):
                sst[k] = int(sst.get(k) or 0) + int(dst.get(k) or 0)
            sst["passed_cids"] = list(dict.fromkeys(list(sst.get("passed_cids") or []) + list(dst.get("passed_cids") or [])))
            if dup.get("status") == "active" or surv.get("status") == "active":
                surv["status"], surv["expires_at"] = "active", ""
            dup["status"], dup["needs_escalation"] = "retired", False
            S.save_db(db)
            target.update({"status": "approved", "approved_at": now_str, "decided_at": now_str})
            save_proposals(proposals)

        elif ptype == "retire_card":
            cid = str((target.get("payload") or {}).get("card_id") or "")
            if not cid or not S.retire_card(cid, payload_cwd=cwd):
                return {"ok": False, "error": f"Card not found for retirement: {cid}"}
            target.update({"status": "approved", "approved_at": now_str, "decided_at": now_str})
            save_proposals(proposals)
        else:
            return {"ok": False, "error": f"Unsupported proposal type: {ptype}"}

    snap = C.sync_snapshot(cwd)
    return {"ok": True, "proposal": target, "snapshot": snap}


def reject_proposal(prop_id: str, cwd: str = "", *, reason: str = "") -> Dict[str, Any]:
    import _store as S

    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)

    with C.file_lock():
        proposals = load_proposals(cwd)
        target = next((p for p in proposals if p.get("id") == prop_id), None)
        if target is None:
            return {"ok": False, "error": f"Proposal not found: {prop_id}"}
        if target.get("status") != "pending":
            return {"ok": False, "error": f"Proposal {prop_id} is already {target.get('status')}"}
        now_str = C.now_iso()
        db = S.load_db(cwd)
        card_map = {str(c.get("id") or ""): c for c in (db.get("cards") or []) if isinstance(c, dict)}
        ptype = str(target.get("type") or "")
        sids = [str(x) for x in (target.get("source_card_ids") or []) if str(x)]
        ev_snap = _current_proposal_evidence(ptype, sids, card_map, C.now_utc())
        if ptype == "retire_card" and ev_snap == 0:
            ev_snap = int((target.get("replay_report") or {}).get("unused_days") or 0)
        target.update({
            "status": "rejected", "rejected_at": now_str, "decided_at": now_str,
            "rejected_reason": C.redact_secrets(str(reason or "").strip())[:240],
            "evidence_at_decision": ev_snap,
        })
        save_proposals(proposals)

    C.sync_snapshot(cwd)
    return {"ok": True, "proposal": target}


def record_false_block(rule_id: str, cwd: str = "", *, note: str = "") -> Dict[str, Any]:
    """Record a user-reported false block on an active CheckRule and update false_block_rate."""
    import _retrospect as R

    rid = str(rule_id or "").strip()
    if not rid:
        return {"ok": False, "error": "rule_id cannot be empty."}

    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)

    with C.file_lock():
        st = R.load_state(cwd)
        entry = C.update_rule_metric_entry(st, rid, add_overturned=1, note=note)
        R.save_state(st)

    C.sync_snapshot(cwd)
    return {"ok": True, "rule_id": rid, "metrics": dict(entry)}
