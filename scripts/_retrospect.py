"""3-State Turn Ledger, Pre-Files Diff, Preflight, Stop/Log & Feedback Undo for muse-rsi-loop v1.2.1.

Keeps hot paths fast by never importing _guards, _doc_inspect, _proposals, _bundle, or _audit
at top level, and exposing moved symbols via PEP 562 __getattr__ lazy forwarding.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import _classify as CL
import _core as C
import _store as S

PRE_FILES_TTL_SECONDS = 4 * 3600
PENDING_CONFIRMATION_TTL_HOURS = 24
MAX_ACTIVE_EPISODES = 500
MAX_ARCHIVE_EPISODES = 2000
SESSION_TTL_SECONDS = 14 * 86400
MAX_SCAN_ENTRIES = 5000
UNSETTLED_STATES = frozenset({"PENDING_24H", "IN_CHAT_OBSERVATION", "UNVERIFIED_DEADLOCK_BYPASS"})


def state_path() -> Path: return C.data_dir() / "retrospect_state.json"
def episodes_path() -> Path: return C.data_dir() / "episodes.jsonl"
def episodes_archive_path() -> Path: return C.data_dir() / "episodes.archive.jsonl"


def _default_state() -> Dict[str, Any]:
    return {
        "schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "updated_at": C.now_iso(),
        "last_retrospect_at": "", "last_retrospect_auto": False, "last_recovery_warning": "",
        "rule_metrics": {}, "sessions": {},
    }


def _normalize_loaded_state(raw: Dict[str, Any]) -> Dict[str, Any]:
    st = {**_default_state(), **raw, "schema_version": C.SCHEMA_VERSION, "version": C.VERSION,
          "last_retrospect_at": str(raw.get("last_retrospect_at") or ""),
          "last_retrospect_auto": bool(raw.get("last_retrospect_auto", False)),
          "last_recovery_warning": str(raw.get("last_recovery_warning") or ""),
          "rule_metrics": dict(raw["rule_metrics"]) if isinstance(raw.get("rule_metrics"), dict) else {}}
    sessions = st.get("sessions") if isinstance(st.get("sessions"), dict) else {}
    now_ts, norm_sessions = time.time(), {}
    for sid, sdata in sessions.items():
        if not isinstance(sdata, dict): continue
        entry = dict(sdata)
        if entry.get("updated_at_ts") is None:
            try: pre_ts = float(entry.get("pre_files_ts") or 0.0)
            except (TypeError, ValueError): pre_ts = 0.0
            entry["updated_at_ts"] = pre_ts if pre_ts > 0.0 else now_ts
        norm_sessions[str(sid)] = entry
    st["sessions"] = norm_sessions
    return st


def prune_expired_sessions(st: Dict[str, Any], now_epoch: Optional[float] = None) -> int:
    """Remove inactive sessions whose updated_at_ts (fallback pre_files_ts) exceeds 14d TTL."""
    sessions = st.get("sessions")
    if not isinstance(sessions, dict): return 0
    now_ts, to_remove = (now_epoch if now_epoch is not None else time.time()), []
    for sid, sess in sessions.items():
        if not isinstance(sess, dict):
            to_remove.append(str(sid))
            continue
        if "updated_at_ts" not in sess and "pre_files_ts" not in sess: continue
        raw_ts = sess.get("updated_at_ts") if sess.get("updated_at_ts") is not None else (sess.get("pre_files_ts") or 0.0)
        try: ts_val = float(raw_ts)
        except (TypeError, ValueError): ts_val = 0.0
        if (now_ts - ts_val) > SESSION_TTL_SECONDS: to_remove.append(str(sid))
    for sid in to_remove: sessions.pop(sid, None)
    return len(to_remove)


def _is_pending_confirmation_expired(pc: Any, now_dt: Any) -> bool:
    if not isinstance(pc, dict): return False
    if exp_s := str(pc.get("expires_at") or "").strip():
        return (exp_dt := C.parse_iso(exp_s)) is not None and now_dt >= exp_dt
    if ref_dt := C.parse_iso(str(pc.get("ts") or pc.get("at") or "").strip()):
        return (now_dt - ref_dt).total_seconds() >= PENDING_CONFIRMATION_TTL_HOURS * 3600
    return False


def expire_stale_pending_confirmations(st: Dict[str, Any], episodes: Optional[List[Dict[str, Any]]] = None) -> int:
    """Expire >24h pending_confirmation entries from sessions and matching target episodes."""
    sessions = st.get("sessions")
    if not isinstance(sessions, dict): return 0
    has_sess = any(isinstance(s, dict) and isinstance(s.get("pending_confirmation"), dict) for s in sessions.values())
    has_ep = bool(episodes) and any(isinstance(e, dict) and isinstance(e.get("pending_confirmation"), dict) for e in (episodes or ()))
    if not has_sess and not has_ep: return 0
    now_dt, expired_cnt, expired_eids, expired_turns = C.now_utc(), 0, set(), set()
    for sid, sess in sessions.items():
        if not isinstance(sess, dict) or not _is_pending_confirmation_expired(pc := sess.get("pending_confirmation"), now_dt):
            continue
        sess.pop("pending_confirmation", None)
        expired_cnt += 1
        if teid := str(pc.get("target_episode_id") or "").strip(): expired_eids.add(teid)
        if tid := str(pc.get("turn_id") or "").strip(): expired_turns.add((str(sid), tid))
    for ep in (episodes or ()):
        if not isinstance(ep, dict): continue
        ep_pc = ep.get("pending_confirmation")
        ep_id, ep_sid = str(ep.get("episode_id") or "").strip(), str(ep.get("session_id") or "").strip()
        ep_turn = str(ep_pc.get("turn_id") or "").strip() if isinstance(ep_pc, dict) else ""
        matched = (ep_id and ep_id in expired_eids) or (ep_turn and (ep_sid, ep_turn) in expired_turns)
        if (matched or _is_pending_confirmation_expired(ep_pc, now_dt)) and ep.pop("pending_confirmation", None) is not None and not matched:
            expired_cnt += 1
    return expired_cnt


def load_state(payload_cwd: str = "") -> Dict[str, Any]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = state_path()
    with C.file_lock():
        st, status = C.load_json_strict(p, None)
        if status == "corrupt" or (status == "ok" and (not isinstance(st, dict) or not isinstance(st.get("sessions"), dict))):
            C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"retrospect_state"})
            st, status = C.load_json_strict(p, None)
        return _normalize_loaded_state(st) if (status == "ok" and isinstance(st, dict) and isinstance(st.get("sessions"), dict)) else _default_state()


def save_state(st: Dict[str, Any]) -> None:
    out = dict(st) if isinstance(st, dict) else _default_state()
    out.update({"schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "updated_at": C.now_iso()})
    for k, d in (("last_retrospect_at", ""), ("last_retrospect_auto", False), ("last_recovery_warning", "")):
        out.setdefault(k, d)
    if not isinstance(out.get("rule_metrics"), dict): out["rule_metrics"] = {}
    if not isinstance(out.get("sessions"), dict): out["sessions"] = {}
    C.atomic_write_json(state_path(), out, mode=0o600)


def load_episodes(payload_cwd: str = "") -> List[Dict[str, Any]]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = episodes_path()
    rows, status = C._read_jsonl_strict(p)
    if status == "corrupt":
        C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"episodes"})
        rows, _ = C._read_jsonl_strict(p)
    return rows


def _append_episodes_archive(overflow_rows: List[Dict[str, Any]]) -> None:
    if not overflow_rows: return
    arch_p, existing = episodes_archive_path(), []
    try:
        if arch_p.is_file():
            existing = [ln.strip() for ln in arch_p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    except OSError: pass
    new_lines = [json.dumps(C.redact_json_leaves(r), ensure_ascii=False) for r in overflow_rows if isinstance(r, dict)]
    combined = (existing + new_lines)[-MAX_ARCHIVE_EPISODES:]
    C.atomic_write_text(arch_p, ("\n".join(combined) + "\n") if combined else "", mode=0o600)


def save_episodes(rows: List[Dict[str, Any]]) -> None:
    """Persist active episodes up to MAX_ACTIVE_EPISODES, rolling older settled episodes to archive."""
    clean_rows = [r for r in (rows or []) if isinstance(r, dict)]
    if len(clean_rows) <= MAX_ACTIVE_EPISODES:
        kept, overflow = clean_rows, []
    else:
        unsettled = [r for r in clean_rows if r.get("state") in UNSETTLED_STATES]
        settled = [r for r in clean_rows if r.get("state") not in UNSETTLED_STATES]
        slots = max(0, MAX_ACTIVE_EPISODES - len(unsettled))
        kept_settled = settled[-slots:] if slots > 0 else []
        overflow = settled[: len(settled) - len(kept_settled)]
        kept_ids = {id(r) for r in unsettled} | {id(r) for r in kept_settled}
        kept = [r for r in clean_rows if id(r) in kept_ids]
    if overflow: _append_episodes_archive(overflow)
    lines = [json.dumps(C.redact_json_leaves(r), ensure_ascii=False) for r in kept]
    C.atomic_write_text(episodes_path(), ("\n".join(lines) + "\n") if lines else "", mode=0o600)


def _resolve_scan_depth(max_depth: Optional[int], cfg: Dict[str, Any]) -> int:
    if max_depth is not None: return max(1, int(max_depth))
    if env_d := os.environ.get("MUSE_RSI_SCAN_DEPTH", "").strip():
        try: return max(1, int(env_d))
        except ValueError: pass
    try: return max(1, int(cfg.get("scan_depth") or 4))
    except (TypeError, ValueError): return 4


def snapshot_workspace_files(
    cwd: str, *, max_depth: Optional[int] = None, extra_excludes: Sequence[str] = (),
) -> Dict[str, List[int]]:
    """Scan up to configurable max_depth (default 4) capped at 5,000 entries."""
    if not cwd:
        return {}
    base = Path(cwd).expanduser()
    if not base.is_dir():
        return {}

    cfg = C.load_config()
    eff_depth = _resolve_scan_depth(max_depth, cfg)
    excludes = set(C.EXCLUDED_SCAN_DIRS)
    excludes.update(str(x).strip() for x in (cfg.get("extra_excludes") or []) if str(x).strip())
    excludes.update(str(x).strip() for x in (extra_excludes or ()) if str(x).strip())

    out: Dict[str, List[int]] = {}
    scanned = 0
    stack: List[Tuple[str, str, int]] = [(str(base), "", 0)]
    while stack and scanned < MAX_SCAN_ENTRIES:
        cur_dir, rel_prefix, cur_depth = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        subdirs: List[Tuple[str, str, int]] = []
        for entry in entries:
            if scanned >= MAX_SCAN_ENTRIES:
                break
            name = entry.name
            if name.startswith(".") or name in excludes or entry.is_symlink():
                continue
            scanned += 1
            rel = name if not rel_prefix else f"{rel_prefix}/{name}"
            try:
                if entry.is_file(follow_symlinks=False):
                    dot = name.rfind(".")
                    if dot > 0 and name[dot:].lower() in C.DELIVERABLE_EXTENSIONS:
                        st_f = entry.stat(follow_symlinks=False)
                        out[rel] = [int(st_f.st_mtime_ns), int(st_f.st_size)]
                elif entry.is_dir(follow_symlinks=False) and (cur_depth + 1) < eff_depth:
                    subdirs.append((entry.path, rel, cur_depth + 1))
            except OSError:
                continue
        stack.extend(reversed(subdirs))
    return out


def diff_workspace_files(cwd: str, sess: Dict[str, Any], now_epoch: Optional[float] = None) -> List[str]:
    """Return changed/new files strictly within valid 4h same-session snapshot."""
    if not cwd:
        return []
    now_ts = now_epoch if now_epoch is not None else time.time()
    snap_ts = float(sess.get("pre_files_ts") or 0.0)
    snap_cwd = str(sess.get("pre_files_cwd") or "")
    try:
        resolved_cwd = str(Path(cwd).expanduser().resolve())
    except Exception:
        resolved_cwd = str(cwd)
    if not snap_ts or (now_ts - snap_ts) > PRE_FILES_TTL_SECONDS or snap_cwd != resolved_cwd:
        return []
    pre_files = sess.get("pre_files") if isinstance(sess.get("pre_files"), dict) else {}
    cur_files = snapshot_workspace_files(resolved_cwd)
    return sorted(os.path.join(resolved_cwd, rel) for rel, fp in cur_files.items() if pre_files.get(rel) != fp)


def classify_turn_state(
    *, user_prompt: str, assistant_reply: str, tool_outputs: str,
    changed_files: List[str], is_scheduled: bool, is_auto_retrospect: bool,
) -> Tuple[str, str]:
    """Classify turn into CHAT_EXEMPT / IN_CHAT_OBSERVATION / PENDING_24H."""
    if is_auto_retrospect:
        return "CHAT_EXEMPT", "auto_retrospect"
    if changed_files or is_scheduled:
        return "PENDING_24H", "deliverable_or_scheduled"
    if CL.has_external_alert(tool_outputs) or CL.has_external_alert(assistant_reply) or CL.has_completeness_claim(assistant_reply):
        return "IN_CHAT_OBSERVATION", "mandatory_non_exempt_alert_or_claim"
    if len((assistant_reply or "").strip()) >= 160:
        return "IN_CHAT_OBSERVATION", "substantive_in_chat_analysis"
    return "CHAT_EXEMPT", "brief_chat"


# ---------------------------------------------------------------------------
# Feedback Attribution, Dedup & Atomic Single-Use Undo
# ---------------------------------------------------------------------------

def _snapshot_cards_by_id(payload_cwd: str = "") -> Dict[str, Dict[str, Any]]:
    return {str(c.get("id") or ""): c for c in (S.load_db(payload_cwd).get("cards") or []) if isinstance(c, dict)}


def _make_card_delta(cid: str, field: str, before: Dict[str, Any], added_passed_cid: str = "") -> Dict[str, Any]:
    delta: Dict[str, Any] = {
        "id": cid, "field": field, "delta": 1,
        "prev_status": str(before.get("status") or "active"),
        "prev_needs_escalation": bool(before.get("needs_escalation", False)),
    }
    if field == "prevented_or_passed":
        delta["prev_expires_at"] = str(before.get("expires_at") or "")
        delta["added_passed_cid"] = added_passed_cid
    return delta


def _find_target_episode(
    episodes: List[Dict[str, Any]], session_id: str, sess: Dict[str, Any], episode_id: str = "",
) -> Optional[Dict[str, Any]]:
    if episode_id:
        return next((ep for ep in reversed(episodes) if ep.get("episode_id") == episode_id), None)
    if last_eid := str(sess.get("last_episode_id") or ""):
        found = next((ep for ep in reversed(episodes) if ep.get("episode_id") == last_eid), None)
        if found is not None:
            return found
    eligible = ("PENDING_24H", "IN_CHAT_OBSERVATION", "UNVERIFIED_DEADLOCK_BYPASS", "SUCCESS_IMPLICIT_24H")
    return next((ep for ep in reversed(episodes) if ep.get("session_id") == session_id and ep.get("state") in eligible), None)


def _apply_feedback_to_latest_episode(
    *, session_id: str, signal: str, note: str, sess: Dict[str, Any], episodes: List[Dict[str, Any]],
    episode_id: str = "", target_episode_id: str = "", already_credited_ids: Optional[Set[str]] = None,
    extra_card_deltas: Optional[List[Dict[str, Any]]] = None, payload_cwd: str = "",
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if signal not in ("accuracy_pushback", "style_rework", "explicit_satisfaction"):
        return None, None

    target_ep = _find_target_episode(episodes, session_id, sess, (target_episode_id or episode_id or "").strip())
    prev_acc, prev_sty = int(sess.get("accuracy_streak") or 0), int(sess.get("style_streak") or 0)
    streak_strategy: Optional[str] = None

    if signal == "accuracy_pushback":
        sess["accuracy_streak"], sess["style_streak"] = prev_acc + 1, 0
        if sess["accuracy_streak"] >= 2:
            streak_strategy = (
                "【連續準確度退件破局策略】請先重新核對一手原始來源與時間戳，"
                "明確拆列「已核實事實」與「未核實／無法取得清單」，確認無誤後再產出正文。"
            )
    elif signal == "style_rework":
        sess["style_streak"], sess["accuracy_streak"] = prev_sty + 1, 0
        if sess["style_streak"] >= 2:
            streak_strategy = (
                "【連續版式風格退件破局策略】請先輸出精簡結構大綱或單頁版式草稿與視覺層級確認，"
                "待確認滿意後再展開全份成品。"
            )
    else:
        sess["accuracy_streak"], sess["style_streak"] = 0, 0

    if target_ep is None:
        return None, streak_strategy

    prev_state = str(target_ep.get("state") or "")
    prev_credited = bool(target_ep.get("credited", False))
    prev_feedback_note = str(target_ep.get("feedback_note") or "")
    raw_attr = target_ep.get("attributed_card_ids")
    prev_attributed = {str(k): list(v) for k, v in raw_attr.items() if isinstance(v, list)} if isinstance(raw_attr, dict) else {}
    ep_attr = target_ep.get("attributed_card_ids")
    if not isinstance(ep_attr, dict):
        ep_attr = {}
        target_ep["attributed_card_ids"] = ep_attr

    already_for_sig = set(ep_attr.get(signal) or []) | set(already_credited_ids or ())
    for cid_extra in (already_credited_ids or ()):
        sig_list = ep_attr.setdefault(signal, [])
        if cid_extra not in sig_list:
            sig_list.append(cid_extra)

    card_deltas = list(extra_card_deltas or [])
    created_prob_id = ""
    merged_prob_snap: Optional[Dict[str, Any]] = None
    cards_before = _snapshot_cards_by_id(payload_cwd)

    if signal in ("accuracy_pushback", "style_rework"):
        target_ep["state"] = "ACCURACY_PUSHBACK" if signal == "accuracy_pushback" else "STYLE_REWORK"
        target_ep["feedback_note"] = C.redact_secrets((note or "")[:300])
        for cid in target_ep.get("injected_card_ids") or []:
            if cid in already_for_sig:
                continue
            before = cards_before.get(cid)
            if S.record_card_recurrence(cid, signal, payload_cwd=payload_cwd) is not None and before is not None:
                sig_list = ep_attr.setdefault(signal, [])
                if cid not in sig_list:
                    sig_list.append(cid)
                already_for_sig.add(cid)
                card_deltas.append(_make_card_delta(cid, "recurred_despite_injection", before))

        undo_meta: Dict[str, Any] = {}
        S.create_probation_card_from_feedback(
            feedback_signal=signal, note=note,
            bucket=str(target_ep.get("bucket") or ("research_report" if signal == "accuracy_pushback" else "presentation")),
            topic_tags=list(target_ep.get("topic_tags") or []) if signal == "accuracy_pushback" else [],
            project_slug=str(target_ep.get("project_slug") or ""),
            episode_id=str(target_ep.get("episode_id") or ""),
            undo_meta_out=undo_meta, payload_cwd=payload_cwd,
        )
        if undo_meta.get("action") == "created":
            created_prob_id = str(undo_meta.get("created_probation_card_id") or "")
        elif undo_meta.get("action") == "merged" and isinstance(undo_meta.get("merged_probation_snapshot"), dict):
            merged_prob_snap = undo_meta["merged_probation_snapshot"]

    elif signal == "explicit_satisfaction":
        if not target_ep.get("credited") and target_ep.get("state") != "UNVERIFIED_DEADLOCK_BYPASS":
            target_ep["state"], target_ep["credited"] = "SUCCESS_EXPLICIT", True
            ep_role = str(target_ep.get("session_role") or "user")
            ep_bucket = C.normalize_bucket(str(target_ep.get("bucket") or "daily_proposal"), allow_empty=True) or "daily_proposal"
            credit_key = f"scheduled:{ep_bucket}" if ep_role == "scheduled_task" else str(session_id or "default")
            for cid in target_ep.get("injected_card_ids") or []:
                if cid in already_for_sig:
                    continue
                before = cards_before.get(cid)
                prev_passed = list((before.get("stats") or {}).get("passed_cids") or []) if before else []
                upd = S.record_card_pass_and_maybe_promote(
                    cid, session_id, explicit=True, session_role=ep_role, bucket=ep_bucket, payload_cwd=payload_cwd,
                )
                if upd is not None and before is not None:
                    sig_list = ep_attr.setdefault(signal, [])
                    if cid not in sig_list:
                        sig_list.append(cid)
                    already_for_sig.add(cid)
                    card_deltas.append(_make_card_delta(cid, "prevented_or_passed", before, credit_key if credit_key not in prev_passed else ""))

    target_ep["feedback_undo_token"] = {
        "signal": signal, "prev_state": prev_state, "prev_credited": prev_credited,
        "prev_feedback_note": prev_feedback_note, "prev_attributed_card_ids": prev_attributed,
        "prev_accuracy_streak": prev_acc, "prev_style_streak": prev_sty,
        "card_deltas": card_deltas, "created_probation_card_id": created_prob_id,
        "merged_probation_snapshot": merged_prob_snap,
    }
    return target_ep, streak_strategy


def undo_feedback(*, session_id: str = "", episode_id: str = "", cwd: str = "") -> Dict[str, Any]:
    """Atomically pop and apply single-use feedback_undo_token under file_lock."""
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)

    with C.file_lock():
        st = load_state(cwd)
        episodes = load_episodes(cwd)
        eff_sid = session_id.strip() if session_id else ""

        target_ep: Optional[Dict[str, Any]] = None
        if episode_id:
            target_ep = next((ep for ep in reversed(episodes) if ep.get("episode_id") == episode_id), None)
        else:
            if eff_sid and (last_eid := str((st["sessions"].get(eff_sid) or {}).get("last_episode_id") or "")):
                target_ep = next((ep for ep in reversed(episodes) if ep.get("episode_id") == last_eid and isinstance(ep.get("feedback_undo_token"), dict)), None)
            if target_ep is None:
                target_ep = next(
                    (ep for ep in reversed(episodes) if (not eff_sid or ep.get("session_id") == eff_sid) and isinstance(ep.get("feedback_undo_token"), dict)),
                    None,
                )

        if target_ep is None or not isinstance(target_ep.get("feedback_undo_token"), dict):
            return {"ok": False, "error": "No undo token available"}

        token = target_ep["feedback_undo_token"]
        target_ep["feedback_undo_token"] = None
        target_ep["state"] = str(token.get("prev_state") or "PENDING_24H")
        target_ep["credited"] = bool(token.get("prev_credited", False))
        target_ep["feedback_note"] = str(token.get("prev_feedback_note") or "")
        prev_attr = token.get("prev_attributed_card_ids")
        target_ep["attributed_card_ids"] = {str(k): list(v) for k, v in prev_attr.items() if isinstance(v, list)} if isinstance(prev_attr, dict) else {}

        sess = st["sessions"].setdefault(str(target_ep.get("session_id") or eff_sid or "default"), {})
        sess["accuracy_streak"] = int(token.get("prev_accuracy_streak") or 0)
        sess["style_streak"] = int(token.get("prev_style_streak") or 0)
        sess["updated_at_ts"] = time.time()

        db = S.load_db(cwd)
        card_map = {c["id"]: c for c in db["cards"]}
        db_changed = False

        for delta in (token.get("card_deltas") or []):
            if not isinstance(delta, dict) or (card := card_map.get(str(delta.get("id") or ""))) is None:
                continue
            field, dval = str(delta.get("field") or ""), int(delta.get("delta") or 1)
            st_c = card["stats"]
            if field in ("recurred_despite_injection", "prevented_or_passed"):
                st_c[field] = max(0, int(st_c.get(field) or 0) - dval)
            if added_cid := str(delta.get("added_passed_cid") or ""):
                st_c["passed_cids"] = [x for x in (st_c.get("passed_cids") or []) if x != added_cid]
            if "prev_status" in delta:
                card["status"] = str(delta["prev_status"])
            if "prev_expires_at" in delta:
                card["expires_at"] = str(delta["prev_expires_at"])
            delta_rec = max(0, int(st_c.get("recurred_despite_injection") or 0) - int(st_c.get("baseline_recurrences") or 0))
            card["needs_escalation"] = bool(card.get("dimension") in ("FACT", "TOPIC") and not card.get("non_guardable") and delta_rec >= 2)
            db_changed = True

        merged_snap = token.get("merged_probation_snapshot")
        if isinstance(merged_snap, dict) and (mcard := card_map.get(str(merged_snap.get("id") or ""))) is not None:
            mcard["evidence_count"] = int(merged_snap.get("prev_evidence_count") or 1)
            mcard["priority"] = int(merged_snap.get("prev_priority") or 75)
            mcard["rule"] = str(merged_snap.get("prev_rule") or mcard.get("rule") or "")
            mcard["keywords"] = list(merged_snap.get("prev_keywords") or [])
            if "prev_deliverable_types" in merged_snap:
                mcard["deliverable_types"] = list(merged_snap.get("prev_deliverable_types") or [])
            mcard["evidence_notes"] = list(merged_snap.get("prev_evidence_notes") or [])
            mcard["last_triggered_at"] = str(merged_snap.get("prev_last_triggered_at") or "")
            mcard["expires_at"] = str(merged_snap.get("prev_expires_at") or "")
            db_changed = True

        created_id = str(token.get("created_probation_card_id") or "")
        if created_id:
            before_len = len(db["cards"])
            db["cards"] = [c for c in db["cards"] if c.get("id") != created_id]
            db_changed = db_changed or (len(db["cards"]) != before_len)

        if db_changed: S.save_db(db)
        save_episodes(episodes)
        save_state(st)

    C.sync_snapshot(cwd)
    return {"ok": True, "undone_episode_id": target_ep.get("episode_id"), "restored_state": target_ep.get("state"), "created_probation_card_removed": created_id or None}


def _maybe_settle_pending(cwd: str) -> None:
    """Lazy-import _proposals ONLY when episodes.jsonl actually contains PENDING_24H rows."""
    ep_p = episodes_path()
    try:
        if ep_p.is_file() and ep_p.stat().st_size > 0 and "PENDING_24H" in ep_p.read_text(encoding="utf-8", errors="replace"):
            import _proposals as P
            P.settle_pending_episodes(cwd)
    except OSError: return


def _resolve_cwd_str(cwd: str) -> str:
    eff = cwd or os.getcwd()
    try: return str(Path(eff).expanduser().resolve())
    except Exception: return str(eff)


def run_preflight(
    *, session_id: str = "default", turn_id: str = "", cwd: str = "",
    prompt: str = "", bucket: str = "", top_k: int = 3,
) -> Dict[str, Any]:
    """Run idempotent preflight: settle due 24h episodes, snapshot pre_files, recall Top-K cards."""
    norm_bucket_arg = C.normalize_bucket(bucket, allow_empty=True)

    C.ensure_engine_bootstrapped()
    restored = C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    if not (C.data_dir() / "check_rules.json").exists():
        import _guards as G
        G.load_rules(cwd)

    _maybe_settle_pending(cwd)
    resolved_cwd = _resolve_cwd_str(cwd)
    prompt_sig = C.short_hash((prompt or "").strip()[:400])
    fb = CL.classify_user_feedback(prompt)
    eff_bucket = norm_bucket_arg or CL.classify_deliverable_bucket(fb["clean_text"] or prompt)
    eff_top_k = max(1, int(top_k or 3))

    with C.file_lock():
        st = load_state(resolved_cwd)
        prune_expired_sessions(st)
        episodes: Optional[List[Dict[str, Any]]] = None
        episodes_dirty = False
        if any(isinstance(s, dict) and isinstance(s.get("pending_confirmation"), dict) for s in st["sessions"].values()):
            now_dt_chk = C.now_utc()
            if any(isinstance(s, dict) and _is_pending_confirmation_expired(s.get("pending_confirmation"), now_dt_chk) for s in st["sessions"].values()):
                episodes = load_episodes(resolved_cwd)
                if expire_stale_pending_confirmations(st, episodes) > 0:
                    episodes_dirty = True

        sess = st["sessions"].setdefault(session_id, {})
        sess["updated_at_ts"] = time.time()

        if turn_id:
            eff_turn_id = turn_id
        elif sess.get("active_turn_id") and sess.get("active_turn_prompt_sig") == prompt_sig and sess.get("logged_turn_id") != sess.get("active_turn_id"):
            eff_turn_id = str(sess["active_turn_id"])
        else:
            eff_turn_id = f"turn-{C.short_hash(f'{session_id}:{time.monotonic_ns()}:{prompt_sig}')}"

        cache_key = f"{eff_turn_id}:{eff_bucket}:{eff_top_k}"
        if sess.get("preflight_done_turn_id") == eff_turn_id and sess.get("preflight_cache_key") == cache_key and isinstance(sess.get("preflight_cached_result"), dict):
            cached = dict(sess["preflight_cached_result"])
            cached["idempotent_hit"] = True
            if episodes_dirty and episodes is not None:
                save_episodes(episodes)
            save_state(st)
            return cached

        same_turn = sess.get("active_turn_id") == eff_turn_id
        now_ts = time.time()
        if not same_turn:
            sess.update({
                "active_turn_id": eff_turn_id, "active_turn_prompt_sig": prompt_sig,
                "stop_block_count": 0, "turn_touched_card_ids": [],
                "pre_files": snapshot_workspace_files(resolved_cwd),
                "pre_files_ts": now_ts, "pre_files_cwd": resolved_cwd,
            })
        else:
            pre_ts = float(sess.get("pre_files_ts") or 0.0)
            if not isinstance(sess.get("pre_files"), dict) or not pre_ts or (now_ts - pre_ts) > PRE_FILES_TTL_SECONDS or str(sess.get("pre_files_cwd") or "") != resolved_cwd:
                sess["pre_files"], sess["pre_files_ts"], sess["pre_files_cwd"] = snapshot_workspace_files(resolved_cwd), now_ts, resolved_cwd
            if not isinstance(sess.get("turn_touched_card_ids"), list):
                sess["turn_touched_card_ids"] = []

        streak_strategy: Optional[str] = None
        pending_confirmation: Optional[Dict[str, Any]] = None
        is_low_conf_meta = (
            fb.get("confidence") == "low"
            and fb.get("meta_framed")
            and str(fb.get("candidate_signal") or "neutral") != "neutral"
        )
        need_fb = sess.get("feedback_applied_turn_id") != eff_turn_id and (
            is_low_conf_meta or (fb["signal"] != "neutral" and not fb["is_auto_retrospect"])
        )
        if need_fb:
            if episodes is None:
                episodes = load_episodes(resolved_cwd)
            if is_low_conf_meta:
                from datetime import timedelta
                target_ep = _find_target_episode(episodes, session_id, sess)
                if target_ep is None:
                    target_ep = next((ep for ep in reversed(episodes) if ep.get("session_id") == session_id and ep.get("state") != "CHAT_EXEMPT"), None)
                target_eid = str(target_ep.get("episode_id") or "") if target_ep is not None else ""
                if isinstance(old_pc := sess.get("pending_confirmation"), dict):
                    if (old_eid := str(old_pc.get("target_episode_id") or "").strip()) and old_eid != target_eid:
                        for ep in episodes:
                            if ep.get("episode_id") == old_eid and ep.pop("pending_confirmation", None) is not None:
                                episodes_dirty = True
                now_dt = C.now_utc()
                now_str = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                exp_str = (now_dt + timedelta(hours=PENDING_CONFIRMATION_TTL_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
                clean_note = C.redact_secrets((fb.get("clean_text") or "")[:240])
                pending_confirmation = {
                    "turn_id": eff_turn_id, "target_episode_id": target_eid,
                    "candidate_signal": str(fb.get("candidate_signal") or "neutral"),
                    "note": clean_note, "clean_text": clean_note,
                    "ts": now_str, "at": now_str, "expires_at": exp_str,
                }
                sess["pending_confirmation"] = dict(pending_confirmation)
                if target_ep is not None:
                    target_ep["pending_confirmation"] = dict(pending_confirmation)
                    episodes_dirty = True
            else:
                retagged, streak_strategy = _apply_feedback_to_latest_episode(
                    session_id=session_id, signal=fb["signal"], note=fb["clean_text"],
                    sess=sess, episodes=episodes, payload_cwd=resolved_cwd,
                )
                sess["feedback_applied_turn_id"] = eff_turn_id
                if retagged is not None:
                    episodes_dirty = True

        if episodes_dirty and episodes is not None:
            save_episodes(episodes)

        topic_tags = CL.extract_topic_tags(fb["clean_text"] or prompt)
        proj_slug = C.project_slug_from_cwd(resolved_cwd)
        cards = S.query_priors(
            fb["clean_text"] or prompt, bucket=eff_bucket, topic_tags=topic_tags,
            project_slug=proj_slug, top_k=eff_top_k, touch_stats=not fb["is_auto_retrospect"],
            already_injected={str(x) for x in (sess.get("turn_touched_card_ids") or [])},
            payload_cwd=resolved_cwd,
        )

        new_ids = [c["id"] for c in cards]
        sess["turn_touched_card_ids"] = list(dict.fromkeys(list(sess.get("turn_touched_card_ids") or []) + new_ids))
        result = {
            "session_id": session_id, "active_turn_id": eff_turn_id, "bucket": eff_bucket,
            "topic_tags": topic_tags, "project_slug": proj_slug, "restored_from_snapshot": restored,
            "pre_files_count": len(sess["pre_files"]), "feedback_signal": fb["signal"],
            "feedback_confidence": fb.get("confidence", "high"), "pending_confirmation": pending_confirmation,
            "streak_strategy": streak_strategy,
            "cards": [{"id": c["id"], "dimension": c["dimension"], "title": c["title"], "rule": c["rule"]} for c in cards],
            "injected_card_ids": new_ids, "idempotent_hit": False,
        }
        sess["preflight_done_turn_id"], sess["preflight_cache_key"], sess["preflight_cached_result"] = eff_turn_id, cache_key, result
        save_state(st)

    C.sync_snapshot(resolved_cwd)
    return result


def _record_triggered_rule_metrics(st: Dict[str, Any], matched_rids: List[str]) -> None:
    """Increment triggered_blocks counters via single-source _core.update_rule_metric_entry."""
    for rid in dict.fromkeys(matched_rids):
        C.update_rule_metric_entry(st, rid, add_triggered=1)


def run_stop_or_log(
    *, session_id: str = "default", turn_id: str = "", cwd: str = "", user_prompt: str = "",
    assistant_reply: str = "", tool_outputs: str = "", explicit_files: Optional[List[str]] = None,
    bucket: str = "", exempt_files: Sequence[str] = (), is_scheduled: bool = False,
    is_auto_retrospect: bool = False, stop_hook_active: bool = False, enforce_gate: bool = True,
) -> Dict[str, Any]:
    """Run delivery gate checks (even on 2nd-Stop deadlock) and idempotently upsert the turn episode."""
    norm_bucket_arg = C.normalize_bucket(bucket, allow_empty=True)
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    if not (C.data_dir() / "check_rules.json").exists():
        import _guards as G
        G.load_rules(cwd)

    resolved_cwd = _resolve_cwd_str(cwd)

    with C.file_lock():
        st = load_state(resolved_cwd)
        prune_expired_sessions(st)
        sess = st["sessions"].setdefault(session_id, {})
        sess["updated_at_ts"] = time.time()

        eff_turn_id = turn_id or str(sess.get("active_turn_id") or "")
        if not eff_turn_id:
            eff_turn_id = f"turn-{C.short_hash(f'{session_id}:{time.monotonic_ns()}')}"
            sess["active_turn_id"] = eff_turn_id

        diff_files = diff_workspace_files(resolved_cwd, sess)
        deliverable_files = list(dict.fromkeys(str(f) for f in (explicit_files or []) if str(f).strip()))
        deliv_set = set(deliverable_files)
        auto_detected_files = [f for f in diff_files if f not in deliv_set]
        combined_files = list(dict.fromkeys(deliverable_files + auto_detected_files))
        gate_auto_files: Sequence[str] = () if deliverable_files else diff_files

        eff_auto = is_auto_retrospect or (C.AUTO_RETROSPECT_MARKER in (user_prompt or ""))
        eff_bucket = norm_bucket_arg or CL.classify_deliverable_bucket(
            (user_prompt or "") + "\n" + (assistant_reply or ""), combined_files, is_scheduled=is_scheduled,
        )
        topic_tags = CL.extract_topic_tags((user_prompt or "") + "\n" + (assistant_reply or ""))
        proj_slug = C.project_slug_from_cwd(resolved_cwd)
        turn_state, state_reason = classify_turn_state(
            user_prompt=user_prompt, assistant_reply=assistant_reply, tool_outputs=tool_outputs,
            changed_files=combined_files, is_scheduled=is_scheduled, is_auto_retrospect=eff_auto,
        )

        cached_pref = sess.get("preflight_cached_result") if isinstance(sess.get("preflight_cached_result"), dict) else {}
        injected_ids = (
            list(dict.fromkeys(list(sess.get("turn_touched_card_ids") or []) or list(cached_pref.get("injected_card_ids") or [])))
            if sess.get("preflight_done_turn_id") == eff_turn_id
            else []
        )
        deadlock_broken = bool(stop_hook_active or int(sess.get("stop_block_count") or 0) >= 1)

        gate_result: Dict[str, Any] = {
            "blocked": False, "reasons": [], "warnings": [], "triggered_rules": [],
            "matched_rule_ids": [], "file_reports": [],
        }
        if enforce_gate and not eff_auto and (turn_state != "CHAT_EXEMPT" or combined_files):
            import _guards as G
            gate_result = G.evaluate_delivery(
                reply=assistant_reply, tool_outputs=tool_outputs, explicit_files=deliverable_files,
                auto_files=gate_auto_files, exempt_files=exempt_files, bucket=eff_bucket,
                topic_tags=topic_tags, cwd=resolved_cwd,
            )

        matched_rids = [str(r) for r in (gate_result.get("matched_rule_ids") or gate_result.get("triggered_rules") or []) if str(r)]
        if matched_rids:
            _record_triggered_rule_metrics(st, matched_rids)

        if gate_result.get("blocked") and not deadlock_broken:
            sess["stop_block_count"] = int(sess.get("stop_block_count") or 0) + 1
            save_state(st)
            C.sync_snapshot(resolved_cwd)
            return {
                "decision": "block", "reason": "\n".join(gate_result["reasons"]),
                "warnings": gate_result.get("warnings") or [], "triggered_rules": matched_rids,
                "matched_rule_ids": matched_rids, "file_reports": gate_result.get("file_reports") or [],
                "session_id": session_id, "active_turn_id": eff_turn_id, "turn_state": turn_state,
                "deadlock_broken": False, "gate_bypassed_on_deadlock": False, "deadlock_resolved_cleanly": False,
            }

        gate_bypassed_on_deadlock = deadlock_resolved_cleanly = False
        unfixed_reasons: List[str] = []
        out_warnings = list(gate_result.get("warnings") or [])
        if deadlock_broken:
            if gate_result.get("blocked"):
                gate_bypassed_on_deadlock = True
                unfixed_reasons = list(gate_result.get("reasons") or [])
                out_warnings.append(f"已達第 2 次停止保護上限強制放行，仍有未修復項目: {'; '.join(unfixed_reasons)}")
            else:
                deadlock_resolved_cleanly = True

        ep_state = "UNVERIFIED_DEADLOCK_BYPASS" if gate_bypassed_on_deadlock else turn_state
        episodes = load_episodes(resolved_cwd)
        already_logged_same_turn = sess.get("logged_turn_id") == eff_turn_id
        ep_id = f"ep-{C.short_hash(f'{session_id}:{eff_turn_id}')}"

        if ep_state != "CHAT_EXEMPT":
            prev_idx, prev_ep = next(
                ((i, e) for i, e in enumerate(episodes) if e.get("session_id") == session_id and e.get("turn_id") == eff_turn_id),
                (-1, None),
            )
            ep_record: Dict[str, Any] = {
                "episode_id": ep_id, "session_id": session_id, "turn_id": eff_turn_id, "ts": C.now_iso(),
                "session_role": "scheduled_task" if is_scheduled else "user",
                "project_slug": proj_slug, "bucket": eff_bucket, "topic_tags": topic_tags,
                "state": ep_state, "state_reason": state_reason, "files": combined_files,
                "deliverable_files": deliverable_files, "auto_detected_files": auto_detected_files,
                "prompt": C.redact_secrets((user_prompt or "")[:500]),
                "reply": C.redact_secrets((assistant_reply or "")[:1200]),
                "tool_outputs": C.redact_secrets((tool_outputs or "")[:600]),
                "injected_card_ids": injected_ids, "credited": False, "attributed_card_ids": {},
                "gate_bypassed_on_deadlock": gate_bypassed_on_deadlock, "unfixed_reasons": unfixed_reasons,
                "deadlock_resolved_cleanly": deadlock_resolved_cleanly, "feedback_undo_token": None,
                "pending_confirmation": None, "warnings": out_warnings,
            }
            if prev_ep is not None:
                if prev_ep.get("credited"): ep_record["credited"] = True
                if isinstance(prev_ep.get("attributed_card_ids"), dict): ep_record["attributed_card_ids"] = prev_ep["attributed_card_ids"]
                if prev_ep.get("feedback_undo_token") is not None: ep_record["feedback_undo_token"] = prev_ep["feedback_undo_token"]
                if prev_ep.get("pending_confirmation") is not None: ep_record["pending_confirmation"] = prev_ep["pending_confirmation"]
                if prev_ep.get("state") in ("ACCURACY_PUSHBACK", "STYLE_REWORK", "SUCCESS_EXPLICIT"): ep_record["state"] = prev_ep["state"]
                episodes[prev_idx] = ep_record
            else:
                episodes.append(ep_record)
            save_episodes(episodes)
            sess["last_episode_id"] = ep_id
        sess["logged_turn_id"] = eff_turn_id
        save_state(st)

    C.sync_snapshot(resolved_cwd)
    return {
        "decision": "allow", "deadlock_broken": deadlock_broken,
        "gate_bypassed_on_deadlock": gate_bypassed_on_deadlock,
        "deadlock_resolved_cleanly": deadlock_resolved_cleanly, "unfixed_reasons": unfixed_reasons,
        "idempotent_upsert": already_logged_same_turn, "session_id": session_id,
        "active_turn_id": eff_turn_id, "turn_state": ep_state, "state_reason": state_reason,
        "bucket": eff_bucket, "files_checked": deliverable_files if deliverable_files else combined_files,
        "deliverable_files": deliverable_files, "auto_detected_files": auto_detected_files,
        "triggered_rules": matched_rids, "matched_rule_ids": matched_rids,
        "warnings": out_warnings, "file_reports": gate_result.get("file_reports") or [],
    }


def resolve_pending_confirmation(*, action: str, session_id: str, cwd: str = "") -> Dict[str, Any]:
    """Confirm or dismiss an active unexpired pending_confirmation pinned to its target_episode_id."""
    if action not in ("confirm", "dismiss"):
        return {"ok": False, "error": f"Unsupported action: {action}"}
    C.ensure_engine_bootstrapped(); C.restore_from_snapshot_if_needed(cwd); S.ensure_seeded(cwd)

    expired_sync = False
    with C.file_lock():
        st, episodes = load_state(cwd), load_episodes(cwd)
        expired_cnt = expire_stale_pending_confirmations(st, episodes)
        sess = st["sessions"].get(session_id)
        pc = sess.get("pending_confirmation") if isinstance(sess, dict) else None
        if not isinstance(pc, dict):
            if expired_cnt > 0:
                save_episodes(episodes); save_state(st); expired_sync = True
            out_res: Dict[str, Any] = {"ok": False, "error": "No active pending_confirmation for this session (missing or expired)."}
        else:
            target_eid = str(pc.get("target_episode_id") or "").strip()
            cand_sig = str(pc.get("candidate_signal") or "neutral").strip()
            pc_note = str(pc.get("note") or pc.get("clean_text") or "").strip()
            target_ep = next((ep for ep in reversed(episodes) if ep.get("episode_id") == target_eid), None) if target_eid else _find_target_episode(episodes, session_id, sess)
            if not target_eid and target_ep is not None: target_eid = str(target_ep.get("episode_id") or "")
            sess.pop("pending_confirmation", None); sess["updated_at_ts"] = time.time()
            if target_ep is not None: target_ep.pop("pending_confirmation", None)
            if pc_turn := str(pc.get("turn_id") or "").strip():
                for ep in episodes:
                    if ep.get("session_id") == session_id and isinstance(ep.get("pending_confirmation"), dict) and ep["pending_confirmation"].get("turn_id") == pc_turn:
                        ep.pop("pending_confirmation", None)
            if action == "dismiss":
                out_res = {"ok": True, "action": "dismiss", "session_id": session_id, "target_episode_id": target_eid, "dismissed_signal": pc.get("candidate_signal")}
            else:
                applied_ep, streak_strategy = _apply_feedback_to_latest_episode(
                    session_id=session_id, signal=cand_sig, note=pc_note, sess=sess, episodes=episodes, target_episode_id=target_eid, payload_cwd=cwd,
                )
                if applied_ep is not None and not target_eid: target_eid = str(applied_ep.get("episode_id") or "")
                out_res = {
                    "ok": True, "action": "confirm", "session_id": session_id, "applied_signal": cand_sig,
                    "target_episode_id": target_eid, "episode_id": applied_ep.get("episode_id") if applied_ep else (target_eid or None),
                    "streak_strategy": streak_strategy,
                }
            save_episodes(episodes); save_state(st)

    if out_res.get("ok") or expired_sync: C.sync_snapshot(cwd)
    return out_res


def record_explicit_feedback(
    *, session_id: str = "default", signal: str, note: str = "",
    card_id: str = "", episode_id: str = "", cwd: str = "",
) -> Dict[str, Any]:
    if signal == "undo":
        return undo_feedback(session_id=session_id, episode_id=episode_id, cwd=cwd)
    if signal in ("confirm", "dismiss"):
        return resolve_pending_confirmation(action=signal, session_id=session_id, cwd=cwd)

    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)

    with C.file_lock():
        st = load_state(cwd)
        prune_expired_sessions(st)
        sess = st["sessions"].setdefault(session_id, {})
        sess["updated_at_ts"] = time.time()
        episodes = load_episodes(cwd)

        extra_deltas: List[Dict[str, Any]] = []
        already_ids: Set[str] = set()
        if card_id:
            before = _snapshot_cards_by_id(cwd).get(card_id)
            if signal in ("accuracy_pushback", "style_rework"):
                upd = S.record_card_recurrence(card_id, signal, payload_cwd=cwd)
                already_ids.add(card_id)
                if upd is not None and before is not None:
                    extra_deltas.append(_make_card_delta(card_id, "recurred_despite_injection", before))
            elif signal == "explicit_satisfaction":
                prev_passed = list((before.get("stats") or {}).get("passed_cids") or []) if before else []
                upd = S.record_card_pass_and_maybe_promote(card_id, session_id, explicit=True, payload_cwd=cwd)
                already_ids.add(card_id)
                if upd is not None and before is not None:
                    extra_deltas.append(_make_card_delta(card_id, "prevented_or_passed", before, session_id if session_id not in prev_passed else ""))

        ep, strategy = _apply_feedback_to_latest_episode(
            session_id=session_id, signal=signal, note=note, sess=sess, episodes=episodes,
            episode_id=episode_id, already_credited_ids=already_ids, extra_card_deltas=extra_deltas, payload_cwd=cwd,
        )
        if ep is not None:
            save_episodes(episodes)
        save_state(st)

    C.sync_snapshot(cwd)
    return {"ok": True, "signal": signal, "episode_id": ep.get("episode_id") if ep else None, "streak_strategy": strategy}


# ---------------------------------------------------------------------------
# PEP 562 Backward-Compatible Lazy Forwarding Shims
# ---------------------------------------------------------------------------

_LAZY_MODULE_MAP: Dict[str, str] = {
    **{k: "_proposals" for k in (
        "proposals_path", "load_proposals", "save_proposals", "settle_pending_episodes",
        "run_retrospect", "list_proposals", "proposals_report", "approve_proposal",
        "reject_proposal", "record_false_block", "compute_proposal_metrics",
        "synthesize_guard_proposal", "_extract_trigger_phrases", "_choose_merge_survivor",
    )},
    **{k: "_bundle" for k in ("MAX_BUNDLE_ZIP_MEMBER_BYTES", "FIXED_ZIP_DT", "_canonical_sha256", "export_bundle", "import_bundle")},
    **{k: "_audit" for k in ("audit_system", "run_selftest")},
}


def __getattr__(name: str) -> Any:
    mod_name = _LAZY_MODULE_MAP.get(name)
    if mod_name is not None:
        mod = __import__(mod_name)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
