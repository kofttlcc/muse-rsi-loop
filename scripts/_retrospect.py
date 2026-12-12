"""3-State Turn Ledger, Pre-Files Diff, Dual-Track Idempotency, Deadlock Breaker, Bundles, Proposals & Audit."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import time
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import _core as C
import _guards as G
import _store as S

PRE_FILES_TTL_SECONDS = 4 * 3600
MAX_ACTIVE_EPISODES = 500
MAX_ARCHIVE_EPISODES = 2000
SESSION_TTL_SECONDS = 14 * 86400
MAX_BUNDLE_ZIP_MEMBER_BYTES = 16 * 1024 * 1024
MAX_SCAN_ENTRIES = 5000
FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)

UNSETTLED_STATES = frozenset({
    "PENDING_24H",
    "IN_CHAT_OBSERVATION",
    "UNVERIFIED_DEADLOCK_BYPASS",
})


def state_path() -> Path:
    return C.data_dir() / "retrospect_state.json"


def episodes_path() -> Path:
    return C.data_dir() / "episodes.jsonl"


def episodes_archive_path() -> Path:
    return C.data_dir() / "episodes.archive.jsonl"


def proposals_path() -> Path:
    return C.data_dir() / "pending_proposals.json"


def _default_state() -> Dict[str, Any]:
    return {
        "schema_version": C.SCHEMA_VERSION,
        "version": C.VERSION,
        "updated_at": C.now_iso(),
        "last_retrospect_at": "",
        "last_retrospect_auto": False,
        "last_recovery_warning": "",
        "sessions": {},
    }


def _normalize_loaded_state(raw: Dict[str, Any]) -> Dict[str, Any]:
    st = _default_state()
    st.update(raw)
    st["schema_version"] = C.SCHEMA_VERSION
    st["version"] = C.VERSION
    st["last_retrospect_at"] = str(st.get("last_retrospect_at") or "")
    st["last_retrospect_auto"] = bool(st.get("last_retrospect_auto", False))
    st["last_recovery_warning"] = str(st.get("last_recovery_warning") or "")
    sessions = st.get("sessions") if isinstance(st.get("sessions"), dict) else {}
    now_ts = time.time()
    norm_sessions: Dict[str, Dict[str, Any]] = {}
    for sid, sdata in sessions.items():
        if not isinstance(sdata, dict):
            continue
        entry = dict(sdata)
        if "updated_at_ts" not in entry:
            pre_ts = float(entry.get("pre_files_ts") or 0.0)
            entry["updated_at_ts"] = pre_ts if pre_ts > 0.0 else now_ts
        norm_sessions[str(sid)] = entry
    st["sessions"] = norm_sessions
    return st


def prune_expired_sessions(st: Dict[str, Any], now_epoch: Optional[float] = None) -> int:
    """Remove inactive sessions whose updated_at_ts (fallback pre_files_ts) exceeds 14d TTL."""
    sessions = st.get("sessions")
    if not isinstance(sessions, dict):
        return 0
    now_ts = now_epoch if now_epoch is not None else time.time()
    to_remove: List[str] = []
    for sid, sess in sessions.items():
        if not isinstance(sess, dict):
            to_remove.append(str(sid))
            continue
        has_ts = ("updated_at_ts" in sess) or ("pre_files_ts" in sess)
        if not has_ts:
            continue
        ts_val = float(sess.get("updated_at_ts") if sess.get("updated_at_ts") is not None else (sess.get("pre_files_ts") or 0.0))
        if (now_ts - ts_val) > SESSION_TTL_SECONDS:
            to_remove.append(str(sid))
    for sid in to_remove:
        sessions.pop(sid, None)
    return len(to_remove)


def load_state(payload_cwd: str = "") -> Dict[str, Any]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = state_path()
    with C.file_lock():
        st, status = C.load_json_strict(p, None)
        if status == "corrupt" or (
            status == "ok" and (not isinstance(st, dict) or not isinstance(st.get("sessions"), dict))
        ):
            C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"retrospect_state"})
            st, status = C.load_json_strict(p, None)
        if status == "ok" and isinstance(st, dict) and isinstance(st.get("sessions"), dict):
            return _normalize_loaded_state(st)
        return _default_state()


def save_state(st: Dict[str, Any]) -> None:
    out = dict(st) if isinstance(st, dict) else _default_state()
    out["schema_version"] = C.SCHEMA_VERSION
    out["version"] = C.VERSION
    out["updated_at"] = C.now_iso()
    out.setdefault("last_retrospect_at", "")
    out.setdefault("last_retrospect_auto", False)
    out.setdefault("last_recovery_warning", "")
    if not isinstance(out.get("sessions"), dict):
        out["sessions"] = {}
    C.atomic_write_json(state_path(), out, mode=0o600)


def load_episodes(payload_cwd: str = "") -> List[Dict[str, Any]]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = episodes_path()
    rows, status = C._read_jsonl_strict(p)
    if status == "corrupt":
        C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"episodes"})
        rows, status = C._read_jsonl_strict(p)
    return rows


def _append_episodes_archive(overflow_rows: List[Dict[str, Any]]) -> None:
    if not overflow_rows:
        return
    arch_p = episodes_archive_path()
    existing_lines: List[str] = []
    try:
        if arch_p.is_file():
            existing_lines = [
                ln.strip()
                for ln in arch_p.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
    except OSError:
        existing_lines = []
    new_lines = [
        json.dumps(C.redact_json_leaves(r), ensure_ascii=False)
        for r in overflow_rows
        if isinstance(r, dict)
    ]
    combined = (existing_lines + new_lines)[-MAX_ARCHIVE_EPISODES:]
    content = ("\n".join(combined) + "\n") if combined else ""
    C.atomic_write_text(arch_p, content, mode=0o600)


def save_episodes(rows: List[Dict[str, Any]]) -> None:
    """Persist active episodes up to MAX_ACTIVE_EPISODES, rolling older settled episodes to archive."""
    clean_rows = [r for r in (rows or []) if isinstance(r, dict)]
    if len(clean_rows) <= MAX_ACTIVE_EPISODES:
        kept = clean_rows
        overflow: List[Dict[str, Any]] = []
    else:
        unsettled = [r for r in clean_rows if r.get("state") in UNSETTLED_STATES]
        settled = [r for r in clean_rows if r.get("state") not in UNSETTLED_STATES]
        slots_for_settled = max(0, MAX_ACTIVE_EPISODES - len(unsettled))
        kept_settled = settled[-slots_for_settled:] if slots_for_settled > 0 else []
        overflow = settled[: len(settled) - len(kept_settled)]
        kept_ids = {id(r) for r in unsettled} | {id(r) for r in kept_settled}
        kept = [r for r in clean_rows if id(r) in kept_ids]

    if overflow:
        _append_episodes_archive(overflow)

    redacted_lines = [
        json.dumps(C.redact_json_leaves(r), ensure_ascii=False)
        for r in kept
    ]
    content = ("\n".join(redacted_lines) + "\n") if redacted_lines else ""
    C.atomic_write_text(episodes_path(), content, mode=0o600)


# ---------------------------------------------------------------------------
# Configurable-Depth Pre-Files Fingerprint Snapshot & Diff (4h TTL)
# ---------------------------------------------------------------------------

def _resolve_scan_depth(max_depth: Optional[int], cfg: Dict[str, Any]) -> int:
    if max_depth is not None:
        return max(1, int(max_depth))
    env_d = os.environ.get("MUSE_RSI_SCAN_DEPTH", "").strip()
    if env_d:
        try:
            return max(1, int(env_d))
        except ValueError:
            pass
    try:
        return max(1, int(cfg.get("scan_depth") or 4))
    except (TypeError, ValueError):
        return 4


def snapshot_workspace_files(
    cwd: str,
    *,
    max_depth: Optional[int] = None,
    extra_excludes: Sequence[str] = (),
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
    scanned_entries = 0
    stack: List[Tuple[Path, str, int]] = [(base, "", 0)]

    while stack and scanned_entries < MAX_SCAN_ENTRIES:
        cur_dir, rel_prefix, cur_depth = stack.pop()
        try:
            entries = sorted(cur_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue

        subdirs: List[Tuple[Path, str, int]] = []
        for entry in entries:
            if scanned_entries >= MAX_SCAN_ENTRIES:
                break
            name = entry.name
            if name.startswith(".") or name in excludes or entry.is_symlink():
                continue
            scanned_entries += 1
            rel = name if not rel_prefix else f"{rel_prefix}/{name}"
            try:
                if entry.is_file():
                    if entry.suffix.lower() in C.DELIVERABLE_EXTENSIONS:
                        st = entry.stat()
                        out[rel] = [int(st.st_mtime_ns), int(st.st_size)]
                elif entry.is_dir() and (cur_depth + 1) < eff_depth:
                    subdirs.append((entry, rel, cur_depth + 1))
            except OSError:
                continue

        for sub in reversed(subdirs):
            stack.append(sub)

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
    changed: List[str] = []
    for rel, fp in cur_files.items():
        if rel not in pre_files or pre_files[rel] != fp:
            changed.append(str(Path(resolved_cwd) / rel))
    return sorted(changed)


# ---------------------------------------------------------------------------
# 3-State Turn Classifier
# ---------------------------------------------------------------------------

def classify_turn_state(
    *,
    user_prompt: str,
    assistant_reply: str,
    tool_outputs: str,
    changed_files: List[str],
    is_scheduled: bool,
    is_auto_retrospect: bool,
) -> Tuple[str, str]:
    """Classify turn into CHAT_EXEMPT / IN_CHAT_OBSERVATION / PENDING_24H."""
    if is_auto_retrospect:
        return "CHAT_EXEMPT", "auto_retrospect"

    if changed_files or is_scheduled:
        return "PENDING_24H", "deliverable_or_scheduled"

    alert_hit = C.has_external_alert(tool_outputs) or C.has_external_alert(assistant_reply)
    claim_hit = C.has_completeness_claim(assistant_reply)
    if alert_hit or claim_hit:
        return "IN_CHAT_OBSERVATION", "mandatory_non_exempt_alert_or_claim"

    if len((assistant_reply or "").strip()) >= 160:
        return "IN_CHAT_OBSERVATION", "substantive_in_chat_analysis"

    return "CHAT_EXEMPT", "brief_chat"


# ---------------------------------------------------------------------------
# Feedback Attribution, Dedup & Atomic Single-Use Undo (P1-2, HIGH-4)
# ---------------------------------------------------------------------------

def _snapshot_cards_by_id(payload_cwd: str = "") -> Dict[str, Dict[str, Any]]:
    db = S.load_db(payload_cwd)
    return {str(c.get("id") or ""): c for c in (db.get("cards") or []) if isinstance(c, dict)}


def _apply_feedback_to_latest_episode(
    *,
    session_id: str,
    signal: str,
    note: str,
    sess: Dict[str, Any],
    episodes: List[Dict[str, Any]],
    episode_id: str = "",
    already_credited_ids: Optional[Set[str]] = None,
    extra_card_deltas: Optional[List[Dict[str, Any]]] = None,
    payload_cwd: str = "",
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if signal not in ("accuracy_pushback", "style_rework", "explicit_satisfaction"):
        return None, None

    target_ep: Optional[Dict[str, Any]] = None
    if episode_id:
        for ep in reversed(episodes):
            if ep.get("episode_id") == episode_id:
                target_ep = ep
                break
    else:
        last_eid = str(sess.get("last_episode_id") or "")
        if last_eid:
            for ep in reversed(episodes):
                if ep.get("episode_id") == last_eid:
                    target_ep = ep
                    break
        if target_ep is None:
            for ep in reversed(episodes):
                if ep.get("session_id") == session_id and ep.get("state") in (
                    "PENDING_24H",
                    "IN_CHAT_OBSERVATION",
                    "UNVERIFIED_DEADLOCK_BYPASS",
                    "SUCCESS_IMPLICIT_24H",
                ):
                    target_ep = ep
                    break

    prev_acc_streak = int(sess.get("accuracy_streak") or 0)
    prev_sty_streak = int(sess.get("style_streak") or 0)

    streak_strategy: Optional[str] = None
    if signal == "accuracy_pushback":
        sess["accuracy_streak"] = prev_acc_streak + 1
        sess["style_streak"] = 0
        if sess["accuracy_streak"] >= 2:
            streak_strategy = (
                "【連續準確度退件破局策略】請先重新核對一手原始來源與時間戳，"
                "明確拆列「已核實事實」與「未核實／無法取得清單」，確認無誤後再產出正文。"
            )
    elif signal == "style_rework":
        sess["style_streak"] = prev_sty_streak + 1
        sess["accuracy_streak"] = 0
        if sess["style_streak"] >= 2:
            streak_strategy = (
                "【連續版式風格退件破局策略】請先輸出精簡結構大綱或單頁版式草稿與視覺層級確認，"
                "待確認滿意後再展開全份成品。"
            )
    elif signal == "explicit_satisfaction":
        sess["accuracy_streak"] = 0
        sess["style_streak"] = 0

    if target_ep is None:
        return None, streak_strategy

    prev_state = str(target_ep.get("state") or "")
    prev_credited = bool(target_ep.get("credited", False))
    prev_feedback_note = str(target_ep.get("feedback_note") or "")
    raw_attr = target_ep.get("attributed_card_ids")
    prev_attributed: Dict[str, List[str]] = (
        {str(k): list(v) for k, v in raw_attr.items() if isinstance(v, list)}
        if isinstance(raw_attr, dict)
        else {}
    )
    ep_attr = target_ep.setdefault("attributed_card_ids", {})
    if not isinstance(ep_attr, dict):
        ep_attr = {}
        target_ep["attributed_card_ids"] = ep_attr

    already_for_sig = set(ep_attr.get(signal) or []) | set(already_credited_ids or ())
    for cid_extra in (already_credited_ids or ()):
        sig_list = ep_attr.setdefault(signal, [])
        if cid_extra not in sig_list:
            sig_list.append(cid_extra)

    card_deltas: List[Dict[str, Any]] = list(extra_card_deltas or [])
    created_probation_card_id = ""
    merged_probation_snapshot: Optional[Dict[str, Any]] = None

    cards_before = _snapshot_cards_by_id(payload_cwd)
    target_eid = str(target_ep.get("episode_id") or "")

    if signal in ("accuracy_pushback", "style_rework"):
        target_ep["state"] = "ACCURACY_PUSHBACK" if signal == "accuracy_pushback" else "STYLE_REWORK"
        target_ep["feedback_note"] = C.redact_secrets((note or "")[:300])

        for cid in target_ep.get("injected_card_ids") or []:
            if cid in already_for_sig:
                continue
            before = cards_before.get(cid)
            updated = S.record_card_recurrence(cid, signal, payload_cwd=payload_cwd)
            if updated is not None and before is not None:
                sig_list = ep_attr.setdefault(signal, [])
                if cid not in sig_list:
                    sig_list.append(cid)
                already_for_sig.add(cid)
                card_deltas.append({
                    "id": cid,
                    "field": "recurred_despite_injection",
                    "delta": 1,
                    "prev_status": str(before.get("status") or "active"),
                    "prev_needs_escalation": bool(before.get("needs_escalation", False)),
                })

        undo_meta: Dict[str, Any] = {}
        S.create_probation_card_from_feedback(
            feedback_signal=signal,
            note=note,
            bucket=str(target_ep.get("bucket") or ("research_report" if signal == "accuracy_pushback" else "presentation")),
            topic_tags=list(target_ep.get("topic_tags") or []) if signal == "accuracy_pushback" else [],
            project_slug=str(target_ep.get("project_slug") or ""),
            episode_id=target_eid,
            undo_meta_out=undo_meta,
            payload_cwd=payload_cwd,
        )
        if undo_meta.get("action") == "created":
            created_probation_card_id = str(undo_meta.get("created_probation_card_id") or "")
        elif undo_meta.get("action") == "merged" and isinstance(undo_meta.get("merged_probation_snapshot"), dict):
            merged_probation_snapshot = undo_meta["merged_probation_snapshot"]

    elif signal == "explicit_satisfaction":
        if not target_ep.get("credited") and target_ep.get("state") != "UNVERIFIED_DEADLOCK_BYPASS":
            target_ep["state"] = "SUCCESS_EXPLICIT"
            target_ep["credited"] = True
            ep_role = str(target_ep.get("session_role") or "user")
            ep_bucket = C.normalize_bucket(str(target_ep.get("bucket") or "daily_proposal"), allow_empty=True) or "daily_proposal"
            credit_key = f"scheduled:{ep_bucket}" if ep_role == "scheduled_task" else str(session_id or "default")

            for cid in target_ep.get("injected_card_ids") or []:
                if cid in already_for_sig:
                    continue
                before = cards_before.get(cid)
                prev_passed = list((before.get("stats") or {}).get("passed_cids") or []) if before else []
                updated = S.record_card_pass_and_maybe_promote(
                    cid,
                    session_id,
                    explicit=True,
                    session_role=ep_role,
                    bucket=ep_bucket,
                    payload_cwd=payload_cwd,
                )
                if updated is not None and before is not None:
                    sig_list = ep_attr.setdefault(signal, [])
                    if cid not in sig_list:
                        sig_list.append(cid)
                    already_for_sig.add(cid)
                    card_deltas.append({
                        "id": cid,
                        "field": "prevented_or_passed",
                        "delta": 1,
                        "prev_status": str(before.get("status") or "active"),
                        "prev_needs_escalation": bool(before.get("needs_escalation", False)),
                        "prev_expires_at": str(before.get("expires_at") or ""),
                        "added_passed_cid": credit_key if credit_key not in prev_passed else "",
                    })

    target_ep["feedback_undo_token"] = {
        "signal": signal,
        "prev_state": prev_state,
        "prev_credited": prev_credited,
        "prev_feedback_note": prev_feedback_note,
        "prev_attributed_card_ids": prev_attributed,
        "prev_accuracy_streak": prev_acc_streak,
        "prev_style_streak": prev_sty_streak,
        "card_deltas": card_deltas,
        "created_probation_card_id": created_probation_card_id,
        "merged_probation_snapshot": merged_probation_snapshot,
    }
    return target_ep, streak_strategy


def undo_feedback(
    *,
    session_id: str = "",
    episode_id: str = "",
    cwd: str = "",
) -> Dict[str, Any]:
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
            for ep in reversed(episodes):
                if ep.get("episode_id") == episode_id:
                    target_ep = ep
                    break
        else:
            if eff_sid:
                sess_hint = st["sessions"].get(eff_sid) or {}
                last_eid = str(sess_hint.get("last_episode_id") or "")
                if last_eid:
                    for ep in reversed(episodes):
                        if ep.get("episode_id") == last_eid and isinstance(ep.get("feedback_undo_token"), dict):
                            target_ep = ep
                            break
            if target_ep is None:
                for ep in reversed(episodes):
                    if eff_sid and ep.get("session_id") != eff_sid:
                        continue
                    if isinstance(ep.get("feedback_undo_token"), dict):
                        target_ep = ep
                        break

        if target_ep is None or not isinstance(target_ep.get("feedback_undo_token"), dict):
            return {"ok": False, "error": "No undo token available"}

        token = target_ep["feedback_undo_token"]
        target_ep["feedback_undo_token"] = None

        target_ep["state"] = str(token.get("prev_state") or "PENDING_24H")
        target_ep["credited"] = bool(token.get("prev_credited", False))
        target_ep["feedback_note"] = str(token.get("prev_feedback_note") or "")
        prev_attr = token.get("prev_attributed_card_ids")
        target_ep["attributed_card_ids"] = (
            {str(k): list(v) for k, v in prev_attr.items() if isinstance(v, list)}
            if isinstance(prev_attr, dict)
            else {}
        )

        ep_sid = str(target_ep.get("session_id") or eff_sid or "default")
        sess = st["sessions"].setdefault(ep_sid, {})
        sess["accuracy_streak"] = int(token.get("prev_accuracy_streak") or 0)
        sess["style_streak"] = int(token.get("prev_style_streak") or 0)
        sess["updated_at_ts"] = time.time()

        db = S.load_db(cwd)
        card_map = {c["id"]: c for c in db["cards"]}
        db_changed = False

        for delta in (token.get("card_deltas") or []):
            if not isinstance(delta, dict):
                continue
            cid = str(delta.get("id") or "")
            card = card_map.get(cid)
            if card is None:
                continue
            field = str(delta.get("field") or "")
            dval = int(delta.get("delta") or 1)
            st_c = card["stats"]
            if field in ("recurred_despite_injection", "prevented_or_passed"):
                st_c[field] = max(0, int(st_c.get(field) or 0) - dval)
            added_cid = str(delta.get("added_passed_cid") or "")
            if added_cid:
                st_c["passed_cids"] = [x for x in (st_c.get("passed_cids") or []) if x != added_cid]
            if "prev_status" in delta:
                card["status"] = str(delta["prev_status"])
            if "prev_expires_at" in delta:
                card["expires_at"] = str(delta["prev_expires_at"])
            delta_rec = max(0, int(st_c.get("recurred_despite_injection") or 0) - int(st_c.get("baseline_recurrences") or 0))
            card["needs_escalation"] = bool(
                card.get("dimension") in ("FACT", "TOPIC")
                and not card.get("non_guardable")
                and delta_rec >= 2
            )
            db_changed = True

        merged_snap = token.get("merged_probation_snapshot")
        if isinstance(merged_snap, dict):
            mid = str(merged_snap.get("id") or "")
            mcard = card_map.get(mid)
            if mcard is not None:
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
            if len(db["cards"]) != before_len:
                db_changed = True

        if db_changed:
            S.save_db(db)
        save_episodes(episodes)
        save_state(st)

    C.sync_snapshot(cwd)
    return {
        "ok": True,
        "undone_episode_id": target_ep.get("episode_id"),
        "restored_state": target_ep.get("state"),
        "created_probation_card_removed": created_id or None,
    }


# ---------------------------------------------------------------------------
# Idempotent Preflight & Stop/Log Entrypoints
# ---------------------------------------------------------------------------

def run_preflight(
    *,
    session_id: str = "default",
    turn_id: str = "",
    cwd: str = "",
    prompt: str = "",
    bucket: str = "",
    top_k: int = 3,
) -> Dict[str, Any]:
    """Run idempotent preflight: settle due 24h episodes, snapshot pre_files, recall Top-K cards."""
    norm_bucket_arg = C.normalize_bucket(bucket, allow_empty=True)

    C.ensure_engine_bootstrapped()
    restored = C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    G.load_rules(cwd)

    settle_pending_episodes(cwd)

    eff_cwd = cwd or os.getcwd()
    try:
        resolved_cwd = str(Path(eff_cwd).expanduser().resolve())
    except Exception:
        resolved_cwd = str(eff_cwd)

    prompt_sig = C.short_hash((prompt or "").strip()[:400])
    fb = C.classify_user_feedback(prompt)
    eff_bucket = norm_bucket_arg or C.classify_deliverable_bucket(fb["clean_text"] or prompt)
    eff_top_k = max(1, int(top_k or 3))

    with C.file_lock():
        st = load_state(resolved_cwd)
        prune_expired_sessions(st)
        sessions = st["sessions"]
        sess = sessions.setdefault(session_id, {})
        sess["updated_at_ts"] = time.time()

        if turn_id:
            eff_turn_id = turn_id
        elif (
            sess.get("active_turn_id")
            and sess.get("active_turn_prompt_sig") == prompt_sig
            and sess.get("logged_turn_id") != sess.get("active_turn_id")
        ):
            eff_turn_id = str(sess["active_turn_id"])
        else:
            eff_turn_id = f"turn-{C.short_hash(f'{session_id}:{time.monotonic_ns()}:{prompt_sig}')}"

        cache_key = f"{eff_turn_id}:{eff_bucket}:{eff_top_k}"

        if (
            sess.get("preflight_done_turn_id") == eff_turn_id
            and sess.get("preflight_cache_key") == cache_key
            and isinstance(sess.get("preflight_cached_result"), dict)
        ):
            cached = dict(sess["preflight_cached_result"])
            cached["idempotent_hit"] = True
            save_state(st)
            return cached

        same_turn = (sess.get("active_turn_id") == eff_turn_id)
        now_ts = time.time()
        if not same_turn:
            sess["active_turn_id"] = eff_turn_id
            sess["active_turn_prompt_sig"] = prompt_sig
            sess["stop_block_count"] = 0
            sess["turn_touched_card_ids"] = []
            sess["pre_files"] = snapshot_workspace_files(resolved_cwd)
            sess["pre_files_ts"] = now_ts
            sess["pre_files_cwd"] = resolved_cwd
        else:
            pre_ts = float(sess.get("pre_files_ts") or 0.0)
            pre_cwd = str(sess.get("pre_files_cwd") or "")
            if (
                not isinstance(sess.get("pre_files"), dict)
                or not pre_ts
                or (now_ts - pre_ts) > PRE_FILES_TTL_SECONDS
                or pre_cwd != resolved_cwd
            ):
                sess["pre_files"] = snapshot_workspace_files(resolved_cwd)
                sess["pre_files_ts"] = now_ts
                sess["pre_files_cwd"] = resolved_cwd
            if not isinstance(sess.get("turn_touched_card_ids"), list):
                sess["turn_touched_card_ids"] = []

        episodes = load_episodes(resolved_cwd)
        streak_strategy: Optional[str] = None
        pending_confirmation: Optional[Dict[str, Any]] = None

        if sess.get("feedback_applied_turn_id") != eff_turn_id:
            if fb.get("confidence") == "low" and fb.get("meta_framed"):
                pending_confirmation = {
                    "turn_id": eff_turn_id,
                    "candidate_signal": str(fb.get("candidate_signal") or "neutral"),
                    "clean_text": C.redact_secrets((fb.get("clean_text") or "")[:240]),
                    "at": C.now_iso(),
                }
                sess["pending_confirmation"] = pending_confirmation
                last_eid = str(sess.get("last_episode_id") or "")
                target_ep = None
                for ep in reversed(episodes):
                    if last_eid and ep.get("episode_id") == last_eid:
                        target_ep = ep
                        break
                    if ep.get("session_id") == session_id and ep.get("state") != "CHAT_EXEMPT":
                        target_ep = ep
                        break
                if target_ep is not None:
                    target_ep["pending_confirmation"] = pending_confirmation
                    save_episodes(episodes)
            elif fb["signal"] != "neutral" and not fb["is_auto_retrospect"]:
                retagged, streak_strategy = _apply_feedback_to_latest_episode(
                    session_id=session_id,
                    signal=fb["signal"],
                    note=fb["clean_text"],
                    sess=sess,
                    episodes=episodes,
                    payload_cwd=resolved_cwd,
                )
                sess["feedback_applied_turn_id"] = eff_turn_id
                if retagged is not None:
                    save_episodes(episodes)

        topic_tags = C.extract_topic_tags(fb["clean_text"] or prompt)
        proj_slug = C.project_slug_from_cwd(resolved_cwd)
        already_touched = set(str(x) for x in (sess.get("turn_touched_card_ids") or []))

        cards = S.query_priors(
            fb["clean_text"] or prompt,
            bucket=eff_bucket,
            topic_tags=topic_tags,
            project_slug=proj_slug,
            top_k=eff_top_k,
            touch_stats=not fb["is_auto_retrospect"],
            already_injected=already_touched,
            payload_cwd=resolved_cwd,
        )

        new_ids = [c["id"] for c in cards]
        sess["turn_touched_card_ids"] = list(
            dict.fromkeys(list(sess.get("turn_touched_card_ids") or []) + new_ids)
        )

        result = {
            "session_id": session_id,
            "active_turn_id": eff_turn_id,
            "bucket": eff_bucket,
            "topic_tags": topic_tags,
            "project_slug": proj_slug,
            "restored_from_snapshot": restored,
            "pre_files_count": len(sess["pre_files"]),
            "feedback_signal": fb["signal"],
            "feedback_confidence": fb.get("confidence", "high"),
            "pending_confirmation": pending_confirmation,
            "streak_strategy": streak_strategy,
            "cards": [
                {
                    "id": c["id"],
                    "dimension": c["dimension"],
                    "title": c["title"],
                    "rule": c["rule"],
                }
                for c in cards
            ],
            "injected_card_ids": new_ids,
            "idempotent_hit": False,
        }
        sess["preflight_done_turn_id"] = eff_turn_id
        sess["preflight_cache_key"] = cache_key
        sess["preflight_cached_result"] = result
        save_state(st)

    C.sync_snapshot(resolved_cwd)
    return result


def run_stop_or_log(
    *,
    session_id: str = "default",
    turn_id: str = "",
    cwd: str = "",
    user_prompt: str = "",
    assistant_reply: str = "",
    tool_outputs: str = "",
    explicit_files: Optional[List[str]] = None,
    bucket: str = "",
    exempt_files: Sequence[str] = (),
    is_scheduled: bool = False,
    is_auto_retrospect: bool = False,
    stop_hook_active: bool = False,
    enforce_gate: bool = True,
) -> Dict[str, Any]:
    """Run delivery gate checks (even on 2nd-Stop deadlock) and idempotently upsert the turn episode."""
    norm_bucket_arg = C.normalize_bucket(bucket, allow_empty=True)

    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    G.load_rules(cwd)

    eff_cwd = cwd or os.getcwd()
    try:
        resolved_cwd = str(Path(eff_cwd).expanduser().resolve())
    except Exception:
        resolved_cwd = str(eff_cwd)

    with C.file_lock():
        st = load_state(resolved_cwd)
        prune_expired_sessions(st)
        sessions = st["sessions"]
        sess = sessions.setdefault(session_id, {})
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
        eff_bucket = norm_bucket_arg or C.classify_deliverable_bucket(
            (user_prompt or "") + "\n" + (assistant_reply or ""),
            combined_files,
            is_scheduled=is_scheduled,
        )
        topic_tags = C.extract_topic_tags((user_prompt or "") + "\n" + (assistant_reply or ""))
        proj_slug = C.project_slug_from_cwd(resolved_cwd)

        turn_state, state_reason = classify_turn_state(
            user_prompt=user_prompt,
            assistant_reply=assistant_reply,
            tool_outputs=tool_outputs,
            changed_files=combined_files,
            is_scheduled=is_scheduled,
            is_auto_retrospect=eff_auto,
        )

        cached_pref = sess.get("preflight_cached_result") if isinstance(sess.get("preflight_cached_result"), dict) else {}
        if sess.get("preflight_done_turn_id") == eff_turn_id:
            injected_ids = list(
                dict.fromkeys(
                    list(sess.get("turn_touched_card_ids") or [])
                    or list(cached_pref.get("injected_card_ids") or [])
                )
            )
        else:
            injected_ids = []

        deadlock_broken = bool(stop_hook_active or int(sess.get("stop_block_count") or 0) >= 1)

        gate_result: Dict[str, Any] = {
            "blocked": False,
            "reasons": [],
            "warnings": [],
            "triggered_rules": [],
            "file_reports": [],
        }
        if enforce_gate and not eff_auto:
            if turn_state != "CHAT_EXEMPT" or combined_files:
                gate_result = G.evaluate_delivery(
                    reply=assistant_reply,
                    tool_outputs=tool_outputs,
                    explicit_files=deliverable_files,
                    auto_files=gate_auto_files,
                    exempt_files=exempt_files,
                    bucket=eff_bucket,
                    topic_tags=topic_tags,
                    cwd=resolved_cwd,
                )

        if gate_result.get("blocked") and not deadlock_broken:
            sess["stop_block_count"] = int(sess.get("stop_block_count") or 0) + 1
            save_state(st)
            C.sync_snapshot(resolved_cwd)
            return {
                "decision": "block",
                "reason": "\n".join(gate_result["reasons"]),
                "warnings": gate_result.get("warnings") or [],
                "file_reports": gate_result.get("file_reports") or [],
                "session_id": session_id,
                "active_turn_id": eff_turn_id,
                "turn_state": turn_state,
                "deadlock_broken": False,
                "gate_bypassed_on_deadlock": False,
                "deadlock_resolved_cleanly": False,
            }

        gate_bypassed_on_deadlock = False
        deadlock_resolved_cleanly = False
        unfixed_reasons: List[str] = []
        out_warnings = list(gate_result.get("warnings") or [])

        if deadlock_broken:
            if gate_result.get("blocked"):
                gate_bypassed_on_deadlock = True
                unfixed_reasons = list(gate_result.get("reasons") or [])
                out_warnings.append(
                    f"已達第 2 次停止保護上限強制放行，仍有未修復項目: {'; '.join(unfixed_reasons)}"
                )
            else:
                deadlock_resolved_cleanly = True

        ep_state = "UNVERIFIED_DEADLOCK_BYPASS" if gate_bypassed_on_deadlock else turn_state

        episodes = load_episodes(resolved_cwd)
        already_logged_same_turn = (sess.get("logged_turn_id") == eff_turn_id)
        ep_id = f"ep-{C.short_hash(f'{session_id}:{eff_turn_id}')}"

        if ep_state != "CHAT_EXEMPT":
            prev_ep: Optional[Dict[str, Any]] = None
            prev_idx = -1
            for idx, existing in enumerate(episodes):
                if existing.get("session_id") == session_id and existing.get("turn_id") == eff_turn_id:
                    prev_ep = existing
                    prev_idx = idx
                    break

            ep_record: Dict[str, Any] = {
                "episode_id": ep_id,
                "session_id": session_id,
                "turn_id": eff_turn_id,
                "ts": C.now_iso(),
                "session_role": "scheduled_task" if is_scheduled else "user",
                "project_slug": proj_slug,
                "bucket": eff_bucket,
                "topic_tags": topic_tags,
                "state": ep_state,
                "state_reason": state_reason,
                "files": combined_files,
                "deliverable_files": deliverable_files,
                "auto_detected_files": auto_detected_files,
                "prompt": C.redact_secrets((user_prompt or "")[:500]),
                "reply": C.redact_secrets((assistant_reply or "")[:1200]),
                "tool_outputs": C.redact_secrets((tool_outputs or "")[:600]),
                "injected_card_ids": injected_ids,
                "credited": False,
                "attributed_card_ids": {},
                "gate_bypassed_on_deadlock": gate_bypassed_on_deadlock,
                "unfixed_reasons": unfixed_reasons,
                "deadlock_resolved_cleanly": deadlock_resolved_cleanly,
                "feedback_undo_token": None,
                "pending_confirmation": None,
                "warnings": out_warnings,
            }
            if prev_ep is not None:
                if prev_ep.get("credited"):
                    ep_record["credited"] = True
                if isinstance(prev_ep.get("attributed_card_ids"), dict):
                    ep_record["attributed_card_ids"] = prev_ep["attributed_card_ids"]
                if prev_ep.get("feedback_undo_token") is not None:
                    ep_record["feedback_undo_token"] = prev_ep["feedback_undo_token"]
                if prev_ep.get("pending_confirmation") is not None:
                    ep_record["pending_confirmation"] = prev_ep["pending_confirmation"]
                if prev_ep.get("state") in ("ACCURACY_PUSHBACK", "STYLE_REWORK", "SUCCESS_EXPLICIT"):
                    ep_record["state"] = prev_ep["state"]
                episodes[prev_idx] = ep_record
            else:
                episodes.append(ep_record)
            save_episodes(episodes)
            sess["last_episode_id"] = ep_id
            sess["logged_turn_id"] = eff_turn_id
        else:
            sess["logged_turn_id"] = eff_turn_id

        save_state(st)

    C.sync_snapshot(resolved_cwd)
    return {
        "decision": "allow",
        "deadlock_broken": deadlock_broken,
        "gate_bypassed_on_deadlock": gate_bypassed_on_deadlock,
        "deadlock_resolved_cleanly": deadlock_resolved_cleanly,
        "unfixed_reasons": unfixed_reasons,
        "idempotent_upsert": already_logged_same_turn,
        "session_id": session_id,
        "active_turn_id": eff_turn_id,
        "turn_state": ep_state,
        "state_reason": state_reason,
        "bucket": eff_bucket,
        "files_checked": deliverable_files if deliverable_files else combined_files,
        "deliverable_files": deliverable_files,
        "auto_detected_files": auto_detected_files,
        "warnings": out_warnings,
        "file_reports": gate_result.get("file_reports") or [],
    }


def record_explicit_feedback(
    *,
    session_id: str = "default",
    signal: str,
    note: str = "",
    card_id: str = "",
    episode_id: str = "",
    cwd: str = "",
) -> Dict[str, Any]:
    if signal == "undo":
        return undo_feedback(session_id=session_id, episode_id=episode_id, cwd=cwd)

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
            cards_before = _snapshot_cards_by_id(cwd)
            before = cards_before.get(card_id)
            if signal in ("accuracy_pushback", "style_rework"):
                upd = S.record_card_recurrence(card_id, signal, payload_cwd=cwd)
                already_ids.add(card_id)
                if upd is not None and before is not None:
                    extra_deltas.append({
                        "id": card_id,
                        "field": "recurred_despite_injection",
                        "delta": 1,
                        "prev_status": str(before.get("status") or "active"),
                        "prev_needs_escalation": bool(before.get("needs_escalation", False)),
                    })
            elif signal == "explicit_satisfaction":
                prev_passed = list((before.get("stats") or {}).get("passed_cids") or []) if before else []
                upd = S.record_card_pass_and_maybe_promote(card_id, session_id, explicit=True, payload_cwd=cwd)
                already_ids.add(card_id)
                if upd is not None and before is not None:
                    extra_deltas.append({
                        "id": card_id,
                        "field": "prevented_or_passed",
                        "delta": 1,
                        "prev_status": str(before.get("status") or "active"),
                        "prev_needs_escalation": bool(before.get("needs_escalation", False)),
                        "prev_expires_at": str(before.get("expires_at") or ""),
                        "added_passed_cid": session_id if session_id not in prev_passed else "",
                    })

        ep, strategy = _apply_feedback_to_latest_episode(
            session_id=session_id,
            signal=signal,
            note=note,
            sess=sess,
            episodes=episodes,
            episode_id=episode_id,
            already_credited_ids=already_ids,
            extra_card_deltas=extra_deltas,
            payload_cwd=cwd,
        )
        if ep is not None:
            save_episodes(episodes)
        save_state(st)

    C.sync_snapshot(cwd)
    return {
        "ok": True,
        "signal": signal,
        "episode_id": ep.get("episode_id") if ep else None,
        "streak_strategy": strategy,
    }


# ---------------------------------------------------------------------------
# 24h Settlement, Proposals & Retrospect Evolution (P1-3, P1-4, HIGH-6)
# ---------------------------------------------------------------------------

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
        {
            "schema_version": C.SCHEMA_VERSION,
            "version": C.VERSION,
            "updated_at": C.now_iso(),
            "proposals": proposals,
        },
        mode=0o600,
    )


def settle_pending_episodes(cwd: str = "") -> int:
    """Promote >=24h PENDING_24H episodes to SUCCESS_IMPLICIT_24H (never IN_CHAT_OBSERVATION or UNVERIFIED_DEADLOCK_BYPASS)."""
    now_dt = C.now_utc()
    settled_count = 0
    with C.file_lock():
        episodes = load_episodes(cwd)
        changed = False
        for ep in episodes:
            if ep.get("state") != "PENDING_24H":
                continue
            if ep.get("gate_bypassed_on_deadlock") is True:
                continue
            ep_dt = C.parse_iso(str(ep.get("ts") or ""))
            if ep_dt is None:
                continue
            if (now_dt - ep_dt) >= timedelta(hours=24):
                ep["state"] = "SUCCESS_IMPLICIT_24H"
                ep["settled_at"] = C.now_iso()
                if not ep.get("credited"):
                    ep["credited"] = True
                    ep_attr = ep.setdefault("attributed_card_ids", {})
                    if not isinstance(ep_attr, dict):
                        ep_attr = {}
                        ep["attributed_card_ids"] = ep_attr
                    pass_seen = set(ep_attr.get("implicit_24h") or [])
                    for cid in ep.get("injected_card_ids") or []:
                        if cid in pass_seen:
                            continue
                        S.record_card_pass_and_maybe_promote(
                            cid,
                            str(ep.get("session_id") or "default"),
                            explicit=False,
                            session_role=str(ep.get("session_role") or "user"),
                            bucket=str(ep.get("bucket") or "daily_proposal"),
                            payload_cwd=cwd,
                        )
                        ep_attr.setdefault("implicit_24h", []).append(cid)
                        pass_seen.add(cid)
                settled_count += 1
                changed = True
        if changed:
            save_episodes(episodes)
    return settled_count


def _choose_merge_survivor(a: Dict[str, Any], b: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    def _rank(c: Dict[str, Any]) -> Tuple[int, int, int, int, str]:
        st = c.get("stats") or {}
        return (
            0 if (c.get("is_seed") or c.get("id") in S.SEED_CARD_IDS) else 1,
            0 if c.get("status") == "active" else 1,
            -int(st.get("prevented_or_passed") or 0),
            -int(c.get("evidence_count") or 1),
            str(c.get("id") or ""),
        )
    if _rank(a) <= _rank(b):
        return a, b
    return b, a


def run_retrospect(*, auto: bool = False, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    G.load_rules(cwd)

    expired_probation_ids = S.retire_expired_probation_cards(cwd)
    settled = settle_pending_episodes(cwd)

    with C.file_lock():
        cards = S.list_cards(payload_cwd=cwd)
        rules = G.load_rules(cwd)
        episodes = load_episodes(cwd)
        proposals = load_proposals(cwd)

        existing_keys: Set[Tuple[str, Tuple[str, ...]]] = set()
        for p in proposals:
            ptype = str(p.get("type") or "")
            sids = tuple(sorted(str(x) for x in (p.get("source_card_ids") or [])))
            existing_keys.add((ptype, sids))

        active_rule_cards = {
            str(r.get("source_card_id") or "")
            for r in rules
            if r.get("status") == "active" and r.get("source_card_id")
        }

        new_proposals = 0

        # 1. guard_draft proposals for escalated or repeated FACT/TOPIC cards
        for c in cards:
            if c.get("status") not in ("active", "auto_probation"):
                continue
            if c.get("dimension") not in ("FACT", "TOPIC") or c.get("non_guardable"):
                continue
            if not (c.get("needs_escalation") or int(c.get("evidence_count") or 1) >= 2):
                continue
            cid = str(c.get("id") or "")
            if cid in active_rule_cards:
                continue
            if ("guard_draft", (cid,)) in existing_keys:
                continue
            prop = G.synthesize_guard_proposal(c, episodes)
            if prop.get("ok"):
                proposals.append(prop)
                existing_keys.add(("guard_draft", (cid,)))
                new_proposals += 1

        # 2. merge_cards proposals for similar same-dimension cards (similarity >= 0.35)
        eligible_merge = [c for c in cards if c.get("status") in ("active", "auto_probation")]
        for i in range(len(eligible_merge)):
            for j in range(i + 1, len(eligible_merge)):
                ca = eligible_merge[i]
                cb = eligible_merge[j]
                if ca.get("dimension") != cb.get("dimension"):
                    continue
                pair_ids = tuple(sorted([str(ca["id"]), str(cb["id"])]))
                if ("merge_cards", pair_ids) in existing_keys:
                    continue
                sim = S.compute_card_similarity(ca, cb)
                if sim >= 0.35:
                    survivor, duplicate = _choose_merge_survivor(ca, cb)
                    proposals.append({
                        "id": f"prop-merge-{C.short_hash(':'.join(pair_ids))}",
                        "type": "merge_cards",
                        "status": "pending",
                        "created_at": C.now_iso(),
                        "source_card_ids": list(pair_ids),
                        "ready_to_approve": True,
                        "replay_report": {"similarity": sim},
                        "payload": {
                            "survivor_id": survivor["id"],
                            "duplicate_id": duplicate["id"],
                            "similarity": sim,
                            "dimension": ca["dimension"],
                        },
                    })
                    existing_keys.add(("merge_cards", pair_ids))
                    new_proposals += 1

        # 3. retire_card proposals for active non-seed cards unused > 90 days
        now_dt = C.now_utc()
        for c in cards:
            if c.get("status") != "active":
                continue
            if c.get("is_seed") or c.get("id") in S.SEED_CARD_IDS or c.get("source") == "seed":
                continue
            st_c = c.get("stats") or {}
            if int(st_c.get("injected_count") or 0) > 0 and int(st_c.get("prevented_or_passed") or 0) > 0:
                continue
            ref_dt = C.parse_iso(str(c.get("last_triggered_at") or ""))
            if ref_dt is None:
                continue
            unused_days = (now_dt - ref_dt).days
            if unused_days > 90:
                cid = str(c.get("id") or "")
                if ("retire_card", (cid,)) in existing_keys:
                    continue
                proposals.append({
                    "id": f"prop-retire-{C.short_hash(cid)}",
                    "type": "retire_card",
                    "status": "pending",
                    "created_at": C.now_iso(),
                    "source_card_ids": [cid],
                    "ready_to_approve": True,
                    "replay_report": {"unused_days": unused_days},
                    "payload": {
                        "card_id": cid,
                        "title": str(c.get("title") or ""),
                    },
                })
                existing_keys.add(("retire_card", (cid,)))
                new_proposals += 1

        save_proposals(proposals)

        st = load_state(cwd)
        prune_expired_sessions(st)
        st["last_retrospect_at"] = C.now_iso()
        st["last_retrospect_auto"] = bool(auto)
        save_state(st)

    escalation_candidates = [
        {"id": c["id"], "dimension": c["dimension"], "title": c["title"]}
        for c in cards
        if c.get("needs_escalation") and not c.get("non_guardable") and c.get("dimension") in ("FACT", "TOPIC")
    ]
    pending_count = sum(1 for p in proposals if p.get("status") == "pending")
    snap = C.sync_snapshot(cwd)
    return {
        "ok": True,
        "auto": bool(auto),
        "settled_24h_count": settled,
        "expired_probation_ids": expired_probation_ids,
        "proposals_generated": new_proposals,
        "pending_proposals_count": pending_count,
        "active_cards": {
            "PREF": sum(1 for c in cards if c["dimension"] == "PREF" and c["status"] == "active"),
            "FACT": sum(1 for c in cards if c["dimension"] == "FACT" and c["status"] == "active"),
            "TOPIC": sum(1 for c in cards if c["dimension"] == "TOPIC" and c["status"] == "active"),
            "probation": sum(1 for c in cards if c["status"] == "auto_probation"),
        },
        "active_rules": sum(1 for r in rules if r.get("status") == "active"),
        "episodes_total": len(episodes),
        "escalation_candidates": escalation_candidates,
        "snapshot": snap,
    }


def list_proposals(cwd: str = "", status: str = "") -> List[Dict[str, Any]]:
    C.ensure_engine_bootstrapped()
    proposals = load_proposals(cwd)
    if status:
        return [p for p in proposals if p.get("status") == status]
    return proposals


def approve_proposal(prop_id: str, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)

    with C.file_lock():
        proposals = load_proposals(cwd)
        target: Optional[Dict[str, Any]] = None
        for p in proposals:
            if p.get("id") == prop_id:
                target = p
                break
        if target is None:
            return {"ok": False, "error": f"Proposal not found: {prop_id}"}
        if target.get("status") != "pending":
            return {"ok": False, "error": f"Proposal {prop_id} is already {target.get('status')}"}

        ptype = str(target.get("type") or "")
        if ptype == "guard_draft":
            payload = target.get("payload")
            if not isinstance(payload, dict):
                return {"ok": False, "error": "Invalid guard_draft payload."}
            episodes = load_episodes(cwd)
            verdict = G.validate_and_replay_guard(payload, extra_episodes=episodes)
            target["replay_report"] = verdict
            target["ready_to_approve"] = bool(verdict.get("ok"))
            if not verdict.get("ok"):
                save_proposals(proposals)
                return {
                    "ok": False,
                    "error": str(verdict.get("error") or "Guard replay validation failed"),
                    "replay_report": verdict,
                    "proposal": target,
                }
            add_res = G.add_verified_rule(payload, extra_episodes=episodes, payload_cwd=cwd)
            if not add_res.get("ok"):
                return {"ok": False, "error": str(add_res.get("error") or "Failed to add rule")}
            target["status"] = "approved"
            target["approved_at"] = C.now_iso()
            save_proposals(proposals)

        elif ptype == "merge_cards":
            payload = target.get("payload") or {}
            surv_id = str(payload.get("survivor_id") or "")
            dup_id = str(payload.get("duplicate_id") or "")
            db = S.load_db(cwd)
            cmap = {c["id"]: c for c in db["cards"]}
            surv = cmap.get(surv_id)
            dup = cmap.get(dup_id)
            if surv is None or dup is None:
                return {"ok": False, "error": "Source card missing for merge_cards proposal."}
            if surv.get("dimension") != dup.get("dimension"):
                return {"ok": False, "error": "Cannot merge cards across different dimensions."}

            surv["keywords"] = list(dict.fromkeys(list(surv.get("keywords") or []) + list(dup.get("keywords") or [])))
            surv["deliverable_types"] = list(
                dict.fromkeys(list(surv.get("deliverable_types") or []) + list(dup.get("deliverable_types") or []))
            )
            surv["topic_tags"] = list(dict.fromkeys(list(surv.get("topic_tags") or []) + list(dup.get("topic_tags") or [])))
            surv["evidence_count"] = int(surv.get("evidence_count") or 1) + int(dup.get("evidence_count") or 1)
            merged_notes = list(surv.get("evidence_notes") or []) + list(dup.get("evidence_notes") or [])
            surv["evidence_notes"] = merged_notes[-5:]
            sst = surv["stats"]
            dst = dup["stats"]
            sst["injected_count"] = int(sst.get("injected_count") or 0) + int(dst.get("injected_count") or 0)
            sst["prevented_or_passed"] = int(sst.get("prevented_or_passed") or 0) + int(dst.get("prevented_or_passed") or 0)
            sst["recurred_despite_injection"] = (
                int(sst.get("recurred_despite_injection") or 0) + int(dst.get("recurred_despite_injection") or 0)
            )
            sst["baseline_recurrences"] = int(sst.get("baseline_recurrences") or 0) + int(dst.get("baseline_recurrences") or 0)
            sst["passed_cids"] = list(dict.fromkeys(list(sst.get("passed_cids") or []) + list(dst.get("passed_cids") or [])))
            if dup.get("status") == "active" or surv.get("status") == "active":
                surv["status"] = "active"
                surv["expires_at"] = ""
            dup["status"] = "retired"
            dup["needs_escalation"] = False
            S.save_db(db)

            target["status"] = "approved"
            target["approved_at"] = C.now_iso()
            save_proposals(proposals)

        elif ptype == "retire_card":
            payload = target.get("payload") or {}
            cid = str(payload.get("card_id") or "")
            if not cid or not S.retire_card(cid, payload_cwd=cwd):
                return {"ok": False, "error": f"Card not found for retirement: {cid}"}
            target["status"] = "approved"
            target["approved_at"] = C.now_iso()
            save_proposals(proposals)
        else:
            return {"ok": False, "error": f"Unsupported proposal type: {ptype}"}

    snap = C.sync_snapshot(cwd)
    return {"ok": True, "proposal": target, "snapshot": snap}


def reject_proposal(prop_id: str, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)

    with C.file_lock():
        proposals = load_proposals(cwd)
        target: Optional[Dict[str, Any]] = None
        for p in proposals:
            if p.get("id") == prop_id:
                target = p
                break
        if target is None:
            return {"ok": False, "error": f"Proposal not found: {prop_id}"}
        if target.get("status") != "pending":
            return {"ok": False, "error": f"Proposal {prop_id} is already {target.get('status')}"}
        target["status"] = "rejected"
        target["rejected_at"] = C.now_iso()
        save_proposals(proposals)

    C.sync_snapshot(cwd)
    return {"ok": True, "proposal": target}


# ---------------------------------------------------------------------------
# Portable Redacted Memory Bundle v2 Export / Import (P0-3, P1-1, P2-7, HIGH-3)
# ---------------------------------------------------------------------------

def _canonical_sha256(obj: Dict[str, Any]) -> str:
    body = {k: v for k, v in obj.items() if k != "sha256"}
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def export_bundle(out_path: str, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    db = S.load_db(cwd)
    rules = G.load_rules(cwd)
    st = load_state(cwd)
    episodes = load_episodes(cwd)
    custom_topics = C.load_custom_topics()

    capped_eps, _ = C._cap_active_episodes(episodes, MAX_ACTIVE_EPISODES)

    bundle = C.redact_json_leaves({
        "bundle_format": "muse-rsi-loop-bundle-v2",
        "schema_version": C.SCHEMA_VERSION,
        "version": C.VERSION,
        "exported_at": C.now_iso(),
        "experience_db": db,
        "check_rules": rules,
        "retrospect_state": st,
        "episodes": capped_eps,
        "episodes_count": len(capped_eps),
        "custom_topics": custom_topics,
    })
    digest = _canonical_sha256(bundle)
    bundle["sha256"] = digest

    dest = Path(out_path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)

    if str(dest).lower().endswith(".zip"):
        bundle_bytes = (json.dumps(bundle, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        manifest_bytes = (
            json.dumps(
                {
                    "bundle_format": "muse-rsi-loop-bundle-v2",
                    "schema_version": C.SCHEMA_VERSION,
                    "version": C.VERSION,
                    "sha256": digest,
                    "exported_at": bundle["exported_at"],
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        ).encode("utf-8")
        tmp_zip = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{time.monotonic_ns()}"
        try:
            with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                for arc_name, data in (("bundle.json", bundle_bytes), ("manifest.json", manifest_bytes)):
                    zinfo = zipfile.ZipInfo(filename=arc_name, date_time=FIXED_ZIP_DT)
                    zinfo.compress_type = zipfile.ZIP_DEFLATED
                    zinfo.create_system = 3
                    zinfo.external_attr = (stat.S_IFREG | 0o600) << 16
                    zf.writestr(zinfo, data)
            os.chmod(tmp_zip, 0o600)
            os.replace(tmp_zip, dest)
        except Exception:
            try:
                tmp_zip.unlink()
            except OSError:
                pass
            raise
    else:
        C.atomic_write_json(dest, bundle, mode=0o600)

    return {
        "ok": True,
        "bundle_format": "muse-rsi-loop-bundle-v2",
        "bundle_path": str(dest),
        "sha256": digest,
        "cards": len(db.get("cards") or []),
        "rules": len(rules),
        "episodes_count": len(capped_eps),
    }


def _extract_custom_topics_map(raw_topics: Any) -> Dict[str, List[str]]:
    if not isinstance(raw_topics, dict):
        return {}
    inner = raw_topics.get("topics") if isinstance(raw_topics.get("topics"), dict) else raw_topics
    out: Dict[str, List[str]] = {}
    for tag, kws in inner.items():
        if not isinstance(kws, list):
            continue
        slug = str(tag).strip().lower()
        cleaned = list(dict.fromkeys(str(k).strip() for k in kws if str(k).strip()))
        if slug and cleaned:
            out[slug] = cleaned
    return out


def _create_pre_import_backup(cwd: str) -> Path:
    bdir = C.data_dir() / "backups"
    bdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(bdir, 0o700)
    except OSError:
        pass

    backup_payload = C.redact_json_leaves({
        "schema_version": C.SCHEMA_VERSION,
        "version": C.VERSION,
        "backed_up_at": C.now_iso(),
        "experience_db": S.load_db(cwd),
        "check_rules": G.load_rules(cwd),
        "retrospect_state": load_state(cwd),
        "episodes": load_episodes(cwd),
        "custom_topics": C.load_custom_topics(),
    })
    ts_tag = f"{int(time.time())}_{os.getpid()}"
    bpath = bdir / f"pre_import_{ts_tag}.json"
    C.atomic_write_json(bpath, backup_payload, mode=0o600)

    backups = sorted(bdir.glob("pre_import_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in backups[5:]:
        try:
            old.unlink()
        except OSError:
            pass
    return bpath


def import_bundle(
    in_path: str,
    cwd: str = "",
    *,
    mode: str = "merge",
    skip_invalid_rules: bool = False,
) -> Dict[str, Any]:
    if mode not in ("merge", "replace"):
        return {"ok": False, "error": f"Unsupported import mode: {mode!r}. Use 'merge' or 'replace'."}

    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    src = Path(in_path).expanduser().resolve()
    if not src.is_file():
        return {"ok": False, "error": f"Bundle file not found: {src}"}

    try:
        head = src.read_bytes()[:4]
    except OSError as exc:
        return {"ok": False, "error": f"Unable to read bundle: {exc}"}

    bundle: Any = None
    manifest_doc: Any = None
    is_zip = head.startswith(b"PK\x03\x04") or zipfile.is_zipfile(src)

    if is_zip:
        try:
            with zipfile.ZipFile(src, "r") as zf:
                for info in zf.infolist():
                    mode_type = (info.external_attr >> 16) & 0o170000
                    if mode_type == stat.S_IFLNK:
                        return {"ok": False, "error": f"Bundle ZIP contains forbidden symlink: {info.filename}"}
                    if info.filename.startswith("/") or "\\" in info.filename or ".." in Path(info.filename).parts:
                        return {"ok": False, "error": f"Bundle ZIP contains unsafe path: {info.filename}"}
                    if info.file_size > MAX_BUNDLE_ZIP_MEMBER_BYTES:
                        return {"ok": False, "error": f"Bundle ZIP member exceeds 16 MB limit: {info.filename}"}

                names = set(zf.namelist())
                if "bundle.json" not in names:
                    return {"ok": False, "error": "Bundle ZIP missing bundle.json"}

                with zf.open("bundle.json", "r") as bf:
                    raw_b = bf.read(MAX_BUNDLE_ZIP_MEMBER_BYTES + 1)
                if len(raw_b) > MAX_BUNDLE_ZIP_MEMBER_BYTES:
                    return {"ok": False, "error": "bundle.json decompressed size exceeds 16 MB limit"}
                bundle = json.loads(raw_b.decode("utf-8"))

                if "manifest.json" in names:
                    with zf.open("manifest.json", "r") as mf:
                        raw_m = mf.read(MAX_BUNDLE_ZIP_MEMBER_BYTES + 1)
                    if len(raw_m) > MAX_BUNDLE_ZIP_MEMBER_BYTES:
                        return {"ok": False, "error": "manifest.json exceeds 16 MB limit"}
                    manifest_doc = json.loads(raw_m.decode("utf-8"))
        except Exception as exc:
            return {"ok": False, "error": f"Failed to read ZIP bundle: {exc}"}
    else:
        bundle, b_st = C.load_json_strict(src, None)
        if b_st != "ok":
            return {"ok": False, "error": "Invalid or corrupt JSON bundle."}

    if not isinstance(bundle, dict):
        return {"ok": False, "error": "Bundle root must be a JSON object."}
    fmt = bundle.get("bundle_format")
    if fmt not in ("muse-rsi-loop-bundle-v1", "muse-rsi-loop-bundle-v2"):
        return {"ok": False, "error": f"Invalid or unsupported bundle format: {fmt!r}"}

    if "sha256" in bundle:
        expected_sha = str(bundle.get("sha256") or "")
        actual_sha = _canonical_sha256(bundle)
        if not expected_sha or expected_sha != actual_sha:
            return {"ok": False, "error": "Bundle SHA-256 integrity check failed."}
        if isinstance(manifest_doc, dict) and manifest_doc.get("sha256"):
            if str(manifest_doc["sha256"]) != expected_sha:
                return {"ok": False, "error": "Bundle manifest SHA-256 mismatch."}

    clean_bundle = C.redact_json_leaves(bundle)

    # Validate incoming cards strictly before mutating live state
    incoming_cards: List[Dict[str, Any]] = []
    raw_db = clean_bundle.get("experience_db")
    has_db = raw_db is not None
    if has_db:
        if not isinstance(raw_db, dict) or not isinstance(raw_db.get("cards"), list):
            return {"ok": False, "error": "Bundle experience_db missing valid 'cards' list."}
        for raw_c in raw_db["cards"]:
            err = S.validate_card_schema(raw_c)
            if err:
                return {"ok": False, "error": f"Invalid card in bundle: {err}"}
            incoming_cards.append(S._normalize_card(raw_c))

    # Extract incoming episodes
    raw_eps = clean_bundle.get("episodes")
    incoming_eps: List[Dict[str, Any]] = []
    if isinstance(raw_eps, list):
        incoming_eps = [e for e in raw_eps if isinstance(e, dict)]

    # Extract and validate incoming CheckRules against combined clean episodes
    raw_rules = clean_bundle.get("check_rules")
    has_rules = raw_rules is not None
    incoming_rules_list: List[Dict[str, Any]] = []
    if has_rules:
        extracted_rules = G._extract_rules_list(raw_rules)
        if extracted_rules is None:
            return {"ok": False, "error": "Bundle check_rules has invalid structure."}
        incoming_rules_list = extracted_rules

    existing_eps = load_episodes(cwd)
    combined_replay_eps = existing_eps + incoming_eps

    valid_rules: List[Dict[str, Any]] = []
    skipped_rules: List[Dict[str, str]] = []
    rule_errors: List[Dict[str, str]] = []
    for r in incoming_rules_list:
        r_copy = dict(r)
        try:
            if "deliverable_types" in r_copy and r_copy["deliverable_types"] is not None:
                r_copy["deliverable_types"] = G._normalize_rule_dtypes(r_copy["deliverable_types"])
        except ValueError as exc:
            msg = str(exc)
            if skip_invalid_rules:
                skipped_rules.append({"id": str(r_copy.get("id") or "?"), "error": msg})
                continue
            rule_errors.append({"id": str(r_copy.get("id") or "?"), "error": msg})
            continue
        verdict = G.validate_and_replay_guard(r_copy, extra_episodes=combined_replay_eps)
        if verdict.get("ok"):
            valid_rules.append(r_copy)
        else:
            msg = str(verdict.get("error") or "Rule validation failed")
            if skip_invalid_rules:
                skipped_rules.append({"id": str(r_copy.get("id") or "?"), "error": msg})
            else:
                rule_errors.append({"id": str(r_copy.get("id") or "?"), "error": msg})

    if rule_errors:
        return {
            "ok": False,
            "error": f"Bundle check_rules failed validation ({len(rule_errors)} invalid).",
            "rule_errors": rule_errors,
        }

    incoming_topics = _extract_custom_topics_map(clean_bundle.get("custom_topics"))
    raw_st = clean_bundle.get("retrospect_state")
    has_state = isinstance(raw_st, dict) and isinstance(raw_st.get("sessions"), dict)

    with C.file_lock():
        if mode == "merge" and has_db:
            cur_db_check = S.load_db(cwd)
            cur_map_check = {c["id"]: c for c in cur_db_check["cards"]}
            for inc in incoming_cards:
                ex = cur_map_check.get(inc["id"])
                if ex is not None and ex.get("dimension") != inc.get("dimension"):
                    return {
                        "ok": False,
                        "error": (
                            f"Card {inc['id']} dimension mismatch on merge: "
                            f"existing={ex.get('dimension')} incoming={inc.get('dimension')}"
                        ),
                    }

        backup_path = _create_pre_import_backup(cwd)

        if mode == "merge":
            if has_db:
                cur_db = S.load_db(cwd)
                merged_map: Dict[str, Dict[str, Any]] = {c["id"]: c for c in cur_db["cards"]}
                order_ids = [c["id"] for c in cur_db["cards"]]
                for inc in incoming_cards:
                    cid = inc["id"]
                    if cid in merged_map:
                        ex = merged_map[cid]
                        sticky_ng = True if ex["dimension"] == "PREF" else bool(
                            ex.get("non_guardable") or inc.get("non_guardable")
                        )
                        ex["non_guardable"] = sticky_ng
                        ex["keywords"] = list(dict.fromkeys(list(ex.get("keywords") or []) + list(inc.get("keywords") or [])))
                        ex["deliverable_types"] = list(
                            dict.fromkeys(list(ex.get("deliverable_types") or []) + list(inc.get("deliverable_types") or []))
                        )
                        ex["topic_tags"] = list(dict.fromkeys(list(ex.get("topic_tags") or []) + list(inc.get("topic_tags") or [])))
                        ex["evidence_count"] = max(int(ex.get("evidence_count") or 1), int(inc.get("evidence_count") or 1))
                        notes = list(ex.get("evidence_notes") or []) + list(inc.get("evidence_notes") or [])
                        ex["evidence_notes"] = notes[-5:]
                        est = ex["stats"]
                        ist = inc["stats"]
                        est["injected_count"] = max(int(est.get("injected_count") or 0), int(ist.get("injected_count") or 0))
                        est["prevented_or_passed"] = max(
                            int(est.get("prevented_or_passed") or 0), int(ist.get("prevented_or_passed") or 0)
                        )
                        est["recurred_despite_injection"] = max(
                            int(est.get("recurred_despite_injection") or 0), int(ist.get("recurred_despite_injection") or 0)
                        )
                        est["baseline_recurrences"] = max(
                            int(est.get("baseline_recurrences") or 0), int(ist.get("baseline_recurrences") or 0)
                        )
                        est["passed_cids"] = list(dict.fromkeys(list(est.get("passed_cids") or []) + list(ist.get("passed_cids") or [])))
                        if inc.get("status") == "active" or ex.get("status") == "active":
                            ex["status"] = "active"
                            ex["expires_at"] = ""
                    else:
                        merged_map[cid] = inc
                        order_ids.append(cid)
                cur_db["cards"] = [merged_map[cid] for cid in order_ids]
                S.save_db(cur_db)

            if has_rules:
                cur_rules = G.load_rules(cwd)
                rule_map = {str(r.get("id") or ""): r for r in cur_rules if r.get("id")}
                rule_order = [str(r.get("id") or "") for r in cur_rules if r.get("id")]
                for nr in valid_rules:
                    rid = str(nr.get("id") or f"check-{C.short_hash(str(nr.get('trigger_regex')))}")
                    nr["id"] = rid
                    if rid not in rule_map:
                        rule_order.append(rid)
                    rule_map[rid] = nr
                G.save_rules([rule_map[rid] for rid in rule_order])

            if has_state:
                cur_st = load_state(cwd)
                inc_norm = _normalize_loaded_state(raw_st)
                for sid, sdata in inc_norm["sessions"].items():
                    if sid not in cur_st["sessions"]:
                        cur_st["sessions"][sid] = sdata
                if inc_norm["last_retrospect_at"] > cur_st["last_retrospect_at"]:
                    cur_st["last_retrospect_at"] = inc_norm["last_retrospect_at"]
                    cur_st["last_retrospect_auto"] = inc_norm["last_retrospect_auto"]
                prune_expired_sessions(cur_st)
                save_state(cur_st)

            if incoming_eps:
                cur_eps = load_episodes(cwd)
                seen_turn: Set[Tuple[str, str]] = set()
                seen_eid: Set[str] = set()
                for e in cur_eps:
                    if e.get("session_id") and e.get("turn_id"):
                        seen_turn.add((str(e["session_id"]), str(e["turn_id"])))
                    if e.get("episode_id"):
                        seen_eid.add(str(e["episode_id"]))
                merged_eps = list(cur_eps)
                for inc_e in incoming_eps:
                    tk = (str(inc_e.get("session_id") or ""), str(inc_e.get("turn_id") or ""))
                    eid = str(inc_e.get("episode_id") or "")
                    if (tk[0] and tk[1] and tk in seen_turn) or (eid and eid in seen_eid):
                        continue
                    merged_eps.append(inc_e)
                    if tk[0] and tk[1]:
                        seen_turn.add(tk)
                    if eid:
                        seen_eid.add(eid)
                save_episodes(merged_eps)

            if incoming_topics:
                cur_topics = C.load_custom_topics()
                for slug, kws in incoming_topics.items():
                    cur_topics[slug] = list(dict.fromkeys(cur_topics.get(slug, []) + kws))
                C.save_custom_topics(cur_topics)

        else:  # mode == "replace"
            if has_db:
                S.save_db({"cards": incoming_cards})
            if has_rules:
                G.save_rules(valid_rules)
            if has_state:
                norm_st = _normalize_loaded_state(raw_st)
                prune_expired_sessions(norm_st)
                save_state(norm_st)
            if raw_eps is not None:
                save_episodes(incoming_eps)
            if clean_bundle.get("custom_topics") is not None:
                C.save_custom_topics(incoming_topics)

    snap = C.sync_snapshot(cwd)
    return {
        "ok": True,
        "mode": mode,
        "imported_from": str(src),
        "cards_imported": len(incoming_cards),
        "rules_imported": len(valid_rules),
        "episodes_imported": len(incoming_eps),
        "skipped_rules": skipped_rules,
        "backup_path": str(backup_path),
        "snapshot": snap,
    }


# ---------------------------------------------------------------------------
# Real Integrity Audit (P2-6) & Offline Self-Check (P2-1, CRITICAL-4)
# ---------------------------------------------------------------------------

def audit_system(cwd: str = "") -> Dict[str, Any]:
    """Audit all 8 system integrity invariants and return healthy/issues report."""
    C.ensure_engine_bootstrapped()
    issues: List[str] = []
    dd = C.data_dir()

    # 1. Core state files parseability & schema_version == 2
    required_json = ("experience_db.json", "check_rules.json", "retrospect_state.json", "config.json")
    max_core_mtime = 0.0
    parsed_core: Dict[str, Any] = {}
    for fname in required_json:
        fpath = dd / fname
        if not fpath.is_file():
            issues.append(f"Missing core state file: {fname}")
            continue
        try:
            max_core_mtime = max(max_core_mtime, fpath.stat().st_mtime)
        except OSError:
            pass
        data, st = C.load_json_strict(fpath, None)
        if st != "ok" or not isinstance(data, dict):
            issues.append(f"Corrupt or non-object core state file: {fname}")
            continue
        if data.get("schema_version") != C.SCHEMA_VERSION:
            issues.append(f"{fname} schema_version={data.get('schema_version')!r} != {C.SCHEMA_VERSION}")
        parsed_core[fname] = data

    for opt_name in ("custom_topics.json", "pending_proposals.json"):
        opt_p = dd / opt_name
        if opt_p.exists():
            try:
                max_core_mtime = max(max_core_mtime, opt_p.stat().st_mtime)
            except OSError:
                pass
            odata, ost = C.load_json_strict(opt_p, None)
            if ost != "ok" or not isinstance(odata, dict):
                issues.append(f"Corrupt optional state file: {opt_name}")
            elif odata.get("schema_version") != C.SCHEMA_VERSION:
                issues.append(f"{opt_name} schema_version={odata.get('schema_version')!r} != {C.SCHEMA_VERSION}")

    # 2 & 3. PREF non_guardable, TOPIC scope, canonical deliverable_types on active cards
    pref_ok = True
    topic_ok = True
    raw_exp = parsed_core.get("experience_db.json") or {}
    cards = raw_exp.get("cards") if isinstance(raw_exp.get("cards"), list) else []
    if not isinstance(raw_exp.get("cards"), list):
        issues.append("experience_db.json missing 'cards' list")
    for c in cards:
        if not isinstance(c, dict):
            issues.append("Non-object entry in experience_db.json cards")
            continue
        cid = str(c.get("id") or "?")
        dim = str(c.get("dimension") or "").strip().upper()
        if dim == "PREF" and c.get("non_guardable") is not True:
            pref_ok = False
            issues.append(f"PREF card {cid} has non_guardable={c.get('non_guardable')!r}")
        dtypes = c.get("deliverable_types") or []
        if dim == "TOPIC":
            if not c.get("topic_tags") or not dtypes:
                topic_ok = False
                issues.append(f"TOPIC card {cid} missing non-empty topic_tags or deliverable_types")
        if c.get("status") == "active" or dim == "TOPIC":
            for dt in dtypes:
                if str(dt) not in C.FIVE_BUCKETS:
                    if dim == "TOPIC":
                        topic_ok = False
                    issues.append(f"Card {cid} has non-canonical deliverable_type: {dt!r}")

    # 4. Active CheckRule AST ReDoS validation
    raw_rules_doc = parsed_core.get("check_rules.json") or {}
    rules_list = raw_rules_doc.get("rules") if isinstance(raw_rules_doc.get("rules"), list) else []
    active_rules_count = 0
    for r in rules_list:
        if not isinstance(r, dict):
            issues.append("Non-object entry in check_rules.json")
            continue
        if r.get("status") == "active":
            active_rules_count += 1
            rid = str(r.get("id") or "?")
            for rx_key in ("trigger_regex", "unless_regex", "alert_regex"):
                rx = str(r.get(rx_key) or "")
                if rx_key == "trigger_regex" or rx:
                    err = G.check_regex_redos_ast(rx)
                    if err:
                        issues.append(f"Active rule {rid} {rx_key} failed ReDoS check: {err}")

    # 5. Snapshot existence & freshness (5s tolerance)
    _, _, snap_file = C.snapshot_paths(cwd)
    if not snap_file.is_file():
        issues.append("Missing .muse-rsi/snapshot.json")
    else:
        snap_doc, snap_st = C.load_json_strict(snap_file, None)
        if snap_st != "ok" or not isinstance(snap_doc, dict):
            issues.append("Corrupt .muse-rsi/snapshot.json")
        else:
            if snap_doc.get("schema_version") != C.SCHEMA_VERSION:
                issues.append(f"snapshot.json schema_version={snap_doc.get('schema_version')!r} != {C.SCHEMA_VERSION}")
            try:
                snap_mtime = snap_file.stat().st_mtime
                if max_core_mtime > 0 and snap_mtime < (max_core_mtime - 5.0):
                    issues.append("snapshot.json is stale relative to core state files (>5s older)")
            except OSError:
                issues.append("Unable to stat snapshot.json")

    # 6. episodes.jsonl line-by-line JSON parseability
    ep_path = dd / "episodes.jsonl"
    episodes_count = 0
    if ep_path.exists():
        try:
            for idx, ln in enumerate(ep_path.read_text(encoding="utf-8").splitlines(), start=1):
                s = ln.strip()
                if not s:
                    continue
                obj = json.loads(s)
                if not isinstance(obj, dict):
                    issues.append(f"episodes.jsonl line {idx} is not a JSON object")
                else:
                    episodes_count += 1
        except Exception as exc:
            issues.append(f"episodes.jsonl parse error: {exc}")

    # 7. Zero last_recovery_warning / *.corrupt.* files
    retro_doc = parsed_core.get("retrospect_state.json") or {}
    rec_warn = str(retro_doc.get("last_recovery_warning") or "").strip()
    if rec_warn:
        issues.append(f"Active last_recovery_warning present: {rec_warn}")

    for search_dir in (dd, snap_file.parent):
        if search_dir.is_dir():
            for cf in sorted(search_dir.glob("*.corrupt.*")):
                issues.append(f"Quarantined corrupt file present: {cf.name}")

    # 8. Deployed skill stamp parity
    stamp_file = dd / "skill_deploy_stamp.json"
    stamp_doc, stamp_st = C.load_json_strict(stamp_file, None)
    if stamp_st != "ok" or not isinstance(stamp_doc, dict):
        issues.append("Missing or corrupt skill_deploy_stamp.json")
    else:
        if stamp_doc.get("version") != C.VERSION:
            issues.append(f"skill_deploy_stamp.json version={stamp_doc.get('version')!r} != {C.VERSION}")
        src_skills = C.plugin_source_root() / "skills"
        expected_hashes: Dict[str, str] = {}
        if src_skills.is_dir():
            for entry in sorted(src_skills.iterdir()):
                if entry.is_dir() and not entry.is_symlink() and not entry.name.startswith("."):
                    expected_hashes[entry.name] = C._compute_dir_sha256(entry)
        recorded_hashes = stamp_doc.get("skills") if isinstance(stamp_doc.get("skills"), dict) else {}
        if recorded_hashes != expected_hashes:
            issues.append("skill_deploy_stamp.json hashes out of sync with plugin skills/")
        if not stamp_doc.get("sandbox_skipped_host_targets"):
            for tgt in (stamp_doc.get("targets") or []):
                tgt_dir = Path(str(tgt))
                for sname, shash in expected_hashes.items():
                    s_stamp_p = tgt_dir / sname / ".muse_rsi_skill_stamp.json"
                    s_doc, s_st = C.load_json_strict(s_stamp_p, None)
                    if s_st != "ok" or not isinstance(s_doc, dict) or s_doc.get("sha256") != shash:
                        issues.append(f"Deployed skill stamp mismatch at {s_stamp_p}")

    return {
        "ok": len(issues) == 0,
        "healthy": len(issues) == 0,
        "issues": issues,
        "version": C.VERSION,
        "schema_version": C.SCHEMA_VERSION,
        "pref_all_non_guardable": pref_ok,
        "topic_all_scoped": topic_ok,
        "active_rules": active_rules_count,
        "episodes_count": episodes_count,
    }


def _build_mini_ooxml(dest: Path, entries: Dict[str, str]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content.encode("utf-8"))


def run_selftest() -> Dict[str, Any]:
    """Pure stdlib isolated self-check verifying Red Lines and v1->v2 migration."""
    checks: Dict[str, bool] = {}
    errors: List[str] = []
    env_keys = ("MUSE_RSI_DATA_DIR", "MUSE_RSI_ENGINE_DIR", "MUSE_PERSISTENT_ROOT")
    saved_env = {k: os.environ.get(k) for k in env_keys}

    with tempfile.TemporaryDirectory(prefix="muse_rsi_selftest_") as tmpdir:
        tmp = Path(tmpdir)
        try:
            data_sub = tmp / "data"
            eng_sub = tmp / "engine"
            pers_sub = tmp / "persist"
            ws_sub = tmp / "ws"
            data_sub.mkdir(parents=True)
            eng_sub.mkdir(parents=True)
            pers_sub.mkdir(parents=True)
            ws_sub.mkdir(parents=True)

            os.environ["MUSE_RSI_DATA_DIR"] = str(data_sub)
            os.environ["MUSE_RSI_ENGINE_DIR"] = str(eng_sub)
            os.environ["MUSE_PERSISTENT_ROOT"] = str(pers_sub)
            C.invalidate_probe_cache()

            C.ensure_engine_bootstrapped()
            S.ensure_seeded(str(ws_sub))
            G.load_rules(str(ws_sub))

            # 1. PREF non_guardable
            pref_card = S.add_card(
                dimension="PREF",
                title="自檢偏好卡",
                rule="簡報優先採用圖表與原生文字框",
                deliverable_types=["presentation"],
                non_guardable=False,
                payload_cwd=str(ws_sub),
            )
            gv_pref = G.validate_and_replay_guard({
                "dimension": "PREF",
                "trigger_regex": "TOKEN_XYZ_123",
                "negative_fixtures": ["正常簡報", "正常報告"],
            })
            checks["pref_non_guardable"] = (pref_card.get("non_guardable") is True) and (not gv_pref.get("ok"))
            if not checks["pref_non_guardable"]:
                errors.append("PREF non_guardable check failed")

            # 2. AST ReDoS rejection
            checks["redos_ast_rejection"] = G.check_regex_redos_ast(r"(a+)+$") is not None
            if not checks["redos_ast_rejection"]:
                errors.append("AST ReDoS rejection failed")

            # 3. 5-fold guard validation
            gv_topic = G.validate_and_replay_guard(
                {
                    "id": "check-selftest-topic",
                    "dimension": "TOPIC",
                    "topic_tags": ["ai_industry"],
                    "deliverable_types": ["presentation", "research_report", "daily_proposal"],
                    "trigger_regex": r"SELFCHECK_FORBIDDEN_999",
                    "negative_fixtures": ["正常市場簡報", "正常產業報告"],
                },
                extra_episodes=[{
                    "episode_id": "ep-self-1",
                    "bucket": "daily_proposal",
                    "topic_tags": ["ai_industry"],
                    "state": "SUCCESS_EXPLICIT",
                    "reply": "正常產業工作流簡報摘要完成。",
                }],
            )
            checks["five_fold_guard_validation"] = bool(gv_topic.get("ok"))
            if not checks["five_fold_guard_validation"]:
                errors.append(f"5-fold guard check failed: {gv_topic.get('error')}")

            # 4. OOXML split placeholder + dead-image PPTX detection
            frag_docx = ws_sub / "frag.docx"
            _build_mini_ooxml(
                frag_docx,
                {
                    "word/document.xml": (
                        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                        "<w:body><w:p><w:r><w:t>[待</w:t></w:r><w:r><w:t>補]</w:t></w:r></w:p></w:body></w:document>"
                    )
                },
            )
            dead_pptx = ws_sub / "dead.pptx"
            _build_mini_ooxml(
                dead_pptx,
                {
                    "ppt/slides/slide1.xml": '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:pic/></p:spTree></p:cSld></p:sld>',
                    "ppt/slides/slide2.xml": '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:pic/></p:spTree></p:cSld></p:sld>',
                },
            )
            g_doc = G.evaluate_delivery(reply="完成報告", explicit_files=[str(frag_docx)], cwd=str(ws_sub))
            g_ppt = G.evaluate_delivery(reply="完成簡報", explicit_files=[str(dead_pptx)], cwd=str(ws_sub))
            checks["ooxml_placeholder_and_dead_image"] = bool(g_doc.get("blocked") and g_ppt.get("blocked"))
            if not checks["ooxml_placeholder_and_dead_image"]:
                errors.append("OOXML split placeholder or dead-image check failed")

            # 5. Missing explicit file blocking
            g_miss = G.evaluate_delivery(reply="已交付", explicit_files=[str(ws_sub / "nonexistent.pptx")], cwd=str(ws_sub))
            checks["missing_file_blocking"] = bool(g_miss.get("blocked"))
            if not checks["missing_file_blocking"]:
                errors.append("Missing explicit file check failed")

            # 6. 9-category secret redaction
            sec_in = "Bearer abcdef123456.ghijkl789012 https://u:pass999@example.com/x 密碼為：MyPass987654"
            sec_out = C.redact_secrets(sec_in)
            checks["secret_redaction"] = (
                "pass999" not in sec_out
                and "MyPass987654" not in sec_out
                and C.redact_secrets(sec_out) == sec_out
            )
            if not checks["secret_redaction"]:
                errors.append("Secret redaction check failed")

            # 7. Bundle v2 ZIP export & merge import
            bzip = tmp / "self_bundle.zip"
            exp_res = export_bundle(str(bzip), cwd=str(ws_sub))
            imp_res = import_bundle(str(bzip), cwd=str(ws_sub), mode="merge")
            checks["bundle_export_import"] = bool(exp_res.get("ok") and imp_res.get("ok") and bzip.is_file())
            if not checks["bundle_export_import"]:
                errors.append("Bundle v2 export/import check failed")

            # 8. v1 -> v2 migration check
            v1_data = tmp / "v1_data"
            v1_data.mkdir(parents=True)
            os.environ["MUSE_RSI_DATA_DIR"] = str(v1_data)
            C.invalidate_probe_cache()
            C.atomic_write_json(
                v1_data / "experience_db.json",
                {
                    "version": "1.0.0",
                    "cards": [
                        {
                            "id": "fact-source-timestamp-unverified-004",
                            "dimension": "FACT",
                            "status": "active",
                            "non_guardable": False,
                            "title": "來源時間戳",
                            "rule": "標註來源與時間戳",
                            "deliverable_types": ["slides", "report"],
                            "stats": {
                                "injected_count": 5,
                                "prevented_or_passed": 3,
                                "recurred_despite_injection": 0,
                                "baseline_recurrences": 0,
                                "passed_cids": ["s1"],
                            },
                        }
                    ],
                },
            )
            C.atomic_write_json(v1_data / "check_rules.json", [])
            C.atomic_write_json(
                v1_data / "retrospect_state.json",
                {"version": "1.0.0", "sessions": {"legacy-s1": {"active_turn_id": "t1"}}},
            )
            migrated_db = S.load_db(str(ws_sub))
            migrated_st = load_state(str(ws_sub))
            c0 = migrated_db["cards"][0]
            checks["v1_to_v2_migration"] = (
                migrated_db.get("schema_version") == 2
                and c0.get("is_seed") is True
                and c0["deliverable_types"] == ["presentation", "research_report"]
                and c0["stats"]["prevented_or_passed"] == 3
                and migrated_st.get("schema_version") == 2
                and "updated_at_ts" in migrated_st["sessions"]["legacy-s1"]
            )
            if not checks["v1_to_v2_migration"]:
                errors.append("v1->v2 migration check failed")

        finally:
            for k, old_v in saved_env.items():
                if old_v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old_v
            C.invalidate_probe_cache()

    return {
        "ok": len(errors) == 0 and all(checks.values()),
        "checks": checks,
        "errors": errors,
        "version": C.VERSION,
        "schema_version": C.SCHEMA_VERSION,
    }
