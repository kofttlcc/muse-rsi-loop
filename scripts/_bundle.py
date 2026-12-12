"""Portable Redacted Memory Bundle v2 (.json / .zip) Export & Validated Import for muse-rsi-loop v1.2.0."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
import zipfile
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Set, Tuple

import _classify as CL
import _core as C
import _guards as G
import _retrospect as R
import _store as S

MAX_BUNDLE_ZIP_MEMBER_BYTES = 16 * 1024 * 1024
FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)


def _canonical_sha256(obj: Dict[str, Any]) -> str:
    body = {k: v for k, v in obj.items() if k != "sha256"}
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def export_bundle(out_path: str, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    db = S.load_db(cwd)
    rules = G.load_rules(cwd)
    st = R.load_state(cwd)
    episodes = R.load_episodes(cwd)
    custom_topics = CL.load_custom_topics()

    capped_eps, _ = C._cap_active_episodes(episodes, R.MAX_ACTIVE_EPISODES)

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
        "retrospect_state": R.load_state(cwd),
        "episodes": R.load_episodes(cwd),
        "custom_topics": CL.load_custom_topics(),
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


def _read_bundle_source(src: Path) -> Tuple[Any, Any, str]:
    try:
        head = src.read_bytes()[:4]
    except OSError as exc:
        return None, None, f"Unable to read bundle: {exc}"

    is_zip = head.startswith(b"PK\x03\x04") or zipfile.is_zipfile(src)
    if not is_zip:
        bundle, b_st = C.load_json_strict(src, None)
        if b_st != "ok":
            return None, None, "Invalid or corrupt JSON bundle."
        return bundle, None, ""

    manifest_doc: Any = None
    try:
        with zipfile.ZipFile(src, "r") as zf:
            for info in zf.infolist():
                mode_type = (info.external_attr >> 16) & 0o170000
                if mode_type == stat.S_IFLNK:
                    return None, None, f"Bundle ZIP contains forbidden symlink: {info.filename}"
                if info.filename.startswith("/") or "\\" in info.filename or ".." in Path(info.filename).parts:
                    return None, None, f"Bundle ZIP contains unsafe path: {info.filename}"
                if info.file_size > MAX_BUNDLE_ZIP_MEMBER_BYTES:
                    return None, None, f"Bundle ZIP member exceeds 16 MB limit: {info.filename}"

            names = set(zf.namelist())
            if "bundle.json" not in names:
                return None, None, "Bundle ZIP missing bundle.json"

            with zf.open("bundle.json", "r") as bf:
                raw_b = bf.read(MAX_BUNDLE_ZIP_MEMBER_BYTES + 1)
            if len(raw_b) > MAX_BUNDLE_ZIP_MEMBER_BYTES:
                return None, None, "bundle.json decompressed size exceeds 16 MB limit"
            bundle = json.loads(raw_b.decode("utf-8"))

            if "manifest.json" in names:
                with zf.open("manifest.json", "r") as mf:
                    raw_m = mf.read(MAX_BUNDLE_ZIP_MEMBER_BYTES + 1)
                if len(raw_m) > MAX_BUNDLE_ZIP_MEMBER_BYTES:
                    return None, None, "manifest.json exceeds 16 MB limit"
                manifest_doc = json.loads(raw_m.decode("utf-8"))
        return bundle, manifest_doc, ""
    except Exception as exc:
        return None, None, f"Failed to read ZIP bundle: {exc}"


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

    bundle, manifest_doc, read_err = _read_bundle_source(src)
    if read_err:
        return {"ok": False, "error": read_err}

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

    raw_eps = clean_bundle.get("episodes")
    incoming_eps: List[Dict[str, Any]] = [e for e in raw_eps if isinstance(e, dict)] if isinstance(raw_eps, list) else []

    raw_rules = clean_bundle.get("check_rules")
    has_rules = raw_rules is not None
    incoming_rules_list: List[Dict[str, Any]] = []
    if has_rules:
        extracted_rules = G._extract_rules_list(raw_rules)
        if extracted_rules is None:
            return {"ok": False, "error": "Bundle check_rules has invalid structure."}
        incoming_rules_list = extracted_rules

    existing_eps = R.load_episodes(cwd)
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
            (skipped_rules if skip_invalid_rules else rule_errors).append({"id": str(r_copy.get("id") or "?"), "error": msg})
            continue
        verdict = G.validate_and_replay_guard(r_copy, extra_episodes=combined_replay_eps)
        if verdict.get("ok"):
            valid_rules.append(r_copy)
        else:
            msg = str(verdict.get("error") or "Rule validation failed")
            (skipped_rules if skip_invalid_rules else rule_errors).append({"id": str(r_copy.get("id") or "?"), "error": msg})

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
                        ex["non_guardable"] = True if ex["dimension"] == "PREF" else bool(
                            ex.get("non_guardable") or inc.get("non_guardable")
                        )
                        ex["keywords"] = list(dict.fromkeys(list(ex.get("keywords") or []) + list(inc.get("keywords") or [])))
                        ex["deliverable_types"] = list(
                            dict.fromkeys(list(ex.get("deliverable_types") or []) + list(inc.get("deliverable_types") or []))
                        )
                        ex["topic_tags"] = list(dict.fromkeys(list(ex.get("topic_tags") or []) + list(inc.get("topic_tags") or [])))
                        ex["evidence_count"] = max(int(ex.get("evidence_count") or 1), int(inc.get("evidence_count") or 1))
                        ex["evidence_notes"] = (list(ex.get("evidence_notes") or []) + list(inc.get("evidence_notes") or []))[-5:]
                        est, ist = ex["stats"], inc["stats"]
                        for k in ("injected_count", "prevented_or_passed", "recurred_despite_injection", "baseline_recurrences"):
                            est[k] = max(int(est.get(k) or 0), int(ist.get(k) or 0))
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
                cur_st = R.load_state(cwd)
                inc_norm = R._normalize_loaded_state(raw_st)
                for sid, sdata in inc_norm["sessions"].items():
                    if sid not in cur_st["sessions"]:
                        cur_st["sessions"][sid] = sdata
                cur_rm = cur_st.setdefault("rule_metrics", {})
                for rid, mdata in (inc_norm.get("rule_metrics") or {}).items():
                    if rid not in cur_rm and isinstance(mdata, dict):
                        cur_rm[rid] = mdata
                if inc_norm["last_retrospect_at"] > cur_st["last_retrospect_at"]:
                    cur_st["last_retrospect_at"] = inc_norm["last_retrospect_at"]
                    cur_st["last_retrospect_auto"] = inc_norm["last_retrospect_auto"]
                R.prune_expired_sessions(cur_st)
                R.save_state(cur_st)

            if incoming_eps:
                cur_eps = R.load_episodes(cwd)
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
                R.save_episodes(merged_eps)

            if incoming_topics:
                cur_topics = CL.load_custom_topics()
                for slug, kws in incoming_topics.items():
                    cur_topics[slug] = list(dict.fromkeys(cur_topics.get(slug, []) + kws))
                CL.save_custom_topics(cur_topics)

        else:  # mode == "replace"
            if has_db:
                S.save_db({"cards": incoming_cards})
            if has_rules:
                G.save_rules(valid_rules)
            if has_state:
                norm_st = R._normalize_loaded_state(raw_st)
                R.prune_expired_sessions(norm_st)
                R.save_state(norm_st)
            if raw_eps is not None:
                R.save_episodes(incoming_eps)
            if clean_bundle.get("custom_topics") is not None:
                CL.save_custom_topics(incoming_topics)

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
