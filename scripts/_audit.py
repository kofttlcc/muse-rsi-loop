"""Strictly Read-Only Integrity Audit (C1) & Offline Self-Check for muse-rsi-loop v1.2.0."""

from __future__ import annotations

import json
import os
import tempfile
import zipfile
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List

import _core as C
import _guards as G
import _storage_sync as SS


def audit_system(cwd: str = "", *, auto_migrate: bool = False) -> Dict[str, Any]:
    """Audit all 8 system integrity invariants strictly read-only unless auto_migrate=True."""
    migrated_files: List[str] = []
    if auto_migrate:
        try:
            mig = SS.migrate_state_files(cwd, sync_snap=True, legacy_only=True)
            migrated_files = list(mig.get("migrated_files") or [])
        except OSError:
            migrated_files = []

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

    # 5. Snapshot existence, schema_version & freshness (5s tolerance)
    _, _, snap_file = SS.snapshot_paths(cwd)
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
                    expected_hashes[entry.name] = SS._compute_dir_sha256(entry)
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
        "migrated_files": migrated_files,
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
    """Pure stdlib isolated self-check verifying Red Lines, bundle v2, and lossless v1->v2 migration."""
    import _bundle as B
    import _retrospect as R
    import _store as S

    checks: Dict[str, bool] = {}
    errors: List[str] = []
    env_keys = ("MUSE_RSI_DATA_DIR", "MUSE_RSI_ENGINE_DIR", "MUSE_PERSISTENT_ROOT")
    saved_env = {k: os.environ.get(k) for k in env_keys}

    with tempfile.TemporaryDirectory(prefix="muse_rsi_selfcheck_") as tmpdir:
        tmp = Path(tmpdir)
        try:
            data_sub = tmp / "data"
            eng_sub = tmp / "engine"
            pers_sub = tmp / "persist"
            ws_sub = tmp / "ws"
            for sub in (data_sub, eng_sub, pers_sub, ws_sub):
                sub.mkdir(parents=True)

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
                    "id": "check-selfcheck-topic",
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
            exp_res = B.export_bundle(str(bzip), cwd=str(ws_sub))
            imp_res = B.import_bundle(str(bzip), cwd=str(ws_sub), mode="merge")
            checks["bundle_export_import"] = bool(exp_res.get("ok") and imp_res.get("ok") and bzip.is_file())
            if not checks["bundle_export_import"]:
                errors.append("Bundle v2 export/import check failed")

            # 8. Lossless v1.0.0 -> v1.2.0 migration + read-only audit verification
            v1_data = tmp / "v1_data"
            v1_pers = tmp / "v1_pers"
            v1_data.mkdir(parents=True)
            v1_pers.mkdir(parents=True)
            os.environ["MUSE_RSI_DATA_DIR"] = str(v1_data)
            os.environ["MUSE_PERSISTENT_ROOT"] = str(v1_pers)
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
            mig_res = SS.migrate_state_files(str(ws_sub), sync_snap=True, legacy_only=False)
            SS.sync_skill_stamps()
            aud_res = audit_system(str(ws_sub))
            migrated_db = S.load_db(str(ws_sub))
            migrated_st = R.load_state(str(ws_sub))
            c0 = migrated_db["cards"][0]
            checks["v1_to_v2_migration"] = (
                bool(mig_res.get("ok"))
                and bool(aud_res.get("healthy"))
                and migrated_db.get("schema_version") == 2
                and c0.get("is_seed") is True
                and c0["deliverable_types"] == ["presentation", "research_report"]
                and c0["stats"]["prevented_or_passed"] == 3
                and migrated_st.get("schema_version") == 2
                and "updated_at_ts" in migrated_st["sessions"]["legacy-s1"]
            )
            if not checks["v1_to_v2_migration"]:
                errors.append(f"v1->v2 migration check failed: audit={aud_res.get('issues')}")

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
