"""Engine bootstrap, snapshot sync/restore & lossless schema migration for muse-rsi-loop v1.2.1."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Set, Tuple

import _core as C

_SKIP_ANCESTOR_ROOTS = C._SKIP_ANCESTOR_ROOTS
_RESTORED_OK_DIRS = C._RESTORED_OK_DIRS


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0: return False
    try: os.kill(pid, 0); return True
    except ProcessLookupError: return False
    except Exception: return True


def _read_lock_holder(path_str: str) -> Tuple[int, float, int]:
    try:
        st = os.stat(path_str)
        with open(path_str, "r", encoding="utf-8", errors="replace") as fh:
            parts = fh.read().strip().split(":", 1)
        return (int(parts[0]) if parts and parts[0].isdigit() else -1), (float(parts[1]) if len(parts) > 1 else st.st_mtime), st.st_ino
    except Exception:
        return -1, 0.0, -1


def _try_unlink_same_inode(path_str: str, old_ino: int) -> bool:
    try:
        if old_ino < 0 or os.stat(path_str).st_ino == old_ino:
            os.unlink(path_str)
            return True
    except FileNotFoundError: return True
    except OSError: pass
    return False


def _oexcl_acquire(target_str: str, eff_stale: float, eff_timeout: float) -> Tuple[str, str]:
    oexcl_str, my_token, deadline = target_str + ".oexcl", f"{os.getpid()}:{time.time():.6f}\n", time.monotonic() + eff_timeout
    while True:
        try:
            fd = os.open(oexcl_str, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try: os.write(fd, my_token.encode("ascii", errors="replace"))
            finally: os.close(fd)
            return oexcl_str, my_token
        except FileExistsError:
            holder_pid, holder_ts, old_ino = _read_lock_holder(oexcl_str)
            age = max(0.0, time.time() - holder_ts) if holder_ts > 0 else 0.0
            if (time.monotonic() >= deadline or (age >= eff_stale and not _is_pid_alive(holder_pid))) and _try_unlink_same_inode(oexcl_str, old_ino):
                continue
            time.sleep(0.05)


def _oexcl_release(oexcl_path: str, token: str) -> None:
    with contextlib.suppress(OSError):
        if os.path.exists(oexcl_path):
            with open(oexcl_path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            if raw == token or raw.startswith(f"{os.getpid()}:"):
                os.unlink(oexcl_path)


def quarantine_corrupt_file(path: Path) -> Optional[Path]:
    """Move or copy a corrupt file to <name>.corrupt.<epoch> with 0o600 permissions."""
    p = Path(path)
    try:
        if not p.exists(): return None
    except OSError: return None
    epoch, counter = int(time.time()), 0
    dest = p.with_name(f"{p.name}.corrupt.{epoch}")
    while dest.exists():
        counter += 1
        dest = p.with_name(f"{p.name}.corrupt.{epoch}.{counter}")
    try: os.replace(p, dest)
    except OSError:
        try: shutil.copyfile(p, dest)
        except OSError: return None
    with contextlib.suppress(OSError):
        os.chmod(dest, 0o600)
    return dest


# ---------------------------------------------------------------------------
# Engine Manifest, Clean Copy & Skill Deployment Stamps
# ---------------------------------------------------------------------------

def _collect_runtime_file_stats(root: Path) -> Dict[str, List[int]]:
    return C._compute_runtime_manifest(root)["file_stats"]


def _walk_clean_rel_files(base: Path, *, skip_names: Set[str] = frozenset()) -> List[Path]:
    rels: List[Path] = []
    for r, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git") and not os.path.islink(Path(r) / d))
        for name in sorted(files):
            if name.endswith((".pyc", ".pyo")) or name == ".DS_Store" or name in skip_names:
                continue
            fp = Path(r) / name
            if not os.path.islink(fp):
                rels.append(fp.relative_to(base))
    return rels


def compute_tree_manifest(root: Path) -> Dict[str, Any]:
    """Delegate deterministic SHA-256 manifest computation to _core._compute_runtime_manifest."""
    m = C._compute_runtime_manifest(root, include_file_hashes=True)
    return {"manifest_sha256": m["manifest_sha256"], "file_count": m["file_count"], "files": m["files"]}


def _compute_dir_sha256(dir_path: Path) -> str:
    h = hashlib.sha256()
    if not dir_path.is_dir():
        return h.hexdigest()
    for rel in sorted(_walk_clean_rel_files(dir_path, skip_names={".muse_rsi_skill_stamp.json"}), key=lambda x: x.as_posix()):
        h.update(rel.as_posix().encode("utf-8") + b"\x00" + (dir_path / rel).read_bytes() + b"\x00")
    return h.hexdigest()


def _clean_copy_dir(src_dir: Path, dst_dir: Path, *, set_exec_scripts: bool = False) -> None:
    dst_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = dst_dir.parent / f".{dst_dir.name}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    shutil.rmtree(tmp_dir, ignore_errors=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        for rel in _walk_clean_rel_files(src_dir):
            df = tmp_dir / rel
            df.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_dir / rel, df, follow_symlinks=False)
            if set_exec_scripts and df.suffix == ".py":
                with contextlib.suppress(OSError):
                    os.chmod(df, 0o755)
        if dst_dir.exists() or os.path.islink(dst_dir):
            dst_dir.unlink() if (os.path.islink(dst_dir) or dst_dir.is_file()) else shutil.rmtree(dst_dir)
        os.replace(tmp_dir, dst_dir)
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


def _backup_custom_skill_if_needed(
    target_skill_dir: Path, skill_name: str, incoming_sha: str, deploy_stamp_sha: str = "",
) -> Optional[str]:
    """3-way hash guard: back up user-customized target skill dir (0o700, keep newest 5) before overwrite."""
    if os.path.islink(target_skill_dir) or not target_skill_dir.is_dir():
        return None
    if not _walk_clean_rel_files(target_skill_dir, skip_names={".muse_rsi_skill_stamp.json"}):
        return None
    existing_sha = _compute_dir_sha256(target_skill_dir)
    local_stamp = C.load_json(target_skill_dir / ".muse_rsi_skill_stamp.json", None)
    target_local_sha = str(local_stamp.get("sha256") or "").strip() if isinstance(local_stamp, dict) else ""
    if existing_sha in ({incoming_sha, target_local_sha, deploy_stamp_sha} - {""}):
        return None

    backups_root = C.data_dir() / "backups"
    if os.path.islink(backups_root):
        return None
    backups_root.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(backups_root, 0o700)
    safe_name = C._sanitize_slug(skill_name)
    sec, us = divmod(time.time_ns() // 1_000, 1_000_000)
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(sec))
    bdir = backups_root / f"skill_{safe_name}_{ts}_{us:06d}"
    seq = 1
    while bdir.exists() or os.path.islink(bdir):
        bdir = backups_root / f"skill_{safe_name}_{ts}_{us:06d}_{seq}"
        seq += 1
    _clean_copy_dir(target_skill_dir, bdir)
    with contextlib.suppress(OSError):
        os.chmod(bdir, 0o700)
    prefix = f"skill_{safe_name}_"
    baks = sorted((p for p in backups_root.iterdir() if not p.is_symlink() and p.is_dir() and p.name.startswith(prefix)), key=lambda p: p.name)
    for old_bak in baks[:-5]:
        shutil.rmtree(old_bak, ignore_errors=True)
    return str(bdir)


def sync_skill_stamps(src_root: Optional[Path] = None) -> Dict[str, Any]:
    """Compute per-skill SHA-256 stamps, write skill_deploy_stamp.json, and sync non-sandbox host targets."""
    root = (src_root or C.plugin_source_root()).resolve()
    skills_src = root / "skills"
    skill_hashes: Dict[str, str] = {}
    if skills_src.is_dir():
        for entry in sorted(skills_src.iterdir()):
            if entry.is_dir() and not entry.is_symlink() and not entry.name.startswith("."):
                skill_hashes[entry.name] = _compute_dir_sha256(entry)

    prev_deploy = C.load_json(C.data_dir() / "skill_deploy_stamp.json", None)
    prev_hashes = prev_deploy.get("skills") if isinstance(prev_deploy, dict) and isinstance(prev_deploy.get("skills"), dict) else {}
    sandbox_active = bool(os.environ.get("MUSE_RSI_DATA_DIR", "").strip() or os.environ.get("MUSE_RSI_ENGINE_DIR", "").strip())
    deployed_targets: List[str] = []
    skill_backups: List[str] = []
    env_home = os.environ.get("HOME", "").strip()
    if not sandbox_active and env_home:
        home_path = Path(env_home).expanduser()
        cand_targets = [home_path / ".config" / "muse" / "skills"]
        if (ws_skills := home_path / "workspace" / "skills").is_dir():
            cand_targets.append(ws_skills)
        for tgt_base in cand_targets:
            try:
                tgt_base.mkdir(parents=True, exist_ok=True)
                for sname, shash in skill_hashes.items():
                    s_dst = tgt_base / sname
                    if bak := _backup_custom_skill_if_needed(s_dst, sname, shash, str(prev_hashes.get(sname) or "").strip()):
                        skill_backups.append(bak)
                    _clean_copy_dir(skills_src / sname, s_dst)
                    C.atomic_write_json(
                        s_dst / ".muse_rsi_skill_stamp.json",
                        {"schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "skill": sname, "sha256": shash, "updated_at": C.now_iso()},
                        mode=0o600, compact=True,
                    )
                deployed_targets.append(str(tgt_base))
            except OSError:
                continue

    stamp_doc: Dict[str, Any] = {
        "schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "source": str(root),
        "skills": skill_hashes, "targets": deployed_targets, "backups": skill_backups,
        "sandbox_skipped_host_targets": sandbox_active, "updated_at": C.now_iso(),
    }
    C.atomic_write_json(C.data_dir() / "skill_deploy_stamp.json", stamp_doc, mode=0o600)
    return stamp_doc


def do_engine_bootstrap(
    src_root: Path, dst_root: Path, *, stamp: Any = None, has_core: bool = False,
    cur_stats: Optional[Dict[str, List[int]]] = None, cur_manifest: Optional[Dict[str, Any]] = None,
    auto_migrate: bool = True,
) -> Dict[str, Any]:
    """Perform full whitelist copy to engine_dir, write stamp, sync skills, and migrate old schemas."""
    src_root_str, dst_root_str = str(src_root), str(dst_root)
    stamp_path, dd = dst_root / ".engine_stamp.json", C.data_dir()
    skill_stamp_file = dd / "skill_deploy_stamp.json"

    manifest = cur_manifest if isinstance(cur_manifest, dict) and "manifest_sha256" in cur_manifest else C._compute_runtime_manifest(src_root)
    current_sha = manifest["manifest_sha256"]
    stats_map = manifest["file_stats"] if cur_stats is None else cur_stats

    if (
        isinstance(stamp, dict) and stamp.get("version") == C.VERSION
        and stamp.get("source") == src_root_str and stamp.get("manifest_sha256") == current_sha and has_core
    ):
        stamp["file_stats"] = stats_map
        C.atomic_write_json(stamp_path, stamp, mode=0o600, compact=True, sync=False, ensure_parent=False)
        if not os.path.isfile(str(skill_stamp_file)):
            sync_skill_stamps(src_root)
        mig_files: List[str] = []
        if auto_migrate and _any_state_file_needs_migration(dd):
            with contextlib.suppress(OSError):
                mig_files = list(migrate_state_files(sync_snap=True, legacy_only=False).get("migrated_files") or [])
        out_hit: Dict[str, Any] = {"bootstrapped": False, "engine_dir": dst_root_str, "cached": True}
        if mig_files:
            out_hit["migrated_files"] = mig_files
        return out_hit

    prev_version = str(stamp.get("version") or "").strip() if isinstance(stamp, dict) else ""
    stamp_missing_or_upgrade = (not isinstance(stamp, dict)) or (prev_version != C.VERSION)
    has_existing_state = any((dd / f).is_file() for f in ("experience_db.json", "check_rules.json", "retrospect_state.json", "config.json"))

    for item in C.WHITELIST_RUNTIME_TOP_ITEMS:
        src_item, dst_item = src_root / item, dst_root / item
        if os.path.islink(src_item) or not src_item.exists():
            if dst_item.exists() or os.path.islink(dst_item):
                with contextlib.suppress(OSError):
                    dst_item.unlink() if (os.path.islink(dst_item) or dst_item.is_file()) else shutil.rmtree(dst_item)
            continue
        if src_item.is_dir():
            _clean_copy_dir(src_item, dst_item, set_exec_scripts=(item == "scripts"))
        elif src_item.is_file():
            dst_item.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_item, dst_item, follow_symlinks=False)
            if item == "install_on_muse.sh":
                with contextlib.suppress(OSError):
                    os.chmod(dst_item, 0o755)

    C.atomic_write_json(
        stamp_path,
        {"schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "source": src_root_str,
         "manifest_sha256": current_sha, "file_count": manifest["file_count"],
         "file_stats": stats_map, "bootstrapped_at": C.now_iso()},
        mode=0o600, compact=True, sync=False, ensure_parent=False,
    )
    sync_skill_stamps(src_root)

    mig_files = []
    if auto_migrate and ((stamp_missing_or_upgrade and has_existing_state) or _any_state_file_needs_migration(dd)):
        with contextlib.suppress(OSError):
            mig_files = list(migrate_state_files(sync_snap=True, legacy_only=False).get("migrated_files") or [])

    out_boot: Dict[str, Any] = {"bootstrapped": True, "engine_dir": dst_root_str, "manifest_sha256": current_sha}
    if mig_files:
        out_boot["migrated_files"] = mig_files
    return out_boot


# ---------------------------------------------------------------------------
# Persistent Root & Hidden Snapshot Sync / Restore
# ---------------------------------------------------------------------------

def _is_tmp_path(p: Path) -> bool:
    s = os.path.normpath(str(p))
    return s == "/tmp" or s.startswith("/tmp/") or s == "/var/tmp" or s.startswith("/var/tmp/") or s == "/"


def resolve_persistent_root(payload_cwd: str = "") -> Path:
    """Resolve persistent root: (1) MUSE_PERSISTENT_ROOT -> (2) config.json -> (3) ancestor snapshot -> (4) data base."""
    return Path(C._resolve_persistent_root_str(payload_cwd))


def snapshot_paths(payload_cwd: str = "") -> Tuple[Path, Path, Path]:
    snap_dir = resolve_persistent_root(payload_cwd) / ".muse-rsi"
    return snap_dir, snap_dir / ".gitignore", snap_dir / "snapshot.json"


def _ensure_hidden_snap_dir(snap_dir: Path, gitignore_path: Path) -> None:
    snap_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(snap_dir, 0o700)
    if not gitignore_path.exists():
        C.atomic_write_text(gitignore_path, "*\n", mode=0o600)


def _parse_jsonl_bytes_strict(raw_bytes: bytes) -> Tuple[List[Dict[str, Any]], str]:
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return [], "corrupt"
    rows: List[Dict[str, Any]] = []
    non_empty = bad = 0
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        non_empty += 1
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                rows.append(obj)
            else:
                bad += 1
        except Exception:
            bad += 1
    if non_empty > 0 and len(rows) == 0 and bad > 0:
        return [], "corrupt"
    return rows, "ok"


def _read_jsonl_strict(path: Path) -> Tuple[List[Dict[str, Any]], str]:
    try:
        if not path.exists():
            return [], "missing"
        raw_bytes = path.read_bytes()
    except OSError:
        return [], "corrupt"
    return _parse_jsonl_bytes_strict(raw_bytes)


def _cap_active_episodes(rows: List[Dict[str, Any]], limit: int = C.MAX_ACTIVE_EPISODES) -> Tuple[List[Dict[str, Any]], int]:
    if len(rows) <= limit:
        return list(rows), 0
    unsettled_states = {"PENDING_24H", "IN_CHAT_OBSERVATION", "UNVERIFIED_DEADLOCK_BYPASS"}
    unsettled = [r for r in rows if r.get("state") in unsettled_states]
    settled = [r for r in rows if r.get("state") not in unsettled_states]
    slots = max(0, limit - len(unsettled))
    kept_set = {id(r) for r in unsettled} | {id(r) for r in (settled[-slots:] if slots > 0 else [])}
    kept = [r for r in rows if id(r) in kept_set]
    return kept, max(0, len(rows) - len(kept))


def _count_archive_lines(path: Path) -> int:
    try:
        if not path.is_file():
            return 0
        return sum(1 for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
    except OSError:
        return 0


def _load_artifact_or_prev(path: Path, prev_arts: Dict[str, Any], key: str, *, require_dict: bool = False) -> Any:
    val, st = C.load_json_strict(path, None)
    invalid = (st != "ok") or (not isinstance(val, dict) if require_dict else val is None)
    if invalid and prev_arts.get(key) is not None:
        return prev_arts[key]
    return val


def sync_snapshot(payload_cwd: str = "") -> Dict[str, Any]:
    """Backup state artifacts (secret-redacted) into .muse-rsi/snapshot.json with episode-fingerprint caching."""
    dd, pinfo = C.data_dir(), C.resolve_persistent_root_info(payload_cwd)
    snap_dir = Path(pinfo["root"]) / ".muse-rsi"
    gitignore_path, snap_file = snap_dir / ".gitignore", snap_dir / "snapshot.json"
    _ensure_hidden_snap_dir(snap_dir, gitignore_path)

    prev_snap, prev_status = C.load_json_strict(snap_file, None)
    prev_ok = prev_status == "ok" and isinstance(prev_snap, dict)
    prev_arts = prev_snap.get("artifacts") if (prev_ok and isinstance(prev_snap.get("artifacts"), dict)) else {}

    ep_file, ep_fp, ep_raw_bytes = dd / "episodes.jsonl", None, None
    with contextlib.suppress(OSError):
        st_ep, ep_raw_bytes = ep_file.stat(), ep_file.read_bytes()
        ep_fp = [int(st_ep.st_mtime_ns), int(st_ep.st_size), int(st_ep.st_ino), hashlib.sha256(ep_raw_bytes).hexdigest()]

    overflow_count = 0
    if prev_ok and ep_fp is not None and prev_snap.get("episodes_fingerprint") == ep_fp and isinstance(prev_arts.get("episodes"), list):
        ep_rows, overflow_count = prev_arts["episodes"], int(prev_snap.get("episodes_overflow_count") or 0)
    else:
        ep_rows, ep_st = _parse_jsonl_bytes_strict(ep_raw_bytes) if ep_raw_bytes is not None else _read_jsonl_strict(ep_file)
        if ep_st == "corrupt" and isinstance(prev_arts.get("episodes"), list):
            ep_rows = prev_arts["episodes"]
            ep_fp = prev_snap.get("episodes_fingerprint") if prev_ok else None
            overflow_count = int(prev_snap.get("episodes_overflow_count") or 0) if prev_ok else 0
        elif ep_st == "missing" and isinstance(prev_arts.get("episodes"), list) and prev_arts["episodes"]:
            ep_rows, ep_fp = prev_arts["episodes"], None
            overflow_count = int(prev_snap.get("episodes_overflow_count") or 0) if prev_ok else 0
        else:
            ep_rows, overflow_count = _cap_active_episodes(ep_rows, C.MAX_ACTIVE_EPISODES)
            ep_rows = C.redact_json_leaves(ep_rows)

    archived_count = _count_archive_lines(dd / "episodes.archive.jsonl") + overflow_count
    project_priors: Dict[str, Any] = {}
    prev_proj = prev_arts.get("project_priors") if isinstance(prev_arts.get("project_priors"), dict) else {}
    if (proj_dir := dd / "projects").is_dir():
        for p in sorted(proj_dir.iterdir()):
            if p.is_dir() and (pf := p / "priors.json").exists():
                loaded, pst = C.load_json_strict(pf, None)
                if pst == "ok" and loaded is not None:
                    project_priors[p.name] = loaded
                elif p.name in prev_proj:
                    project_priors[p.name] = prev_proj[p.name]
    for k, v in prev_proj.items():
        if k not in project_priors and v is not None:
            project_priors[k] = v

    redacted_small = C.redact_json_leaves({
        "experience_db": _load_artifact_or_prev(dd / "experience_db.json", prev_arts, "experience_db", require_dict=True),
        "check_rules": _load_artifact_or_prev(dd / "check_rules.json", prev_arts, "check_rules"),
        "retrospect_state": _load_artifact_or_prev(dd / "retrospect_state.json", prev_arts, "retrospect_state", require_dict=True),
        "project_priors": project_priors,
        "custom_topics": _load_artifact_or_prev(dd / "custom_topics.json", prev_arts, "custom_topics"),
        "pending_proposals": _load_artifact_or_prev(dd / "pending_proposals.json", prev_arts, "pending_proposals"),
        "config": _load_artifact_or_prev(dd / "config.json", prev_arts, "config", require_dict=True),
    })
    redacted_small["episodes"] = ep_rows

    payload = {
        "schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "updated_at": C.now_iso(),
        "isolated_snapshot": bool(pinfo["isolated_snapshot"]),
        "episodes_fingerprint": ep_fp, "episodes_overflow_count": overflow_count,
        "episodes_archived_count": archived_count, "artifacts": redacted_small,
    }
    C.atomic_write_json(snap_file, payload, mode=0o600, sync=True)
    return {
        "snapshot_path": str(snap_file), "project_count": len(project_priors),
        "episodes_count": len(ep_rows), "episodes_archived_count": archived_count,
        "isolated_snapshot": bool(pinfo["isolated_snapshot"]),
        "effective_persistent_root": pinfo["root"], "isolation_warning": pinfo["isolation_warning"],
    }


def _record_recovery_warning_in_state(dd: Path, warning: str) -> None:
    state_file = dd / "retrospect_state.json"
    st, status = C.load_json_strict(state_file, None)
    if status != "ok" or not isinstance(st, dict) or not isinstance(st.get("sessions"), dict):
        st = {
            "schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "updated_at": C.now_iso(),
            "last_retrospect_at": "", "last_retrospect_auto": False,
            "last_recovery_warning": warning, "sessions": {},
        }
    else:
        st["last_recovery_warning"] = warning
        st["updated_at"] = C.now_iso()
    C.atomic_write_json(state_file, st, mode=0o600, compact=True, sync=False)


def _quarantine_forced_files(
    dd: Path, art_paths: Dict[str, Path], forced: Set[str], msg_template: str, *, extra_path: Optional[Path] = None,
) -> None:
    corrupt_names: List[str] = []
    with C.file_lock(dd / ".state.lock"):
        if extra_path is not None and quarantine_corrupt_file(extra_path) is not None:
            corrupt_names.append(extra_path.name)
        for key in sorted(forced):
            tp = art_paths.get(key)
            if tp is not None and tp.exists() and quarantine_corrupt_file(tp) is not None:
                corrupt_names.append(tp.name)
        if corrupt_names:
            _record_recovery_warning_in_state(dd, msg_template.format(", ".join(corrupt_names)))


def _restore_corrupt_or_forced(dd_str: str, payload_cwd: str = "", force_artifacts: Optional[Set[str]] = None) -> bool:
    """Full quarantine-aware snapshot restore for corrupt, partial, or forced recovery paths."""
    dd, forced = Path(dd_str), set(force_artifacts or ())
    exp_str, rules_str, state_str = (os.path.join(dd_str, f) for f in ("experience_db.json", "check_rules.json", "retrospect_state.json"))
    _, _, snap_file = snapshot_paths(payload_cwd)
    art_paths = {
        "experience_db": Path(exp_str), "check_rules": Path(rules_str), "retrospect_state": Path(state_str),
        "episodes": dd / "episodes.jsonl", "custom_topics": dd / "custom_topics.json",
        "pending_proposals": dd / "pending_proposals.json", "config": dd / "config.json",
    }
    if not os.path.exists(str(snap_file)):
        if forced:
            _quarantine_forced_files(dd, art_paths, forced, "Quarantined corrupt file(s) without snapshot ({}); falling back to seed/default.")
        return False
    snap, snap_status = C.load_json_strict(snap_file, None)
    if snap_status != "ok" or not isinstance(snap, dict) or not isinstance(snap.get("artifacts"), dict):
        _quarantine_forced_files(dd, art_paths, forced, "Corrupt snapshot/state quarantined ({}); fallback to seed.", extra_path=snap_file)
        return False

    arts, corrupt_names = snap["artifacts"], []
    restored_any = had_corrupt = config_restored = False
    with C.file_lock(dd / ".state.lock"):
        if force_artifacts is None and os.path.exists(exp_str) and os.path.exists(rules_str) and os.path.exists(state_str):
            _RESTORED_OK_DIRS.add(dd_str)
            return False

        for art_key in ("experience_db", "check_rules", "retrospect_state", "custom_topics", "pending_proposals", "config"):
            target_path, snap_val = art_paths[art_key], arts.get(art_key)
            exists_now = os.path.exists(str(target_path))
            if exists_now and (art_key in forced or C.load_json_strict(target_path, None)[1] == "corrupt"):
                if quarantine_corrupt_file(target_path) is not None:
                    corrupt_names.append(target_path.name)
                had_corrupt, exists_now = True, False
            if not exists_now and snap_val is not None:
                C.atomic_write_json(target_path, snap_val, mode=0o600, compact=True, sync=False, ensure_parent=False)
                restored_any, config_restored = True, config_restored or (art_key == "config")

        ep_path, ep_snap = art_paths["episodes"], arts.get("episodes")
        ep_exists, ep_corrupt = os.path.exists(str(ep_path)), False
        if ep_exists and ("episodes" in forced or _read_jsonl_strict(ep_path)[1] == "corrupt"):
            if quarantine_corrupt_file(ep_path) is not None:
                corrupt_names.append(ep_path.name)
            had_corrupt, ep_corrupt, ep_exists = True, True, False
        if not ep_exists and isinstance(ep_snap, list) and (ep_snap or ep_corrupt):
            lines = [json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in ep_snap if isinstance(r, dict)]
            C.atomic_write_text(ep_path, ("\n".join(lines) + "\n") if lines else "", mode=0o600, sync=False, ensure_parent=False)
            restored_any = True

        if isinstance(proj_priors := arts.get("project_priors"), dict) and proj_priors:
            proj_base = os.path.join(dd_str, "projects")
            for slug, pdata in proj_priors.items():
                if pdata is None: continue
                pdir = os.path.join(proj_base, C._sanitize_slug(str(slug)))
                pf = Path(pdir) / "priors.json"
                pf_exists = os.path.exists(str(pf))
                if pf_exists and ("project_priors" in forced or C.load_json_strict(pf, None)[1] == "corrupt"):
                    if quarantine_corrupt_file(pf) is not None:
                        corrupt_names.append(pf.name)
                    had_corrupt, pf_exists = True, False
                if not pf_exists:
                    os.makedirs(pdir, exist_ok=True)
                    C.atomic_write_json(pf, pdata, mode=0o600, compact=True, sync=False, ensure_parent=False)
                    restored_any = True

        if had_corrupt:
            _record_recovery_warning_in_state(dd, f"Recovered corrupt state file(s) from snapshot: {', '.join(corrupt_names)}")

    if config_restored:
        C.invalidate_probe_cache()
    elif os.path.exists(exp_str) and os.path.exists(rules_str) and os.path.exists(state_str):
        _RESTORED_OK_DIRS.add(dd_str)
    return restored_any


restore_from_snapshot_if_needed = C.restore_from_snapshot_if_needed


# ---------------------------------------------------------------------------
# Lossless Idempotent State Schema Migration (R1 + C1)
# ---------------------------------------------------------------------------

def _norm_bucket_list_lossless(raw_types: Any) -> List[str]:
    if not isinstance(raw_types, list): return []
    out: List[str] = []
    for item in raw_types:
        if not (raw_s := str(item or "").strip()): continue
        try:
            if norm := C.normalize_bucket(raw_s, allow_empty=True): out.append(norm)
        except ValueError:
            out.append(raw_s)
    return list(dict.fromkeys(out))


def _norm_items_buckets_lossless(items: Any) -> List[Any]:
    out: List[Any] = []
    for item in (items or []):
        if isinstance(item, dict):
            cp = dict(item)
            if isinstance(cp.get("deliverable_types"), list):
                cp["deliverable_types"] = _norm_bucket_list_lossless(cp["deliverable_types"])
            out.append(cp)
        else:
            out.append(item)
    return out


def _needs_schema_migration(data: Any, *, legacy_only: bool = False, allow_list: bool = False) -> bool:
    if allow_list and isinstance(data, list):
        return True
    if not isinstance(data, dict):
        return False
    sv = data.get("schema_version")
    if sv is None:
        return True
    if legacy_only:
        return False
    return type(sv) is int and 0 <= sv < C.SCHEMA_VERSION


def _any_state_file_needs_migration(dd: Path) -> bool:
    checks = (
        ("experience_db.json", False, lambda d: isinstance(d, dict) and isinstance(d.get("cards"), list)),
        ("check_rules.json", True, lambda d: isinstance(d, list) or (isinstance(d, dict) and isinstance(d.get("rules"), list))),
        ("retrospect_state.json", False, lambda d: isinstance(d, dict) and isinstance(d.get("sessions"), dict)),
        ("config.json", False, lambda d: isinstance(d, dict)),
        ("custom_topics.json", False, lambda d: isinstance(d, dict)),
        ("pending_proposals.json", False, lambda d: isinstance(d, dict)),
    )
    for fname, allow_list, valid_shape in checks:
        data, st = C.load_json_strict(dd / fname, None)
        if st == "ok" and valid_shape(data) and _needs_schema_migration(data, legacy_only=False, allow_list=allow_list):
            return True
    return False


def migrate_state_files(
    payload_cwd: str = "", *, sync_snap: bool = True, legacy_only: bool = False, refresh_skill_stamp: bool = False,
) -> Dict[str, Any]:
    """Losslessly migrate valid legacy/old-schema state files (0 <= schema_version < 2) without touching corrupt files."""
    dd = C.data_dir()
    migrated_files: List[str] = []
    now_str, now_ts = C.now_iso(), time.time()
    ver_meta = {"schema_version": C.SCHEMA_VERSION, "version": C.VERSION, "updated_at": now_str}

    with C.file_lock(dd / ".state.lock"):
        exp_p = dd / "experience_db.json"
        exp_data, exp_st = C.load_json_strict(exp_p, None)
        if exp_st == "ok" and isinstance(exp_data, dict) and isinstance(exp_data.get("cards"), list) and _needs_schema_migration(exp_data, legacy_only=legacy_only):
            out_exp = {**exp_data, "cards": _norm_items_buckets_lossless(exp_data["cards"]), **ver_meta}
            C.atomic_write_json(exp_p, out_exp, mode=0o600)
            migrated_files.append("experience_db.json")

        rules_p = dd / "check_rules.json"
        rules_data, rules_st = C.load_json_strict(rules_p, None)
        valid_rules = isinstance(rules_data, list) or (isinstance(rules_data, dict) and isinstance(rules_data.get("rules"), list))
        if rules_st == "ok" and valid_rules and _needs_schema_migration(rules_data, legacy_only=legacy_only, allow_list=True):
            out_rules: Dict[str, Any] = {} if isinstance(rules_data, list) else dict(rules_data)
            raw_rules: Any = rules_data if isinstance(rules_data, list) else out_rules["rules"]
            out_rules.update({**ver_meta, "rules": _norm_items_buckets_lossless(raw_rules)})
            C.atomic_write_json(rules_p, out_rules, mode=0o600)
            migrated_files.append("check_rules.json")

        state_p = dd / "retrospect_state.json"
        state_data, state_st = C.load_json_strict(state_p, None)
        if state_st == "ok" and isinstance(state_data, dict) and isinstance(state_data.get("sessions"), dict) and _needs_schema_migration(state_data, legacy_only=legacy_only):
            out_st = dict(state_data)
            norm_sessions: Dict[str, Any] = {}
            for sid, sdata in out_st["sessions"].items():
                if isinstance(sdata, dict):
                    sd = dict(sdata)
                    if sd.get("updated_at_ts") is None:
                        try:
                            pre_ts = float(sd.get("pre_files_ts") or 0.0)
                        except (TypeError, ValueError):
                            pre_ts = 0.0
                        sd["updated_at_ts"] = pre_ts if pre_ts > 0.0 else now_ts
                    norm_sessions[str(sid)] = sd
                else:
                    norm_sessions[str(sid)] = sdata
            out_st.update({"sessions": norm_sessions, **ver_meta})
            C.atomic_write_json(state_p, out_st, mode=0o600)
            migrated_files.append("retrospect_state.json")

        cfg_p = dd / "config.json"
        cfg_data, cfg_st = C.load_json_strict(cfg_p, None)
        if cfg_st == "missing" and not legacy_only:
            C.atomic_write_json(cfg_p, C._default_config(), mode=0o600)
            migrated_files.append("config.json")
        elif cfg_st == "ok" and _needs_schema_migration(cfg_data, legacy_only=legacy_only):
            C.atomic_write_json(cfg_p, {**C._default_config(), **cfg_data, **ver_meta}, mode=0o600)
            migrated_files.append("config.json")

        for opt_name in ("custom_topics.json", "pending_proposals.json"):
            opt_p = dd / opt_name
            opt_data, opt_st = C.load_json_strict(opt_p, None)
            if opt_st == "ok" and _needs_schema_migration(opt_data, legacy_only=legacy_only):
                C.atomic_write_json(opt_p, {**opt_data, **ver_meta}, mode=0o600)
                migrated_files.append(opt_name)

        if refresh_skill_stamp:
            st_doc, st_st = C.load_json_strict(dd / "skill_deploy_stamp.json", None)
            if st_st != "ok" or not isinstance(st_doc, dict) or st_doc.get("version") != C.VERSION or st_doc.get("schema_version") != C.SCHEMA_VERSION:
                sync_skill_stamps()
                migrated_files.append("skill_deploy_stamp.json")

        if sync_snap:
            _, _, snap_file = snapshot_paths(payload_cwd)
            snap_data, snap_st = C.load_json_strict(snap_file, None)
            snap_needs_mig = snap_st == "ok" and _needs_schema_migration(snap_data, legacy_only=legacy_only)
            if migrated_files or snap_needs_mig:
                sync_snapshot(payload_cwd)
                if snap_needs_mig and "snapshot.json" not in migrated_files:
                    migrated_files.append("snapshot.json")

    return {"ok": True, "migrated_files": migrated_files, "schema_version": C.SCHEMA_VERSION}
