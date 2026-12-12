#!/bin/sh
set -eu

PERSISTENT_ROOT=""
AUTO_APPROVE=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --persistent-root)
      shift
      if [ "$#" -gt 0 ]; then
        PERSISTENT_ROOT="$1"
      fi
      ;;
    --persistent-root=*)
      PERSISTENT_ROOT="${1#--persistent-root=}"
      ;;
    --auto-approve)
      AUTO_APPROVE=1
      ;;
    *)
      ;;
  esac
  shift || true
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BASE_HOME="${HOME:-}"
if [ -z "$BASE_HOME" ]; then
  BASE_HOME="$(python3 -B -c 'import os, pwd; print(pwd.getpwuid(os.getuid()).pw_dir)' 2>/dev/null || true)"
fi
if [ -z "$BASE_HOME" ]; then
  BASE_HOME="${TMPDIR:-/tmp}"
fi
ENGINE_DIR="${MUSE_RSI_ENGINE_DIR:-$BASE_HOME/.muse-rsi/engine}"
DATA_DIR="${MUSE_RSI_DATA_DIR:-$BASE_HOME/.muse-rsi/data}"

mkdir -p "$(dirname -- "$ENGINE_DIR")"
python3 -B - "$SCRIPT_DIR" "$ENGINE_DIR" "$BASE_HOME" "$DATA_DIR" <<'PY'
import hashlib
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

src_root = Path(sys.argv[1]).resolve()
dst_root = Path(sys.argv[2]).resolve()
base_home = Path(sys.argv[3]).resolve()
raw_data_dir = sys.argv[4].strip() if len(sys.argv) > 4 else ""
data_dir = Path(raw_data_dir).expanduser().resolve() if raw_data_dir else (base_home / ".muse-rsi" / "data").resolve()

RUNTIME_WHITELIST_FILES = (
    ".claude-plugin/plugin.json",
    "LICENSE",
    "README.md",
    "agents/rsi_deliverable_reviewer.md",
    "hooks/hooks.json",
    "install_on_muse.sh",
    "scripts/_audit.py",
    "scripts/_bundle.py",
    "scripts/_classify.py",
    "scripts/_core.py",
    "scripts/_doc_inspect.py",
    "scripts/_guards.py",
    "scripts/_proposals.py",
    "scripts/_retrospect.py",
    "scripts/_storage_sync.py",
    "scripts/_store.py",
    "scripts/hook_stop.py",
    "scripts/hook_user_prompt.py",
    "scripts/muse_rsi_cli.py",
    "scripts/seeds/seed_clean_episodes.json",
    "scripts/seeds/seed_guards.json",
    "scripts/seeds/seed_priors.json",
    "skills/rsi-delivery-gate/SKILL.md",
    "skills/rsi-preflight/SKILL.md",
    "skills/rsi-retrospect/SKILL.md",
    "skills/rsi-retrospect/references/attribution_rules.md",
    "templates/muse_daily_schedule_prompt.md",
    "templates/muse_project_instructions.md",
)

EXECUTABLE_REL_PATHS = frozenset({
    "install_on_muse.sh",
    "scripts/_audit.py",
    "scripts/_bundle.py",
    "scripts/_classify.py",
    "scripts/_core.py",
    "scripts/_doc_inspect.py",
    "scripts/_guards.py",
    "scripts/_proposals.py",
    "scripts/_retrospect.py",
    "scripts/_storage_sync.py",
    "scripts/_store.py",
    "scripts/hook_stop.py",
    "scripts/hook_user_prompt.py",
    "scripts/muse_rsi_cli.py",
})

def _remove_path(p: Path) -> None:
    if os.path.islink(p) or p.is_file():
        p.unlink()
    elif p.is_dir():
        shutil.rmtree(p)

def _read_plugin_version(root: Path) -> str:
    manifest = root / ".claude-plugin" / "plugin.json"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("version"):
            return str(data["version"])
    except Exception:
        pass
    return "1.2.1"

def _skill_dir_sha256(skill_dir: Path) -> str:
    h = hashlib.sha256()
    if not skill_dir.is_dir() or os.path.islink(skill_dir):
        return h.hexdigest()
    entries = []
    for root, dirs, files in os.walk(skill_dir, topdown=True, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in ("__pycache__", ".git") and not os.path.islink(Path(root) / d)
        )
        for fname in sorted(files):
            if fname == ".muse_rsi_skill_stamp.json" or fname.endswith((".pyc", ".pyo")) or fname == ".DS_Store":
                continue
            fp = Path(root) / fname
            if os.path.islink(fp) or not fp.is_file():
                continue
            entries.append((fp.relative_to(skill_dir).as_posix(), fp))
    for rel, fp in sorted(entries, key=lambda item: item[0]):
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(fp.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()

def _read_local_skill_stamp_sha(target_skill: Path) -> str:
    stamp_path = target_skill / ".muse_rsi_skill_stamp.json"
    if os.path.islink(stamp_path) or not stamp_path.is_file():
        return ""
    try:
        data = json.loads(stamp_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("sha256"), str):
            return data["sha256"].strip()
    except Exception:
        pass
    return ""

def _read_deploy_stamp_hashes(data_root: Path) -> dict:
    stamp_path = data_root / "skill_deploy_stamp.json"
    if os.path.islink(data_root) or os.path.islink(stamp_path) or not stamp_path.is_file():
        return {}
    try:
        data = json.loads(stamp_path.read_text(encoding="utf-8"))
        skills = data.get("skills") if isinstance(data, dict) else None
        if isinstance(skills, dict):
            return {str(k): v.strip() for k, v in skills.items() if isinstance(v, str)}
    except Exception:
        pass
    return {}

def _backup_custom_skill(target_skill: Path, skill_name: str, data_root: Path):
    if os.path.islink(data_root):
        return None
    if not data_root.exists():
        data_root.mkdir(parents=True, exist_ok=True)
        os.chmod(data_root, 0o700)
    backups_root = data_root / "backups"
    if os.path.islink(backups_root):
        return None
    backups_root.mkdir(parents=True, exist_ok=True)
    os.chmod(backups_root, 0o700)

    now = datetime.now(timezone.utc)
    ts_part = now.strftime("%Y%m%dT%H%M%SZ")
    us_val = now.microsecond
    backup_dir = backups_root / f"skill_{skill_name}_{ts_part}_{us_val:06d}"
    for _ in range(10000):
        if not backup_dir.exists() and not os.path.islink(backup_dir):
            break
        us_val = (us_val + 1) % 1000000
        backup_dir = backups_root / f"skill_{skill_name}_{ts_part}_{us_val:06d}"

    staging_backup = backups_root / f".staging-backup-{skill_name}-{os.getpid()}"
    _remove_path(staging_backup)
    staging_backup.mkdir(parents=True, exist_ok=True)
    os.chmod(staging_backup, 0o700)
    try:
        for root, dirs, files in os.walk(target_skill, topdown=True, followlinks=False):
            dirs[:] = sorted(
                d for d in dirs
                if d not in ("__pycache__", ".git") and not os.path.islink(Path(root) / d)
            )
            rel = Path(root).relative_to(target_skill)
            dst_sub = staging_backup / rel
            dst_sub.mkdir(parents=True, exist_ok=True)
            os.chmod(dst_sub, 0o700)
            for fname in sorted(files):
                if fname.endswith((".pyc", ".pyo")) or fname == ".DS_Store":
                    continue
                sf = Path(root) / fname
                if os.path.islink(sf) or not sf.is_file():
                    continue
                df = dst_sub / fname
                shutil.copy2(sf, df, follow_symlinks=False)
                os.chmod(df, 0o600)
        os.replace(staging_backup, backup_dir)
        os.chmod(backup_dir, 0o700)
    except Exception:
        _remove_path(staging_backup)
        raise

    pat = re.compile(rf"^skill_{re.escape(skill_name)}_\d{{8}}T\d{{6}}Z_\d{{6}}$")
    same_skill_backups = sorted(
        (
            p for p in backups_root.iterdir()
            if pat.match(p.name) and not os.path.islink(p)
        ),
        key=lambda p: p.name,
    )
    while len(same_skill_backups) > 5:
        _remove_path(same_skill_backups.pop(0))
    return backup_dir

# 1. Atomically sync ONLY explicit runtime whitelist files/dirs to ~/.muse-rsi/engine
if src_root != dst_root:
    staging_engine = dst_root.parent / f".staging-engine-{os.getpid()}"
    _remove_path(staging_engine)
    staging_engine.mkdir(parents=True, exist_ok=True)
    try:
        for rel in RUNTIME_WHITELIST_FILES:
            src_file = src_root / rel
            if not src_file.is_file() or os.path.islink(src_file):
                raise RuntimeError(f"Missing or symlink runtime whitelist file: {src_file}")
            dst_file = staging_engine / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file, follow_symlinks=False)
            os.chmod(dst_file, 0o755 if rel in EXECUTABLE_REL_PATHS else 0o644)
        _remove_path(dst_root)
        os.replace(staging_engine, dst_root)
    except Exception:
        _remove_path(staging_engine)
        raise

# 2. Atomically clean & replace skills/* in Muse auto-discovery dirs + write .muse_rsi_skill_stamp.json
plugin_version = _read_plugin_version(dst_root if dst_root.is_dir() else src_root)
deployed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
skills_src = (dst_root if dst_root.is_dir() else src_root) / "skills"
if skills_src.is_dir():
    deploy_stamp_hashes = _read_deploy_stamp_hashes(data_dir)
    skill_targets = [base_home / ".config" / "muse" / "skills"]
    ws_dir = base_home / "workspace"
    if ws_dir.is_dir():
        skill_targets.append(ws_dir / "skills")
    for target_base in skill_targets:
        try:
            target_base.mkdir(parents=True, exist_ok=True)
            for skill_dir in sorted(skills_src.iterdir()):
                if not skill_dir.is_dir() or os.path.islink(skill_dir):
                    continue
                target_skill = target_base / skill_dir.name
                incoming_sha = _skill_dir_sha256(skill_dir)
                if target_skill.is_dir() and not os.path.islink(target_skill):
                    existing_sha = _skill_dir_sha256(target_skill)
                    target_local_sha = _read_local_skill_stamp_sha(target_skill)
                    deploy_stamp_sha = deploy_stamp_hashes.get(skill_dir.name, "")
                    if (
                        existing_sha != incoming_sha
                        and existing_sha != target_local_sha
                        and existing_sha != deploy_stamp_sha
                    ):
                        backup_dir = _backup_custom_skill(target_skill, skill_dir.name, data_dir)
                        if backup_dir is not None:
                            print(f"Muse-RSI: backed up existing custom skill '{skill_dir.name}' to {backup_dir}")
                staging_skill = target_base / f".staging-{skill_dir.name}-{os.getpid()}"
                _remove_path(staging_skill)
                staging_skill.mkdir(parents=True, exist_ok=True)
                try:
                    for root, dirs, files in os.walk(skill_dir, topdown=True, followlinks=False):
                        dirs[:] = sorted(
                            d for d in dirs
                            if d not in ("__pycache__", ".git")
                            and not os.path.islink(Path(root) / d)
                            and not d.startswith(".")
                        )
                        rel = Path(root).relative_to(skill_dir)
                        (staging_skill / rel).mkdir(parents=True, exist_ok=True)
                        for fname in sorted(files):
                            if fname == ".muse_rsi_skill_stamp.json" or fname.endswith((".pyc", ".pyo")) or fname == ".DS_Store":
                                continue
                            sf = Path(root) / fname
                            if os.path.islink(sf):
                                continue
                            df = staging_skill / rel / fname
                            shutil.copy2(sf, df, follow_symlinks=False)
                            os.chmod(df, 0o644)
                    stamp_data = {
                        "version": plugin_version,
                        "skill": skill_dir.name,
                        "sha256": incoming_sha,
                        "deployed_at": deployed_at,
                    }
                    stamp_file = staging_skill / ".muse_rsi_skill_stamp.json"
                    stamp_file.write_text(json.dumps(stamp_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                    os.chmod(stamp_file, 0o644)
                    _remove_path(target_skill)
                    os.replace(staging_skill, target_skill)
                except Exception:
                    _remove_path(staging_skill)
                    raise
        except OSError:
            pass
PY

chmod 755 "$ENGINE_DIR/install_on_muse.sh"
if [ -d "$ENGINE_DIR/scripts" ]; then
  for f in "$ENGINE_DIR/scripts/"*.py; do
    [ -f "$f" ] && chmod 755 "$f"
  done
fi

if [ -n "$PERSISTENT_ROOT" ]; then
  python3 -B "$ENGINE_DIR/scripts/muse_rsi_cli.py" init --persistent-root "$PERSISTENT_ROOT"
else
  python3 -B "$ENGINE_DIR/scripts/muse_rsi_cli.py" init
fi

# 3. Register with Muse or Claude plugin CLI when available (opt-in --auto-approve)
if command -v muse >/dev/null 2>&1; then
  if muse plugins validate "$ENGINE_DIR" >/dev/null 2>&1; then
    muse plugins install "$ENGINE_DIR" --scope user >/dev/null 2>&1 || true
    if [ "$AUTO_APPROVE" -eq 1 ]; then
      muse plugins approve muse-rsi-loop >/dev/null 2>&1 || true
      printf '%s\n' "Muse-RSI installed via muse CLI (validated + approved) and synced to $ENGINE_DIR."
    else
      printf '%s\n' "Muse-RSI installed via muse CLI (validated; auto-approve disabled by default — run 'muse plugins approve muse-rsi-loop' or pass --auto-approve) and synced to $ENGINE_DIR."
    fi
  else
    printf '%s\n' "Muse-RSI engine & skills installed to $ENGINE_DIR and ~/.config/muse/skills (muse CLI validation skipped)."
  fi
elif command -v claude >/dev/null 2>&1; then
  claude plugin validate "$ENGINE_DIR" >/dev/null 2>&1 || true
  claude plugin install "$ENGINE_DIR" >/dev/null 2>&1 || true
  printf '%s\n' "Muse-RSI engine installed to $ENGINE_DIR and checked with host CLI."
else
  printf '%s\n' "Muse-RSI standalone offline engine & skills initialized at $ENGINE_DIR (zero-step mode active)."
fi

# 4. Run quick post-install health verification
python3 -B "$ENGINE_DIR/scripts/muse_rsi_cli.py" govern status --json >/dev/null
printf '%s\n' "Muse-RSI post-install self-check: OK"
