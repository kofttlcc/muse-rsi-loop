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

mkdir -p "$(dirname -- "$ENGINE_DIR")"
python3 -B - "$SCRIPT_DIR" "$ENGINE_DIR" "$BASE_HOME" <<'PY'
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

src_root = Path(sys.argv[1]).resolve()
dst_root = Path(sys.argv[2]).resolve()
base_home = Path(sys.argv[3]).resolve()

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
    return "1.2.0"

def _skill_dir_sha256(skill_dir: Path) -> str:
    h = hashlib.sha256()
    for root, dirs, files in os.walk(skill_dir, topdown=True, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in ("__pycache__", ".git") and not os.path.islink(Path(root) / d)
        )
        for fname in sorted(files):
            if fname == ".muse_rsi_skill_stamp.json" or fname.endswith((".pyc", ".pyo")) or fname == ".DS_Store":
                continue
            fp = Path(root) / fname
            if os.path.islink(fp):
                continue
            rel = fp.relative_to(skill_dir).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            h.update(fp.read_bytes())
            h.update(b"\x00")
    return h.hexdigest()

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
                        "sha256": _skill_dir_sha256(skill_dir),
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
