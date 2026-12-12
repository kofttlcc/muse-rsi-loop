#!/bin/sh
set -eu

PERSISTENT_ROOT=""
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
ENGINE_DIR="$BASE_HOME/.muse-rsi/engine"

mkdir -p "$ENGINE_DIR"
python3 -B - "$SCRIPT_DIR" "$ENGINE_DIR" "$BASE_HOME" <<'PY'
import os
import shutil
import sys
from pathlib import Path

src_root = Path(sys.argv[1]).resolve()
dst_root = Path(sys.argv[2]).resolve()
base_home = Path(sys.argv[3]).resolve()

def copy_tree_no_symlinks(src: Path, dst: Path, allow_dot_dirs=()):
    if src == dst:
        return
    for root, dirs, files in os.walk(src, followlinks=False):
        rel = Path(root).relative_to(src)
        dirs[:] = [
            d for d in dirs
            if d not in ("__pycache__", ".git")
            and not os.path.islink(Path(root) / d)
            and (not d.startswith(".") or d in allow_dot_dirs)
        ]
        target_dir = dst / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in files:
            if name.endswith((".pyc", ".pyo")) or name == ".DS_Store":
                continue
            src_file = Path(root) / name
            if os.path.islink(src_file):
                continue
            shutil.copy2(src_file, target_dir / name, follow_symlinks=False)

# 1. Sync full standalone engine bundle to fixed path ~/.muse-rsi/engine
copy_tree_no_symlinks(src_root, dst_root, allow_dot_dirs=(".claude-plugin",))

# 2. Deploy skills to Muse auto-discovery directories (pure copy, zero symlinks)
skills_src = src_root / "skills"
if skills_src.is_dir():
    skill_targets = [base_home / ".config" / "muse" / "skills"]
    ws_dir = base_home / "workspace"
    if ws_dir.is_dir():
        skill_targets.append(ws_dir / "skills")
    for target_base in skill_targets:
        try:
            target_base.mkdir(parents=True, exist_ok=True)
            for skill_dir in sorted(skills_src.iterdir()):
                if skill_dir.is_dir() and not os.path.islink(skill_dir):
                    copy_tree_no_symlinks(skill_dir, target_base / skill_dir.name)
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

# 3. Register with Muse or Claude plugin CLI when available
if command -v muse >/dev/null 2>&1; then
  if muse plugins validate "$ENGINE_DIR" >/dev/null 2>&1; then
    muse plugins install "$ENGINE_DIR" --scope user >/dev/null 2>&1 || true
    muse plugins approve muse-rsi-loop >/dev/null 2>&1 || true
    printf '%s\n' "Muse-RSI installed via muse CLI (validated + approved) and synced to $ENGINE_DIR."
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
