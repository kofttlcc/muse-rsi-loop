"""Core offline utilities for muse-rsi-loop (100% Python 3 stdlib).

Provides:
- 7-level writable path probe (compatible with restricted containers and env -i)
- Zero-step <5ms local engine auto-bootstrap
- Hidden .muse-rsi/snapshot.json <3ms self-healing across environment resets
- Reentrant + PID-liveness-checked O_EXCL fallback file lock
- Anti-poisoning <untrusted_...> content stripper
- 9-category full-context secret redaction
- Polymorphic hook payload & transcript extraction
- Non-development feedback & deliverable bucket classification
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

VERSION = "1.1.0"
SCHEMA_VERSION = 2
MAX_ACTIVE_EPISODES = 500
AUTO_RETROSPECT_MARKER = "[MUSE_AUTO_RETROSPECT_RUN]"

FIVE_BUCKETS = (
    "presentation",
    "research_report",
    "visual_dashboard",
    "scheduled_tracking",
    "daily_proposal",
)

BUCKET_ALIASES: Dict[str, str] = {
    "slides": "presentation",
    "ppt": "presentation",
    "pptx": "presentation",
    "deck": "presentation",
    "report": "research_report",
    "research": "research_report",
    "dashboard": "visual_dashboard",
    "chart": "visual_dashboard",
    "scheduled_brief": "scheduled_tracking",
    "schedule": "scheduled_tracking",
    "brief": "scheduled_tracking",
    "document": "daily_proposal",
    "doc": "daily_proposal",
    "proposal": "daily_proposal",
}


def normalize_bucket(raw: str, *, allow_empty: bool = True) -> str:
    """Normalize canonical bucket or known alias; reject unknown non-empty values."""
    s = (raw or "").strip().lower()
    if not s:
        if allow_empty:
            return ""
        raise ValueError("Empty bucket")
    if s in FIVE_BUCKETS:
        return s
    if s in BUCKET_ALIASES:
        return BUCKET_ALIASES[s]
    raise ValueError(
        f"Unknown bucket: {raw!r}. Valid: {', '.join(FIVE_BUCKETS)} "
        f"(aliases: {', '.join(sorted(BUCKET_ALIASES))})"
    )


WHITELIST_RUNTIME_TOP_ITEMS: Tuple[str, ...] = (
    "scripts",
    "skills",
    "agents",
    "hooks",
    "templates",
    ".claude-plugin",
    "README.md",
    "LICENSE",
    "install_on_muse.sh",
)

DELIVERABLE_EXTENSIONS = frozenset({
    ".pptx", ".ppt", ".docx", ".doc", ".xlsx", ".xls",
    ".pdf", ".md", ".markdown", ".html", ".htm", ".csv", ".svg",
})

EXCLUDED_SCAN_DIRS = frozenset({
    "uploads", ".user_uploaded", "inbox", ".muse-rsi",
    ".git", "node_modules", "__pycache__", ".venv",
})

_LOCK_DEPTH: Dict[str, int] = {}

# ---------------------------------------------------------------------------
# 9-Category Full-Context Secret Redaction (Idempotent)
# ---------------------------------------------------------------------------

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)
_URL_CREDS_RE = re.compile(r"(https?://[^\s:/@]+:)[^\s/@]{1,128}(@)", re.I)
_COOKIE_HDR_RE = re.compile(r"((?:Set-)?Cookie\s*[:=]\s*)[^\r\n]{4,512}", re.I)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", re.I)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
_OAUTH_RE = re.compile(r"\b(?:4/0A[A-Za-z0-9_\-]{16,}|1//[A-Za-z0-9_\-]{16,})\b")
_TG_TOKEN_RE = re.compile(r"\b\d{8,12}:AA[A-Za-z0-9_\-]{20,}\b")
_PREFIX_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_\-]{25,}|xox[baprs]-[A-Za-z0-9\-]{16,}"
    r"|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{20,})\b"
)
_SECRET_KV_RE = re.compile(
    r"((?:\\?[\"'])?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token"
    r"|refresh[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret"
    r"|bot[_-]?token|ct0|session[_-]?token)(?:\\?[\"'])?"
    r"(?:\s*的\s*(?:value|值)\s*(?:是|為|爲)|\s*的值?(?:是|為|爲)|\s*(?:為|是))?\s*[:=：]\s*)"
    r"(?:\\?\"[^\"\\\n]{1,256}\\?\"|\\?'[^'\\\n]{1,256}\\?'|(?![\"']?\[REDACTED)[^\s,;\])}，。；]{3,256})",
    re.I,
)
_SECRET_ZH_KV_RE = re.compile(
    r"((?:密碼|密鑰|金鑰|令牌|憑證|授權碼|權杖)"
    r"(?:\s*的\s*(?:value|值)\s*(?:是|為|爲)|\s*的值?(?:是|為|爲)|\s*(?:為|是))?\s*[:=：]\s*)"
    r"(?:\\?\"[^\"\\\n]{1,256}\\?\"|\\?'[^'\\\n]{1,256}\\?'|(?![\"']?\[REDACTED)[^\s,;\])}，。；]{4,256})",
)


def redact_secrets(text: str) -> str:
    """Redact all 9 categories of sensitive credentials idempotently."""
    if not text or not isinstance(text, str):
        return text or ""
    out = _PEM_KEY_RE.sub("[REDACTED_PEM_KEY]", text)
    out = _URL_CREDS_RE.sub(r"\1[REDACTED]\2", out)
    out = _COOKIE_HDR_RE.sub(r"\1[REDACTED_COOKIE]", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)
    out = _OAUTH_RE.sub("[REDACTED_OAUTH]", out)
    out = _TG_TOKEN_RE.sub("[REDACTED_TG_TOKEN]", out)
    out = _PREFIX_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = _SECRET_KV_RE.sub(r'\1"[REDACTED]"', out)
    out = _SECRET_ZH_KV_RE.sub(r'\1"[REDACTED]"', out)
    return out


def redact_json_leaves(obj: Any) -> Any:
    """Recursively apply redact_secrets() to every string leaf in JSON structures."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [redact_json_leaves(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_json_leaves(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# Time & Atomic File Helpers
# ---------------------------------------------------------------------------

def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        s = str(ts).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _atomic_write_bytes(
    path: Path,
    raw: bytes,
    mode: int = 0o600,
    *,
    sync: bool = False,
    ensure_parent: bool = True,
) -> None:
    parent = path.parent
    if ensure_parent:
        parent.mkdir(parents=True, exist_ok=True)
    tmp = os.path.join(str(parent), f".{path.name}.tmp.{os.getpid()}.{time.monotonic_ns()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    closed = False
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        view = memoryview(raw)
        written = 0
        total = len(raw)
        while written < total:
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write")
            written += n
        if sync:
            os.fsync(fd)
        os.close(fd)
        closed = True
        os.replace(tmp, path)
    except Exception:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_text(
    path: Path,
    content: str,
    mode: int = 0o600,
    *,
    sync: bool = False,
    ensure_parent: bool = True,
) -> None:
    _atomic_write_bytes(path, content.encode("utf-8"), mode=mode, sync=sync, ensure_parent=ensure_parent)


def atomic_write_json(
    path: Path,
    data: Any,
    mode: int = 0o600,
    *,
    compact: bool = False,
    sync: bool = False,
    ensure_parent: bool = True,
) -> None:
    if compact:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    else:
        raw = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    _atomic_write_bytes(path, raw.encode("utf-8"), mode=mode, sync=sync, ensure_parent=ensure_parent)


def load_json_strict(path: Path, default: Any = None) -> Tuple[Any, str]:
    """Load JSON strictly, returning (data, 'ok'|'missing'|'corrupt')."""
    try:
        if not path.exists():
            return default, "missing"
    except OSError:
        return default, "missing"
    try:
        raw = path.read_text(encoding="utf-8")
        return json.loads(raw), "ok"
    except Exception:
        return default, "corrupt"


def load_json(path: Path, default: Any = None) -> Any:
    data, status = load_json_strict(path, default)
    return data if status == "ok" else default


def quarantine_corrupt_file(path: Path) -> Optional[Path]:
    """Move or copy a corrupt file to <name>.corrupt.<epoch> with 0o600 permissions."""
    try:
        if not path.exists():
            return None
    except OSError:
        return None
    epoch = int(time.time())
    dest = path.with_name(f"{path.name}.corrupt.{epoch}")
    counter = 0
    while dest.exists():
        counter += 1
        dest = path.with_name(f"{path.name}.corrupt.{epoch}.{counter}")
    try:
        os.replace(path, dest)
    except OSError:
        try:
            shutil.copyfile(path, dest)
        except OSError:
            return None
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    return dest


# ---------------------------------------------------------------------------
# 7-Level Writable Path Probe (Resilient to env -i & missing /etc/passwd)
# ---------------------------------------------------------------------------

_PROBE_CACHE: Dict[Tuple[str, ...], Path] = {}


def invalidate_probe_cache() -> None:
    _PROBE_CACHE.clear()


def _env_cache_sig(*names: str) -> Tuple[str, ...]:
    return tuple(os.environ.get(n, "") for n in names)


def _probe_writable_dir(cand: Path) -> bool:
    try:
        cand_str = str(cand)
        if not os.path.isdir(cand_str):
            cand.mkdir(parents=True, exist_ok=True)
        probe = os.path.join(cand_str, f".probe.{os.getpid()}.{time.monotonic_ns()}")
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        os.unlink(probe)
        return True
    except Exception:
        return False


def _uid_tag() -> str:
    try:
        return str(os.getuid())
    except Exception:
        return "0"


def _candidate_base_dirs(include_data_override: bool = True) -> List[Path]:
    cands: List[Path] = []
    # Level 1: Explicit MUSE_RSI_DATA_DIR override
    if include_data_override:
        env_data = os.environ.get("MUSE_RSI_DATA_DIR", "").strip()
        if env_data:
            cands.append(Path(env_data).expanduser())

    # Level 2: HOME env var
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        cands.append(Path(env_home).expanduser() / ".muse-rsi" / "data")

    # Level 3: pwd.getpwuid() (caught cleanly if /etc/passwd is missing)
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if pw_dir:
            cands.append(Path(pw_dir) / ".muse-rsi" / "data")
    except Exception:
        pass

    # Level 4: Path.home() (caught cleanly under env -i)
    try:
        ph = str(Path.home())
        if ph:
            cands.append(Path(ph) / ".muse-rsi" / "data")
    except Exception:
        pass

    # Level 5: XDG_DATA_HOME / XDG_CONFIG_HOME / MUSE_PERSISTENT_ROOT
    for var_name, sub in (
        ("MUSE_PERSISTENT_ROOT", (".muse-rsi", "data")),
        ("XDG_DATA_HOME", ("muse-rsi", "data")),
        ("XDG_CONFIG_HOME", ("muse-rsi", "data")),
    ):
        val = os.environ.get(var_name, "").strip()
        if val:
            p = Path(val).expanduser()
            for part in sub:
                p = p / part
            cands.append(p)

    # Level 6: TMPDIR / /tmp
    tmpdir_env = os.environ.get("TMPDIR", "").strip()
    if tmpdir_env:
        cands.append(Path(tmpdir_env).expanduser() / f"muse-rsi-{_uid_tag()}" / "data")
    cands.append(Path("/tmp") / f"muse-rsi-{_uid_tag()}" / "data")

    # Level 7: tempfile.gettempdir()
    try:
        td = tempfile.gettempdir()
        if td:
            cands.append(Path(td) / f"muse-rsi-{_uid_tag()}" / "data")
    except Exception:
        pass

    # Deduplicate preserving order
    seen: Set[str] = set()
    unique: List[Path] = []
    for c in cands:
        key = os.path.normpath(str(c))
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique


def data_dir() -> Path:
    """Resolve writable data directory across 7 fallback levels."""
    sig = ("data",) + _env_cache_sig(
        "MUSE_RSI_DATA_DIR", "HOME", "MUSE_PERSISTENT_ROOT",
        "XDG_DATA_HOME", "XDG_CONFIG_HOME", "TMPDIR",
    )
    cached = _PROBE_CACHE.get(sig)
    if cached is not None and cached.is_dir():
        return cached
    for cand in _candidate_base_dirs(include_data_override=True):
        if _probe_writable_dir(cand):
            resolved = cand.resolve()
            _PROBE_CACHE[sig] = resolved
            return resolved
    fallback = Path("/tmp") / f"muse-rsi-{_uid_tag()}" / "data"
    fallback.mkdir(parents=True, exist_ok=True)
    resolved = fallback.resolve()
    _PROBE_CACHE[sig] = resolved
    return resolved


def engine_dir() -> Path:
    """Resolve writable engine directory (<base>/.muse-rsi/engine)."""
    sig = ("engine",) + _env_cache_sig(
        "MUSE_RSI_ENGINE_DIR", "MUSE_RSI_DATA_DIR", "HOME",
        "MUSE_PERSISTENT_ROOT", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "TMPDIR",
    )
    cached = _PROBE_CACHE.get(sig)
    if cached is not None and cached.is_dir():
        return cached

    env_eng = os.environ.get("MUSE_RSI_ENGINE_DIR", "").strip()
    if env_eng:
        p = Path(env_eng).expanduser()
        if _probe_writable_dir(p):
            resolved = p.resolve()
            _PROBE_CACHE[sig] = resolved
            return resolved

    cands: List[Path] = []
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        cands.append(Path(env_home).expanduser() / ".muse-rsi" / "engine")
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if pw_dir:
            cands.append(Path(pw_dir) / ".muse-rsi" / "engine")
    except Exception:
        pass
    try:
        ph = str(Path.home())
        if ph:
            cands.append(Path(ph) / ".muse-rsi" / "engine")
    except Exception:
        pass
    for var_name in ("MUSE_PERSISTENT_ROOT", "XDG_DATA_HOME", "XDG_CONFIG_HOME"):
        val = os.environ.get(var_name, "").strip()
        if val:
            sub = ".muse-rsi" if var_name == "MUSE_PERSISTENT_ROOT" else "muse-rsi"
            cands.append(Path(val).expanduser() / sub / "engine")
    env_data = os.environ.get("MUSE_RSI_DATA_DIR", "").strip()
    if env_data:
        cands.append(Path(env_data).expanduser().parent / "engine")
    tmpdir_env = os.environ.get("TMPDIR", "").strip()
    if tmpdir_env:
        cands.append(Path(tmpdir_env).expanduser() / f"muse-rsi-{_uid_tag()}" / "engine")
    cands.append(Path("/tmp") / f"muse-rsi-{_uid_tag()}" / "engine")
    try:
        cands.append(Path(tempfile.gettempdir()) / f"muse-rsi-{_uid_tag()}" / "engine")
    except Exception:
        pass

    for cand in cands:
        if _probe_writable_dir(cand):
            resolved = cand.resolve()
            _PROBE_CACHE[sig] = resolved
            return resolved
    fallback = Path("/tmp") / f"muse-rsi-{_uid_tag()}" / "engine"
    fallback.mkdir(parents=True, exist_ok=True)
    resolved = fallback.resolve()
    _PROBE_CACHE[sig] = resolved
    return resolved


def plugin_source_root() -> Path:
    return Path(__file__).resolve().parent.parent


def seeds_dir() -> Path:
    return Path(__file__).resolve().parent / "seeds"


def state_lock_path() -> Path:
    return data_dir() / ".state.lock"


# ---------------------------------------------------------------------------
# Reentrant + PID-Liveness-Checked O_EXCL File Lock
# ---------------------------------------------------------------------------

def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return True


def _read_lock_holder(path: Path) -> Tuple[int, float, int]:
    try:
        st = os.stat(path)
        raw = path.read_text(encoding="utf-8", errors="replace").strip()
        parts = raw.split(":", 1)
        pid = int(parts[0]) if parts and parts[0].isdigit() else -1
        ts = float(parts[1]) if len(parts) > 1 else st.st_mtime
        return pid, ts, st.st_ino
    except Exception:
        return -1, 0.0, -1


@contextlib.contextmanager
def file_lock(
    lock_path: Optional[Path] = None,
    *,
    stale_sec: Optional[float] = None,
    timeout_sec: Optional[float] = None,
) -> Iterator[None]:
    """Reentrant file lock using flock with PID-liveness-checked O_EXCL fallback."""
    target = (lock_path or state_lock_path()).resolve()
    key = str(target)
    depth = _LOCK_DEPTH.get(key, 0)
    if depth > 0:
        _LOCK_DEPTH[key] = depth + 1
        try:
            yield
        finally:
            _LOCK_DEPTH[key] -= 1
            if _LOCK_DEPTH[key] <= 0:
                _LOCK_DEPTH.pop(key, None)
        return

    target.parent.mkdir(parents=True, exist_ok=True)
    eff_stale = stale_sec if stale_sec is not None else float(os.environ.get("MUSE_RSI_LOCK_STALE_SEC", "10.0"))
    eff_timeout = timeout_sec if timeout_sec is not None else float(os.environ.get("MUSE_RSI_LOCK_TIMEOUT_SEC", "30.0"))
    force_oexcl = os.environ.get("MUSE_RSI_FORCE_OEXCL_LOCK", "") == "1"

    use_oexcl = force_oexcl
    fh = None
    if not use_oexcl:
        try:
            fh = open(target, "a+", encoding="utf-8")
            deadline = time.monotonic() + eff_timeout
            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno in (errno.ENOSYS, errno.ENOLCK, errno.EOPNOTSUPP):
                        use_oexcl = True
                        break
                    if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                        use_oexcl = True
                        break
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for flock: {target}")
                    time.sleep(0.02)
            if use_oexcl and fh is not None:
                fh.close()
                fh = None
        except OSError as exc:
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
                fh = None
            if exc.errno in (errno.ENOSYS, errno.ENOLCK, errno.EOPNOTSUPP):
                use_oexcl = True
            else:
                use_oexcl = True

    if not use_oexcl and fh is not None:
        _LOCK_DEPTH[key] = 1
        try:
            yield
        finally:
            _LOCK_DEPTH.pop(key, None)
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                fh.close()
            except Exception:
                pass
        return

    # O_EXCL fallback lock with PID liveness inspection
    oexcl_path = Path(str(target) + ".oexcl")
    my_token = f"{os.getpid()}:{time.time():.6f}\n"
    deadline = time.monotonic() + eff_timeout
    acquired = False

    while not acquired:
        try:
            fd = os.open(oexcl_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, my_token.encode("ascii", errors="replace"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            holder_pid, holder_ts, old_ino = _read_lock_holder(oexcl_path)
            age = max(0.0, time.time() - holder_ts) if holder_ts > 0 else 0.0
            timed_out = time.monotonic() >= deadline

            if age >= eff_stale:
                alive = _is_pid_alive(holder_pid)
                if (not alive) or timed_out:
                    try:
                        cur_st = os.stat(oexcl_path)
                        if old_ino < 0 or cur_st.st_ino == old_ino:
                            os.unlink(oexcl_path)
                            continue
                    except FileNotFoundError:
                        continue
                    except OSError:
                        pass
            elif timed_out:
                try:
                    cur_st = os.stat(oexcl_path)
                    if old_ino < 0 or cur_st.st_ino == old_ino:
                        os.unlink(oexcl_path)
                        continue
                except FileNotFoundError:
                    continue
                except OSError:
                    pass
            time.sleep(0.05)

    _LOCK_DEPTH[key] = 1
    try:
        yield
    finally:
        _LOCK_DEPTH.pop(key, None)
        try:
            if oexcl_path.exists():
                raw = oexcl_path.read_text(encoding="utf-8", errors="replace")
                if raw == my_token or raw.startswith(f"{os.getpid()}:"):
                    os.unlink(oexcl_path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Zero-Step <5ms Auto-Bootstrap
# ---------------------------------------------------------------------------

def compute_tree_manifest(root: Path) -> Dict[str, Any]:
    """Compute deterministic SHA-256 manifest across runtime whitelist items."""
    h = hashlib.sha256()
    file_hashes: Dict[str, str] = {}
    rel_paths: List[Path] = []
    for item in WHITELIST_RUNTIME_TOP_ITEMS:
        p = root / item
        if os.path.islink(p) or not p.exists():
            continue
        if p.is_file():
            rel_paths.append(Path(item))
        elif p.is_dir():
            for r, dirs, files in os.walk(p, followlinks=False):
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in ("__pycache__", ".git")
                    and not os.path.islink(Path(r) / d)
                )
                for name in sorted(files):
                    if name.endswith((".pyc", ".pyo")) or name == ".DS_Store":
                        continue
                    fp = Path(r) / name
                    if os.path.islink(fp):
                        continue
                    rel_paths.append(fp.relative_to(root))

    for rel in sorted(rel_paths, key=lambda x: x.as_posix()):
        rel_posix = rel.as_posix()
        raw = (root / rel).read_bytes()
        file_hashes[rel_posix] = hashlib.sha256(raw).hexdigest()
        h.update(rel_posix.encode("utf-8"))
        h.update(b"\x00")
        h.update(raw)
        h.update(b"\x00")

    return {
        "manifest_sha256": h.hexdigest(),
        "file_count": len(file_hashes),
        "files": file_hashes,
    }


def _compute_dir_sha256(dir_path: Path) -> str:
    h = hashlib.sha256()
    if not dir_path.is_dir():
        return h.hexdigest()
    rels: List[Path] = []
    for r, dirs, files in os.walk(dir_path, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in ("__pycache__", ".git")
            and not os.path.islink(Path(r) / d)
        )
        for name in sorted(files):
            if name.endswith((".pyc", ".pyo")) or name in (".DS_Store", ".muse_rsi_skill_stamp.json"):
                continue
            fp = Path(r) / name
            if os.path.islink(fp):
                continue
            rels.append(fp.relative_to(dir_path))
    for rel in sorted(rels, key=lambda x: x.as_posix()):
        h.update(rel.as_posix().encode("utf-8"))
        h.update(b"\x00")
        h.update((dir_path / rel).read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def _clean_copy_dir(src_dir: Path, dst_dir: Path, *, set_exec_scripts: bool = False) -> None:
    dst_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = dst_dir.parent / f".{dst_dir.name}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir, ignore_errors=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        for r, dirs, files in os.walk(src_dir, followlinks=False):
            rel = Path(r).relative_to(src_dir)
            dirs[:] = sorted(
                d for d in dirs
                if d not in ("__pycache__", ".git")
                and not os.path.islink(Path(r) / d)
            )
            tdir = tmp_dir / rel
            tdir.mkdir(parents=True, exist_ok=True)
            for name in sorted(files):
                if name.endswith((".pyc", ".pyo")) or name == ".DS_Store":
                    continue
                sf = Path(r) / name
                if os.path.islink(sf):
                    continue
                df = tdir / name
                shutil.copyfile(sf, df, follow_symlinks=False)
                if set_exec_scripts and name.endswith(".py"):
                    try:
                        os.chmod(df, 0o755)
                    except OSError:
                        pass
        if dst_dir.exists() or os.path.islink(dst_dir):
            if os.path.islink(dst_dir) or dst_dir.is_file():
                dst_dir.unlink()
            else:
                shutil.rmtree(dst_dir)
        os.replace(tmp_dir, dst_dir)
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


def sync_skill_stamps(src_root: Optional[Path] = None) -> Dict[str, Any]:
    """Compute per-skill SHA-256 stamps, write skill_deploy_stamp.json, and sync non-sandbox host targets."""
    root = (src_root or plugin_source_root()).resolve()
    skills_src = root / "skills"
    skill_hashes: Dict[str, str] = {}
    if skills_src.is_dir():
        for entry in sorted(skills_src.iterdir()):
            if entry.is_dir() and not entry.is_symlink() and not entry.name.startswith("."):
                skill_hashes[entry.name] = _compute_dir_sha256(entry)

    sandbox_active = bool(
        os.environ.get("MUSE_RSI_DATA_DIR", "").strip()
        or os.environ.get("MUSE_RSI_ENGINE_DIR", "").strip()
    )
    deployed_targets: List[str] = []
    env_home = os.environ.get("HOME", "").strip()
    if not sandbox_active and env_home:
        home_path = Path(env_home).expanduser()
        cand_targets = [home_path / ".config" / "muse" / "skills"]
        ws_skills = home_path / "workspace" / "skills"
        if ws_skills.is_dir():
            cand_targets.append(ws_skills)
        for tgt_base in cand_targets:
            try:
                tgt_base.mkdir(parents=True, exist_ok=True)
                for sname, shash in skill_hashes.items():
                    s_src = skills_src / sname
                    s_dst = tgt_base / sname
                    _clean_copy_dir(s_src, s_dst)
                    atomic_write_json(
                        s_dst / ".muse_rsi_skill_stamp.json",
                        {
                            "schema_version": SCHEMA_VERSION,
                            "version": VERSION,
                            "skill": sname,
                            "sha256": shash,
                            "updated_at": now_iso(),
                        },
                        mode=0o600,
                        compact=True,
                    )
                deployed_targets.append(str(tgt_base))
            except OSError:
                continue

    stamp_doc: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "version": VERSION,
        "source": str(root),
        "skills": skill_hashes,
        "targets": deployed_targets,
        "sandbox_skipped_host_targets": sandbox_active,
        "updated_at": now_iso(),
    }
    atomic_write_json(data_dir() / "skill_deploy_stamp.json", stamp_doc, mode=0o600)
    return stamp_doc


def _collect_runtime_file_stats(root: Path) -> Dict[str, List[int]]:
    """Collect {rel_posix: [st_mtime_ns, st_size]} via stat-only os.scandir walk (no file reads)."""
    stats: Dict[str, List[int]] = {}
    root_str = str(root)

    def _walk_dir(dir_str: str, rel_prefix: str) -> None:
        try:
            with os.scandir(dir_str) as it:
                for entry in it:
                    name = entry.name
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if name in ("__pycache__", ".git"):
                            continue
                        sub_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                        _walk_dir(entry.path, sub_rel)
                    elif entry.is_file(follow_symlinks=False):
                        if name.endswith((".pyc", ".pyo")) or name == ".DS_Store":
                            continue
                        st = entry.stat(follow_symlinks=False)
                        rel_p = f"{rel_prefix}/{name}" if rel_prefix else name
                        stats[rel_p] = [int(st.st_mtime_ns), int(st.st_size)]
        except OSError:
            return

    for item in WHITELIST_RUNTIME_TOP_ITEMS:
        p_str = os.path.join(root_str, item)
        try:
            st = os.lstat(p_str)
        except OSError:
            continue
        mode = st.st_mode
        if stat.S_ISLNK(mode):
            continue
        if stat.S_ISREG(mode):
            stats[item] = [int(st.st_mtime_ns), int(st.st_size)]
        elif stat.S_ISDIR(mode):
            _walk_dir(p_str, item)

    return stats


def ensure_engine_bootstrapped() -> Dict[str, Any]:
    """Automatically mirror runtime whitelist items to <base>/.muse-rsi/engine/ on first call or change."""
    src_root = plugin_source_root()
    dst_root = engine_dir()
    skill_stamp_file = data_dir() / "skill_deploy_stamp.json"

    if src_root == dst_root:
        st_data, st_status = load_json_strict(skill_stamp_file, None)
        if st_status != "ok" or not isinstance(st_data, dict) or st_data.get("version") != VERSION:
            sync_skill_stamps(src_root)
        return {"bootstrapped": False, "engine_dir": str(dst_root), "already_in_engine": True}

    stamp_path = dst_root / ".engine_stamp.json"
    stamp = load_json(stamp_path, None)
    src_root_str = str(src_root)
    dst_root_str = str(dst_root)
    has_core = (
        os.path.isfile(os.path.join(dst_root_str, "scripts", "muse_rsi_cli.py"))
        and os.path.isfile(os.path.join(dst_root_str, "scripts", "_core.py"))
    )

    cur_stats: Optional[Dict[str, List[int]]] = None
    if (
        isinstance(stamp, dict)
        and stamp.get("version") == VERSION
        and stamp.get("source") == src_root_str
        and isinstance(stamp.get("file_stats"), dict)
        and isinstance(stamp.get("manifest_sha256"), str)
        and has_core
        and os.path.isfile(str(skill_stamp_file))
    ):
        cur_stats = _collect_runtime_file_stats(src_root)
        if cur_stats == stamp["file_stats"]:
            return {"bootstrapped": False, "engine_dir": dst_root_str, "cached": True}

    if cur_stats is None:
        cur_stats = _collect_runtime_file_stats(src_root)
    manifest = compute_tree_manifest(src_root)
    current_sha = manifest["manifest_sha256"]

    if (
        isinstance(stamp, dict)
        and stamp.get("version") == VERSION
        and stamp.get("source") == src_root_str
        and stamp.get("manifest_sha256") == current_sha
        and has_core
    ):
        stamp["file_stats"] = cur_stats
        atomic_write_json(stamp_path, stamp, mode=0o600, compact=True, sync=False, ensure_parent=False)
        if not os.path.isfile(str(skill_stamp_file)):
            sync_skill_stamps(src_root)
        return {"bootstrapped": False, "engine_dir": dst_root_str, "cached": True}

    for item in WHITELIST_RUNTIME_TOP_ITEMS:
        src_item = src_root / item
        dst_item = dst_root / item
        if os.path.islink(src_item) or not src_item.exists():
            if dst_item.exists() or os.path.islink(dst_item):
                try:
                    if os.path.islink(dst_item) or dst_item.is_file():
                        dst_item.unlink()
                    else:
                        shutil.rmtree(dst_item)
                except OSError:
                    pass
            continue
        if src_item.is_dir():
            _clean_copy_dir(src_item, dst_item, set_exec_scripts=(item == "scripts"))
        elif src_item.is_file():
            dst_item.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_item, dst_item, follow_symlinks=False)
            if item == "install_on_muse.sh":
                try:
                    os.chmod(dst_item, 0o755)
                except OSError:
                    pass

    atomic_write_json(
        stamp_path,
        {
            "schema_version": SCHEMA_VERSION,
            "version": VERSION,
            "source": src_root_str,
            "manifest_sha256": current_sha,
            "file_count": manifest["file_count"],
            "file_stats": cur_stats,
            "bootstrapped_at": now_iso(),
        },
        mode=0o600,
        compact=True,
        sync=False,
        ensure_parent=False,
    )
    sync_skill_stamps(src_root)
    return {
        "bootstrapped": True,
        "engine_dir": dst_root_str,
        "manifest_sha256": current_sha,
    }


# ---------------------------------------------------------------------------
# Persistent Root Config & VM-Reset Self-Healing (<3ms Hidden Snapshot)
# ---------------------------------------------------------------------------

_SKIP_ANCESTOR_ROOTS = frozenset({"/", "/tmp", "/var/tmp"})


def config_path() -> Path:
    return data_dir() / "config.json"


def _default_config() -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "version": VERSION,
        "persistent_root": "",
        "scan_depth": 4,
        "extra_excludes": [],
        "updated_at": now_iso(),
    }


def load_config() -> Dict[str, Any]:
    data, status = load_json_strict(config_path(), None)
    if status != "ok" or not isinstance(data, dict):
        return _default_config()
    cfg = _default_config()
    cfg.update(data)
    cfg["schema_version"] = SCHEMA_VERSION
    cfg["version"] = VERSION
    if not isinstance(cfg.get("extra_excludes"), list):
        cfg["extra_excludes"] = []
    try:
        cfg["scan_depth"] = max(1, int(cfg.get("scan_depth") or 4))
    except (TypeError, ValueError):
        cfg["scan_depth"] = 4
    cfg["persistent_root"] = str(cfg.get("persistent_root") or "").strip()
    return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    out = _default_config()
    if isinstance(cfg, dict):
        out.update(cfg)
    out["schema_version"] = SCHEMA_VERSION
    out["version"] = VERSION
    out["updated_at"] = now_iso()
    atomic_write_json(config_path(), out, mode=0o600)
    invalidate_probe_cache()


def _is_tmp_path(p: Path) -> bool:
    s = os.path.normpath(str(p))
    return s == "/tmp" or s.startswith("/tmp/") or s == "/var/tmp" or s.startswith("/var/tmp/") or s == "/"


def resolve_persistent_root(payload_cwd: str = "") -> Path:
    """Resolve persistent root: (1) MUSE_PERSISTENT_ROOT -> (2) config.json -> (3) ancestor snapshot -> (4) data base."""
    sig = ("persist", payload_cwd) + _env_cache_sig("MUSE_PERSISTENT_ROOT", "MUSE_RSI_DATA_DIR", "HOME", "TMPDIR")
    cached = _PROBE_CACHE.get(sig)
    if cached is not None and cached.is_dir():
        return cached

    env_root = os.environ.get("MUSE_PERSISTENT_ROOT", "").strip()
    if env_root:
        cand = Path(env_root).expanduser()
        if _probe_writable_dir(cand):
            resolved = cand.resolve()
            _PROBE_CACHE[sig] = resolved
            return resolved

    cfg = load_config()
    cfg_root = str(cfg.get("persistent_root") or "").strip()
    if cfg_root:
        cand = Path(cfg_root).expanduser()
        if _probe_writable_dir(cand):
            resolved = cand.resolve()
            _PROBE_CACHE[sig] = resolved
            return resolved

    walk_seeds: List[Path] = []
    if payload_cwd:
        try:
            walk_seeds.append(Path(payload_cwd).expanduser().resolve())
        except Exception:
            pass
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        try:
            walk_seeds.append((Path(env_home).expanduser() / "workspace").resolve())
        except Exception:
            pass

    seen_anc: Set[str] = set()
    for seed in walk_seeds:
        for cand in (seed, *seed.parents):
            norm = os.path.normpath(str(cand))
            if norm in _SKIP_ANCESTOR_ROOTS or norm in seen_anc:
                continue
            seen_anc.add(norm)
            snap_cand = cand / ".muse-rsi" / "snapshot.json"
            try:
                if snap_cand.is_file() and _probe_writable_dir(cand / ".muse-rsi"):
                    resolved = cand.resolve()
                    _PROBE_CACHE[sig] = resolved
                    return resolved
            except OSError:
                continue

    resolved = data_dir().parent.resolve()
    _PROBE_CACHE[sig] = resolved
    return resolved


def snapshot_paths(payload_cwd: str = "") -> Tuple[Path, Path, Path]:
    root = resolve_persistent_root(payload_cwd)
    snap_dir = root / ".muse-rsi"
    return snap_dir, snap_dir / ".gitignore", snap_dir / "snapshot.json"


def _ensure_hidden_snap_dir(snap_dir: Path, gitignore_path: Path) -> None:
    snap_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(snap_dir, 0o700)
    except OSError:
        pass
    if not gitignore_path.exists():
        atomic_write_text(gitignore_path, "*\n", mode=0o600)


def _read_jsonl_strict(path: Path) -> Tuple[List[Dict[str, Any]], str]:
    try:
        if not path.exists():
            return [], "missing"
    except OSError:
        return [], "missing"
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return [], "corrupt"
    rows: List[Dict[str, Any]] = []
    non_empty = 0
    bad = 0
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


def _cap_active_episodes(rows: List[Dict[str, Any]], limit: int = MAX_ACTIVE_EPISODES) -> Tuple[List[Dict[str, Any]], int]:
    if len(rows) <= limit:
        return list(rows), 0
    unsettled_states = {"PENDING_24H", "IN_CHAT_OBSERVATION", "UNVERIFIED_DEADLOCK_BYPASS"}
    unsettled = [r for r in rows if r.get("state") in unsettled_states]
    settled = [r for r in rows if r.get("state") not in unsettled_states]
    slots_for_settled = max(0, limit - len(unsettled))
    kept_settled = settled[-slots_for_settled:] if slots_for_settled > 0 else []
    kept_set = {id(r) for r in unsettled} | {id(r) for r in kept_settled}
    kept = [r for r in rows if id(r) in kept_set]
    return kept, max(0, len(rows) - len(kept))


def _count_archive_lines(path: Path) -> int:
    try:
        if not path.is_file():
            return 0
        return sum(1 for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
    except OSError:
        return 0


def sync_snapshot(payload_cwd: str = "") -> Dict[str, Any]:
    """Backup state artifacts (secret-redacted) into .muse-rsi/snapshot.json, preserving prior valid copies on corrupt live reads."""
    dd = data_dir()
    snap_dir, gitignore_path, snap_file = snapshot_paths(payload_cwd)
    _ensure_hidden_snap_dir(snap_dir, gitignore_path)

    prev_snap, prev_status = load_json_strict(snap_file, None)
    prev_arts = (
        prev_snap.get("artifacts")
        if prev_status == "ok" and isinstance(prev_snap, dict) and isinstance(prev_snap.get("artifacts"), dict)
        else {}
    )

    exp_db, exp_st = load_json_strict(dd / "experience_db.json", None)
    if (exp_st != "ok" or not isinstance(exp_db, dict)) and prev_arts.get("experience_db") is not None:
        exp_db = prev_arts["experience_db"]

    rules, rules_st = load_json_strict(dd / "check_rules.json", None)
    if (rules_st != "ok" or rules is None) and prev_arts.get("check_rules") is not None:
        rules = prev_arts["check_rules"]

    retro_state, retro_st = load_json_strict(dd / "retrospect_state.json", None)
    if (retro_st != "ok" or not isinstance(retro_state, dict)) and prev_arts.get("retrospect_state") is not None:
        retro_state = prev_arts["retrospect_state"]

    ep_rows, ep_st = _read_jsonl_strict(dd / "episodes.jsonl")
    overflow_count = 0
    if ep_st == "corrupt" and isinstance(prev_arts.get("episodes"), list):
        ep_rows = prev_arts["episodes"]
    elif ep_st == "missing" and isinstance(prev_arts.get("episodes"), list) and prev_arts["episodes"]:
        ep_rows = prev_arts["episodes"]
    else:
        ep_rows, overflow_count = _cap_active_episodes(ep_rows, MAX_ACTIVE_EPISODES)

    archived_count = _count_archive_lines(dd / "episodes.archive.jsonl") + overflow_count

    custom_topics, ct_st = load_json_strict(dd / "custom_topics.json", None)
    if (ct_st != "ok" or custom_topics is None) and prev_arts.get("custom_topics") is not None:
        custom_topics = prev_arts["custom_topics"]

    pending_proposals, pp_st = load_json_strict(dd / "pending_proposals.json", None)
    if (pp_st != "ok" or pending_proposals is None) and prev_arts.get("pending_proposals") is not None:
        pending_proposals = prev_arts["pending_proposals"]

    cfg_data, cfg_st = load_json_strict(dd / "config.json", None)
    if (cfg_st != "ok" or not isinstance(cfg_data, dict)) and prev_arts.get("config") is not None:
        cfg_data = prev_arts["config"]

    project_priors: Dict[str, Any] = {}
    prev_proj = prev_arts.get("project_priors") if isinstance(prev_arts.get("project_priors"), dict) else {}
    proj_dir = dd / "projects"
    if proj_dir.is_dir():
        for p in sorted(proj_dir.iterdir()):
            if p.is_dir():
                pf = p / "priors.json"
                if pf.exists():
                    loaded, pst = load_json_strict(pf, None)
                    if pst == "ok" and loaded is not None:
                        project_priors[p.name] = loaded
                    elif p.name in prev_proj:
                        project_priors[p.name] = prev_proj[p.name]
    for k, v in prev_proj.items():
        if k not in project_priors and v is not None:
            project_priors[k] = v

    payload = {
        "schema_version": SCHEMA_VERSION,
        "version": VERSION,
        "updated_at": now_iso(),
        "episodes_archived_count": archived_count,
        "artifacts": redact_json_leaves({
            "experience_db": exp_db,
            "check_rules": rules,
            "retrospect_state": retro_state,
            "project_priors": project_priors,
            "episodes": ep_rows,
            "custom_topics": custom_topics,
            "pending_proposals": pending_proposals,
            "config": cfg_data,
        }),
    }
    atomic_write_json(snap_file, payload, mode=0o600, sync=True)
    return {
        "snapshot_path": str(snap_file),
        "project_count": len(project_priors),
        "episodes_count": len(ep_rows),
        "episodes_archived_count": archived_count,
    }


def _record_recovery_warning_in_state(dd: Path, warning: str) -> None:
    state_file = dd / "retrospect_state.json"
    st, status = load_json_strict(state_file, None)
    if status != "ok" or not isinstance(st, dict) or not isinstance(st.get("sessions"), dict):
        st = {
            "schema_version": SCHEMA_VERSION,
            "version": VERSION,
            "updated_at": now_iso(),
            "last_retrospect_at": "",
            "last_retrospect_auto": False,
            "last_recovery_warning": warning,
            "sessions": {},
        }
    else:
        st["last_recovery_warning"] = warning
        st["updated_at"] = now_iso()
    atomic_write_json(state_file, st, mode=0o600, compact=True, sync=False)


def restore_from_snapshot_if_needed(
    payload_cwd: str = "",
    *,
    force_artifacts: Optional[Set[str]] = None,
) -> bool:
    """Restore state artifacts from .muse-rsi/snapshot.json if missing or corrupt (<3ms fast-path when core 3 exist)."""
    dd = data_dir()
    dd_str = str(dd)
    exp_str = os.path.join(dd_str, "experience_db.json")
    rules_str = os.path.join(dd_str, "check_rules.json")
    state_str = os.path.join(dd_str, "retrospect_state.json")

    if force_artifacts is None:
        if os.path.exists(exp_str) and os.path.exists(rules_str) and os.path.exists(state_str):
            return False

    exp_path = Path(exp_str)
    rules_path = Path(rules_str)
    state_path = Path(state_str)
    forced = set(force_artifacts or ())
    _, _, snap_file = snapshot_paths(payload_cwd)

    if not os.path.exists(str(snap_file)):
        if forced:
            art_paths = {
                "experience_db": exp_path,
                "check_rules": rules_path,
                "retrospect_state": state_path,
                "episodes": dd / "episodes.jsonl",
                "custom_topics": dd / "custom_topics.json",
                "pending_proposals": dd / "pending_proposals.json",
                "config": dd / "config.json",
            }
            corrupt_names: List[str] = []
            with file_lock(dd / ".state.lock"):
                for key in sorted(forced):
                    tp = art_paths.get(key)
                    if tp is not None and tp.exists():
                        if quarantine_corrupt_file(tp) is not None:
                            corrupt_names.append(tp.name)
                if corrupt_names:
                    _record_recovery_warning_in_state(
                        dd,
                        f"Quarantined corrupt file(s) without snapshot ({', '.join(corrupt_names)}); falling back to seed/default.",
                    )
        return False

    snap, snap_status = load_json_strict(snap_file, None)
    if snap_status != "ok" or not isinstance(snap, dict) or not isinstance(snap.get("artifacts"), dict):
        corrupt_names = []
        with file_lock(dd / ".state.lock"):
            if quarantine_corrupt_file(snap_file) is not None:
                corrupt_names.append(snap_file.name)
            art_paths = {
                "experience_db": exp_path,
                "check_rules": rules_path,
                "retrospect_state": state_path,
                "episodes": dd / "episodes.jsonl",
                "custom_topics": dd / "custom_topics.json",
                "pending_proposals": dd / "pending_proposals.json",
                "config": dd / "config.json",
            }
            for key in sorted(forced):
                tp = art_paths.get(key)
                if tp is not None and tp.exists():
                    if quarantine_corrupt_file(tp) is not None:
                        corrupt_names.append(tp.name)
            if corrupt_names:
                _record_recovery_warning_in_state(
                    dd,
                    f"Corrupt snapshot/state quarantined ({', '.join(corrupt_names)}); fallback to seed.",
                )
        return False

    arts = snap["artifacts"]
    restored_any = False
    had_corrupt = False
    corrupt_names = []
    config_restored = False

    with file_lock(dd / ".state.lock"):
        if force_artifacts is None and os.path.exists(exp_str) and os.path.exists(rules_str) and os.path.exists(state_str):
            return False

        json_targets = (
            ("experience_db", exp_path, exp_str),
            ("check_rules", rules_path, rules_str),
            ("retrospect_state", state_path, state_str),
            ("custom_topics", dd / "custom_topics.json", os.path.join(dd_str, "custom_topics.json")),
            ("pending_proposals", dd / "pending_proposals.json", os.path.join(dd_str, "pending_proposals.json")),
            ("config", dd / "config.json", os.path.join(dd_str, "config.json")),
        )
        for art_key, target_path, target_str in json_targets:
            snap_val = arts.get(art_key)
            exists_now = os.path.exists(target_str)
            if exists_now:
                if art_key in forced or load_json_strict(target_path, None)[1] == "corrupt":
                    if quarantine_corrupt_file(target_path) is not None:
                        corrupt_names.append(target_path.name)
                    had_corrupt = True
                    exists_now = False
            if not exists_now and snap_val is not None:
                atomic_write_json(target_path, snap_val, mode=0o600, compact=True, sync=False, ensure_parent=False)
                restored_any = True
                if art_key == "config":
                    config_restored = True

        ep_str = os.path.join(dd_str, "episodes.jsonl")
        ep_path = Path(ep_str)
        ep_snap = arts.get("episodes")
        ep_exists = os.path.exists(ep_str)
        ep_corrupt = False
        if ep_exists:
            if "episodes" in forced or _read_jsonl_strict(ep_path)[1] == "corrupt":
                if quarantine_corrupt_file(ep_path) is not None:
                    corrupt_names.append(ep_path.name)
                had_corrupt = True
                ep_corrupt = True
                ep_exists = False
        if not ep_exists and isinstance(ep_snap, list) and (ep_snap or ep_corrupt):
            lines = [
                json.dumps(r, ensure_ascii=False, separators=(",", ":"))
                for r in ep_snap
                if isinstance(r, dict)
            ]
            content = ("\n".join(lines) + "\n") if lines else ""
            atomic_write_text(ep_path, content, mode=0o600, sync=False, ensure_parent=False)
            restored_any = True

        proj_priors = arts.get("project_priors")
        if isinstance(proj_priors, dict) and proj_priors:
            proj_base = os.path.join(dd_str, "projects")
            for slug, pdata in proj_priors.items():
                if pdata is None:
                    continue
                safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(slug)).strip("._") or "default"
                pdir = os.path.join(proj_base, safe_slug)
                pf_str = os.path.join(pdir, "priors.json")
                pf = Path(pf_str)
                pf_exists = os.path.exists(pf_str)
                if pf_exists:
                    if "project_priors" in forced or load_json_strict(pf, None)[1] == "corrupt":
                        if quarantine_corrupt_file(pf) is not None:
                            corrupt_names.append(pf.name)
                        had_corrupt = True
                        pf_exists = False
                if not pf_exists:
                    os.makedirs(pdir, exist_ok=True)
                    atomic_write_json(pf, pdata, mode=0o600, compact=True, sync=False, ensure_parent=False)
                    restored_any = True

        if had_corrupt:
            _record_recovery_warning_in_state(
                dd,
                f"Recovered corrupt state file(s) from snapshot: {', '.join(corrupt_names)}",
            )

    if config_restored:
        invalidate_probe_cache()

    return restored_any


# ---------------------------------------------------------------------------
# Anti-Poisoning <untrusted_...> Content Stripper
# ---------------------------------------------------------------------------

_UNTRUSTED_PAIRED_RE = re.compile(
    r"<(untrusted[A-Za-z0-9_:-]*|external_content|fetched_post|web_excerpt|SYSTEM_MESSAGE)\b[^>]*>.*?</\1>",
    re.I | re.S,
)
_UNTRUSTED_UNCLOSED_RE = re.compile(
    r"<(?:untrusted[A-Za-z0-9_:-]*|external_content|fetched_post|web_excerpt|SYSTEM_MESSAGE)\b[^>]*>.*$",
    re.I | re.S,
)
_FENCED_BLOCK_RE = re.compile(r"(?:```|~~~)[^\n]*\n.*?(?:```|~~~)", re.S)
_BLOCKQUOTE_LINE_RE = re.compile(r"(?m)^\s*>.*$")


def strip_untrusted_content(text: str) -> str:
    """Strip <untrusted_...>, fetched excerpts, fenced blocks, and blockquotes before classification."""
    if not text or not isinstance(text, str):
        return ""
    cleaned = _UNTRUSTED_PAIRED_RE.sub(" ", text)
    cleaned = _UNTRUSTED_UNCLOSED_RE.sub(" ", cleaned)
    cleaned = _FENCED_BLOCK_RE.sub(" ", cleaned)
    cleaned = _BLOCKQUOTE_LINE_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


# ---------------------------------------------------------------------------
# Polymorphic Hook Payload & Transcript Extractor
# ---------------------------------------------------------------------------

def _flatten_content(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        parts: List[str] = []
        for item in val:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif isinstance(item.get("content"), str):
                    parts.append(item["content"])
        return "\n".join(p for p in parts if p)
    if isinstance(val, dict):
        for k in ("content", "text", "message", "output", "result"):
            if k in val:
                s = _flatten_content(val[k])
                if s:
                    return s
    return ""


def _read_transcript_fallback(transcript_path: str) -> Tuple[str, str, str]:
    """Read last user prompt, assistant reply, and tool outputs from a JSON/JSONL transcript."""
    if not transcript_path:
        return "", "", ""
    p = Path(transcript_path).expanduser()
    if not p.is_file():
        return "", "", ""
    try:
        raw = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "", "", ""

    records: List[Dict[str, Any]] = []
    stripped = raw.strip()
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                records = [r for r in loaded if isinstance(r, dict)]
        except Exception:
            records = []
    else:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except Exception:
                continue

    last_user = ""
    last_assistant = ""
    tool_chunks: List[str] = []

    for rec in records[-60:]:
        role = str(rec.get("role") or rec.get("type") or "").lower()
        msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
        msg_role = str(msg.get("role") or role).lower()
        text = _flatten_content(msg.get("content") or rec.get("content") or rec.get("text"))
        if msg_role in ("user", "human") and text:
            last_user = text
        elif msg_role in ("assistant", "model") and text:
            last_assistant = text
        elif msg_role in ("tool", "tool_result", "function") and text:
            tool_chunks.append(text)
        # Check nested tool_use/tool_result blocks
        content = msg.get("content")
        if isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and str(blk.get("type") or "").lower() in ("tool_result", "tool_output"):
                    bt = _flatten_content(blk)
                    if bt:
                        tool_chunks.append(bt)

    return last_user, last_assistant, "\n".join(tool_chunks[-10:])


_SESSION_ENV_VARS = (
    "MUSE_SESSION_ID",
    "MUSE_CONVERSATION_ID",
    "MUSE_THREAD_ID",
    "CLAUDE_SESSION_ID",
    "CONVERSATION_ID",
    "SESSION_ID",
)
_SESSION_PAYLOAD_KEYS = (
    "session_id",
    "sessionId",
    "conversation_id",
    "conversationId",
    "thread_id",
    "chat_id",
)


def resolve_session_id(
    explicit_session_id: str = "",
    cwd: str = "",
    payload: Optional[Dict[str, Any]] = None,
) -> str:
    """Resolve deterministic subshell-safe session ID (never using parent PID)."""
    exp = str(explicit_session_id or "").strip()
    if exp and exp != "default":
        return exp

    if isinstance(payload, dict):
        for k in _SESSION_PAYLOAD_KEYS:
            val = str(payload.get(k) or "").strip()
            if val and val != "default":
                return val

    for env_name in _SESSION_ENV_VARS:
        val = os.environ.get(env_name, "").strip()
        if val and val != "default":
            return val

    if isinstance(payload, dict):
        tp = str(payload.get("transcript_path") or payload.get("transcriptPath") or "").strip()
        if tp:
            return f"tr-{short_hash(tp)}"

    eff_cwd = (cwd or "").strip()
    if not eff_cwd:
        try:
            eff_cwd = os.getcwd()
        except OSError:
            eff_cwd = "/tmp"
    try:
        resolved_cwd = str(Path(eff_cwd).expanduser().resolve())
    except Exception:
        resolved_cwd = eff_cwd
    cwd_hash = hashlib.sha1(resolved_cwd.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"ws-{project_slug_from_cwd(resolved_cwd)}-{cwd_hash}"


def extract_hook_payload(raw_stdin: str) -> Dict[str, Any]:
    """Normalize diverse host hook payloads with transcript fallback."""
    data: Dict[str, Any] = {}
    if raw_stdin and raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            data = {}

    cwd = ""
    for k in ("cwd", "workspace_dir", "workspaceDir", "project_dir", "working_directory"):
        v = data.get(k)
        if v:
            cwd = str(v).strip()
            break
    if not cwd:
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = "/tmp"

    session_id = resolve_session_id("", cwd=cwd, payload=data)

    turn_id = ""
    for k in ("active_turn_id", "turn_id", "turnId", "message_id", "request_id", "invocation_id"):
        v = data.get(k)
        if v:
            turn_id = str(v).strip()
            break

    raw_bucket = str(data.get("bucket") or "").strip()
    bucket = ""
    if raw_bucket:
        try:
            bucket = normalize_bucket(raw_bucket, allow_empty=True)
        except ValueError:
            bucket = ""

    user_prompt = ""
    for k in ("prompt", "user_prompt", "userPrompt", "user_message", "input", "message"):
        if k in data:
            s = _flatten_content(data[k])
            if s:
                user_prompt = s
                break

    assistant_reply = ""
    for k in ("response", "assistant_reply", "assistant_message", "last_assistant_message", "reply", "output", "final_response"):
        if k in data:
            s = _flatten_content(data[k])
            if s:
                assistant_reply = s
                break

    tool_parts: List[str] = []
    for k in ("tool_outputs", "tool_results", "tool_calls", "alerts", "events"):
        if k in data and data[k]:
            s = _flatten_content(data[k])
            if s:
                tool_parts.append(s)
            elif isinstance(data[k], (dict, list)):
                tool_parts.append(json.dumps(data[k], ensure_ascii=False))

    transcript_path = str(data.get("transcript_path") or data.get("transcriptPath") or "").strip()
    if transcript_path and (not assistant_reply or not user_prompt or not tool_parts):
        t_user, t_asst, t_tools = _read_transcript_fallback(transcript_path)
        if not user_prompt and t_user:
            user_prompt = t_user
        if not assistant_reply and t_asst:
            assistant_reply = t_asst
        if t_tools:
            tool_parts.append(t_tools)

    stop_hook_active = bool(data.get("stop_hook_active") or data.get("stopHookActive") or False)

    explicit_files: List[str] = []
    for k in ("files", "changed_files", "deliverables"):
        fv = data.get(k)
        if isinstance(fv, list):
            explicit_files.extend(str(x) for x in fv if x)
        elif isinstance(fv, str) and fv.strip():
            explicit_files.extend(x.strip() for x in fv.split(",") if x.strip())

    is_auto_retrospect = AUTO_RETROSPECT_MARKER in user_prompt
    is_scheduled = bool(data.get("is_scheduled") or data.get("scheduled") or data.get("cron_run")) or bool(
        re.search(r"(?:每日|每週|定時|排程).{0,16}(?:簡報|早報|彙整|追蹤|報表)", user_prompt[:400])
    )

    return {
        "session_id": session_id,
        "turn_id": turn_id,
        "cwd": cwd,
        "bucket": bucket,
        "user_prompt": user_prompt,
        "assistant_reply": assistant_reply,
        "tool_outputs": "\n".join(tool_parts),
        "stop_hook_active": stop_hook_active,
        "files": explicit_files,
        "is_scheduled": is_scheduled,
        "is_auto_retrospect": is_auto_retrospect,
        "raw": data,
    }


# ---------------------------------------------------------------------------
# Feedback, External Alerts, Deliverable Buckets, Synonyms & Topic Tags
# ---------------------------------------------------------------------------

_ACCURACY_PUSHBACK_RE = re.compile(
    r"(?:數據錯|資料錯|數字不對|金額錯|金額不對|日期錯|時間錯|瞎編|捏造|杜撰|幻覺"
    r"|過時|舊聞|漏抓|沒查到|遺漏重點|連結失效|打不開|登入失效|忽略警報|不實|查錯"
    r"|來源呢|出處呢|哪來的|未核實當成事實"
    r"|錯晒|流料|老作|數唔啱|資料唔啱|漏咗|無頭無尾"
    r"|wrong\s+number|outdated|hallucinat|fabricated|missing\s+source|broken\s+link|inaccurate)",
    re.I,
)
_STYLE_REWORK_RE = re.compile(
    r"(?:太擠|太密|字太多|版面亂|排版太擠|重疊|遮擋|死圖|不能編輯|不可編輯|整頁圖片"
    r"|太深奧|看不懂|術語太多|不夠白話|用詞生硬|簡報太醜|調整版式|換成圖表|圖表為主"
    r"|改用繁體|改用簡體|語種不對|繁簡混雜"
    r"|唔好咁密|睇到眼花|寫得太行|內容太行|好行貨|亂晒籠|排版好亂"
    r"|too\s+dense|crowded|overlap|jargon|uneditable|plain\s+language)",
    re.I,
)
_EXPLICIT_SATISFACTION_RE = re.compile(
    r"(?:太棒了|非常好|很滿意|沒問題|可以定稿|就這樣交付|辛苦了|做得好|非常清晰|感謝整理"
    r"|(?<!唔)(?<!不)(?<!未)(?<!點)(?<!仲未)(?:好正|超正|正呀|可以收貨|收貨啦|搞掂晒|好清楚明白)"
    r"|thank\s+you|thanks|looks\s+great|perfect|approved|lgtm)",
    re.I,
)
_SATISFACTION_NEGATION_RE = re.compile(
    r"(?:唔收貨|點收貨|未搞掂|唔係好清楚|唔係好正|唔滿意|未滿意|不滿意|不太滿意"
    r"|not\s+satisfied|not\s+approved)",
    re.I,
)
_META_DISCUSSION_RE = re.compile(
    r"(?:如何避免|怎麼防止|點樣避免|如果出現|假如遇到|假設.*(?:幻覺|數據錯|登入失效)"
    r"|討論一下|舉例來說|什麼是幻覺|該怎麼辦)",
    re.I,
)
_DIRECT_CRITICISM_RE = re.compile(
    r"(?:這份|你寫的|上面|剛才|第.{0,4}頁|呢份|你整嘅|你這輪|上一輪|剛才那份)",
    re.I,
)

SYNONYM_GROUPS: Tuple[Tuple[str, ...], ...] = (
    ("簡報", "投影片", "slides", "ppt", "pptx", "deck"),
    ("圖表", "chart", "視覺化", "看板", "dashboard", "圖形", "儀表板"),
    ("來源", "出處", "citation", "source", "參考", "時間戳", "timestamp"),
    ("字太多", "太密", "太擠", "擁擠", "dense", "crowded"),
    ("表格", "table", "試算表", "excel", "xlsx", "試算"),
    ("報告", "研報", "研究", "report", "research", "調研"),
    ("白話", "簡潔", "淺顯", "plain", "concise", "通俗"),
    ("排程", "定時", "日報", "週報", "schedule", "brief", "定期"),
    ("佔位符", "待補", "placeholder", "tbd", "todo"),
    ("可編輯", "原生", "editable", "死圖"),
    ("警報", "異常", "alert", "401", "403", "登入失效"),
)

EXTERNAL_ALERT_RE = re.compile(
    r"(?:\[ALERT_[A-Z0-9_]+\]|\[MAINTENANCE\]|\b(?:401|403|AUTH_EXPIRED|RATE_LIMIT)\b"
    r"|登入失效|憑證過期|驗證失敗|無法登入|存取受限)",
    re.I,
)
COMPLETENESS_CLAIM_RE = re.compile(
    r"(?:一切正常|已完成全部|完整整理|皆已確認|全部正常|無任何異常|資料齊全無誤"
    r"|all\s+normal|completed\s+all|verified\s+all)",
    re.I,
)


def has_external_alert(text: str) -> bool:
    return bool(text and EXTERNAL_ALERT_RE.search(text))


def has_completeness_claim(text: str) -> bool:
    return bool(text and COMPLETENESS_CLAIM_RE.search(text))


def classify_user_feedback(user_text: str) -> Dict[str, Any]:
    """Classify user feedback strictly after stripping <untrusted_...> external text and guarding meta-discussions."""
    is_auto = AUTO_RETROSPECT_MARKER in (user_text or "")
    clean = strip_untrusted_content(user_text)
    if is_auto or not clean:
        return {
            "signal": "neutral",
            "effective_signal": "neutral",
            "candidate_signal": "neutral",
            "confidence": "high",
            "meta_framed": False,
            "clean_text": clean,
            "is_auto_retrospect": is_auto,
        }

    has_acc = bool(_ACCURACY_PUSHBACK_RE.search(clean))
    has_sty = bool(_STYLE_REWORK_RE.search(clean))
    has_sat = bool(_EXPLICIT_SATISFACTION_RE.search(clean))
    if has_sat and _SATISFACTION_NEGATION_RE.search(clean):
        has_sat = False

    if has_acc:
        raw_signal = "accuracy_pushback"
    elif has_sty:
        raw_signal = "style_rework"
    elif has_sat:
        raw_signal = "explicit_satisfaction"
    else:
        raw_signal = "neutral"

    if raw_signal != "neutral" and _META_DISCUSSION_RE.search(clean) and not _DIRECT_CRITICISM_RE.search(clean):
        return {
            "signal": "neutral",
            "effective_signal": "neutral",
            "candidate_signal": raw_signal,
            "confidence": "low",
            "meta_framed": True,
            "clean_text": clean,
            "is_auto_retrospect": False,
        }

    return {
        "signal": raw_signal,
        "effective_signal": raw_signal,
        "candidate_signal": raw_signal,
        "confidence": "high",
        "meta_framed": False,
        "clean_text": clean,
        "is_auto_retrospect": False,
    }


def classify_deliverable_bucket(text: str, files: Optional[List[str]] = None, is_scheduled: bool = False) -> str:
    """Classify task into one of 5 pure non-development personal-assistant buckets."""
    flist = [str(f).lower() for f in (files or [])]
    if any(f.endswith((".pptx", ".ppt")) for f in flist):
        return "presentation"
    if any(f.endswith((".html", ".htm", ".svg")) for f in flist):
        return "visual_dashboard"
    if is_scheduled:
        return "scheduled_tracking"

    probe = text or ""
    if re.search(r"(?:簡報|投影片|ppt|slides|deck)", probe, re.I):
        return "presentation"
    if re.search(r"(?:看板|儀表板|視覺化|圖表頁|dashboard|chart)", probe, re.I):
        return "visual_dashboard"
    if re.search(r"(?:定期追蹤|排程|定時|日報|週報|每日簡報|daily\s+brief|weekly\s+brief)", probe, re.I):
        return "scheduled_tracking"
    if any(f.endswith((".docx", ".doc", ".pdf")) for f in flist) or re.search(
        r"(?:深度研究|研究報告|研報|調研|競品分析|市場分析|研究|research\s+report)", probe, re.I
    ):
        return "research_report"
    return "daily_proposal"


_TOPIC_LEXICON: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("macro_finance", re.compile(r"(?:財報|營收|現金流|利率|央行|通膨|股市|大宗商品|支付|金融|投資|匯率|macro|finance)", re.I)),
    ("ai_industry", re.compile(r"(?:(?<![A-Za-z0-9_])AI(?![A-Za-z0-9_])|生成式|大模型|智慧助理|自動化工作流|算力|半導體)", re.I)),
    ("brand_marketing", re.compile(r"(?:品牌|行銷|聲量|聯名|轉換率|漏斗|投放|雙十一|marketing|brand)", re.I)),
    ("product_strategy", re.compile(r"(?:產品|路線圖|留存|訪談|用戶畫像|定價|roadmap|retention)", re.I)),
    ("supply_chain", re.compile(r"(?:供應鏈|航運|運價|港口|物流|關稅|製造|supply\s+chain|freight)", re.I)),
    ("policy_regulation", re.compile(r"(?:法規|監管|合規|政策|法案|稅制|執委會|金管會|policy|regulation)", re.I)),
    ("health_wellness", re.compile(r"(?:健康|醫療|照護|銀髮|營養|健檢|health|wellness)", re.I)),
    ("travel_planning", re.compile(r"(?:旅遊|行程|親子|機票|飯店|住宿|景點|travel|itinerary)", re.I)),
)

_ASCII_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def custom_topics_path() -> Path:
    return data_dir() / "custom_topics.json"


def load_custom_topics() -> Dict[str, List[str]]:
    data, status = load_json_strict(custom_topics_path(), None)
    if status != "ok" or not isinstance(data, dict):
        return {}
    raw_topics = data.get("topics")
    if not isinstance(raw_topics, dict):
        return {}
    out: Dict[str, List[str]] = {}
    for tag, kws in raw_topics.items():
        slug = re.sub(r"[^a-z0-9._-]+", "_", str(tag).strip().lower()).strip("._")
        if not slug or not isinstance(kws, list):
            continue
        cleaned = list(dict.fromkeys(str(k).strip() for k in kws if str(k).strip()))
        if cleaned:
            out[slug] = cleaned
    return out


def save_custom_topics(topics: Dict[str, List[str]]) -> None:
    clean_topics: Dict[str, List[str]] = {}
    for tag, kws in (topics or {}).items():
        slug = re.sub(r"[^a-z0-9._-]+", "_", str(tag).strip().lower()).strip("._")
        if not slug:
            continue
        cleaned = list(dict.fromkeys(str(k).strip() for k in (kws or []) if str(k).strip()))
        if cleaned:
            clean_topics[slug] = cleaned
    payload = {
        "schema_version": SCHEMA_VERSION,
        "version": VERSION,
        "updated_at": now_iso(),
        "topics": clean_topics,
    }
    atomic_write_json(custom_topics_path(), payload, mode=0o600)


def register_custom_topic(tag: str, keywords: Sequence[str]) -> Dict[str, Any]:
    slug = re.sub(r"[^a-z0-9._-]+", "_", str(tag or "").strip().lower()).strip("._")
    if not slug:
        raise ValueError("Topic tag cannot be empty.")
    new_kws = [str(k).strip() for k in (keywords or []) if str(k).strip()]
    if not new_kws:
        raise ValueError("Custom topic requires at least one keyword.")
    with file_lock():
        topics = load_custom_topics()
        merged = list(dict.fromkeys(topics.get(slug, []) + new_kws))
        topics[slug] = merged
        save_custom_topics(topics)
    return {"ok": True, "tag": slug, "keywords": merged}


def _keyword_matches_text(kw: str, text: str) -> bool:
    if not kw or not text:
        return False
    escaped = re.escape(kw)
    if _ASCII_TOKEN_RE.match(kw) and len(kw) <= 6:
        pat = re.compile(rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])", re.I)
    else:
        pat = re.compile(escaped, re.I)
    return bool(pat.search(text))


def extract_topic_tags(text: str) -> List[str]:
    if not text:
        return []
    tags: List[str] = []
    for tag, pat in _TOPIC_LEXICON:
        if pat.search(text):
            tags.append(tag)
    custom = load_custom_topics()
    for tag, kws in custom.items():
        if tag in tags:
            continue
        if any(_keyword_matches_text(kw, text) for kw in kws):
            tags.append(tag)
    return tags


def project_slug_from_cwd(cwd: str) -> str:
    if not cwd:
        return "default"
    name = Path(cwd).name.strip() or "default"
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "default"


def short_hash(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", errors="replace")).hexdigest()[:12]
