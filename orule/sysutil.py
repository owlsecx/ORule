from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .constants import DEFAULT_MAX_SNAPS

def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False

_HOME: Dict[str, str] = {}

def base_dir() -> str:
    """Where baseline, log and snapshots live: always the same place, whatever
    folder ORule is started in."""
    if not _HOME:
        _HOME["dir"] = "/var/lib/orule" if is_root() else str(Path("~/.local/share/orule").expanduser())
    return _HOME["dir"]

def use_dir(path: str) -> None:
    _HOME["dir"] = str(Path(path).expanduser().resolve())

def make_private(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)

def abs_path(name: str) -> str:
    return str(Path(base_dir()) / name)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def atomic_write_json(path: str, data: Any) -> None:
    p = Path(path)
    make_private(p.parent)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
            json.dump(data, f, indent=2, sort_keys=True, ensure_ascii=False)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

def append_line(path: str, line: str) -> None:
    make_private(Path(path).parent)
    with open(path, "a", encoding="utf-8", errors="replace") as f:
        f.write(line + "\n")

def append_jsonl(path: str, obj: Dict[str, Any]) -> None:
    make_private(Path(path).parent)
    with open(path, "a", encoding="utf-8", errors="replace") as f:
        f.write(json.dumps(obj, separators=(",", ":"), sort_keys=True,
                           ensure_ascii=False) + "\n")

def _environment() -> Dict[str, str]:
    """English messages, and not the library path of a packaged program."""
    env = {**os.environ, "LC_ALL": "C", "PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"}
    if hasattr(sys, "_MEIPASS"):
        before = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if before:
            env["LD_LIBRARY_PATH"] = before
    return env

def run_cmd(cmd: List[str], timeout: int = 30) -> Tuple[int, str, str]:
    """Run a command with timeout. Returns (returncode, stdout, stderr)."""
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            env=_environment(),
            timeout=timeout,
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 1, "", f"Command timed out after {timeout}s: {' '.join(cmd)}"
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except PermissionError:
        return 1, "", f"Permission denied: {cmd[0]}"

def stable_host_id() -> str:
    src: List[str] = []
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            content = Path(p).read_text(encoding="utf-8").strip()
            if content:
                src.append(content)
        except OSError:
            pass
    if not src:
        try:
            src.append(os.uname().nodename)
        except AttributeError:
            src.append("unknown")
    return sha256_hex("|".join(src).encode("utf-8"))[:16]

_SERVICES = {"openssh": "22", "ssh": "22", "samba": "137,138,139,445", "cups": "631", "www": "80", "http": "80", "https": "443"}

def ports_of(v: Any) -> List[Tuple[int, int]]:
    """Ranges of ports: "22", "80,443", "1000:2000", "{22,80-90}", "!22"."""
    text = str(v if v is not None else "").strip().lower()
    negated = text.startswith("!")
    text = _SERVICES.get(text, text).strip("!{}")
    found = []
    for part in text.split(","):
        m = re.fullmatch(r"\s*(\d+)(?:[:-](\d+))?\s*", part)
        if m:
            low = int(m.group(1))
            found.append((low, int(m.group(2) or low)))
    if negated and found:                       # everything but these
        edges, low = [], 0
        for a, b in sorted(found):
            if a > low:
                edges.append((low, a - 1))
            low = max(low, b + 1)
        return edges + ([(low, 65535)] if low <= 65535 else [])
    return found

def is_any_addr(v: Any) -> bool:
    if v is None:
        return True
    if str(v).startswith("!"):                  # all but one is nearly all
        return True
    return str(v).strip().lower() in (
        "0.0.0.0/0", "0.0.0.0", "::/0", "::", "::0/0",
        "any", "all", "0/0", "default", "anywhere", "",
    )

def rotate_snapshots(snap_dir: str, max_keep: int = DEFAULT_MAX_SNAPS) -> int:
    """Delete oldest snapshots beyond max_keep. Returns count deleted."""
    d = Path(snap_dir)
    if not d.is_dir():
        return 0
    snaps = sorted(d.glob("snapshot_*.json"), key=lambda p: p.stat().st_mtime)
    to_delete = snaps[: max(0, len(snaps) - max_keep)]
    for f in to_delete:
        try:
            f.unlink()
        except OSError:
            pass
    return len(to_delete)
