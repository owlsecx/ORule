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

def is_frozen() -> bool:
    return getattr(sys, "frozen", False)

def base_dir() -> str:
    return str(Path(sys.executable if is_frozen() else __file__).resolve().parent)

def abs_path(name: str) -> str:
    return str(Path(base_dir()) / name)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def atomic_write_json(path: str, data: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

def append_line(path: str, line: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")

def append_jsonl(path: str, obj: Dict[str, Any]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, separators=(",", ":"), sort_keys=True,
                           ensure_ascii=False) + "\n")

def run_cmd(cmd: List[str], timeout: int = 30) -> Tuple[int, str, str]:
    """Run a command with timeout. Returns (returncode, stdout, stderr)."""
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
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

def parse_port_int(v: Any) -> Optional[int]:
    if v is None:
        return None
    try:
        if isinstance(v, int):
            return v if 0 <= v <= 65535 else None
        s = str(v).strip()
        # Handle port ranges like "1024:65535" — take lower bound
        m = re.match(r"^(\d+)", s)
        if m:
            val = int(m.group(1))
            return val if 0 <= val <= 65535 else None
    except (ValueError, TypeError):
        pass
    return None

def is_any_addr(v: Any) -> bool:
    if v is None:
        return True
    return str(v).strip().lower() in (
        "0.0.0.0/0", "0.0.0.0", "::/0", "::", "::0/0",
        "any", "all", "0/0", "default",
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
