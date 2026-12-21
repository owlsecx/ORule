from __future__ import annotations

from pathlib import Path
from typing import Dict

APP_NAME = "ORule"
VERSION = "v1.0"

DEFAULT_BASELINE  = "orule_baseline.json"
DEFAULT_LOG_TEXT  = "orule_changes.log"
DEFAULT_LOG_JSONL = "orule_changes.jsonl"
DEFAULT_SNAP_DIR  = "orule_snapshots"
DEFAULT_MAX_SNAPS = 50  # rotate after this many snapshots

SENSITIVE_PORTS = frozenset({
    21, 22, 23, 25, 53, 80, 110, 111, 135, 137, 138, 139, 143,
    389, 443, 445, 465, 587, 636, 1433, 1521, 2049, 2375, 2376,
    3306, 3389, 5432, 5900, 5985, 5986, 6379, 6443, 8080, 8443,
    9200, 9300, 27017,  # Elasticsearch, MongoDB
})

HIGH_RISK_TABLES = frozenset({"nat", "mangle", "raw", "security"})

CHAIN_RISK: Dict[str, int] = {
    "INPUT":       30, "OUTPUT":      10, "FORWARD":     40,
    "PREROUTING":  25, "POSTROUTING": 25, "DOCKER-USER": 35,
}

ACTION_RISK: Dict[str, int] = {
    "ACCEPT": 20, "ALLOW": 20, "PASS": 20,
    "DROP":  -10, "REJECT": -5, "DENY": -10,
}

LEVEL_RANK: Dict[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# ═══════════════════════════════════════════════════════════════
#   UTILITIES
# ═══════════════════════════════════════════════════════════════


def safe_export_path(path: str) -> Path:
    """Resolve export path; block null bytes & require parent writable/creatable."""
    if chr(0) in path:
        raise ValueError("Invalid path")
    p = Path(path).expanduser().resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    return p

HIGH_RISK_PORTS = {21, 22, 23, 25, 53, 110, 135, 139, 143, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017}
