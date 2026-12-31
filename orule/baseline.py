from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Tuple

from .constants import APP_NAME, VERSION
from .engines import FirewallEngine
from .hashing import baseline_integrity_hash
from .logging_setup import _logger
from .sysutil import atomic_write_json, stable_host_id
from .ui import now_iso

SCHEMA = 2                                      # how rules are written down

class BadBaseline(Exception):
    """A baseline that is there and cannot be used; it is never replaced silently."""

def load_baseline(path: str) -> Dict[str, Any]:
    """meta is None if there is no baseline."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"meta": None, "rules": {}}
    except OSError as ex:
        raise BadBaseline(f"baseline {path} cannot be read: {ex.strerror}") from ex
    except ValueError as ex:
        raise BadBaseline(f"baseline {path} is damaged: {ex}") from ex
    if not isinstance(data, dict) or not isinstance(data.get("rules"), dict) or not isinstance(data.get("meta"), dict):
        raise BadBaseline(f"{path} is no baseline of ORule")
    if data["meta"].get("schema") != SCHEMA:
        raise BadBaseline(f"baseline {path} is from an earlier version that read rules differently: create a new one (--baseline)")
    return data

def verify_baseline_integrity(baseline: Dict[str, Any]) -> Tuple[bool, str, str]:
    meta     = baseline.get("meta") or {}
    rules    = baseline.get("rules") or {}
    expected = str(meta.get("baseline_hash") or "")
    computed = baseline_integrity_hash(rules)
    return (expected == computed), expected, computed

def save_baseline(path: str, engine: FirewallEngine, snapshot: Dict[str, Any]) -> Dict[str, Any]:
    rules_map = snapshot["rules"]
    meta = {
        "tool":          APP_NAME,
        "version":       VERSION,
        "schema":        SCHEMA,
        "engine":        engine.name,
        "created_at":    snapshot["timestamp"],
        "host_id":       stable_host_id(),
        "baseline_hash": baseline_integrity_hash(rules_map),
    }
    data = {"meta": meta, "rules": rules_map}
    atomic_write_json(path, data)
    _logger.debug("Baseline saved to %s (%d rules)", path, len(rules_map))
    return data

def build_snapshot(engine: FirewallEngine) -> Dict[str, Any]:
    collected = engine.collect()
    rules_map = {
        cr.rule_id: {
            "hash":         cr.rule.get("hash"),
            "natural_hash": cr.rule.get("natural_hash"),
            "rule":         cr.rule,
        }
        for cr in collected
    }
    return {"timestamp": now_iso(), "engine": engine.name, "rules": rules_map}

def write_snapshot(snap_dir: str, snapshot: Dict[str, Any]) -> str:
    ts = snapshot["timestamp"].replace(":", "").replace("-", "").replace(".", "")
    fn = f"snapshot_{ts}.json"
    p  = str(Path(snap_dir) / fn)
    atomic_write_json(p, snapshot)
    return p
