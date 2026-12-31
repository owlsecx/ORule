from __future__ import annotations

import json
from typing import Any, Dict

from .sysutil import sha256_hex

_HASH_EXCLUDE = frozenset({"hash", "natural_hash", "position", "rule_id"})
_NATURAL_FIELDS = (
    "engine", "table", "chain", "action", "direction",
    "protocol", "src", "dst", "sport", "dport",
    "interface_in", "interface_out", "state", "ctstate",
    "icmp_type", "comment", "family", "text", "policy",
)

def canonicalize_rule(rule: Dict[str, Any]) -> str:
    return json.dumps(
        {k: v for k, v in sorted(rule.items()) if k not in _HASH_EXCLUDE},
        separators=(",", ":"), sort_keys=True, ensure_ascii=False,
    )

def rule_hash(rule: Dict[str, Any]) -> str:
    return sha256_hex(canonicalize_rule(rule).encode("utf-8"))

def natural_key(rule: Dict[str, Any]) -> Dict[str, Any]:
    return {k: rule.get(k) for k in _NATURAL_FIELDS}

def natural_hash(rule: Dict[str, Any]) -> str:
    return sha256_hex(
        json.dumps(natural_key(rule),
                   separators=(",", ":"), sort_keys=True,
                   ensure_ascii=False).encode("utf-8")
    )

def baseline_integrity_hash(rule_map: Dict[str, Any]) -> str:
    """Over everything the baseline holds, so that no part can be edited alone."""
    return sha256_hex(json.dumps(rule_map, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8", "surrogatepass"))
