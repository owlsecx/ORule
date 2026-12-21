from __future__ import annotations

from typing import Any, Dict, List, Optional

from .risk import risk_score
from .sysutil import sha256_hex
from .ui import now_iso

DIFF_FIELDS = [
    "table", "chain", "position", "action", "direction", "protocol",
    "src", "dst", "sport", "dport", "interface_in", "interface_out",
    "state", "ctstate", "icmp_type", "comment",
]

def _field_diff(before: Dict[str, Any], after: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {"field": f, "before": before.get(f), "after": after.get(f)}
        for f in DIFF_FIELDS
        if before.get(f) != after.get(f)
    ]

def diff_baseline(baseline: Dict[str, Any], snapshot: Dict[str, Any]) -> Dict[str, Any]:
    base_rules = baseline.get("rules") or {}
    curr_rules = snapshot.get("rules") or {}

    # Natural-hash maps for move detection
    base_nat: Dict[str, str] = {}
    curr_nat: Dict[str, str] = {}
    for rid, entry in base_rules.items():
        nh = str(entry.get("natural_hash") or "")
        if nh:
            base_nat.setdefault(nh, rid)
    for rid, entry in curr_rules.items():
        nh = str(entry.get("natural_hash") or "")
        if nh:
            curr_nat.setdefault(nh, rid)

    base_ids = set(base_rules)
    curr_ids = set(curr_rules)

    added:    List[str]         = sorted(curr_ids - base_ids)
    removed:  List[str]         = sorted(base_ids - curr_ids)
    modified: List[Dict]        = []
    moved:    List[Dict]        = []

    for rid in sorted(base_ids & curr_ids):
        oh = str(base_rules[rid].get("hash") or "")
        nh = str(curr_rules[rid].get("hash") or "")
        if oh != nh:
            changes = _field_diff(
                base_rules[rid].get("rule") or {},
                curr_rules[rid].get("rule") or {},
            )
            modified.append({
                "rule_id":     rid,
                "before_hash": oh,
                "after_hash":  nh,
                "changes":     changes,
            })

    for nh, old_rid in base_nat.items():
        if nh in curr_nat and curr_nat[nh] != old_rid:
            moved.append({
                "natural_hash": nh,
                "from_rule_id": old_rid,
                "to_rule_id":   curr_nat[nh],
            })

    unchanged = max(0, len(curr_ids) - len(added) - len(modified))
    return {
        "added":     added,
        "removed":   removed,
        "modified":  modified,
        "moved":     moved,
        "unchanged": unchanged,
    }

# ═══════════════════════════════════════════════════════════════
#   EVENT SYSTEM
# ═══════════════════════════════════════════════════════════════

def make_event(etype: str, rid: str, rule: Dict[str, Any],
               change: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ts    = now_iso()
    eid   = sha256_hex(f"{ts}|{etype}|{rid}".encode("utf-8"))[:18]
    level, score, reasons = risk_score(rule, etype)
    return {
        "event_id":   f"evt-{eid}",
        "timestamp":  ts,
        "event_type": etype.upper(),
        "rule_id":    rid,
        "change":     change,
        "risk":       {"level": level, "score": score, "reasons": reasons},
        "rule":       rule,
    }

def emit_events(diff: Dict[str, Any], baseline: Dict[str, Any],
                snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    base_rules = baseline.get("rules") or {}
    curr_rules = snapshot.get("rules") or {}
    events: List[Dict[str, Any]] = []

    for rid in diff["added"]:
        rule = (curr_rules.get(rid) or {}).get("rule") or {}
        events.append(make_event("ADD", rid, rule))

    for rid in diff["removed"]:
        rule = (base_rules.get(rid) or {}).get("rule") or {}
        events.append(make_event("REMOVE", rid, rule))

    for m in diff["modified"]:
        rid  = m["rule_id"]
        rule = (curr_rules.get(rid) or {}).get("rule") or {}
        events.append(make_event("MODIFY", rid, rule,
                                 change={"changes": m.get("changes", [])}))

    for mv in diff["moved"]:
        rid  = mv["to_rule_id"]
        rule = (curr_rules.get(rid) or {}).get("rule") or {}
        events.append(make_event("MOVE", rid, rule, change=mv))

    events.sort(key=lambda e: int((e.get("risk") or {}).get("score", 0)), reverse=True)
    return events
