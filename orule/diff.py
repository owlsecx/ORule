from __future__ import annotations

from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Tuple

from .risk import risk_score
from .sysutil import sha256_hex
from .ui import now_iso

DIFF_FIELDS = [
    "table", "chain", "action", "direction", "protocol",
    "src", "dst", "sport", "dport", "interface_in", "interface_out",
    "state", "ctstate", "icmp_type", "comment", "text",
]

def _field_diff(before: Dict[str, Any], after: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {"field": f, "before": before.get(f), "after": after.get(f)}
        for f in DIFF_FIELDS
        if before.get(f) != after.get(f)
    ]

def _chains(rules: Dict[str, Any]) -> Dict[Tuple[str, str, str], List[Tuple[str, Dict[str, Any]]]]:
    """Rules of every chain in their order."""
    out: Dict[Tuple[str, str, str], List[Tuple[str, Dict[str, Any]]]] = {}
    for rid, entry in rules.items():
        r = entry.get("rule") or {}
        out.setdefault((str(r.get("family")), str(r.get("table")), str(r.get("chain"))), []).append((rid, r))
    for items in out.values():
        items.sort(key=lambda x: int(x[1].get("position") or 0))
    return out

def _likeness(a: Dict[str, Any], b: Dict[str, Any]) -> int:
    fields = ("action", "protocol", "src", "dst", "dport", "interface_in", "interface_out", "comment")
    return sum(1 for f in fields if a.get(f) == b.get(f) and a.get(f) is not None)

def diff_baseline(baseline: Dict[str, Any], snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Compares chain by chain and by what the rules say, not by their number:
    a rule put in first does not change the ones behind it."""
    old, new = _chains(baseline.get("rules") or {}), _chains(snapshot.get("rules") or {})
    added:    List[str]  = []
    removed:  List[str]  = []
    modified: List[Dict] = []
    moved:    List[Dict] = []
    unchanged = 0
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key, []), new.get(key, [])
        gone, came = [], []
        pa = [x for x in a if x[1].get("policy")]
        pb = [x for x in b if x[1].get("policy")]
        if pa and pb:                           # the policy of a chain is always compared with itself
            if pa[0][1].get("natural_hash") == pb[0][1].get("natural_hash"):
                unchanged += 1
            else:
                modified.append(_change(pa[0], pb[0]))
        else:
            gone, came = list(pa), list(pb)
        a, b = ([x for x in part if not x[1].get("policy")] for part in (a, b))
        match = SequenceMatcher(None, [r.get("natural_hash") for _, r in a], [r.get("natural_hash") for _, r in b], autojunk=False)
        pairs = []
        for op, a0, a1, b0, b1 in match.get_opcodes():
            if op == "equal":
                unchanged += a1 - a0
            else:
                pairs.append((a[a0:a1], b[b0:b1]))
        for left, _ in pairs:                   # the same rule at another place
            for x in list(left):
                y = next((y for _, right in pairs for y in right if y[1].get("natural_hash") == x[1].get("natural_hash")), None)
                if y:
                    moved.append({"natural_hash": x[1].get("natural_hash"), "from_rule_id": x[0], "to_rule_id": y[0]})
                    left.remove(x)
                    next(right for _, right in pairs if y in right).remove(y)
        for left, right in pairs:               # a rule that was changed at its place
            for x in list(left):
                best = max(right, key=lambda y: _likeness(x[1], y[1]), default=None)
                if best and _likeness(x[1], best[1]) >= 2:
                    modified.append(_change(x, best))
                    left.remove(x)
                    right.remove(best)
            gone += left
            came += right
        removed += [rid for rid, _ in gone]
        added   += [rid for rid, _ in came]
    return {
        "added":     added,
        "removed":   removed,
        "modified":  modified,
        "moved":     moved,
        "unchanged": unchanged,
    }

def _change(x: Tuple[str, Dict[str, Any]], y: Tuple[str, Dict[str, Any]]) -> Dict[str, Any]:
    return {"rule_id": y[0], "before_id": x[0], "before_hash": x[1].get("hash"), "after_hash": y[1].get("hash"),
            "before": x[1], "changes": _field_diff(x[1], y[1])}
#   EVENT SYSTEM

def make_event(etype: str, rid: str, rule: Dict[str, Any],
               change: Optional[Dict[str, Any]] = None, before: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ts    = now_iso()
    eid   = sha256_hex(f"{ts}|{etype}|{rid}".encode("utf-8"))[:18]
    level, score, reasons = risk_score(rule, etype, before)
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
    old = {k: v.get("rule") or {} for k, v in (baseline.get("rules") or {}).items()}
    new = {k: v.get("rule") or {} for k, v in (snapshot.get("rules") or {}).items()}
    events  = [make_event("ADD", rid, new[rid]) for rid in diff["added"]]
    events += [make_event("REMOVE", rid, old[rid]) for rid in diff["removed"]]
    events += [make_event("MODIFY", m["rule_id"], new[m["rule_id"]], change={"changes": m["changes"]}, before=m["before"]) for m in diff["modified"]]
    events += [make_event("MOVE", m["to_rule_id"], new[m["to_rule_id"]], change=m) for m in diff["moved"]]
    events.sort(key=lambda e: -e["risk"]["score"])
    return events
