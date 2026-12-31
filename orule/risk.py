from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .constants import HIGH_RISK_TABLES, SENSITIVE_PORTS
from .sysutil import is_any_addr, ports_of

_ALLOW = ("ACCEPT", "ALLOW", "PASS", "LIMIT")

_BLOCK = ("DROP", "REJECT", "DENY")

def level_of(score: int) -> str:
    return ("CRITICAL" if score >= 80 else
            "HIGH"     if score >= 60 else
            "MEDIUM"   if score >= 40 else "LOW")

def only_own_traffic(rule: Dict[str, Any]) -> bool:
    """Loopback, or answers to connections that exist already."""
    states = {str(x).upper() for x in (rule.get("ctstate") or rule.get("state") or [])}
    return "lo" in (rule.get("interface_in"), rule.get("interface_out")) or bool(states) and states <= {"ESTABLISHED", "RELATED"}

def openness(rule: Dict[str, Any]) -> Tuple[int, List[str]]:
    """How much a rule that allows something opens, 0 for one that blocks."""
    action    = str(rule.get("action") or "").upper()
    chain     = str(rule.get("chain") or "").upper()
    direction = str(rule.get("direction") or "").upper()
    if action not in _ALLOW:
        return 0, []
    if only_own_traffic(rule):
        return 5, ["OwnTraffic"]
    score   = {"IN": 40, "FWD": 40, "OUT": 10}.get(direction, 10)
    reasons = [{"IN": "InboundAllow", "FWD": "ForwardingAllow", "OUT": "OutboundAllow"}.get(direction, "Allow")]
    if chain == "DOCKER-USER":
        score += 5
        reasons.append("Chain:DOCKER-USER")
    if direction == "OUT":
        return score, reasons
    if is_any_addr(rule.get("src")) and not rule.get("interface_in"):
        score += 20
        reasons.append("AnySource")
    ports = ports_of(rule.get("dport"))
    if rule.get("dport") is None and not rule.get("icmp_type") and str(rule.get("protocol") or "") not in ("icmp", "icmpv6", "ipv6-icmp"):
        score += 25
        reasons.append("AllPorts")
    elif ports:
        hit = sorted(p for p in SENSITIVE_PORTS if any(a <= p <= b for a, b in ports))
        if hit:
            score += 20
            reasons.append("SensitiveDPort:" + ",".join(map(str, hit[:6])) + ("…" if len(hit) > 6 else ""))
    return score, reasons

def risk_score(rule: Dict[str, Any], event_type: str, before: Any = None) -> Tuple[str, int, List[str]]:
    """Risk of a change. Adding a rule is as risky as what it opens, removing
    one as risky as what it had blocked."""
    action    = str(rule.get("action") or "").upper()
    table     = str(rule.get("table") or "").lower()
    direction = str(rule.get("direction") or "").upper()
    et        = event_type.upper()
    opens, reasons = openness(rule)

    if et == "REMOVE":
        blocked = action in _BLOCK and direction in ("IN", "FWD")
        score, reasons = (65, ["BlockingRuleRemoved"]) if blocked else (10, ["RuleRemoved"])
    elif et == "MODIFY" and before is not None:
        was, _ = openness(before)
        old = str(before.get("action") or "").upper()
        if old in _BLOCK and action not in _BLOCK and direction in ("IN", "FWD"):
            score = max(opens, 65)
            reasons = ["NoLongerBlocks"] + reasons
        else:
            score = opens if opens > was else min(opens, 30)
            reasons = reasons + (["OpensMore"] if opens > was else [])
    elif et == "MOVE":
        # the order decides which rule counts
        score, reasons = max(35, min(opens, 45)), ["OrderChanged"]
    else:
        score = opens
    if rule.get("policy") and et != "REMOVE" and action in _ALLOW and direction in ("IN", "FWD"):
        score = max(score, 85 if et == "MODIFY" else 40)
        reasons = ["PolicyAccept"] + reasons
    if table in HIGH_RISK_TABLES and et in ("ADD", "MODIFY", "REMOVE") and not rule.get("policy"):
        score += 25
        reasons.append(f"HighRiskTable:{table}")
    if action.split(":")[0] in ("DNAT", "REDIRECT", "TPROXY") and et in ("ADD", "MODIFY"):
        score = max(score, 60)
        reasons.append(f"Redirects:{action}")
    if not reasons:
        reasons = [f"Action:{action}"]
        score = max(score, 10)
    score = max(0, min(100, score))
    return level_of(score), score, reasons
