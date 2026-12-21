from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .constants import ACTION_RISK, CHAIN_RISK, HIGH_RISK_TABLES, SENSITIVE_PORTS
from .sysutil import is_any_addr, parse_port_int

def risk_score(rule: Dict[str, Any], event_type: str) -> Tuple[str, int, List[str]]:
    reasons: List[str] = []
    score   = 0

    chain     = str(rule.get("chain")     or "").upper()
    table     = str(rule.get("table")     or "").lower()
    action    = str(rule.get("action")    or "").upper()
    direction = str(rule.get("direction") or "").upper()
    proto     = str(rule.get("protocol")  or "").lower()
    src       = rule.get("src")
    dport     = parse_port_int(rule.get("dport"))
    sport     = parse_port_int(rule.get("sport"))
    iif       = rule.get("interface_in")
    oif       = rule.get("interface_out")
    ctst      = rule.get("ctstate") or rule.get("state") or []
    family    = str(rule.get("family") or "").lower()

    # Chain risk
    score += CHAIN_RISK.get(chain, 15)
    reasons.append(f"Chain:{chain}")

    # High-risk table
    if table in HIGH_RISK_TABLES:
        score += 25
        reasons.append(f"HighRiskTable:{table}")

    # Action risk
    score += ACTION_RISK.get(action, 5)
    reasons.append(f"Action:{action}")

    # Inbound accept
    if direction == "IN" and action in ("ACCEPT", "ALLOW", "PASS"):
        score += 20
        reasons.append("InboundAllow")

    # Forwarding accept
    if direction == "FWD" and action in ("ACCEPT", "ALLOW", "PASS"):
        score += 25
        reasons.append("ForwardingAllow")

    # Any source
    if is_any_addr(src) and action in ("ACCEPT", "ALLOW", "PASS"):
        score += 25
        reasons.append("AnySource")

    # Sensitive destination port
    if dport is not None and dport in SENSITIVE_PORTS and action in ("ACCEPT", "ALLOW", "PASS"):
        score += 30
        reasons.append(f"SensitiveDPort:{dport}")

    # Sensitive source port
    if sport is not None and sport in SENSITIVE_PORTS and action in ("ACCEPT", "ALLOW", "PASS"):
        score += 10
        reasons.append(f"SensitiveSPort:{sport}")

    # No state tracking on TCP
    if proto == "tcp" and action in ("ACCEPT", "ALLOW", "PASS"):
        if not ctst:
            score += 10
            reasons.append("NoStateTracking")
        else:
            ct_upper = {str(x).upper() for x in ctst}
            if "NEW" in ct_upper and direction == "IN":
                score += 10
                reasons.append("CTState:NEW")

    # Interface modifiers
    if iif and direction == "IN":
        score += 5
        reasons.append(f"IIF:{iif}")
    if oif and direction == "OUT":
        score += 3
        reasons.append(f"OIF:{oif}")

    # IPv6 bonus risk (lateral movement risk)
    if family == "ip6" and direction == "IN" and action in ("ACCEPT", "ALLOW", "PASS"):
        score += 5
        reasons.append("IPv6Inbound")

    # Event-type adjustment
    et  = event_type.upper()
    adj = {"MODIFY": 15, "ADD": 10, "MOVE": 8, "REMOVE": -5}.get(et, 0)
    score += adj
    reasons.append(f"Event:{et}")

    score = max(0, min(100, score))
    level = ("CRITICAL" if score >= 80 else
             "HIGH"     if score >= 60 else
             "MEDIUM"   if score >= 40 else "LOW")
    return level, score, reasons
