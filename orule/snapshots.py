from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List

from .colours import C, color
from .constants import HIGH_RISK_PORTS
from .diff import diff_baseline
from .engines import pick_engine
from .risk import only_own_traffic
from .sysutil import abs_path, atomic_write_json, is_any_addr, ports_of
from .ui import err, ok, plain, print_header, warn

def _read_snapshot(path: str) -> Dict[str, Any]:
    data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, dict) or any("natural_hash" not in (e.get("rule") or {}) or "text" not in e["rule"] for e in rules.values() if isinstance(e, dict)):
        raise ValueError(f"{path} is no snapshot or baseline of this version")
    return data

def diff_snapshot_files(path_a: str, path_b: str) -> Dict[str, Any]:
    """Compare two saved snapshot (or baseline) files."""
    a, b = _read_snapshot(path_a), _read_snapshot(path_b)
    engine = [str(x.get("engine") or (x.get("meta") or {}).get("engine")) for x in (a, b)]
    if engine[0] != engine[1]:
        raise ValueError(f"made with {engine[0]} and {engine[1]}: their rules cannot be compared")
    d = diff_baseline(a, b)
    return {"added": {k: b["rules"][k] for k in d["added"]}, "removed": {k: a["rules"][k] for k in d["removed"]},
            "modified": d["modified"], "moved": d["moved"],
            "counts": {k: len(d[k]) for k in ("added", "removed", "modified", "moved")}}

def _blocked_elsewhere(policy: Dict[str, Any], rules: List[Dict[str, Any]]) -> bool:
    """A packet must pass every chain at its hook; one that drops is enough."""
    family = str(policy.get("family"))
    return any(x.get("policy") and str(x.get("action")) in ("DROP", "REJECT") and x.get("direction") == policy.get("direction")
               and str(x.get("table")) not in ("nat", "mangle", "raw", "security") and str(x.get("family")) in (family, "inet") for x in rules)

def _forwards(family: str) -> bool:
    """Does this system pass on packets of others at all?"""
    paths = {"ip": ["ipv4/ip_forward"], "ip6": ["ipv6/conf/all/forwarding"]}.get(family, ["ipv4/ip_forward", "ipv6/conf/all/forwarding"])
    return any(Path(f"/proc/sys/net/{p}").is_file() and Path(f"/proc/sys/net/{p}").read_text().strip() == "1" for p in paths)

def high_risk_open_ports(rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Rules that let anybody reach well-known high-risk ports, and incoming
    chains that let in what no rule stops."""
    hits = []
    for r in rules:
        action = str(r.get("action") or "").upper()
        if action not in ("ACCEPT", "ALLOW", "PASS", "LIMIT") or r.get("direction") not in ("IN", "FWD") or only_own_traffic(r):
            continue
        if str(r.get("table")) in ("nat", "mangle", "raw", "security") or "protocol" in r and str(r["protocol"]) in ("icmp", "icmpv6", "ipv6-icmp"):
            continue                            # these let nothing in by themselves
        if not is_any_addr(r.get("src")) or r.get("icmp_type"):
            continue
        whole = r.get("dport") is None
        ports = sorted(p for p in HIGH_RISK_PORTS if any(a <= p <= b for a, b in ports_of(r.get("dport"))))
        if not whole and not ports:
            continue
        if r.get("policy") and (_blocked_elsewhere(r, rules) or r["direction"] == "FWD" and not _forwards(str(r.get("family")))):
            continue
        if whole and r.get("policy"):
            chain = [x for x in rules if (x.get("family"), x.get("table"), x.get("chain")) == (r.get("family"), r.get("table"), r.get("chain"))]
            if any(str(x.get("action")).upper() in ("DROP", "REJECT", "DENY") and x.get("dport") is None and is_any_addr(x.get("src")) and not x.get("policy")
                   and not x.get("protocol") and not x.get("interface_in") and not (x.get("ctstate") or x.get("state")) for x in chain):
                continue                        # a last rule stops the rest
        hits.append({
            "port": "all" if whole else ",".join(map(str, ports)),
            "action": action,
            "source": r.get("src") or "any",
            "chain": f"{r.get('family')} {r.get('table')}/{r.get('chain')}",
            "rule": r.get("text") or "",
            "risk": "HIGH" if whole or set(ports) & {22, 23, 445, 3389} else "MEDIUM",
        })
    return hits

def _save(name: str, data: Any) -> None:
    out = abs_path(f"{name}_{time.strftime('%Y%m%d_%H%M%S')}.json")
    atomic_write_json(out, data)
    ok(f"Saved → {out}")

def show_snapshot_diff(a: str, b: str) -> bool:
    try:
        diff = diff_snapshot_files(a, b)
    except (OSError, ValueError, AttributeError) as ex:
        err(str(ex)); return False
    ok("  ".join(f"{k}={n}" for k, n in diff["counts"].items()))
    for sign, tone, part in (("+", C.GREEN, diff["added"]), ("-", C.RED, diff["removed"])):
        for k, e in part.items():
            print(color(f"  {sign} ", tone) + plain(f"{k}  {e['rule'].get('text') or e['rule'].get('action')}"))
    for m in diff["modified"]:
        print(color("  ~ ", C.ORANGE) + plain(f"{m['rule_id']}  " + "; ".join(f"{c['field']}: {c['before']} → {c['after']}" for c in m["changes"])))
    for m in diff["moved"]:
        print(color("  ↕ ", C.YELLOW) + plain(f"{m['from_rule_id']} → {m['to_rule_id']}"))
    _save("orule_snapdiff", diff)
    return True

def module_diff_snapshots() -> None:
    print_header("Diff Two Snapshots")
    a = input(color("  [»] Snapshot A path: ", C.YELLOW)).strip()
    b = input(color("  [»] Snapshot B path: ", C.YELLOW)).strip()
    if not a or not b:
        err("Need two paths"); return
    show_snapshot_diff(a, b)

def module_high_risk_ports(engine_pref: str = "auto", save: bool = True) -> int:
    """Number of exposures, -1 if the rules cannot be read."""
    print_header("High-Risk Open Ports")
    try:
        hits = high_risk_open_ports([c.rule for c in pick_engine(engine_pref).collect()])
    except RuntimeError as ex:
        err(str(ex)); return -1
    if not hits:
        ok("No rule lets everybody reach a high-risk port.")
        return 0
    warn(f"{len(hits)} high-risk exposure(s)")
    for h in hits:
        print(color(f"  [{h['risk']:<6}] ", C.RED) + plain(f"port {h['port']}  {h['action']}  from {h['source']}  in {h['chain']}  {h['rule']}"))
    if save:
        _save("orule_highrisk", hits)
    return len(hits)
