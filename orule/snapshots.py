from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List

from .colours import C, color
from .constants import HIGH_RISK_PORTS, VERSION, safe_export_path
from .engines import pick_engine
from .hashing import natural_key, rule_hash
from .sysutil import abs_path, is_any_addr, parse_port_int
from .ui import err, now_str, ok, print_header, warn

def diff_snapshot_files(path_a: str, path_b: str) -> Dict[str, Any]:
    """Compare two saved snapshot JSON files (rule maps)."""
    a = json.loads(Path(path_a).expanduser().resolve().read_text(encoding="utf-8"))
    b = json.loads(Path(path_b).expanduser().resolve().read_text(encoding="utf-8"))
    rules_a = a.get("rules") or a.get("rule_map") or a
    rules_b = b.get("rules") or b.get("rule_map") or b
    if isinstance(rules_a, list):
        map_a = {rule_hash(natural_key(r) if isinstance(r, dict) else {"raw": r}): r for r in rules_a}
    else:
        map_a = dict(rules_a)
    if isinstance(rules_b, list):
        map_b = {rule_hash(natural_key(r) if isinstance(r, dict) else {"raw": r}): r for r in rules_b}
    else:
        map_b = dict(rules_b)
    added = {k: map_b[k] for k in map_b.keys() - map_a.keys()}
    removed = {k: map_a[k] for k in map_a.keys() - map_b.keys()}
    common = map_a.keys() & map_b.keys()
    modified = {}
    for k in common:
        if json.dumps(map_a[k], sort_keys=True, default=str) != json.dumps(map_b[k], sort_keys=True, default=str):
            modified[k] = {"before": map_a[k], "after": map_b[k]}
    return {"added": added, "removed": removed, "modified": modified,
            "counts": {"added": len(added), "removed": len(removed), "modified": len(modified)}}


def high_risk_open_ports(rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Flag ACCEPT/ALLOW rules exposing well-known high-risk ports to any."""
    hits = []
    for r in rules:
        if not isinstance(r, dict):
            continue
        action = str(r.get("action") or r.get("target") or "").upper()
        if action not in ("ACCEPT", "ALLOW", "PASS"):
            continue
        dport = parse_port_int(r.get("dport") or r.get("dest_port") or r.get("port"))
        src = r.get("src") or r.get("source") or r.get("saddr") or ""
        if dport in HIGH_RISK_PORTS and (is_any_addr(src) or src in ("", None, "0.0.0.0/0", "::/0", "anywhere")):
            hits.append({
                "port": dport,
                "action": action,
                "source": src,
                "rule": natural_key(r),
                "risk": "HIGH" if dport in (22, 23, 3389, 445) else "MEDIUM",
            })
    return hits


def export_html_report(events: List[Dict[str, Any]], path: str) -> str:
    out = safe_export_path(path)
    rows = []
    for ev in events[:500]:
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                ev.get("ts", ""), ev.get("type", ""), ev.get("risk", ""),
                str(ev.get("summary") or ev.get("rule") or "")[:120],
            )
        )
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>ORule Report</title>
<style>body{{background:#0d1117;color:#e6edf3;font-family:Consolas,monospace;padding:20px}}
h1{{color:#39c5cf}} table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #30363d;padding:6px}} th{{color:#58a6ff}}</style></head>
<body><h1>ORule {VERSION} Firewall Audit</h1>
<p>{now_str()} — owlsec.org</p>
<table><tr><th>Time</th><th>Type</th><th>Risk</th><th>Detail</th></tr>
{''.join(rows) or '<tr><td colspan=4>No events</td></tr>'}
</table></body></html>"""
    out.write_text(html, encoding="utf-8")
    return str(out)


def module_diff_snapshots() -> None:
    print_header("Diff Two Snapshots")
    a = input(color("  [»] Snapshot A path: ", C.YELLOW)).strip()
    b = input(color("  [»] Snapshot B path: ", C.YELLOW)).strip()
    if not a or not b:
        err("Need two paths"); return
    try:
        diff = diff_snapshot_files(a, b)
    except Exception as ex:
        err(str(ex)); return
    ok(f"added={diff['counts']['added']} removed={diff['counts']['removed']} modified={diff['counts']['modified']}")
    for k, r in list(diff["added"].items())[:20]:
        print(color("  + ", C.GREEN) + str(r)[:100])
    for k, r in list(diff["removed"].items())[:20]:
        print(color("  - ", C.RED) + str(r)[:100])
    out = abs_path(f"orule_snapdiff_{int(time.time())}.json")
    Path(out).write_text(json.dumps(diff, indent=2, default=str), encoding="utf-8")
    ok(f"Saved → {out}")


def module_high_risk_ports() -> None:
    print_header("High-Risk Open Ports")
    try:
        engine = pick_engine("auto")
        rules = [natural_key(r.__dict__ if hasattr(r, "__dict__") else r) for r in engine.collect()]
        # CollectedRule dataclass → dict
        norm = []
        for r in engine.collect():
            if hasattr(r, "__dict__"):
                d = dict(r.__dict__)
            elif isinstance(r, dict):
                d = r
            else:
                d = {"raw": str(r)}
            # flatten nested rule fields
            if "rule" in d and isinstance(d["rule"], dict):
                d = {**d, **d["rule"]}
            norm.append(d)
        hits = high_risk_open_ports(norm)
    except Exception as ex:
        err(str(ex)); return
    if not hits:
        ok("No high-risk any/any ACCEPT ports detected.")
        return
    warn(f"{len(hits)} high-risk exposure(s)")
    for h in hits:
        print(color(f"  [{h['risk']}] ", C.RED) + f"port {h['port']} action={h['action']} src={h['source']}")
    out = abs_path(f"orule_highrisk_{int(time.time())}.json")
    Path(out).write_text(json.dumps(hits, indent=2, default=str), encoding="utf-8")
    ok(f"Saved → {out}")
