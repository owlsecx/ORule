from __future__ import annotations

import csv
import json
import platform
from typing import Any, Dict, List

from .colours import C, color
from .constants import APP_NAME, VERSION, safe_export_path
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .ui import event_color, now_str, ok, plain, risk_bar, risk_color, warn

def print_event(e: Dict[str, Any]) -> None:
    etype  = str(e.get("event_type") or "?")
    rid    = str(e.get("rule_id") or "?")
    risk   = e.get("risk") or {}
    level  = str(risk.get("level") or "LOW")
    score  = int(risk.get("score") or 0)
    rule   = e.get("rule") or {}
    table  = str(rule.get("table") or "?")
    chain  = str(rule.get("chain") or "?")
    action = plain(rule.get("action") or "?")
    proto  = plain(rule.get("protocol") or "*")
    src    = plain(rule.get("src") or "*")
    dst    = plain(rule.get("dst") or "*")
    dport  = rule.get("dport")
    iif    = rule.get("interface_in")

    etype_s  = color(f"[{etype:<6}]", event_color(etype))
    level_s  = color(f"[{level:<8}]", risk_color(level))
    score_s  = color(f"{score:>3}/100", risk_color(level))
    tc_s     = color(f"{table}/{chain}", C.YELLOW)
    action_s = color(action, C.WHITE)
    proto_s  = color(proto, C.DIM)
    flow_s   = (color(src, C.CYAN) + color(" → ", C.DIM) + color(dst, C.CYAN))

    extra: List[str] = []
    if dport: extra.append(color(f":{dport}", C.WHITE))
    if iif:   extra.append(color(f"iif={iif}", C.DIM))

    bar = risk_bar(score, 10)
    print("  " + etype_s + "  " + level_s + "  " + score_s + "  " +
          bar + "  " + tc_s + "  " + action_s + "  " +
          proto_s + "  " + flow_s +
          ("  " + "  ".join(extra) if extra else ""))

    print("  " + color("│", C.YELLOW) + color(f"      {', '.join(risk.get('reasons') or [])}", C.DIM))
    if rule.get("text"):
        print("  " + color("│", C.YELLOW) + color(f"      {plain(rule['text'])}", C.DIM))

    # Field changes for MODIFY events
    change = e.get("change") or {}
    if etype == "MODIFY" and change.get("changes"):
        for cf in change["changes"]:
            f   = cf.get("field", "?")
            bef = cf.get("before", "?")
            aft = cf.get("after", "?")
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"    {f}:", C.DIM) +
                  color(plain(bef), C.RED) +
                  color(" → ", C.DIM) +
                  color(plain(aft), C.GREEN))

    # Move detail
    if etype == "MOVE" and change:
        frm = change.get("from_rule_id", "?")
        to  = change.get("to_rule_id", "?")
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"    moved: {frm} → {to}", C.DIM))

# ═══════════════════════════════════════════════════════════════
#   EXPORT
# ═══════════════════════════════════════════════════════════════

EXPORT_FORMATS = ("jsonl", "csv", "text", "html")

_COLUMNS = ("table", "chain", "action", "protocol", "src", "dst", "dport", "text")

def export_report(events: List[Dict[str, Any]], fmt: str, path: str) -> None:
    """Writes the file anew; raises OSError if that fails."""
    fmt = {"plain": "text", "txt": "text"}.get(fmt.lower().strip(), fmt.lower().strip())
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"Unknown export format: '{fmt}'. Valid: {', '.join(EXPORT_FORMATS)}")
    out = safe_export_path(path)
    with open(out, "w", newline="" if fmt == "csv" else None, encoding="utf-8", errors="replace") as f:
        if fmt == "html":
            f.write(event_page(events))
        elif fmt == "jsonl":
            for e in events:
                f.write(json.dumps(e, separators=(",", ":"), sort_keys=True, ensure_ascii=False) + "\n")
        elif fmt == "csv":
            writer = csv.writer(f)
            writer.writerow(["timestamp", "event_id", "event_type", "rule_id", "risk_level", "risk_score", "reasons", *_COLUMNS])
            for e in events:
                rule, risk = e.get("rule") or {}, e.get("risk") or {}
                writer.writerow([e.get("timestamp"), e.get("event_id"), e.get("event_type"), e.get("rule_id"), risk.get("level"), risk.get("score"),
                                 "; ".join(risk.get("reasons") or []), *(rule.get(c) for c in _COLUMNS)])
        else:
            for e in events:
                rule, risk = e.get("rule") or {}, e.get("risk") or {}
                f.write(f"{e.get('timestamp')} [{e.get('event_type')}] {rule.get('table', '?')}/{rule.get('chain', '?')} "
                        f"{rule.get('action', '?')} risk={risk.get('level', '?')}({risk.get('score', 0)}) {plain(rule.get('text') or '')}\n")
    ok(f"Report exported ({fmt}) → {out}")

def read_events(path: str) -> List[Dict[str, Any]]:
    """The JSONL timeline; lines that are damaged are counted and named."""
    events, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.strip():
                try:
                    e = json.loads(line)
                    events.append(e if isinstance(e, dict) else {})
                except ValueError:
                    bad += 1
    if bad:
        warn(f"{bad} damaged line(s) in {path} left out")
    return events

def event_page(events: List[Dict[str, Any]]) -> str:
    """Self-contained page; every text is escaped."""
    count: Dict[str, int] = {}
    rows = []
    for e in reversed(events):
        rule, risk = e.get("rule") or {}, e.get("risk") or {}
        level = str(risk.get("level") or "LOW")
        count[level] = count.get(level, 0) + 1
        changes = "; ".join(f"{c.get('field')}: {c.get('before')} → {c.get('after')}" for c in (e.get("change") or {}).get("changes", []))
        rows.append([str(e.get("timestamp") or "")[:19].replace("T", " "), e.get("event_type", ""), (html_chip(level, level.lower()), ""), risk.get("score", ""),
                     f"{rule.get('family', '')} {rule.get('table', '')}/{rule.get('chain', '')}", rule.get("action", ""), rule.get("text") or "", changes,
                     ", ".join(risk.get("reasons") or [])])
    body  = html_tiles([(lvl, count.get(lvl, 0), "") for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW")])
    body += "<h2>Changes, newest first</h2>" + (html_search("Filter by chain, rule or reason…") + html_table(
        ["Time (UTC)", "Event", "Risk", "Score", "Chain", "Action", "Rule", "What changed", "Reasons"], rows, True) if rows else "<p>none</p>")
    return html_page(APP_NAME, VERSION, "khaled.s.haddad · owlsec.org", "Firewall changes", [("Host", platform.node()), ("Written", now_str()), ("Events", len(events))], body)
