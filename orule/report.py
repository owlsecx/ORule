from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from .colours import C, color
from .sysutil import append_jsonl, append_line
from .ui import event_color, ok, risk_bar, risk_color

def print_event(e: Dict[str, Any]) -> None:
    etype  = str(e.get("event_type") or "?")
    rid    = str(e.get("rule_id") or "?")
    risk   = e.get("risk") or {}
    level  = str(risk.get("level") or "LOW")
    score  = int(risk.get("score") or 0)
    rule   = e.get("rule") or {}
    table  = str(rule.get("table") or "?")
    chain  = str(rule.get("chain") or "?")
    action = str(rule.get("action") or "?")
    proto  = str(rule.get("protocol") or "*")
    src    = str(rule.get("src") or "*")
    dst    = str(rule.get("dst") or "*")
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

    # Field changes for MODIFY events
    change = e.get("change") or {}
    if etype == "MODIFY" and change.get("changes"):
        for cf in change["changes"][:8]:
            f   = cf.get("field", "?")
            bef = cf.get("before", "?")
            aft = cf.get("after", "?")
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"    {f}:", C.DIM) +
                  color(str(bef), C.RED) +
                  color(" → ", C.DIM) +
                  color(str(aft), C.GREEN))

    # Move detail
    if etype == "MOVE" and change:
        frm = change.get("from_rule_id", "?")
        to  = change.get("to_rule_id", "?")
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"    moved: {frm} → {to}", C.DIM))

# ═══════════════════════════════════════════════════════════════
#   EXPORT
# ═══════════════════════════════════════════════════════════════

def export_report(events: List[Dict[str, Any]], fmt: str, path: str) -> None:
    fmt = fmt.lower().strip()

    if fmt == "jsonl":
        for e in events:
            append_jsonl(path, e)

    elif fmt == "csv":
        import csv
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        write_header = not Path(path).exists()
        with open(path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if write_header:
                writer.writerow([
                    "timestamp", "event_id", "event_type", "rule_id",
                    "risk_level", "risk_score", "table", "chain",
                    "action", "protocol", "src", "dst", "dport",
                ])
            for e in events:
                rule = e.get("rule") or {}
                risk = e.get("risk") or {}
                writer.writerow([
                    e.get("timestamp"), e.get("event_id"), e.get("event_type"),
                    e.get("rule_id"), risk.get("level"), risk.get("score"),
                    rule.get("table"), rule.get("chain"), rule.get("action"),
                    rule.get("protocol"), rule.get("src"), rule.get("dst"),
                    rule.get("dport"),
                ])

    elif fmt in ("text", "plain"):
        for e in events:
            rule = e.get("rule") or {}
            risk = e.get("risk") or {}
            line = (f"{e.get('timestamp')} [{e.get('event_type')}] "
                    f"{rule.get('table','?')}/{rule.get('chain','?')} "
                    f"{rule.get('action','?')} risk={risk.get('level','?')}({risk.get('score',0)})")
            append_line(path, line)
    else:
        raise ValueError(f"Unknown export format: '{fmt}'. Valid: jsonl, csv, text")

    ok(f"Report exported ({fmt}) → {path}")
