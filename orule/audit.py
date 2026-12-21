from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

from .baseline import build_snapshot, load_baseline, save_baseline, verify_baseline_integrity, write_snapshot
from .colours import C, color
from .constants import DEFAULT_BASELINE, DEFAULT_LOG_JSONL, DEFAULT_LOG_TEXT, DEFAULT_MAX_SNAPS, DEFAULT_SNAP_DIR, LEVEL_RANK
from .diff import diff_baseline, emit_events
from .engines import pick_engine
from .report import export_report, print_event
from .sysutil import abs_path, append_jsonl, append_line, rotate_snapshots
from .ui import nfo, ok, risk_color, row, section, warn

@dataclass
class AuditConfig:
    engine_pref:  str  = "auto"
    baseline_path: str = field(default_factory=lambda: abs_path(DEFAULT_BASELINE))
    log_text:     str  = field(default_factory=lambda: abs_path(DEFAULT_LOG_TEXT))
    log_jsonl:    str  = field(default_factory=lambda: abs_path(DEFAULT_LOG_JSONL))
    snap_dir:     str  = field(default_factory=lambda: abs_path(DEFAULT_SNAP_DIR))
    no_snapshots: bool = False
    dry_run:      bool = False
    min_risk:     str  = "LOW"
    interval:     int  = 300
    max_snaps:    int  = DEFAULT_MAX_SNAPS
    export_fmt:   str  = ""
    export_path:  str  = ""
    verbose:      bool = False
    syslog:       bool = False


def audit_once(cfg: AuditConfig) -> int:
    """Run one audit cycle. Returns number of events emitted."""
    engine   = pick_engine(cfg.engine_pref)
    baseline = load_baseline(cfg.baseline_path)

    # Integrity check
    if baseline.get("meta"):
        ok_i, exp, comp = verify_baseline_integrity(baseline)
        if not ok_i:
            warn("Baseline integrity check FAILED — possible tampering!")
            nfo(f"Expected : {exp[:32]}…")
            nfo(f"Computed : {comp[:32]}…")
            print()

    snapshot = build_snapshot(engine)

    if not cfg.no_snapshots and not cfg.dry_run:
        try:
            p = write_snapshot(cfg.snap_dir, snapshot)
            nfo(f"Snapshot → {p}")
            deleted = rotate_snapshots(cfg.snap_dir, cfg.max_snaps)
            if deleted:
                nfo(f"Rotated {deleted} old snapshot(s).")
        except Exception as ex:
            warn(f"Snapshot write failed: {ex}")

    # First run → auto-create baseline
    if not baseline.get("meta") or not baseline.get("rules"):
        total = len(snapshot["rules"])
        nfo(f"No baseline found. Creating with {total} rules.")
        if not cfg.dry_run:
            save_baseline(cfg.baseline_path, engine, snapshot)
            ok(f"Baseline created → {cfg.baseline_path}")
        return 0

    diff  = diff_baseline(baseline, snapshot)
    total = (len(diff["added"]) + len(diff["removed"]) +
             len(diff["modified"]) + len(diff["moved"]))

    if total == 0:
        ok(f"No firewall changes detected. "
           f"({diff.get('unchanged', 0)} rule(s) unchanged)")
        return 0

    events   = emit_events(diff, baseline, snapshot)
    min_rank = LEVEL_RANK.get(cfg.min_risk.upper(), 0)

    section(f"Changes Detected  ({total} event(s))")
    print("  " + color("│", C.YELLOW) + "  " +
          color("Type".ljust(10), C.DIM) +
          color("Risk".ljust(12), C.DIM) +
          color("Score   Bar", C.DIM) + "  " +
          color("Table/Chain", C.DIM) + "  " +
          color("Details", C.DIM))
    print(color("  " + "─" * 72, C.DIM))

    emitted = 0
    for e in events:
        lvl = str((e.get("risk") or {}).get("level", "LOW")).upper()
        if LEVEL_RANK.get(lvl, 0) < min_rank:
            continue
        print_event(e)
        emitted += 1

        if not cfg.dry_run:
            # Text log
            line = json.dumps({
                "ts":     e["timestamp"],
                "type":   e["event_type"],
                "rid":    e["rule_id"],
                "risk":   e["risk"],
                "change": e.get("change"),
            }, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
            append_line(cfg.log_text, line)
            append_jsonl(cfg.log_jsonl, e)

    # Custom export
    if emitted and cfg.export_fmt and cfg.export_path and not cfg.dry_run:
        try:
            export_report(
                [e for e in events
                 if LEVEL_RANK.get(str((e.get("risk") or {}).get("level","LOW")).upper(), 0) >= min_rank],
                cfg.export_fmt,
                cfg.export_path,
            )
        except Exception as ex:
            warn(f"Export failed: {ex}")

    if not cfg.dry_run:
        save_baseline(cfg.baseline_path, engine, snapshot)
        ok(f"Baseline updated → {cfg.baseline_path}")

    return emitted

def show_baseline_summary(cfg: AuditConfig) -> None:
    baseline = load_baseline(cfg.baseline_path)
    if not baseline.get("meta"):
        warn("No baseline file found.")
        return

    meta  = baseline["meta"]
    rules = baseline.get("rules") or {}

    section("Baseline Metadata")
    row("Tool",     meta.get("tool",       "?"))
    row("Version",  meta.get("version",    "?"))
    row("Engine",   meta.get("engine",     "?"), val_color=C.CYAN)
    row("Created",  meta.get("created_at", "?"))
    row("Host ID",  meta.get("host_id",    "?"), val_color=C.DIM)
    row("Rules",    len(rules),                  val_color=C.WHITE)

    ok_i, exp, comp = verify_baseline_integrity(baseline)
    section("Integrity")
    if ok_i:
        ok(f"Baseline hash verified  ({comp[:32]}…)")
    else:
        warn(f"Integrity FAILED — expected {exp[:24]}… got {comp[:24]}…")

    # Chain distribution
    chain_count: Dict[str, int] = {}
    table_count: Dict[str, int] = {}
    action_count: Dict[str, int] = {}
    for entry in rules.values():
        r = (entry.get("rule") or {})
        ch = r.get("chain", "?")
        tb = r.get("table", "?")
        ac = r.get("action", "?")
        chain_count[ch]   = chain_count.get(ch, 0) + 1
        table_count[tb]   = table_count.get(tb, 0) + 1
        action_count[ac]  = action_count.get(ac, 0) + 1

    if chain_count:
        section("Chain Distribution")
        for chain, cnt in sorted(chain_count.items(), key=lambda x: -x[1]):
            row(chain, cnt, val_color=C.YELLOW)

    if table_count:
        section("Table Distribution")
        for table, cnt in sorted(table_count.items(), key=lambda x: -x[1]):
            row(table, cnt, val_color=C.CYAN)

    if action_count:
        section("Action Distribution")
        for action, cnt in sorted(action_count.items(), key=lambda x: -x[1]):
            clr = risk_color("HIGH") if action in ("ACCEPT", "ALLOW") else C.GREEN
            row(action, cnt, val_color=clr)

    # Snapshot stats
    snap_dir = Path(abs_path(DEFAULT_SNAP_DIR))
    if snap_dir.is_dir():
        snaps = list(snap_dir.glob("snapshot_*.json"))
        section("Snapshot Archive")
        row("Snapshots", len(snaps), val_color=C.WHITE)
        if snaps:
            newest = max(snaps, key=lambda p: p.stat().st_mtime)
            row("Newest", newest.name, val_color=C.DIM)
