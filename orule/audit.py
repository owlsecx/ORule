from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

from .baseline import BadBaseline, build_snapshot, load_baseline, save_baseline, verify_baseline_integrity, write_snapshot
from .colours import C, color
from .constants import DEFAULT_BASELINE, DEFAULT_LOG_JSONL, DEFAULT_LOG_TEXT, DEFAULT_MAX_SNAPS, DEFAULT_SNAP_DIR, LEVEL_RANK
from .diff import diff_baseline, emit_events
from .engines import ENGINES, pick_engine
from .logging_setup import _logger
from .report import export_report, print_event
from .sysutil import abs_path, append_jsonl, append_line, rotate_snapshots
from .ui import nfo, ok, row, section, warn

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


def create_baseline(cfg: AuditConfig) -> int:
    """Number of rules in the new baseline; an older one stays as .old."""
    engine   = pick_engine(cfg.engine_pref)
    snapshot = build_snapshot(engine)
    if not cfg.dry_run:
        p = Path(cfg.baseline_path)
        if p.exists():
            p.replace(p.with_suffix(".old.json"))
        save_baseline(cfg.baseline_path, engine, snapshot)
    return len(snapshot["rules"])

def audit_once(cfg: AuditConfig) -> int:
    """Run one audit cycle. Returns the number of changes found."""
    baseline = load_baseline(cfg.baseline_path)
    wanted   = cfg.engine_pref
    if baseline["meta"]:
        good, exp, comp = verify_baseline_integrity(baseline)
        if not good:
            raise BadBaseline(f"baseline {cfg.baseline_path} was changed after it was written (expected {exp[:16]}…, "
                              f"found {comp[:16]}…): look into it, then create a new one (--baseline)")
        used = str(baseline["meta"].get("engine"))
        if wanted == "auto":
            wanted = used                       # another tool numbers and writes the same rules differently
        elif ENGINES[wanted].name != used:
            raise BadBaseline(f"the baseline was made with {used}; rules of {ENGINES[wanted].name} cannot be compared with it")
    engine   = pick_engine(wanted)
    snapshot = build_snapshot(engine)

    if not cfg.no_snapshots and not cfg.dry_run:
        nfo(f"Snapshot → {write_snapshot(cfg.snap_dir, snapshot)}")
        deleted = rotate_snapshots(cfg.snap_dir, cfg.max_snaps)
        if deleted:
            nfo(f"Rotated {deleted} old snapshot(s).")

    # First run → auto-create baseline
    if not baseline["meta"]:
        nfo(f"No baseline found. Creating with {len(snapshot['rules'])} rules.")
        if not cfg.dry_run:
            save_baseline(cfg.baseline_path, engine, snapshot)
            ok(f"Baseline created → {cfg.baseline_path}")
        return 0

    diff   = diff_baseline(baseline, snapshot)
    events = emit_events(diff, baseline, snapshot)
    if not events:
        ok(f"No firewall changes detected. ({diff['unchanged']} rule(s) unchanged)")

    # everything is recorded; the risk filter is for the screen
    if not cfg.dry_run:
        for e in events:
            line = {"ts": e["timestamp"], "type": e["event_type"], "rid": e["rule_id"], "risk": e["risk"], "change": e.get("change")}
            append_line(cfg.log_text, json.dumps(line, separators=(",", ":"), sort_keys=True, ensure_ascii=False))
            append_jsonl(cfg.log_jsonl, e)
    if cfg.syslog:
        for e in events:
            _logger.warning("%s %s risk=%s(%d) %s", e["event_type"], e["rule_id"], e["risk"]["level"], e["risk"]["score"], e["rule"].get("text") or "")

    shown = [e for e in events if LEVEL_RANK[e["risk"]["level"]] >= LEVEL_RANK[cfg.min_risk.upper()]]
    if shown:
        section(f"Changes Detected  ({len(events)} event(s))")
        for e in shown:
            print_event(e)
    if len(shown) < len(events):
        print()
        nfo(f"{len(events) - len(shown)} change(s) below {cfg.min_risk} not shown; the log holds them.")
    print()
    if cfg.export_fmt:
        export_report(events, cfg.export_fmt, cfg.export_path)

    if events and not cfg.dry_run:
        save_baseline(cfg.baseline_path, engine, snapshot)
        ok(f"Baseline updated → {cfg.baseline_path}")
    return len(events)

def show_baseline_summary(cfg: AuditConfig) -> None:
    baseline = load_baseline(cfg.baseline_path)
    if not baseline.get("meta"):
        warn(f"No baseline at {cfg.baseline_path}")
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
            clr = C.WHITE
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
