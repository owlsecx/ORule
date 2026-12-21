from __future__ import annotations

import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .audit import AuditConfig, audit_once, show_baseline_summary
from .banner_help import banner
from .baseline import build_snapshot, save_baseline
from .colours import C, color
from .constants import DEFAULT_BASELINE, DEFAULT_LOG_JSONL, DEFAULT_MAX_SNAPS, DEFAULT_SNAP_DIR
from .engines import pick_engine
from .logging_setup import _logger
from .prompts import _build_cfg_from_prompts, _prompt, _prompt_bool, _prompt_engine, _prompt_int, _require_root
from .report import export_report
from .sysutil import abs_path, rotate_snapshots
from .ui import clear, err, nfo, now_str, ok, print_header, row, section, warn

def module_single_audit() -> None:
    clear(); banner()
    print_header("Single Audit")
    nfo("One-shot comparison against current baseline.")
    print()
    _require_root()

    cfg = _build_cfg_from_prompts()
    print()
    try:
        n = audit_once(cfg)
        print()
        if n > 0 and not cfg.dry_run:
            section("Log Files")
            row("Text log",  cfg.log_text)
            row("JSONL log", cfg.log_jsonl)
    except Exception as ex:
        err(f"Audit failed: {ex}")
        _logger.exception("audit_once failed")

# ─── Module: Continuous ──────────────────────────────────────
def module_continuous() -> None:
    clear(); banner()
    print_header("Continuous Monitoring")
    nfo("Runs audit at regular intervals. Press Ctrl+C to stop.")
    print()
    _require_root()

    cfg          = _build_cfg_from_prompts()
    cfg.interval = _prompt_int("Check interval (seconds)", 300)
    print()

    nfo(f"Monitoring every {cfg.interval}s — Ctrl+C to stop.")
    print(color("─" * 66, C.CYAN))
    print()

    try:
        while True:
            ts = now_str()
            print(color(f"  ─── {ts} ──────────────────────────────────", C.DIM))
            try:
                audit_once(cfg)
            except Exception as ex:
                err(f"Audit error: {ex}")
                _logger.exception("audit_once error in continuous mode")
            time.sleep(max(1, cfg.interval))
    except KeyboardInterrupt:
        print()
        ok("Monitoring stopped.")

# ─── Module: Create Baseline ─────────────────────────────────
def module_create_baseline() -> None:
    clear(); banner()
    print_header("Create / Refresh Baseline")
    nfo("Captures current firewall state as the new baseline.")
    print()
    _require_root()

    engine_pref = _prompt_engine()
    cfg = AuditConfig()
    cfg.engine_pref = engine_pref

    print()
    try:
        engine   = pick_engine(engine_pref)
        snapshot = build_snapshot(engine)
        save_baseline(cfg.baseline_path, engine, snapshot)
        total = len(snapshot["rules"])
        ok(f"Baseline created — {total} rule(s) → {cfg.baseline_path}")
    except Exception as ex:
        err(f"Failed: {ex}")
        _logger.exception("create_baseline failed")

# ─── Module: Reset Baseline ──────────────────────────────────
def module_reset_baseline() -> None:
    clear(); banner()
    print_header("Reset Baseline")
    warn("This deletes the current baseline — next audit creates a fresh one.")
    print()

    path = abs_path(DEFAULT_BASELINE)
    if not Path(path).exists():
        warn("No baseline file found.")
        return

    if not _prompt_bool("Confirm delete baseline?"):
        nfo("Cancelled.")
        return

    try:
        os.remove(path)
        ok(f"Baseline deleted → {path}")
    except OSError as ex:
        err(f"Failed: {ex}")

# ─── Module: View Baseline ───────────────────────────────────
def module_view_baseline() -> None:
    clear(); banner()
    print_header("Baseline Summary")
    print()
    cfg = AuditConfig()
    show_baseline_summary(cfg)

# ─── Module: Export Report ───────────────────────────────────
def module_export_report() -> None:
    clear(); banner()
    print_header("Export Report")
    nfo("Export the JSONL event log in a different format.")
    print()

    jsonl_path = abs_path(DEFAULT_LOG_JSONL)
    if not Path(jsonl_path).exists():
        warn(f"No JSONL log found at {jsonl_path}. Run an audit first.")
        return

    # Load events from JSONL
    events: List[Dict[str, Any]] = []
    try:
        with open(jsonl_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    except OSError as ex:
        err(f"Cannot read {jsonl_path}: {ex}")
        return

    nfo(f"Loaded {len(events)} event(s) from JSONL log.")
    print()
    print(color("  ┌─ Export Format", C.YELLOW + C.BOLD))
    for num, fmt, desc in [("1", "csv",  "comma-separated, spreadsheet-ready"),
                           ("2", "text", "human-readable plain text"),
                           ("3", "jsonl","re-export as JSONL")]:
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"[{num}]", C.CYAN) + "  " +
              color(fmt.ljust(8), C.WHITE) +
              color("─ " + desc, C.DIM))
    print()
    raw = _prompt("Select format", "1")
    fmt_map = {"1": "csv", "2": "text", "3": "jsonl",
               "csv": "csv", "text": "text", "jsonl": "jsonl"}
    fmt     = fmt_map.get(raw.lower(), "csv")
    default_out = abs_path(f"orule_export.{fmt}")
    out_path    = _prompt("Output file", default_out)

    try:
        export_report(events, fmt, out_path)
    except Exception as ex:
        err(f"Export failed: {ex}")

# ─── Module: Snapshot Management ─────────────────────────────
def module_snapshots() -> None:
    clear(); banner()
    print_header("Snapshot Management")
    print()

    snap_dir = Path(abs_path(DEFAULT_SNAP_DIR))
    if not snap_dir.is_dir():
        warn(f"Snapshot directory not found: {snap_dir}")
        return

    snaps = sorted(snap_dir.glob("snapshot_*.json"), key=lambda p: p.stat().st_mtime)
    nfo(f"{len(snaps)} snapshot(s) in {snap_dir}")
    print()

    if not snaps:
        return

    section("Recent Snapshots (newest 10)")
    for s in reversed(snaps[-10:]):
        sz    = s.stat().st_size
        mtime = datetime.fromtimestamp(s.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        row(s.name, f"{mtime}  ({sz:,} bytes)", width=44, val_color=C.DIM)

    print()
    if _prompt_bool(f"Prune snapshots, keep newest {DEFAULT_MAX_SNAPS}?"):
        deleted = rotate_snapshots(str(snap_dir), DEFAULT_MAX_SNAPS)
        ok(f"Deleted {deleted} old snapshot(s).")
    else:
        nfo("No snapshots deleted.")
