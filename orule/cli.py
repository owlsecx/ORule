from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .audit import AuditConfig, audit_once, show_baseline_summary
from .banner_help import banner
from .baseline import build_snapshot, save_baseline
from .colours import C, color
from .constants import DEFAULT_BASELINE, VERSION, safe_export_path
from .engines import pick_engine
from .logging_setup import _logger, _setup_logging
from .prompts import _require_root
from .snapshots import diff_snapshot_files, export_html_report, module_high_risk_ports
from .sysutil import abs_path
from .ui import err, nfo, now_str, ok, warn

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ORule",
        description="ORule — Forensics-grade Firewall Rule Change Auditor  (owlsec.org)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--audit",    action="store_true",
                      help="Run a single audit and exit")
    mode.add_argument("--watch",    type=int, metavar="SECONDS",
                      help="Continuous monitoring with SECONDS interval")
    mode.add_argument("--baseline", action="store_true",
                      help="Create/refresh baseline and exit")
    mode.add_argument("--reset",    action="store_true",
                      help="Delete baseline and exit")
    mode.add_argument("--summary",  action="store_true",
                      help="Show baseline summary and exit")

    p.add_argument("--engine",   default="auto",
                   choices=["auto", "nft", "nftables", "iptables", "ip6tables", "ufw"],
                   help="Firewall engine to use (default: auto)")
    p.add_argument("--risk",     default="LOW",
                   choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                   help="Minimum risk level to display (default: LOW)")
    p.add_argument("--dry-run",  action="store_true",
                   help="Do not write any files")
    p.add_argument("--no-snaps", action="store_true",
                   help="Skip per-run snapshot creation")
    p.add_argument("--export",   metavar="FORMAT:PATH",
                   help="Export report after audit  e.g. csv:/tmp/report.csv")
    p.add_argument("--baseline-path", default=abs_path(DEFAULT_BASELINE),
                   metavar="PATH", help="Custom baseline file path")
    p.add_argument("--syslog",   action="store_true",
                   help="Forward events to syslog (/dev/log)")
    p.add_argument("--verbose",  action="store_true",
                   help="Enable debug logging to stderr")
    p.add_argument("--version",  action="version",
                   version=f"%(prog)s {VERSION}")
    p.add_argument("--diff-snaps", nargs=2, metavar=("A", "B"),
                   help="Diff two snapshot JSON files and exit")
    p.add_argument("--high-risk", action="store_true",
                   help="Scan live rules for high-risk open ports")
    p.add_argument("--html", metavar="PATH",
                   help="Write HTML report of recent JSONL events")
    return p

def run_cli(args: argparse.Namespace) -> None:
    _setup_logging(verbose=args.verbose, syslog=args.syslog)

    cfg = AuditConfig()
    cfg.engine_pref   = args.engine
    cfg.min_risk      = args.risk
    cfg.dry_run       = args.dry_run
    cfg.no_snapshots  = args.no_snaps
    cfg.baseline_path = args.baseline_path
    cfg.verbose       = args.verbose
    cfg.syslog        = args.syslog

    if args.export:
        if ":" not in args.export:
            print(f"--export must be FORMAT:PATH, e.g. csv:/tmp/out.csv", file=sys.stderr)
            sys.exit(1)
        fmt, path = args.export.split(":", 1)
        cfg.export_fmt  = fmt.strip()
        try:
            cfg.export_path = str(safe_export_path(path.strip()))
        except Exception as ex:
            print(f"Invalid --export path: {ex}", file=sys.stderr)
            sys.exit(1)

    banner()

    if getattr(args, "diff_snaps", None):
        try:
            diff = diff_snapshot_files(args.diff_snaps[0], args.diff_snaps[1])
            print(json.dumps(diff["counts"]))
            out = abs_path(f"orule_snapdiff_{int(time.time())}.json")
            Path(out).write_text(json.dumps(diff, indent=2, default=str))
            ok(out)
        except Exception as ex:
            err(str(ex)); sys.exit(1)
        return

    if getattr(args, "high_risk", False):
        module_high_risk_ports()
        return

    if getattr(args, "html", None):
        # load jsonl timeline if present
        jl = Path(abs_path("orule_events.jsonl"))
        events = []
        if jl.exists():
            for line in jl.read_text(encoding="utf-8", errors="ignore").splitlines():
                try:
                    events.append(json.loads(line))
                except Exception:
                    pass
        try:
            path = export_html_report(events, args.html)
            ok(path)
        except Exception as ex:
            err(str(ex)); sys.exit(1)
        return

    if args.baseline:
        _require_root()
        try:
            engine   = pick_engine(cfg.engine_pref)
            snapshot = build_snapshot(engine)
            save_baseline(cfg.baseline_path, engine, snapshot)
            ok(f"Baseline created — {len(snapshot['rules'])} rule(s) → {cfg.baseline_path}")
        except Exception as ex:
            err(str(ex))
            sys.exit(1)
        return

    if args.reset:
        p = Path(cfg.baseline_path)
        if not p.exists():
            warn("No baseline file found.")
            return
        try:
            p.unlink()
            ok(f"Baseline deleted → {cfg.baseline_path}")
        except OSError as ex:
            err(str(ex))
            sys.exit(1)
        return

    if args.summary:
        show_baseline_summary(cfg)
        return

    if args.audit:
        _require_root()
        try:
            n = audit_once(cfg)
            sys.exit(0 if n == 0 else 2)
        except Exception as ex:
            err(str(ex))
            _logger.exception("CLI audit failed")
            sys.exit(1)

    if args.watch is not None:
        _require_root()
        cfg.interval = max(1, args.watch)
        nfo(f"Continuous monitoring every {cfg.interval}s — Ctrl+C to stop.")
        print(color("─" * 66, C.CYAN))
        try:
            while True:
                print(color(f"\n  ─── {now_str()} ──────────────────────────────────", C.DIM))
                try:
                    audit_once(cfg)
                except Exception as ex:
                    err(str(ex))
                    _logger.exception("audit_once error in --watch mode")
                time.sleep(cfg.interval)
        except KeyboardInterrupt:
            print()
            ok("Monitoring stopped.")

# ─── ENTRY POINT ─────────────────────────────────────────────
def _handle_sigterm(signum: int, frame: Any) -> None:  # noqa: ANN001
    print(color("\n\n  [!]", C.ORANGE) +
          color(" Terminated (SIGTERM) — owlsec.org  🦉\n", C.YELLOW))
    sys.exit(0)
