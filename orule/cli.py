from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any

from .audit import AuditConfig, audit_once, create_baseline, show_baseline_summary
from .banner_help import banner
from .baseline import BadBaseline
from .colours import C, color
from .constants import VERSION
from .prompts import _require_root
from .report import export_report, read_events
from .snapshots import module_high_risk_ports, show_snapshot_diff
from .ui import err, nfo, now_str, ok, warn

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ORule",
        description="ORule — Forensics-grade Firewall Rule Change Auditor  (owlsec.org)",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="Exit code: 0 no change or exposure, 2 some found (also: wrong option), 1 error.",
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
                   help="With --audit or --watch: write the changes as\njsonl, csv, text or html, e.g. html:/tmp/report.html")
    p.add_argument("--dir", metavar="DIR",
                   help="Folder of baseline, log and snapshots\n(default: /var/lib/orule for root)")
    p.add_argument("--baseline-path", metavar="PATH", help="Custom baseline file path")
    p.add_argument("--syslog",   action="store_true",
                   help="Forward events to syslog (/dev/log)")
    p.add_argument("--verbose",  action="store_true",
                   help="Enable debug logging to stderr")
    p.add_argument("--version",  action="version",
                   version=f"%(prog)s {VERSION}")
    mode.add_argument("--diff-snaps", nargs=2, metavar=("A", "B"),
                   help="Diff two snapshot JSON files and exit")
    mode.add_argument("--high-risk", action="store_true",
                   help="Scan live rules for high-risk open ports")
    mode.add_argument("--html", metavar="PATH",
                   help="Write a page with all events of the log and exit")
    return p

def run_cli(args: argparse.Namespace) -> int:
    """Exit code."""
    cfg = AuditConfig()
    cfg.engine_pref   = args.engine
    cfg.min_risk      = args.risk
    cfg.dry_run       = args.dry_run
    cfg.no_snapshots  = args.no_snaps
    cfg.baseline_path = args.baseline_path or cfg.baseline_path
    cfg.verbose       = args.verbose
    cfg.syslog        = args.syslog
    if args.export:
        cfg.export_fmt, cfg.export_path = args.export

    banner()
    try:
        if args.diff_snaps:
            return 0 if show_snapshot_diff(*args.diff_snaps) else 1
        if args.html:
            export_report(read_events(cfg.log_jsonl), "html", args.html)
            return 0
        if args.summary:
            show_baseline_summary(cfg)
            return 0
        if args.reset:
            p = Path(cfg.baseline_path)
            if not p.exists():
                warn(f"No baseline at {p}")
            elif not cfg.dry_run:
                p.unlink()
                ok(f"Baseline deleted → {p}")
            return 0
        _require_root()
        if args.high_risk:
            n = module_high_risk_ports(cfg.engine_pref, save=not cfg.dry_run)
            return 1 if n < 0 else 2 if n else 0
        if args.baseline:
            ok(f"Baseline created — {create_baseline(cfg)} rule(s) → {cfg.baseline_path}" + (" (dry run: not written)" if cfg.dry_run else ""))
            return 0
        if args.audit:
            return 2 if audit_once(cfg) else 0
    except (RuntimeError, OSError, ValueError, BadBaseline) as ex:
        err(str(ex))
        return 1

    nfo(f"Continuous monitoring every {args.watch}s — Ctrl+C to stop.")
    print(color("─" * 66, C.CYAN))
    try:
        while True:
            print(color(f"\n  ─── {now_str()} ──", C.DIM))
            try:
                audit_once(cfg)
            except (RuntimeError, OSError, BadBaseline) as ex:
                err(str(ex))                    # may pass: the next round tries again
            time.sleep(args.watch)
    except KeyboardInterrupt:
        print()
        ok("Monitoring stopped.")
    return 0

# ─── ENTRY POINT ─────────────────────────────────────────────
def _handle_sigterm(signum: int, frame: Any) -> None:  # noqa: ANN001
    print(color("\n\n  [!]", C.ORANGE) +
          color(" Terminated (SIGTERM) — owlsec.org  🦉\n", C.YELLOW))
    sys.exit(143)
