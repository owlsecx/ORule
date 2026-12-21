from __future__ import annotations

import sys
from typing import Any, Dict

from .banner_help import banner, show_help
from .colours import C, color
from .modules import module_continuous, module_create_baseline, module_export_report, module_reset_baseline, module_single_audit, module_snapshots, module_view_baseline
from .snapshots import module_diff_snapshots, module_high_risk_ports
from .ui import clear, err, now_str, pause

def main_menu() -> None:
    while True:
        clear()
        banner()

        print(color("  " + now_str(), C.DIM))
        print()

        items = [
            ("1", "Single Audit         ", "One-shot baseline comparison",           C.GREEN),
            ("2", "Continuous Monitor   ", "Watch for changes at intervals",          C.GREEN),
            ("3", "Create Baseline      ", "Capture current rules as baseline",       C.CYAN),
            ("4", "Reset Baseline       ", "Delete existing baseline",                C.ORANGE),
            ("5", "View Baseline        ", "Summary + integrity check",               C.CYAN),
            ("6", "Export Report        ", "Export JSONL → CSV/text/jsonl",           C.BLUE),
            ("7", "Snapshot Management  ", "List / prune snapshot archive",           C.MAGENTA),
            ("8", "Diff Snapshots       ", "Compare two saved snapshot JSON files",   C.YELLOW),
            ("9", "High-Risk Ports      ", "Flag any/any ACCEPT on sensitive ports",  C.RED),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))

        print()
        print(color("  [H]", C.YELLOW) + color("  Help                 ", C.WHITE) +
              color("─ Engines, risk scoring, CLI usage", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 66, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            print(color("\n\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)

        dispatch: Dict[str, Any] = {
            "0": None,
            "H": lambda: (clear(), banner(), show_help(), pause()),
            "1": module_single_audit,
            "2": module_continuous,
            "3": module_create_baseline,
            "4": module_reset_baseline,
            "5": module_view_baseline,
            "6": module_export_report,
            "7": module_snapshots,
            "8": module_diff_snapshots,
            "9": module_high_risk_ports,
        }

        if choice == "0":
            print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)

        fn = dispatch.get(choice)
        if fn is None and choice != "0":
            err("Invalid option.")
            pause()
        elif fn:
            fn()
            if choice not in ("2",):  # continuous has its own loop
                pause()
