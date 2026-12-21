from __future__ import annotations

from .colours import C, color

def banner() -> None:
    print(color(r"""
  ██████╗ ██████╗ ██╗   ██╗██╗     ███████╗
 ██╔═══██╗██╔══██╗██║   ██║██║     ██╔════╝
 ██║   ██║██████╔╝██║   ██║██║     █████╗
 ██║   ██║██╔══██╗██║   ██║██║     ██╔══╝
 ╚██████╔╝██║  ██║╚██████╔╝███████╗███████╗
  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚══════╝
""", C.CYAN))
    print(color("      Firewall Rule Change Auditor  v1.0", C.MAGENTA))
    print(color("  nftables · iptables · ip6tables · ufw · Baseline · Diff · Risk Score", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN))
    print(color("─" * 66, C.CYAN))
    print()

# ─── HELP ────────────────────────────────────────────────────
def show_help() -> None:
    print()
    print(color("╔" + "═" * 64 + "╗", C.CYAN))
    print(color("║", C.CYAN) +
          color("          ORule — Help & Usage                            ", C.BOLD + C.WHITE) +
          color("║", C.CYAN))
    print(color("╠" + "═" * 64 + "╣", C.CYAN))
    sections = [
        ("DESCRIPTION", [
            "ORule monitors firewall rule changes using a baseline",
            "snapshot model. Detects ADD/REMOVE/MODIFY/MOVE events",
            "with per-rule risk scoring and tamper protection.",
        ]),
        ("MENU OPTIONS", [
            "[1] Single Audit    — one-shot baseline comparison",
            "[2] Continuous      — monitor at intervals (Ctrl+C stop)",
            "[3] Create Baseline — force-create fresh baseline",
            "[4] Reset Baseline  — delete existing baseline",
            "[5] View Baseline   — show current baseline summary",
            "[6] Export Report   — export JSONL/CSV/plain summary",
            "[7] Snapshot Mgmt   — list/prune snapshot archive",
        ]),
        ("DETECTION", [
            "ADD    — new rule appeared since baseline",
            "REMOVE — rule was deleted",
            "MODIFY — rule fields changed (field-level diff)",
            "MOVE   — rule reordered within chain",
        ]),
        ("RISK SCORING  (0–100)", [
            "Chain:  INPUT+30  FORWARD+40  DOCKER-USER+35",
            "Table:  nat/mangle/raw/security  +25",
            "Action: ACCEPT+20  DROP-10  REJECT-5",
            "Inbound ACCEPT any-source  +45",
            "Sensitive port ACCEPT  +30",
            "Event:  MODIFY+15  ADD+10  MOVE+8  REMOVE-5",
            "Critical≥80  High≥60  Medium≥40  Low<40",
        ]),
        ("ENGINES", [
            "auto      — nftables preferred, iptables fallback",
            "nft       — force nftables (requires root + nft)",
            "iptables  — force iptables (requires root + iptables-save)",
            "ip6tables — force ip6tables (IPv6 rules)",
            "ufw       — force UFW (status verbose)",
        ]),
        ("CLI USAGE", [
            "sudo python3 ORule.py                 — interactive menu",
            "sudo python3 ORule.py --audit         — single audit",
            "sudo python3 ORule.py --watch 60      — continuous, 60s",
            "sudo python3 ORule.py --baseline      — create baseline",
            "sudo python3 ORule.py --engine nft    — force engine",
            "sudo python3 ORule.py --risk HIGH     — filter by risk",
            "sudo python3 ORule.py --dry-run       — no writes",
            "sudo python3 ORule.py --export csv    — export report",
            "sudo python3 ORule.py --syslog        — log to syslog",
            "sudo python3 ORule.py --verbose       — debug output",
        ]),
        ("OUTPUT FILES", [
            "orule_baseline.json   — current baseline snapshot",
            "orule_changes.log     — compact text log",
            "orule_changes.jsonl   — full JSONL event timeline",
            "orule_snapshots/      — per-run snapshot archive",
        ]),
    ]
    for title, lines in sections:
        header_line = "  ┌─ " + title
        padding = 64 - len(header_line)
        print(color("║", C.CYAN) +
              color(header_line, C.YELLOW) +
              " " * max(padding, 0) +
              color("║", C.CYAN))
        for line in lines:
            padded = "  │  " + line
            pad = 64 - len(padded)
            print(color("║", C.CYAN) +
                  color(padded, C.WHITE) +
                  " " * max(pad, 0) +
                  color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * 64 + color("║", C.CYAN))
    print(color("╚" + "═" * 64 + "╝", C.CYAN))
    print()
