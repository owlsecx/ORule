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
    print(color("      Firewall Rule Change Auditor  v2.0.0", C.MAGENTA))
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
            "[6] Export Report   — event log as CSV/text/JSONL/HTML",
            "[7] Snapshot Mgmt   — list/prune snapshot archive",
            "[8] Diff Snapshots  — compare two snapshot files",
            "[9] High-Risk Ports — ports everybody can reach",
        ]),
        ("DETECTION", [
            "ADD    — new rule appeared since baseline",
            "REMOVE — rule was deleted",
            "MODIFY — rule fields changed (field-level diff)",
            "MOVE   — rule reordered within chain",
            "The default policy of a chain counts as a rule.",
        ]),
        ("RISK SCORING  (0–100)", [
            "Allow: incoming/forwarded 40, outgoing 10",
            "any source +20, all ports +25, sensitive port +20",
            "loopback and answers to own connections: 5",
            "A blocking rule removed or changed: 65",
            "Policy set to accept: 85   Redirection: 60",
            "Tables nat/mangle/raw/security +25   MOVE: 35-45",
            "Critical≥80  High≥60  Medium≥40  Low<40",
        ]),
        ("ENGINES", [
            "auto      — the one of the baseline, else nftables,",
            "            then iptables together with ip6tables",
            "nft       — force nftables (requires root + nft)",
            "iptables  — force iptables (requires root + iptables-save)",
            "ip6tables — force ip6tables (IPv6 rules)",
            "ufw       — force UFW (status verbose)",
        ]),
        ("CLI USAGE", [
            "sudo ORule                    — interactive menu",
            "sudo ORule --audit            — single audit",
            "sudo ORule --watch 60         — continuous, 60s",
            "sudo ORule --baseline         — create baseline",
            "sudo ORule --engine nft       — force engine",
            "sudo ORule --risk HIGH        — filter by risk",
            "sudo ORule --dry-run          — no writes",
            "sudo ORule --audit --export html:/tmp/r.html",
            "sudo ORule --syslog           — log to syslog",
            "sudo ORule --high-risk        — ports open to everybody",
            "ORule --diff-snaps A B        — compare two snapshots",
            "ORule --html FILE             — page of all events",
            "Exit: 0 nothing, 2 changes or exposures, 1 error",
            "sudo ORule --verbose          — debug output",
        ]),
        ("OUTPUT FILES  (/var/lib/orule, or --dir DIR)", [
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
