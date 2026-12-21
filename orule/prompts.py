from __future__ import annotations

import sys
from typing import Dict

from .audit import AuditConfig
from .colours import C, color
from .sysutil import is_root
from .ui import err, nfo, risk_color

def _require_root() -> None:
    if not is_root():
        err("Root privileges required to inspect firewall rules.")
        nfo("Run with: sudo python3 ORule.py")
        sys.exit(1)

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(
            color("  [»] ", C.YELLOW) +
            color(f"{label}{hint}: ", C.WHITE)
        ).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return val if val else default

def _prompt_int(label: str, default: int) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(1, int(raw))
    except (ValueError, TypeError):
        return default

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(
            color("  [»] ", C.YELLOW) +
            color(f"{label} [{d}]: ", C.WHITE)
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")

def _prompt_engine() -> str:
    print()
    print(color("  ┌─ Firewall Engine", C.YELLOW + C.BOLD))
    opts = [
        ("0", "auto",      "nftables preferred, iptables fallback"),
        ("1", "nft",       "force nftables"),
        ("2", "iptables",  "force iptables"),
        ("3", "ip6tables", "force ip6tables (IPv6)"),
        ("4", "ufw",       "force UFW"),
    ]
    for num, name, desc in opts:
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"[{num}]", C.CYAN) + "  " +
              color(name.ljust(14), C.WHITE) +
              color("─ " + desc, C.DIM))
    print()
    raw = _prompt("Select engine", "0")
    mapping: Dict[str, str] = {
        "0": "auto", "1": "nft", "2": "iptables",
        "3": "ip6tables", "4": "ufw",
        "auto": "auto", "nft": "nft", "iptables": "iptables",
        "ip6tables": "ip6tables", "ufw": "ufw",
    }
    return mapping.get(raw.lower(), "auto")

def _prompt_min_risk() -> str:
    print()
    print(color("  ┌─ Minimum Risk Level to Display", C.YELLOW + C.BOLD))
    for num, lvl in [("0", "LOW"), ("1", "MEDIUM"), ("2", "HIGH"), ("3", "CRITICAL")]:
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"[{num}]", risk_color(lvl)) + "  " +
              color(lvl, C.WHITE))
    print()
    raw = _prompt("Select minimum risk", "0")
    mapping: Dict[str, str] = {
        "0": "LOW", "1": "MEDIUM", "2": "HIGH", "3": "CRITICAL",
        "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL",
    }
    return mapping.get(raw.lower(), "LOW")

def _build_cfg_from_prompts() -> AuditConfig:
    cfg = AuditConfig()
    cfg.engine_pref  = _prompt_engine()
    cfg.min_risk     = _prompt_min_risk()
    cfg.dry_run      = _prompt_bool("Dry run (no writes)?")
    cfg.no_snapshots = _prompt_bool("Skip per-run snapshots?")
    return cfg
