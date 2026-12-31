from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from .colours import C, _COLOR_ENABLED, color
from .logging_setup import _logger
from .risk import level_of

def plain(text: Any) -> str:
    """Comments in rules may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

def clear() -> None:
    if _COLOR_ENABLED:
        print("\033[H\033[2J\033[3J", end="", flush=True)

def pause() -> None:
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))

def print_header(title: str) -> None:
    print()
    print(color("─" * 66, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 66, C.CYAN))

def section(title: str) -> None:
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: Any, width: int = 24, val_color: str = "") -> None:
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ok(msg: str) -> None:
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))

def err(msg: str) -> None:
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))
    _logger.error(msg)

def warn(msg: str) -> None:
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))
    _logger.warning(msg)

def nfo(msg: str) -> None:
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))
    _logger.debug(msg)

def now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z")

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# ─── RISK DISPLAY ─────────────────────────────────────────────
RISK_CLR: Dict[str, str] = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.ORANGE,
    "LOW":      C.GREEN,
}

EVENT_CLR: Dict[str, str] = {
    "ADD":    C.RED,
    "REMOVE": C.GREEN,
    "MODIFY": C.ORANGE + C.BOLD,
    "MOVE":   C.YELLOW,
}

def risk_color(level: str) -> str:
    return RISK_CLR.get(level.upper(), C.WHITE)

def event_color(etype: str) -> str:
    return EVENT_CLR.get(etype.upper(), C.WHITE)

def risk_bar(score: int, width: int = 20) -> str:
    score  = max(0, min(100, score))
    filled = int((score / 100) * width)
    empty  = width - filled
    clr    = risk_color(level_of(score))
    return color("█" * filled, clr) + color("░" * empty, C.DIM)
