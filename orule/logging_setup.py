from __future__ import annotations

import logging
import sys
from typing import List

_logger = logging.getLogger("ORule")

def _setup_logging(verbose: bool = False, syslog: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    handlers: List[logging.Handler] = []

    if syslog:
        try:
            from logging.handlers import SysLogHandler
            h = SysLogHandler(address="/dev/log")
            h.setFormatter(logging.Formatter("ORule[%(process)d]: %(levelname)s %(message)s"))
            handlers.append(h)
        except OSError as ex:
            print(f"  [!] syslog is not reachable: {ex}", file=sys.stderr)

    if verbose:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-5s %(message)s",
                                          datefmt="%H:%M:%S"))
        handlers.append(sh)

    logging.basicConfig(level=level, handlers=handlers or [logging.NullHandler()], force=True)
