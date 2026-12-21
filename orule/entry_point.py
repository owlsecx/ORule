from __future__ import annotations

import signal
import sys

from .colours import C, color
from .ui import err
from .logging_setup import _logger, _setup_logging
from .cli import build_arg_parser, run_cli, _handle_sigterm
from .menu import main_menu


def main():
    signal.signal(signal.SIGINT,
                  lambda s, f: (
                      print(color("\n\n  [!]", C.ORANGE) +
                            color(" Interrupted — owlsec.org  🦉\n", C.YELLOW)),
                      sys.exit(0)
                  ))
    signal.signal(signal.SIGTERM, _handle_sigterm)

    # If any CLI flags are passed → non-interactive mode
    _parser = build_arg_parser()
    _args = _parser.parse_args()

    _has_cli = any([
        _args.audit, _args.watch is not None,
        _args.baseline, _args.reset, _args.summary,
        getattr(_args, "diff_snaps", None),
        getattr(_args, "high_risk", False),
        getattr(_args, "html", None),
    ])

    _setup_logging(verbose=_args.verbose, syslog=_args.syslog)

    try:
        if _has_cli:
            run_cli(_args)
        else:
            main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
    except EOFError:
        print(color("\n\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
        sys.exit(0)
    except SystemExit as e:
        code = e.code
        if isinstance(code, int) and code not in (0, 1, 2):
            err(str(code))
        sys.exit(code if isinstance(code, int) else 0)
    except Exception as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        _logger.exception("Fatal unhandled exception")
        sys.exit(1)
