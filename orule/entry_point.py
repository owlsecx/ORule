from __future__ import annotations

import signal
import sys

from .cli import _handle_sigterm, build_arg_parser, run_cli
from .colours import C, color
from .interrupt import single_interrupt
from .logging_setup import _setup_logging
from .menu import main_menu
from .report import EXPORT_FORMATS
from .sysutil import use_dir

def main() -> None:
    parser = build_arg_parser()
    args   = parser.parse_args()
    act    = args.audit or args.watch is not None
    if args.watch is not None and args.watch < 1:
        parser.error("--watch needs a number of seconds above 0")
    if args.export:
        if not act:
            parser.error("--export needs --audit or --watch")
        fmt, _, path = args.export.partition(":")
        if fmt not in EXPORT_FORMATS or not path:
            parser.error(f"--export must be FORMAT:PATH with {', '.join(EXPORT_FORMATS)}, e.g. csv:/tmp/out.csv")
        args.export = (fmt, path)
    if args.dir:
        use_dir(args.dir)
    signal.signal(signal.SIGTERM, _handle_sigterm)
    single_interrupt()
    _setup_logging(verbose=args.verbose, syslog=args.syslog)
    try:
        if act or args.baseline or args.reset or args.summary or args.diff_snaps or args.high_risk or args.html:
            sys.exit(run_cli(args))
        main_menu()
    except EOFError:
        print(color("\n\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW))
        sys.exit(130)

if __name__ == "__main__":
    main()
