"""Sentinel: a dependency-free security toolkit that only contacts the targets you give it.

    python -m sentinel scan HOST        TCP port scan with service evidence
    python -m sentinel recon DOMAIN     domain and subdomain discovery (scope file required)
    python -m sentinel web URL          non-intrusive website security checks
    python -m sentinel reverse FILE     static file triage and reverse engineering

Only test systems you own or have written permission to test.
"""
import importlib
import os
import sys

__version__ = "2.0.0"

COMMANDS = {
    "scan": ("scanner", "TCP port scan with banners, TLS and HTTP evidence"),
    "recon": ("recon", "Domain and subdomain discovery (certificate transparency, DNS, probing)"),
    "web": ("webscan", "Non-intrusive website vulnerability and misconfiguration checks"),
    "reverse": ("reverse", "Static triage of executables, archives and documents (never executes)"),
}


def usage():
    width = max(len(name) for name in COMMANDS)
    lines = [f"Sentinel {__version__}: security toolkit (standard library only)", "",
             "usage: sentinel COMMAND [options]", "", "commands:"]
    lines += [f"  {name:<{width}}  {summary}" for name, (_, summary) in COMMANDS.items()]
    lines += ["", "Run 'sentinel COMMAND --help' for command options.",
              "Only test systems you own or have written permission to test."]
    return "\n".join(lines)


def interactive_menu():
    print("+-----------------------------+")
    print("|       SENTINEL TOOLKIT      |")
    print("+-----------------------------+")
    try:
        while True:
            choice = input("\n[1] Inspect a local file  [2] Help  [0] Exit\n> ").strip()
            if choice in {"", "0"}:
                return 0
            if choice == "1":
                filename = input("File path (blank to go back): ").strip()
                if filename:
                    main(["reverse", "--", filename])
            elif choice == "2":
                print(usage())
            else:
                print("Choose 1, 2, or 0.")
    except (EOFError, KeyboardInterrupt):
        return 0


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if argv is None and not args and sys.stdin.isatty():
        return interactive_menu()
    if not args or args[0] in ("-h", "--help", "help"):
        print(usage())
        return 0 if args else 2
    if args[0] in ("-V", "--version"):
        print(__version__)
        return 0
    command = args[0]
    if command not in COMMANDS:
        print(f"sentinel: unknown command {command!r}\n\n{usage()}", file=sys.stderr)
        return 2
    module = importlib.import_module(COMMANDS[command][0])
    try:
        return module.main(args[1:]) or 0
    except BrokenPipeError:
        # Output was piped to a program that closed early (e.g. `| head`); exit quietly.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
