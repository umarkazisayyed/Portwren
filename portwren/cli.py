"""The command-line interface."""

import argparse
import asyncio
import socket
import time
from datetime import datetime, timezone

from . import __version__
from .explain import explain_ports
from .ports import parse_ports
from .report import build_report, save_report
from .risks import find_hints
from .scanner import scan_ports
from .style import paint

MAX_EXPLAIN_PORTS = 20


def build_parser():
    parser = argparse.ArgumentParser(
        prog="portwren",
        description="A small TCP port scanner you can read.",
    )
    parser.add_argument("target", help="IP address or hostname to scan")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help='ports to scan, like "22,80,443" or "1-1000" or "all" '
             "(default: 1-1024)",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="save the results to a JSON file",
    )
    parser.add_argument(
        "--explain", action="store_true",
        help="check a few ports one at a time and explain what happens "
             f"at each step (up to {MAX_EXPLAIN_PORTS} ports)",
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="seconds to wait for each port (default: 1.0)",
    )
    parser.add_argument(
        "--concurrency", type=int, default=500,
        help="how many ports to check at once (default: 500)",
    )
    parser.add_argument(
        "--no-banners", action="store_true",
        help="only check if ports are open, don't read service banners",
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"portwren {__version__}",
    )
    return parser


def plural(count, word):
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def print_results(results):
    open_rows = [(p, b) for p, state, b in results if state == "open"]
    if not open_rows:
        print(paint("No open ports found.", "yellow"))
        return

    print(paint(f"{'PORT':<10} {'STATE':<7} BANNER", "bold"))
    for port, banner in open_rows:
        label = f"{port}/tcp"
        state = paint(f"{'open':<7}", "green")
        print(f"{label:<10} {state} {banner}".rstrip())

    notes = []
    for port, banner in open_rows:
        for hint in find_hints(port, banner):
            notes.append((port, hint))

    if notes:
        print(paint("\nWorth a look", "bold"))
        for port, hint in notes:
            print(paint(f"! {port}/tcp", "yellow") + f"  {hint}")


def main():
    parser = build_parser()
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
    except ValueError as err:
        parser.error(str(err))

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        parser.error(f"could not resolve {args.target!r}")

    if args.explain:
        if len(ports) > MAX_EXPLAIN_PORTS:
            parser.error(
                f"--explain narrates every port, so it is meant for a "
                f"handful (up to {MAX_EXPLAIN_PORTS}). Try -p 22,80,443"
            )
        if args.output:
            parser.error("--explain can't be combined with -o")
        print(paint(f"portwren {__version__}", "bold")
              + f" explaining {args.target} ({ip})")
        asyncio.run(explain_ports(ip, ports, args.timeout))
        return

    print(paint(f"portwren {__version__}", "bold")
          + f" scanning {args.target} ({ip})\n")

    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    start = time.perf_counter()
    results = asyncio.run(
        scan_ports(ip, ports, args.timeout, args.concurrency,
                   banners=not args.no_banners)
    )
    elapsed = time.perf_counter() - start

    print_results(results)

    counts = {"open": 0, "closed": 0, "filtered": 0}
    for _, state, _ in results:
        counts[state] += 1
    print(paint(
        f"\n{plural(len(ports), 'port')} in {elapsed:.2f}s: "
        f"{counts['open']} open, {counts['closed']} closed, "
        f"{counts['filtered']} filtered",
        "dim",
    ))

    if args.output:
        report = build_report(
            args.target, ip, len(ports), results, elapsed, started
        )
        try:
            save_report(report, args.output)
        except OSError as err:
            parser.error(f"could not write {args.output!r}: {err.strerror}")
        print(f"Saved results to {args.output}")
