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
from .scanner import COMMON_UDP_PORTS, scan_ports, scan_udp_ports
from .style import paint

MAX_EXPLAIN_PORTS = 20
# above this many "open|filtered" rows, list only the definite ones
MAX_UNSURE_ROWS = 30
# UDP replies are rate-limited by many hosts, so don't go too wide
MAX_UDP_CONCURRENCY = 100


def build_parser():
    parser = argparse.ArgumentParser(
        prog="portwren",
        description="A small TCP and UDP port scanner you can read.",
        epilog="other commands: 'portwren diff OLD NEW' compares two saved "
               "scans, and 'portwren web SITE' checks a website's HTTPS setup",
    )
    parser.add_argument("target", help="IP address or hostname to scan")
    parser.add_argument(
        "-p", "--ports", default=None,
        help='ports to scan, like "22,80,443" or "1-1000" or "all" '
             "(default: 1-1024 for TCP, a short list of common ports for UDP)",
    )
    parser.add_argument(
        "--udp", action="store_true",
        help="scan UDP ports as well as TCP",
    )
    parser.add_argument(
        "--udp-only", action="store_true",
        help="scan UDP ports only, skip TCP",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="save the results to a JSON file",
    )
    parser.add_argument(
        "--explain", action="store_true",
        help="check a few TCP ports one at a time and explain what happens "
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


def print_udp_results(results):
    open_rows = [r for r in results if r[1] == "open"]
    unsure_rows = [r for r in results if r[1] == "open|filtered"]

    show = list(open_rows)
    if len(unsure_rows) <= MAX_UNSURE_ROWS:
        show += unsure_rows
    show.sort()

    if show:
        print(paint(f"{'PORT':<10} {'STATE':<14} BANNER", "bold"))
        for port, state, banner in show:
            label = f"{port}/udp"
            colour = "green" if state == "open" else "yellow"
            shown = paint(f"{state:<14}", colour)
            print(f"{label:<10} {shown} {banner}".rstrip())
    else:
        print(paint("No open UDP ports found.", "yellow"))

    if unsure_rows:
        if len(unsure_rows) > MAX_UNSURE_ROWS:
            print(f"\n{len(unsure_rows)} ports gave no reply (open|filtered) "
                  "and are not listed.")
        print(paint(
            "open|filtered means nothing came back: the port may be open, or "
            "a firewall may be dropping the packets. Linux hosts also limit how "
            "fast they send 'closed' replies, so some closed ports end up here.",
            "dim",
        ))


def count_states(results):
    counts = {"open": 0, "closed": 0, "filtered": 0, "open|filtered": 0}
    for _, state, _ in results:
        counts[state] += 1
    return counts


def summary(kind, total, elapsed, results):
    counts = count_states(results)
    parts = [f"{counts['open']} open", f"{counts['closed']} closed"]
    if counts["open|filtered"]:
        parts.append(f"{counts['open|filtered']} open|filtered")
    parts.append(f"{counts['filtered']} filtered")
    return f"{plural(total, kind)} in {elapsed:.2f}s: " + ", ".join(parts)


def main():
    parser = build_parser()
    args = parser.parse_args()

    try:
        tcp_ports = parse_ports(args.ports or "1-1024")
        udp_ports = parse_ports(args.ports) if args.ports else COMMON_UDP_PORTS
    except ValueError as err:
        parser.error(str(err))

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        parser.error(f"could not resolve {args.target!r}")

    do_udp = args.udp or args.udp_only
    do_tcp = not args.udp_only

    if args.explain:
        if do_udp:
            parser.error("--explain only covers TCP for now")
        if len(tcp_ports) > MAX_EXPLAIN_PORTS:
            parser.error(
                f"--explain narrates every port, so it is meant for a "
                f"handful (up to {MAX_EXPLAIN_PORTS}). Try -p 22,80,443"
            )
        if args.output:
            parser.error("--explain can't be combined with -o")
        print(paint(f"portwren {__version__}", "bold")
              + f" explaining {args.target} ({ip})")
        asyncio.run(explain_ports(ip, tcp_ports, args.timeout))
        return

    print(paint(f"portwren {__version__}", "bold")
          + f" scanning {args.target} ({ip})\n")

    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tcp_results, udp_results = [], []
    total_time = 0.0

    if do_tcp:
        start = time.perf_counter()
        tcp_results = asyncio.run(
            scan_ports(ip, tcp_ports, args.timeout, args.concurrency,
                       banners=not args.no_banners)
        )
        elapsed = time.perf_counter() - start
        total_time += elapsed

        if do_udp:
            print(paint("TCP", "bold"))
        print_results(tcp_results)
        kind = "TCP port" if do_udp else "port"
        print(paint("\n" + summary(kind, len(tcp_ports), elapsed, tcp_results),
                    "dim"))

    if do_udp:
        start = time.perf_counter()
        udp_results = asyncio.run(
            scan_udp_ports(ip, udp_ports, args.timeout,
                           min(args.concurrency, MAX_UDP_CONCURRENCY))
        )
        elapsed = time.perf_counter() - start
        total_time += elapsed

        print(paint("\nUDP" if do_tcp else "UDP", "bold"))
        print_udp_results(udp_results)
        print(paint("\n" + summary("UDP port", len(udp_ports), elapsed,
                                   udp_results), "dim"))

    if args.output:
        report = build_report(
            args.target, ip, len(tcp_ports) if do_tcp else 0, tcp_results,
            total_time, started,
            udp_results=udp_results if do_udp else None,
        )
        try:
            save_report(report, args.output)
        except OSError as err:
            parser.error(f"could not write {args.output!r}: {err.strerror}")
        print(f"Saved results to {args.output}")
