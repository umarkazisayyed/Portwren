"""Compare two saved scans and show what changed."""

import argparse
import json

from .style import paint


def load_report(path):
    try:
        with open(path, encoding="utf-8") as f:
            report = json.load(f)
    except OSError as err:
        raise ValueError(f"could not read {path!r}: {err.strerror}") from None
    except json.JSONDecodeError:
        raise ValueError(f"{path!r} is not valid JSON") from None

    if (not isinstance(report, dict)
            or report.get("tool") != "portwren"
            or "open" not in report):
        raise ValueError(f"{path!r} is not a portwren report")
    return report


def compare(old, new):
    """Return (opened, closed, changed) between two reports."""
    old_open = {p["port"]: p["banner"] for p in old["open"]}
    new_open = {p["port"]: p["banner"] for p in new["open"]}

    opened = [(p, new_open[p]) for p in sorted(new_open.keys() - old_open.keys())]
    closed = [(p, old_open[p]) for p in sorted(old_open.keys() - new_open.keys())]
    changed = [
        (p, old_open[p], new_open[p])
        for p in sorted(old_open.keys() & new_open.keys())
        if old_open[p] != new_open[p]
    ]
    return opened, closed, changed


def compare_udp(old, new):
    """Compare the UDP part of two reports.

    Returns None if either scan has no UDP section, because then there is
    nothing fair to compare (every UDP port would look newly opened).
    """
    if "open_udp" not in old or "open_udp" not in new:
        return None
    return compare({"open": old["open_udp"]}, {"open": new["open_udp"]})


def print_changes(proto, opened, closed, changed):
    for port, banner in opened:
        print(paint(f"+ {port}/{proto}  opened  {banner}".rstrip(), "green"))
    for port, banner in closed:
        line = f"- {port}/{proto}  closed"
        if banner:
            line += f"  (was: {banner})"
        print(paint(line, "red"))
    for port, before, after in changed:
        print(paint(f"~ {port}/{proto}  changed", "yellow"))
        print(f"    was: {before}")
        print(f"    now: {after}")


def diff_main(argv):
    parser = argparse.ArgumentParser(
        prog="portwren diff",
        description="Show which ports opened, closed or changed "
                    "between two saved scans.",
    )
    parser.add_argument("old", help="the earlier scan (a JSON file made with -o)")
    parser.add_argument("new", help="the later scan")
    args = parser.parse_args(argv)

    try:
        old = load_report(args.old)
        new = load_report(args.new)
    except ValueError as err:
        parser.error(str(err))

    print(paint(f"Comparing {args.old} -> {args.new}", "bold"))
    print(f"Old scan: {old.get('target', '?')} ({old.get('ip', '?')}) "
          f"at {old.get('started', '?')}")
    print(f"New scan: {new.get('target', '?')} ({new.get('ip', '?')}) "
          f"at {new.get('started', '?')}")

    if old.get("ip") != new.get("ip"):
        print(paint("\nWarning: these scans are of different machines.",
                    "yellow"))
    if old.get("ports_scanned") != new.get("ports_scanned"):
        print(paint(
            f"\nWarning: the scans covered different numbers of ports "
            f"({old.get('ports_scanned')} vs {new.get('ports_scanned')}), "
            f"so 'closed' may just mean 'not scanned'.",
            "yellow",
        ))
    if ("open_udp" in old) != ("open_udp" in new):
        print(paint(
            "\nWarning: only one of the scans includes UDP, so UDP ports "
            "were not compared.",
            "yellow",
        ))
    elif ("open_udp" in old
            and old.get("udp_ports_scanned") != new.get("udp_ports_scanned")):
        print(paint(
            f"\nWarning: the UDP scans covered different numbers of ports "
            f"({old.get('udp_ports_scanned')} vs "
            f"{new.get('udp_ports_scanned')}), so 'closed' may just mean "
            f"'not scanned'.",
            "yellow",
        ))
    print()

    tcp = compare(old, new)
    udp = compare_udp(old, new) or ([], [], [])

    print_changes("tcp", *tcp)
    print_changes("udp", *udp)

    opened = len(tcp[0]) + len(udp[0])
    closed = len(tcp[1]) + len(udp[1])
    changed = len(tcp[2]) + len(udp[2])

    if not (opened or closed or changed):
        print("No changes.")
        return 0

    print(paint(f"\n{opened} opened, {closed} closed, {changed} changed", "dim"))
    return 1
