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
    print()

    opened, closed, changed = compare(old, new)

    for port, banner in opened:
        print(paint(f"+ {port}/tcp  opened  {banner}".rstrip(), "green"))
    for port, banner in closed:
        line = f"- {port}/tcp  closed"
        if banner:
            line += f"  (was: {banner})"
        print(paint(line, "red"))
    for port, before, after in changed:
        print(paint(f"~ {port}/tcp  changed", "yellow"))
        print(f"    was: {before}")
        print(f"    now: {after}")

    if not (opened or closed or changed):
        print("No changes.")
        return 0

    print(paint(
        f"\n{len(opened)} opened, {len(closed)} closed, {len(changed)} changed",
        "dim",
    ))
    return 1
